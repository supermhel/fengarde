"""WS-4 contract test: the tenant allow-list (shared/tenant_gate.py). Memory bus.

Run: python services/ws4-detection/test_tenant_allowlist_gate.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import tracemalloc
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
os.environ["BUS_BACKEND"] = "memory"

import main as ws4  # noqa: E402
import shared.runner  # noqa: E402
import tenants  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared.tenant_gate import LOG_PER_MIN, REASON, TenantGate  # noqa: E402

TOPIC = "normalized.events"
DLQ = TOPIC + ".deadletter"
FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


class Log:
    def __init__(self):
        self.lines: list = []

    def __getattr__(self, level):
        return lambda message, **kw: self.lines.append((level, message, kw))

    def count(self, level):
        return sum(1 for line in self.lines if line[0] == level)


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def event(tenant, n=1):
    siem = {"sector": "bank", "source_type": "oracle_db", "ingest_id": f"b-{tenant}-{n}"}
    if tenant is not None:
        siem["tenant"] = tenant
    return {"class_uid": 6005, "category_uid": 6, "activity_id": 5, "type_uid": 600505, "severity_id": 4,
            "time": 1750000000000 + n, "status": "Success", "actor": {"user": {"name": "dba1"}},
            "dst_endpoint": {"hostname": "ora-core-01"}, "siem": siem}


def drain(bus, topic):
    out = []
    for msg in bus.consume(topic, group="cg-test"):
        out.append(msg.payload)
        bus.ack(msg, "cg-test")
    return out


def outputs(bus):
    return {t: drain(bus, t) for t in ("scored.events", "alerts", "ai.requests", DLQ)}


def test_daemon_wiring():
    """main()'s own handler and metrics, with serve() captured."""
    bus, seen = Bus(), {}
    with mock.patch.dict(os.environ, {"FENGARDE_TENANTS": "acme"}), \
            mock.patch.object(shared.runner, "serve", lambda handlers, **kw: seen.update(handlers=handlers, **kw)), \
            mock.patch.object(shared.runner, "start_depth_watchdog", lambda *a, **kw: None), \
            mock.patch.object(ws4, "Bus", lambda: bus):
        ws4.main()
    handler = seen["handlers"][TOPIC][1]

    handler(event("acme"))
    out = outputs(bus)
    check(len(out["scored.events"]) == 1 and out["alerts"] and not out[DLQ], "a listed tenant is scored and alerts")

    handler(event("evil"))
    out = outputs(bus)
    check(not (out["scored.events"] or out["alerts"] or out["ai.requests"]), "an unlisted tenant produces nothing")
    check([d["reason"] for d in out[DLQ]] == [REASON], "an unlisted tenant is dead-lettered with ws10's reason")
    metrics = seen["metrics_provider"]()
    check(metrics.get("unknown_tenant_deadlettered") == 1 and metrics.get("tenant_allow_list_enforced") == 1,
          f"counted in the metrics: {metrics.get('unknown_tenant_deadlettered')}")
    ws10 = (HERE.parent / "ws10-sealer" / "service.py").read_text(encoding="utf-8")
    check(f'UNKNOWN_REASON = "{REASON}"' in ws10, "the reason text is ws10-sealer's")


def test_no_list_and_untagged():
    log = Log()
    gate = TenantGate("t", {"TENANT_ID": "Not Valid"}, log=log)
    bus, detector = Bus(), ws4.Detector()
    for tenant in ("evil", "default", None):
        ws4.detect_one(bus, detector, event(tenant), gate)
    out = outputs(bus)
    check(len(out["scored.events"]) == 3 and not out[DLQ], "no list configured: every tenant is scored")
    check(gate.metrics()["tenant_allow_list_enforced"] == 0, "the metric says enforcement is off")
    check(log.count("warn") == 1, "one warning")

    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme"}, log=Log())
    bad = (None, "", "default", "Acme", "acme ", "Not Valid", 7, ["acme"], {"a": "acme"}, "\udcff")
    for n, tenant in enumerate(bad):
        ws4.detect_one(bus, detector, event(tenant, 10 + n), gate)
    out = outputs(bus)
    check(len(out[DLQ]) == len(bad) and not (out["scored.events"] or out["alerts"] or out["ai.requests"]),
          f"enforced: missing, 'default', malformed and non-string tenants are refused: {len(out[DLQ])}")
    for n, (siem, top) in enumerate((("acme", "evil"), ("evil", "acme"), ("acme", "globex"))):
        ws4.detect_one(bus, detector, dict(event(siem, 40 + n), tenant_id=top), gate)
    out = outputs(bus)
    check(len(out[DLQ]) == 3 and not out["scored.events"], "siem.tenant and a different tenant_id: refused")
    ws4.detect_one(bus, detector, dict(event("acme", 50), tenant_id="acme"), gate)
    check(len(outputs(bus)["scored.events"]) == 1, "agreeing fields pass")
    gate = TenantGate("t", {"FENGARDE_TENANTS": "default"}, log=Log())
    ws4.detect_one(bus, detector, event(None, 60), gate)
    check(len(outputs(bus)["scored.events"]) == 1, "no tenant passes when 'default' is listed")


def test_file_named_default():
    with tempfile.TemporaryDirectory() as tmp:
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            Path("default").write_text("acme\n", encoding="utf-8")
            gate = TenantGate("t", {"FENGARDE_TENANTS_FILE": "default"}, log=Log())
            check(gate.enforcing and not gate.allows("evil"), "a list file named 'default' is enforced")
        finally:
            os.chdir(cwd)


def test_dead_letter_limit():
    class Counting:
        """A bus that knows its stream lengths, and counts how often it is asked."""

        def __init__(self):
            self.entries, self.asked = {}, 0

        def produce(self, topic, key, payload):
            self.entries[topic] = self.entries.get(topic, 0) + 1

        def depth(self, topic):
            self.asked += 1
            return self.entries.get(topic, 0)

    bus, clock, log = Counting(), Clock(), Log()
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme", "FENGARDE_TENANT_DEADLETTER_MAX": "1000"},
                      clock=clock, log=log)
    log.lines.clear()
    detector = ws4.Detector()
    for i in range(3000):
        ws4.detect_one(bus, detector, event("evil", i), gate)
    check(bus.entries[DLQ] == 1000 and gate.deadlettered == 1000, f"the stream stops at the limit: {bus.entries}")
    check(gate.metrics()["unknown_tenant_dropped"] == 2000, "the rest is counted as dropped")
    check(bus.asked <= 4, f"the length is not asked per message: {bus.asked}")
    check(len(log.lines) <= 2 * LOG_PER_MIN, "written and dropped messages are each logged at the limited rate")
    bus.entries[DLQ] = 0                  # requeued and trimmed by the operator
    clock.now = 6
    ws4.detect_one(bus, detector, event("evil", 9999), gate)
    check(bus.entries[DLQ] == 1, "writing resumes once the stream has room")
    check(TenantGate("t", {}, log=Log()).max_entries == 10_000, "the default limit")


def test_large_messages_and_drop_log():
    bus, clock, log = Bus(), Clock(), Log()
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme"}, clock=clock, log=log)
    detector = ws4.Detector()
    big = event("evil")
    big["actor"]["user"]["name"] = "x" * 60_000
    ws4.detect_one(bus, detector, big, gate)
    check(not drain(bus, DLQ) and gate.metrics()["unknown_tenant_dropped_oversize"] == 1,
          "a refused message above the size limit is dropped and counted")
    ws4.detect_one(bus, detector, event("evil", 2), gate)
    check(len(drain(bus, DLQ)) == 1, "a small one is still dead-lettered")

    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme", "FENGARDE_TENANT_DEADLETTER_MAX": "50"},
                      clock=clock, log=log)
    log.lines.clear()
    for i in range(50):
        ws4.detect_one(bus, detector, event("junk", i), gate)
    ws4.detect_one(bus, detector, event("globex", 1), gate)
    check(any("globex" in line[2]["tenant"] for line in log.lines),
          "the lines of written messages do not use up the limit of dropped ones")


def test_unusable_list_refuses_start():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "tenants.txt"
        path.write_text("NOT VALID\n", encoding="utf-8")
        for env in ({"FENGARDE_TENANTS_FILE": str(path)}, {"FENGARDE_TENANTS_FILE": str(path) + ".missing"},
                    {"FENGARDE_TENANTS": "NOT VALID"}):
            served: list = []
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(shared.runner, "serve", lambda *a, **kw: served.append(1)):
                try:
                    ws4.main()
                    code = None
                except SystemExit as exc:
                    code = exc.code
            check(code == 2 and not served, f"an unusable list refuses the start: {env} -> {code}")


def test_compose_passes_the_variables():
    import yaml

    compose = yaml.safe_load((HERE.parent.parent / "infra" / "docker-compose.yml").read_text(encoding="utf-8"))
    for service in ("ws3-indexer", "ws4-detection"):
        environment = compose["services"][service]["environment"]
        for name in ("FENGARDE_TENANTS", "FENGARDE_TENANTS_FILE", "FENGARDE_TENANT_DEADLETTER_MAX"):
            check(f"{name}=${{{name}:-}}" in environment, f"compose: {service} gets {name}")


def test_reload():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "tenants.txt"
        path.write_text("acme\n", encoding="utf-8")
        clock, log = Clock(), Log()
        gate = TenantGate("t", {"FENGARDE_TENANTS_FILE": str(path)}, clock=clock, log=log)
        check(not gate.allows("globex"), "globex is not listed yet")
        path.write_text("acme\nglobex\n", encoding="utf-8")
        clock.now = 6
        check(gate.allows("globex"), "a changed file takes effect while running")
        for i, damage in enumerate((lambda: path.write_text("NOT VALID\n", encoding="utf-8"), path.unlink)):
            damage()
            clock.now = 12 + 6 * i
            check(gate.allows("globex") and not gate.allows("evil"), "an unusable or removed file keeps the list")
        check(gate.metrics()["tenant_list_stale"] == 1 and gate.metrics()["tenant_list_errors"] == 2,
              "stale and counted")


def test_requeue():
    bus, detector = Bus(), ws4.Detector()
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme"}, log=Log())
    ws4.detect_one(bus, detector, event("globex"), gate)
    wrapper = drain(bus, DLQ)[0]
    ws4.detect_one(bus, detector, dict(wrapper, group="cg-index"), gate)
    check(not any(outputs(bus).values()), "another group's requeued entry is skipped")
    ws4.detect_one(bus, detector, wrapper, gate)
    again = drain(bus, DLQ)
    check(again == [wrapper], "requeued while still unlisted: refused again, not nested")
    ws4.detect_one(bus, detector, wrapper, TenantGate("t", {"FENGARDE_TENANTS": "globex"}, log=Log()))
    out = outputs(bus)
    check([e["siem"]["tenant"] for e in out["scored.events"]] == ["globex"] and not out[DLQ],
          "requeued after listing: the event inside is scored")


def test_flood_and_redelivery():
    class Sink:
        produced = 0

        def produce(self, topic, key, payload):
            assert topic == DLQ
            self.produced += 1

        def depth(self, topic):
            return 0

    sink, clock, log = Sink(), Clock(), Log()
    detector = ws4.Detector()
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme", "FENGARDE_TENANT_DEADLETTER_MAX": "100000"},
                      clock=clock, log=log)
    cached = len(tenants._CACHE)
    ws4.detect_one(sink, detector, event("warmup-0"), gate)
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    log.lines.clear()
    for i in range(20_000):
        ws4.detect_one(sink, detector, event(f"made-up-{i}"), gate)
    logged = len(log.lines)
    log.lines.clear()
    grown = tracemalloc.get_traced_memory()[0] - before
    tracemalloc.stop()
    check(sink.produced == 20_001 and gate.deadlettered == 20_001, "every made-up id is dead-lettered and counted")
    check(logged <= LOG_PER_MIN, f"error lines are limited per minute: {logged}")
    check(len(tenants._CACHE) == cached, "no per-tenant cache entry")
    check(grown < 256 * 1024, f"memory stays bounded: {grown} bytes")
    clock.now = 61
    ws4.detect_one(sink, detector, event("later"), gate)
    check(len(log.lines) == 1, "logging resumes in the next minute")

    bus = Bus()
    for _ in range(2):
        ws4.detect_one(bus, detector, event("acme", 99), gate)
    alerts = drain(bus, "alerts")
    check(len({a["alert_id"] for a in alerts}) == 1, "redelivery of a listed event keeps one alert id")

    class Down:
        def produce(self, *a, **kw):
            raise OSError("bus down")

        def depth(self, topic):
            return 0

    try:
        ws4.detect_one(Down(), detector, event("evil"), gate)
        check(False, "a failed dead-letter write must raise, so the message stays unacked")
    except OSError:
        pass


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    if FAILS:
        sys.exit(f"[FAIL] ws4 tenant allow-list: {len(FAILS)} check(s)")
    print("[OK] ws4 tenant allow-list: unlisted tenants dead-lettered unscored, off without a list, reload, "
          "requeue, 20,000 made-up ids bounded")
