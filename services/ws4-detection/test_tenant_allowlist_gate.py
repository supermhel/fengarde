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
    for n, tenant in enumerate((None, "", "Not Valid", 7)):
        ws4.detect_one(bus, detector, event(tenant, 10 + n), gate)
    out = outputs(bus)
    check(len(out["scored.events"]) == 4 and not out[DLQ], "a missing or malformed tenant is handled as before")
    ws4.detect_one(bus, detector, event("default", 20), gate)
    check(len(outputs(bus)[DLQ]) == 1, "an explicit 'default' that is not listed is refused, as ws10 does")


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

    sink, clock, log = Sink(), Clock(), Log()
    detector = ws4.Detector()
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme"}, clock=clock, log=log)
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
