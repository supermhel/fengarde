"""`tools/dlq_peek.py --requeue`: a requeued dead letter reaches the consumer that failed, as the message it was.

Until this suite existed the tool copied the dead letter as it stood. The runner
stores a failed message inside a wrapper, so the consumer got the wrapper: ws3
found no index for it, dropped it as "unroutable" and acknowledged it, and the
tool had already deleted the only other copy.

The dead letters here are written by the code that writes them in production
(the runner, WS-2, the bus, the tenant gate) on the real ``_RedisBus`` over an
in-process stand-in for Redis (tools/fake_redis_streams.py). Only the entries
that today's code no longer produces (nested wrappers from an earlier requeue)
are built by hand.

Run: python tools/test_dlq_peek.py
"""
from __future__ import annotations

import builtins
import contextlib
import importlib
import io
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"
for _name in ("FENGARDE_TENANTS", "FENGARDE_TENANTS_FILE", "TENANT_ID"):
    os.environ.pop(_name, None)

try:
    import redis  # noqa: F401
except ImportError:
    print("[SKIP] test_dlq_peek: redis-py is not installed (it is in the gate's requirements)")
    sys.exit(0)

import dlq_peek  # noqa: E402
from fake_redis_streams import FakeRedis, redis_bus  # noqa: E402
from shared import runner  # noqa: E402
from shared.tenant_gate import TenantGate  # noqa: E402


def _service(name: str):
    """The service's own ``main`` module (every service has one of that name)."""
    sys.modules.pop("main", None)
    sys.path.insert(0, str(SERVICES / name))
    try:
        return importlib.import_module("main")
    finally:
        sys.modules.pop("main", None)


ws3 = _service("ws3-indexer")
from storage.memory import MemoryStore  # noqa: E402
ws2 = _service("ws2-normalization")

FAILS: list[str] = []
MAX = 5


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def event(n: int = 1, tenant: str = "default") -> dict:
    return {"class_uid": 3002, "category_uid": 3, "activity_id": 1, "type_uid": 300201,
            "time": 1_760_000_000_000 + n, "severity_id": 1, "event_id": f"evt-{n}",
            "metadata": {"version": "1.1.0", "product": {"name": "t"}},
            "src_endpoint": {"ip": "203.0.113.7"}, "siem": {"tenant": tenant, "sector": "common", "ingest_id": f"ing-{n}"}}


def failing(_payload):
    raise RuntimeError("store refused it")


def dead_letter(bus, server, topic, group, payload, key="203.0.113.7"):
    """Have the runner itself give up on ``payload``: six deliveries, all failed."""
    bus.produce(topic, key=key, payload=payload)
    with contextlib.redirect_stderr(io.StringIO()):
        for msg in bus.consume(topic, group=group):
            runner._process_message(bus, topic, group, msg, failing, MAX, 1)
        for _ in range(MAX):
            server.advance(60_000)
            for msg, times in bus.claim_pending(topic, group, 60_000, MAX):
                runner._process_message(bus, topic, group, msg, failing, MAX, times)


def deliver(bus, topic, group, handler) -> list[str]:
    """One read pass of a consumer, through the runner."""
    out = []
    with contextlib.redirect_stderr(io.StringIO()):
        for msg in bus.consume(topic, group=group):
            out.append(runner._process_message(bus, topic, group, msg, handler, MAX, 1))
    return out


def requeue(server, dlq: str, answer: str = "y") -> tuple[int, str]:
    """(exit code, printed text) of ``dlq_peek --requeue``."""
    real_input, out = builtins.input, io.StringIO()
    builtins.input = lambda _prompt="": answer
    code = 0
    try:
        with contextlib.redirect_stdout(out):
            code = dlq_peek._requeue(server, dlq) or 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        out.write(str(exc.code))
    finally:
        builtins.input = real_input
    return code, out.getvalue()


def entries(server, stream) -> list[dict]:
    return [json.loads(f["payload"]) for _i, f in server.streams.get(stream, [])]


def fresh():
    server = FakeRedis()
    return server, redis_bus(server)


def stored(store) -> list[dict]:
    return [doc for index in store._indices.values() for doc in index.values()]


# ---- the bug: a requeued event is stored ----------------------------------
def test_requeued_event_is_stored():
    control = MemoryStore()
    ws3.build_handlers(control)["normalized.events"][1](event())
    check(len(stored(control)) == 1, "control: the plain event is not stored, so this test would prove nothing")
    for batch in (False, True):
        server, bus = fresh()
        dead_letter(bus, server, "normalized.events", "cg-index", event())
        check(len(entries(server, "normalized.events.deadletter")) == 1, "setup: no dead letter")
        store = MemoryStore()
        handler = ws3.build_handlers(store)["normalized.events"][1]
        code, text = requeue(server, "normalized.events.deadletter")
        check(code == 0, f"requeue exit code {code}: {text}")
        check(server.xlen("normalized.events.deadletter") == 0, "the dead letter is still there after its copy")
        if batch:
            class Batch:
                batch_max = 10

                @staticmethod
                def handle_batch(payloads):
                    return [handler(p) for p in payloads]
            msgs = [(m, 1) for m in bus.consume("normalized.events", group="cg-index")]
            check(runner._process_batch(bus, "normalized.events", "cg-index", msgs, Batch(), MAX)["acked"] == 1,
                  "batch: the requeued event was not processed")
        else:
            check(deliver(bus, "normalized.events", "cg-index", handler) == ["acked"], "not acked")
        docs = stored(store)
        check(len(docs) == 1 and docs[0]["event_id"] == "evt-1",
              f"{'batch' if batch else 'single'}: requeued event was not stored, store holds {docs}")
        check(docs and docs[0]["siem"]["ingest_id"] == "ing-1", "the stored event lost its ingest_id")


def test_only_the_group_that_failed_gets_it():
    server, bus = fresh()
    seen: list = []
    bus.produce("alerts", key="a1", payload={"alert_id": "a1", "score": 90})
    for group in ("cg-webhook", "cg-correlate", "cg-entity"):
        deliver(bus, "alerts", group, seen.append)
    with contextlib.redirect_stderr(io.StringIO()):
        for msg in bus.consume("alerts", group="cg-index"):
            runner._process_message(bus, "alerts", "cg-index", msg, failing, MAX, MAX + 1)
    check(len(seen) == 3, "setup: the other groups did not get the alert")
    requeue(server, "alerts.deadletter")
    for group in ("cg-webhook", "cg-correlate", "cg-entity"):
        check(deliver(bus, "alerts", group, seen.append) == ["acked"], f"{group} did not ack the entry")
    check(len(seen) == 3, f"a group that had already processed the alert got it again: {seen[3:]}")
    got: list = []
    check(deliver(bus, "alerts", "cg-index", got.append) == ["acked"], "cg-index did not process it")
    check(got == [{"alert_id": "a1", "score": 90}], f"cg-index got {got}")
    check(not any(server.counts("alerts", g) for g in ("cg-index", "cg-webhook", "cg-correlate", "cg-entity")),
          "entries left pending")


def test_key_and_ids_survive_and_wrappers_do_not_nest():
    server, bus = fresh()
    dead_letter(bus, server, "normalized.events", "cg-index", event(7), key="198.51.100.9")
    requeue(server, "normalized.events.deadletter")
    check(server.streams["normalized.events"][-1][1]["key"] == "198.51.100.9", "the partition key was lost")
    with contextlib.redirect_stderr(io.StringIO()):
        for msg in bus.consume("normalized.events", group="cg-index"):
            runner._process_message(bus, "normalized.events", "cg-index", msg, failing, MAX, MAX + 1)
    again = entries(server, "normalized.events.deadletter")
    check(len(again) == 1 and again[0]["payload"] == event(7) and again[0]["group"] == "cg-index",
          f"a requeued message that fails again must be dead-lettered as itself, got {again}")
    check(server.streams["normalized.events.deadletter"][-1][1]["key"] == "198.51.100.9",
          "the second dead letter lost the key")


def test_nested_wrapper_from_an_earlier_requeue():
    """The old tool put cg-index's wrapper on the topic; another group failed on it."""
    server, bus = fresh()
    bus._ensure_group("normalized.events", "cg-index")
    bus._ensure_group("normalized.events", "cg-detect")
    first = {"topic": "normalized.events", "group": "cg-index", "id": "1-1", "delivery_count": 6, "payload": event(3)}
    second = {"topic": "normalized.events", "group": "cg-detect", "id": "2-1", "delivery_count": 6, "payload": first}
    bus.produce("normalized.events.deadletter", key="k", payload=second)
    code, text = requeue(server, "normalized.events.deadletter")
    got: list = []
    deliver(bus, "normalized.events", "cg-detect", got.append)
    check(got == [], f"cg-detect had processed the event before it was wrapped, got {got}")
    deliver(bus, "normalized.events", "cg-index", got.append)
    check(got == [event(3)], f"exit {code} {text}: cg-index, which never stored it, got {got}")


def test_backlog_of_the_old_tool_is_opened_too():
    """Wrappers already on the topic when the services are updated."""
    server, bus = fresh()
    dead_letter(bus, server, "normalized.events", "cg-index", event(4))
    server.xadd("normalized.events", server.streams["normalized.events.deadletter"][0][1])
    got: list = []
    deliver(bus, "normalized.events", "cg-index", got.append)
    check(got == [event(4)], f"got {got}")


# ---- the other shapes ------------------------------------------------------
def test_ws2_dead_letter():
    server, bus = fresh()
    handler = ws2.make_handler(bus)
    raw = {"source_type": "not_yet_known", "raw": "x", "meta": {"ingest_id": "i-1", "ip": "192.0.2.4"}}
    bus.produce("raw.events", key="192.0.2.4", payload=raw)
    deliver(bus, "raw.events", "cg-normalize", handler)
    check(server.xlen("raw.events.deadletter") == 1, "setup: WS-2 did not dead-letter")
    code, text = requeue(server, "raw.events.deadletter")
    got: list = []
    deliver(bus, "raw.events", "cg-normalize", got.append)
    check(code == 0 and len(got) == 1 and {k: got[0].get(k) for k in raw} == raw, f"exit {code} {text}: got {got}")


def test_wrapper_that_ws2_dead_lettered():
    """The old tool on raw.events: WS-2 refused the wrapper and noted its own errors on it."""
    server, bus = fresh()
    raw = {"source_type": "linux_ssh", "raw": "line", "meta": {"ingest_id": "i-2"}}
    dead_letter(bus, server, "raw.events", "cg-normalize", raw)
    bus.produce("raw.events", key="k", payload=entries(server, "raw.events.deadletter")[0])
    server.streams["raw.events.deadletter"].clear()
    for msg in bus.consume("raw.events", group="cg-normalize"):
        ws2.make_handler(bus)(msg.payload)      # as before the fix: the handler sees the wrapper
        bus.ack(msg, "cg-normalize")
    left = entries(server, "raw.events.deadletter")
    check(len(left) == 1 and "errors" in left[0] and left[0].get("group") == "cg-normalize", f"setup: {left}")
    code, text = requeue(server, "raw.events.deadletter")
    got: list = []
    deliver(bus, "raw.events", "cg-normalize", got.append)
    check(got == [raw], f"exit {code} {text}: got {got}")


def test_unreadable_entry_stays():
    server, bus = fresh()
    server.xadd("alerts", {"key": "k", "payload": "{broken"})
    check(list(bus.consume("alerts", group="cg-index")) == [], "setup: the broken entry was delivered")
    dead_letter(bus, server, "alerts", "cg-index", {"alert_id": "ok"})
    code, text = requeue(server, "alerts.deadletter")
    left = entries(server, "alerts.deadletter")
    check(len(left) == 1 and left[0].get("parse_error") is True and left[0]["raw"] == "{broken",
          f"the unreadable entry must stay, and only it: {left}")
    check(code != 0, "leaving an entry behind must show in the exit code")
    check(server.streams["alerts.deadletter"][0][0] in text, f"the entry that stays is not named: {text}")


def test_unknown_shapes_stay():
    server, bus = fresh()
    bus._ensure_group("alerts", "cg-index")
    good = {"topic": "alerts", "group": "cg-index", "id": "1-1", "delivery_count": 6, "payload": {"alert_id": "a"}}
    odd: list = [
        {**good, "topic": "incidents"},           # another topic's dead letter
        {**good, "group": "cg-gone"},             # nobody would ever read it
        {**good, "extra": 1},                     # not a wrapper this repo writes
        {"alert_id": "bare"},
        [1, 2],
    ]
    for payload in odd:
        bus.produce("alerts.deadletter", key="k", payload=payload)
    server.xadd("alerts.deadletter", {"key": "k"})
    code, text = requeue(server, "alerts.deadletter")
    check(server.xlen("alerts.deadletter") == len(odd) + 1 and server.xlen("alerts") == 0,
          f"requeued something nobody can process: {entries(server, 'alerts')}")
    check(code != 0 and "cg-gone" in text, f"exit {code}: {text}")


def test_topic_without_consumers():
    server, bus = fresh()
    good = {"topic": "alerts", "group": "cg-index", "id": "1-1", "delivery_count": 6, "payload": {"alert_id": "a"}}
    bus.produce("alerts.deadletter", key="k", payload=good)
    code, _text = requeue(server, "alerts.deadletter")
    check(code != 0 and server.xlen("alerts.deadletter") == 1, "requeued to a topic that has no consumer group")


# ---- the tool must not lose anything ---------------------------------------
def test_entries_that_arrive_meanwhile_stay():
    server, bus = fresh()
    for n in range(3):
        dead_letter(bus, server, "normalized.events", "cg-index", event(n))
    late = {"topic": "normalized.events", "group": "cg-index", "id": "9-9", "delivery_count": 6, "payload": event(99)}
    real_xadd, added = server.xadd, []

    def xadd(name, fields):
        if name == "normalized.events" and not added:
            added.append(1)
            real_xadd("normalized.events.deadletter", {"key": "k", "payload": json.dumps(late)})
        return real_xadd(name, fields)
    server.xadd = xadd
    before = server.xlen("normalized.events")
    code, text = requeue(server, "normalized.events.deadletter")
    check(server.xlen("normalized.events") - before == 3, "not exactly the three entries that were there")
    check(entries(server, "normalized.events.deadletter") == [late], "the entry that arrived meanwhile was lost")
    check(code == 0 and "1 " in text and "arrived" in text, f"exit {code}: {text}")


def test_refused_write_keeps_the_dead_letter():
    server, bus = fresh()
    for n in range(3):
        dead_letter(bus, server, "normalized.events", "cg-index", event(n))
    real_xadd, done = server.xadd, []

    def xadd(name, fields):
        if len(done) == 1:
            server.oom = True
        done.append(name)
        return real_xadd(name, fields)
    server.xadd = xadd
    code, text = requeue(server, "normalized.events.deadletter")
    check(server.xlen("normalized.events.deadletter") == 2, "an entry was deleted without its copy being written")
    check(code != 0 and "requeued 1 " in text, f"exit {code}: {text}")


def test_copy_first_then_delete():
    server, bus = fresh()
    dead_letter(bus, server, "normalized.events", "cg-index", event())
    server.calls.clear()
    requeue(server, "normalized.events.deadletter")
    order = [name for name, _a in server.calls if name in ("xadd", "xdel")]
    check(order == ["xadd", "xdel"], f"order of writes: {order}")

    server, bus = fresh()
    dead_letter(bus, server, "normalized.events", "cg-index", event())

    def xdel(*_a):
        raise redis.exceptions.ConnectionError("gone")
    server.xdel = xdel
    code, text = requeue(server, "normalized.events.deadletter")
    check(code != 0 and "twice" in text, f"a copy whose original could not be removed is not reported: {text}")
    check(server.xlen("normalized.events.deadletter") == 1, "the original vanished")


def test_more_than_one_page_and_no():
    server, bus = fresh()
    bus._ensure_group("alerts", "cg-index")
    for n in range(1203):
        bus.produce("alerts.deadletter", key="k", payload={
            "topic": "alerts", "group": "cg-index", "id": f"1-{n}", "delivery_count": 6, "payload": {"alert_id": n}})
    code, _ = requeue(server, "alerts.deadletter", answer="n")
    check(server.xlen("alerts.deadletter") == 1203 and server.xlen("alerts") == 0, "acted without a yes")
    code, text = requeue(server, "alerts.deadletter")
    got = [p["payload"]["alert_id"] for p in entries(server, "alerts")]
    check(code == 0 and got == list(range(1203)), f"exit {code}: {len(got)} of 1203 requeued in order; {text}")
    biggest = max(a[3] or 0 for n, a in server.calls if n == "xrange")
    check(0 < biggest <= 500, f"the whole dead-letter stream was read at once ({biggest})")


def test_warns_for_topics_whose_records_are_overwritten():
    server, bus = fresh()
    dead_letter(bus, server, "incidents", "cg-index", {"incident_id": "i1"})
    _code, text = requeue(server, "incidents.deadletter", answer="n")
    check("newer" in text, f"no warning that an old state can replace a newer one: {text}")
    dead_letter(bus, server, "normalized.events", "cg-index", event())
    _code, text = requeue(server, "normalized.events.deadletter", answer="n")
    check("newer" not in text, "the warning also appears where nothing is overwritten")


# ---- nothing gets past a check ---------------------------------------------
def test_tenant_gate_judges_the_message_inside():
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme"})
    server, bus = fresh()
    store = MemoryStore()
    handlers = ws3.build_handlers(store, gate=gate, bus_factory=lambda: bus)
    topic, handler = "normalized.events", handlers["normalized.events"][1]
    wrapped = {"topic": topic, "group": "cg-index", "id": "1-1", "delivery_count": 6}
    bus.produce(topic, key="k", payload={**wrapped, "payload": event(1, "evil")})
    bus.produce(topic, key="k", payload={**wrapped, "payload": event(2, "acme")})
    deliver(bus, topic, "cg-index", handler)
    check([d["event_id"] for d in stored(store)] == ["evt-2"],
          f"stored {[d.get('event_id') for d in stored(store)]}: a wrapper must not carry a tenant past the list")
    refused = entries(server, f"{topic}.deadletter")
    check(len(refused) == 1 and refused[0].get("reason") and refused[0]["payload"] == event(1, "evil"),
          f"refused: {refused}")


def test_tenant_gate_dead_letter():
    server, bus = fresh()
    topic = "normalized.events"
    store = MemoryStore()
    strict = ws3.build_handlers(store, gate=TenantGate("t", {"FENGARDE_TENANTS": "acme"}), bus_factory=lambda: bus)
    bus.produce(topic, key="k", payload=event(5, "newcomer"))
    deliver(bus, topic, "cg-index", strict[topic][1])
    deliver(bus, topic, "cg-detect", lambda _p: None)
    check(server.xlen(f"{topic}.deadletter") == 1 and not stored(store), "setup: the gate did not refuse")
    code, text = requeue(server, f"{topic}.deadletter")
    opened = ws3.build_handlers(store, gate=TenantGate("t", {"FENGARDE_TENANTS": "acme,newcomer"}),
                                bus_factory=lambda: bus)
    other: list = []
    deliver(bus, topic, "cg-detect", other.append)
    check(other == [], f"a group without the gate got the wrapper: {other}")
    deliver(bus, topic, "cg-index", opened[topic][1])
    check([d["event_id"] for d in stored(store)] == ["evt-5"], f"exit {code} {text}: stored {stored(store)}")


def test_wrapper_text_from_an_open_intake_stays_text():
    """A sender controls only what is under ``raw``; the intake builds the top level."""
    sys.path.insert(0, str(SERVICES / "ws1-collectors"))
    from collectors.http_json_collector import HttpJsonCollector  # noqa: E402
    server, bus = fresh()
    smuggled = {"topic": "raw.events", "group": "cg-normalize", "id": "1-1", "delivery_count": 6,
                "payload": {"source_type": "linux_ssh", "raw": "x", "meta": {"tenant_id": "other"}}}
    collector = HttpJsonCollector(bus, ingest_token="t" * 32, port=0)
    collector.handle_batch("windows_eventlog", "ndjson", [smuggled], [], idempotency_key=None, peer_ip="192.0.2.1")
    got: list = []
    deliver(bus, "raw.events", "cg-normalize", got.append)
    check(len(got) == 1 and got[0]["raw"] == smuggled and got[0]["source_type"] == "windows_eventlog",
          f"a wrapper inside `raw` was opened: {got}")


def test_every_documented_command_can_be_run():
    """A changelog entry once told operators to run the tool with an argument it does not have."""
    commands = []
    docs = [*ROOT.glob("*.md"), *ROOT.glob("changelog.d/*.md"), *ROOT.glob("contracts/**/*.md"),
            *ROOT.glob("services/*/*.md"), *ROOT.glob("docs/**/*.md")]
    for path in docs:
        if {"archive", "log"} & set(path.relative_to(ROOT).parts):
            continue                    # history: says what was true then
        text = path.read_text(encoding="utf-8")
        found = re.findall(r"`[^`\n]*dlq_peek\.py([^`\n]*)`", text)                               # `in a line`
        found += re.findall(r"^\s*(?:\$ )?(?:python3? )?tools/dlq_peek\.py( -.*)?$", text, re.M)   # in a block
        commands += [(path.relative_to(ROOT).as_posix(), words.split("#")[0].split()) for words in found]
    check(sum(bool(words) for _path, words in commands) >= 5, f"found only {commands}")
    for path, words in commands:
        if words and words[-1] in ("--requeue", "--show"):        # the option is named, not a whole command
            words = [*words, "1"]
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                dlq_peek._parser().parse_args(words)
        except SystemExit:
            FAILS.append(f"{path}: `dlq_peek.py {' '.join(words)}`: {err.getvalue().strip().splitlines()[-1]}")


def main():
    tests = [fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - one broken test must not hide the others
            FAILS.append(f"{fn.__name__}: {type(exc).__name__}: {exc}")
    if FAILS:
        print(f"[FAIL] dlq_peek requeue: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] dlq_peek requeue: {len(tests)} tests")


if __name__ == "__main__":
    main()
