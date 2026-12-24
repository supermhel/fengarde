"""P0-5 (2026-07-21 audit fix plan): _RedisBus.trim_acked() unit tests.

Live-proven root cause this closes: after a full send-then-drain cycle on the
real Docker stack, `raw.events` XLEN stayed frozen (7968) even though every
entry had been consumed AND acked by every group -- nothing ever called
XTRIM, so Redis memory grows monotonically forever.

Same real-Redis-required, cleanly-SKIPPED-otherwise convention as
test_runner.py's RedisBus parametrization (BUS_BACKEND=redis + a reachable
broker, e.g. the redis-integration CI job's redis:7 service container, or
this repo's own `make up` Docker stack). The memory bus, and the same Redis code
on the in-process fake server, are covered below without any infrastructure.

Run: BUS_BACKEND=redis python services/shared/test_bus_trim_acked.py
"""
from __future__ import annotations

import contextlib
import os
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(SERVICES))
os.environ.setdefault("BUS_BACKEND", "memory")

from shared.bus import _MemoryBus  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _redis_reachable():
    if os.getenv("BUS_BACKEND", "memory").lower() != "redis":
        return False
    try:
        import redis  # type: ignore
        r = redis.Redis.from_url(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True, socket_connect_timeout=1)
        r.ping()
        return True
    except Exception:
        return False


def _make_redis_bus():
    from shared.bus import _RedisBus
    url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    return _RedisBus(url)


def _unique_topic(base):
    return f"{base}.{int(time.time() * 1000)}.{os.getpid()}"


def test_memory_bus_trim_acked_is_noop():
    """MemoryBus removes entries on yield -- nothing for a reaper to find."""
    bus = _MemoryBus()
    bus.produce("t", key=None, payload={"i": 1})
    check(bus.trim_acked("t") == 0, "MemoryBus.trim_acked must be a no-op (0)")
    check(bus.depth("t") == 1,
          "MemoryBus.trim_acked must not touch depth() (still 1, unconsumed)")


def test_no_groups_never_trims():
    """A topic nobody has ever consumed must be left completely alone."""
    bus = _make_redis_bus()
    topic = _unique_topic("p05.nogroup")
    for i in range(5):
        bus.produce(topic, key=None, payload={"i": i})
    check(bus.depth(topic) == 5, "sanity: 5 entries produced")
    trimmed = bus.trim_acked(topic)
    check(trimmed == 0, "a topic with zero consumer groups must never be trimmed")
    check(bus.depth(topic) == 5, "depth must be unchanged when nothing was trimmed")


def test_fully_acked_by_all_groups_trims_everything():
    """Every group has consumed AND acked every entry -> safe to trim it all."""
    bus = _make_redis_bus()
    topic = _unique_topic("p05.fullyacked")
    for i in range(6):
        bus.produce(topic, key=None, payload={"i": i})

    for group in ("cg-a", "cg-b"):
        for msg in bus.consume(topic, group=group, block_ms=100):
            bus.ack(msg, group)

    check(bus.depth(topic) == 6,
          "sanity: acking doesn't remove entries from the stream itself, "
          "only from the PEL -- depth stays 6 until trim_acked runs")
    trimmed = bus.trim_acked(topic)
    check(trimmed == 6, f"all 6 entries acked by both groups must be trimmed, got {trimmed}")
    check(bus.depth(topic) == 0, "depth must be 0 after trimming everything acked")


def test_partially_acked_group_blocks_trim_past_its_pending_entries():
    """One group has acked everything; another has UNACKED entries still
    pending -- trim must never remove those, even though the first group
    is done. This is the core safety property: the min-across-all-groups
    boundary, not "trim whatever the fastest group finished with"."""
    bus = _make_redis_bus()
    topic = _unique_topic("p05.partial")
    for i in range(8):
        bus.produce(topic, key=None, payload={"i": i})

    # cg-fast: reads and acks ALL 8.
    fast_msgs = list(bus.consume(topic, group="cg-fast", block_ms=100))
    check(len(fast_msgs) == 8, "sanity: cg-fast read all 8")
    for msg in fast_msgs:
        bus.ack(msg, "cg-fast")

    # cg-slow: reads all 8 but only acks the first 3 -- entries 4..8 stay
    # pending (crashed-mid-batch simulation).
    slow_msgs = list(bus.consume(topic, group="cg-slow", block_ms=100))
    check(len(slow_msgs) == 8, "sanity: cg-slow read all 8 too")
    for msg in slow_msgs[:3]:
        bus.ack(msg, "cg-slow")
    still_pending_id = slow_msgs[3].id  # the 4th entry: delivered, never acked

    trimmed = bus.trim_acked(topic)
    remaining = bus.depth(topic)
    check(trimmed == 3,
          f"only the first 3 entries (acked by BOTH groups) may be trimmed, got {trimmed}")
    check(remaining == 5,
          f"the 5 entries cg-slow hasn't acked yet must survive, got depth={remaining}")

    # The specific still-pending entry must still be claimable/redeliverable --
    # i.e. genuinely present, not silently dropped.
    reclaimed_ids = {m.id for m, _times in bus.claim_pending(
        topic, group="cg-slow", min_idle_ms=0, max_redeliveries=5)}
    check(still_pending_id in reclaimed_ids,
          "the entry cg-slow never acked must still be present and reclaimable "
          "after trim_acked -- proves trim never touched anything a group still needs")
    for msg in bus.claim_pending(topic, group="cg-slow", min_idle_ms=0, max_redeliveries=5):
        bus.ack(msg[0], "cg-slow")  # cleanup


def test_deadletter_topics_are_never_swept_by_the_generic_call():
    """trim_acked() is a generic per-topic primitive; the caller (the
    reaper in runner.py) is responsible for excluding .deadletter topics.
    Sanity-check here that trim_acked() itself has no special-casing that
    would silently make a .deadletter topic behave differently -- i.e. the
    exclusion is a policy decision at the call site, not hidden magic."""
    bus = _make_redis_bus()
    topic = _unique_topic("p05.src") + ".deadletter"
    bus.produce(topic, key=None, payload={"poison": True})
    for msg in bus.consume(topic, group="cg-dlq", block_ms=100):
        bus.ack(msg, "cg-dlq")
    trimmed = bus.trim_acked(topic)
    check(trimmed == 1,
          "trim_acked() itself doesn't know about .deadletter -- callers must "
          "exclude those topics explicitly (see start_stream_reaper)")


# --- a group that has not started yet must not lose messages (2026-12-24) --------------------
#
# On a first `make demo` WS-8 and WS-9 had read the four `alerts` messages before WS-3's reader
# group existed; the clean-up saw only finished groups and deleted them, and WS-3 indexed no
# alert (5 of 21 first starts, docs/reports/live-checks-2026-12-24-cloud.md section 1.2).


def _finish(bus, topic, group):
    """Read and acknowledge everything; returns the payloads."""
    out = []
    for msg in bus.consume(topic, group=group, block_ms=1):
        out.append(msg.payload)
        bus.ack(msg, group)
    return out


def _buses_without_server():
    """(name, bus) for the memory bus and for the real _RedisBus code on the in-process fake."""
    yield "memory", _MemoryBus()
    sys.path.insert(0, str(SERVICES.parent / "tools"))
    from fake_redis_streams import FakeRedis, redis, redis_bus
    if redis is None:
        print("[SKIP] RedisBus code on the in-process fake: the redis package is not installed")
        return
    yield "redis (fake server)", redis_bus(FakeRedis())


def test_every_contract_topic_waits_for_its_late_group():
    """For every topic and every group the contract expects there: with all OTHER groups finished,
    the clean-up removes nothing, and the late group then reads every message from the start.
    The topics and groups are written out here on purpose, so that this test also runs on code
    without the table (red there)."""
    contract = {
        "raw.events": ("cg-normalize",), "normalized.events": ("cg-index", "cg-detect"),
        "scored.events": ("cg-index",), "ai.requests": ("cg-ai",), "ai.results": ("cg-index",),
        "alerts": ("cg-index", "cg-correlate", "cg-entity"), "incidents": ("cg-index",),
        "entity.updates": ("cg-index", "cg-entity-self"), "incident.graph": ("cg-index",),
        "assets.updates": ("cg-inventory",), "seal.leaves": ("cg-seal",),
        "seal.checkpoints": ("cg-index",), "seal.receipts": ("cg-index",),
        "seal.catchup": ("cg-seal-catchup",),
    }
    sent = [{"i": i} for i in range(4)]
    for topic, groups in contract.items():
        for late in groups:
            for name, bus in _buses_without_server():
                for p in sent:
                    bus.produce(topic, key="k", payload=p)
                for g in [g for g in groups if g != late] + ["cg-somebody-else"]:
                    _finish(bus, topic, g)
                trimmed = bus.trim_acked(topic)
                check(trimmed == 0, f"{name}: {topic} was trimmed by {trimmed} before {late} ever read it")
                got = _finish(bus, topic, late)
                check(got == sent, f"{name}: {late} on {topic} must read every message from the start, got {got}")
                check(bus.trim_acked(topic) == 4, f"{name}: {topic} must be trimmed once {late} is done too")
                # Everything is trimmed: the groups are still known, so later messages go the same way.
                bus.produce(topic, key="k", payload={"i": 9})
                for g in [*groups, "cg-somebody-else"]:
                    check(_finish(bus, topic, g) == [{"i": 9}], f"{name}: {g} on {topic} must read only the new message")
                check(bus.trim_acked(topic) == 1, f"{name}: {topic} must be trimmed again after a full trim")


def test_group_registers_on_an_empty_topic():
    """A group that asked once and found nothing is registered, on both buses alike: from then on
    the clean-up knows that it still has to read what comes."""
    for name, bus in _buses_without_server():
        check(_finish(bus, "t", "cg-early") == [], f"{name}: nothing to read yet")
        bus.produce("t", key="k", payload={"i": 1})
        _finish(bus, "t", "cg-other")
        check(bus.trim_acked("t") == 0, f"{name}: cg-early asked first and has not read yet; nothing may go")
        check(_finish(bus, "t", "cg-early") == [{"i": 1}], f"{name}: cg-early must get the message")


def test_group_declared_off_does_not_hold_the_topic():
    """BUS_GROUPS_OFF names groups this installation does not run; `also_expected` adds one that
    only some installations run (outbound webhooks)."""
    from shared import bus_groups
    before = os.environ.pop(bus_groups.OFF_ENV, None)
    try:
        for name, bus in _buses_without_server():
            bus.produce("alerts", key="k", payload={"i": 1})
            check(bus.trim_blocked_by("alerts") == ["cg-index", "cg-correlate", "cg-entity"],
                  f"{name}: with no reader yet, all three groups are missing")
            for g in ("cg-index", "cg-entity"):
                _finish(bus, "alerts", g)
            check(bus.trim_blocked_by("alerts") == ["cg-correlate"], f"{name}: only cg-correlate is missing")
            os.environ[bus_groups.OFF_ENV] = " cg-correlate , cg-ai"
            check(bus.trim_blocked_by("alerts") == [], f"{name}: a group declared off is not waited for")
            check(bus.trim_blocked_by("alerts", ("cg-webhook",)) == ["cg-webhook"],
                  f"{name}: also_expected is waited for")
            check(bus.trim_acked("alerts", ("cg-webhook",)) == 0, f"{name}: also_expected holds the topic")
            check(bus.trim_acked("alerts") == 1, f"{name}: without the group that is off, the topic is trimmed")
            check(bus.trim_blocked_by("alerts", ("cg-webhook",)) == [], f"{name}: an empty topic holds nothing back")
            del os.environ[bus_groups.OFF_ENV]
        os.environ[bus_groups.OFF_ENV] = "cg-correlate,cg-corelate"
        check(bus_groups.unknown_off() == ["cg-corelate"], "a misspelt group name must be reported")
    finally:
        os.environ.pop(bus_groups.OFF_ENV, None)
        if before is not None:
            os.environ[bus_groups.OFF_ENV] = before


@contextlib.contextmanager
def _groups_off(value):
    from shared import bus_groups
    before = os.environ.get(bus_groups.OFF_ENV)
    os.environ[bus_groups.OFF_ENV] = value
    try:
        yield
    finally:
        if before is None:
            del os.environ[bus_groups.OFF_ENV]
        else:
            os.environ[bus_groups.OFF_ENV] = before


def test_the_only_reader_declared_off_frees_the_topic():
    """A topic whose only reader is off has no group at all; its messages may still go."""
    for topic, group in (("seal.leaves", "cg-seal"), ("ai.requests", "cg-ai"),
                         ("assets.updates", "cg-inventory")):
        for name, bus in _buses_without_server():
            for i in range(500):
                bus.produce(topic, key="k", payload={"i": i})
            bus.produce("t.unknown", key="k", payload={"i": 1})
            check(bus.trim_acked(topic) == 0, f"{name}: {topic} must be kept while {group} is expected")
            with _groups_off(group):
                check(bus.trim_acked(topic) == 500, f"{name}: {topic} must be freed, {group} is off")
                check(bus.trim_acked("t.unknown") == 0, f"{name}: a topic without expected groups stays")


def test_group_declared_off_that_ran_before_holds_nothing_back():
    """A service that ran once and was switched off leaves its group behind."""
    for name, bus in _buses_without_server():
        _finish(bus, "seal.leaves", "cg-seal")
        for g in ("cg-index", "cg-correlate", "cg-entity"):
            _finish(bus, "alerts", g)
        for i in range(3):
            bus.produce("seal.leaves", key="k", payload={"i": i})
            bus.produce("alerts", key="k", payload={"i": i})
        _finish(bus, "alerts", "cg-index")
        _finish(bus, "alerts", "cg-entity")
        check(bus.trim_acked("seal.leaves") == 0, f"{name}: the old cg-seal group holds its topic")
        check(bus.trim_acked("alerts") == 0, f"{name}: the old cg-correlate group holds alerts")
        with _groups_off("cg-seal,cg-correlate"):
            check(bus.trim_acked("seal.leaves") == 3, f"{name}: cg-seal is off, its topic is freed")
            check(bus.trim_acked("alerts") == 3, f"{name}: cg-correlate is off, alerts is freed")
        # The group is still there and goes on with what comes next.
        bus.produce("seal.leaves", key="k", payload={"i": 9})
        check(_finish(bus, "seal.leaves", "cg-seal") == [{"i": 9}], f"{name}: the group must not be deleted")


def test_reaper_warns_about_a_group_nobody_reads_with():
    """Registered, messages waiting, no read for an hour: a warning. Not while it reads."""
    sys.path.insert(0, str(SERVICES.parent / "tools"))
    from fake_redis_streams import FakeRedis, redis, redis_bus
    if redis is None:
        return
    from shared.runner import start_stream_reaper
    server = FakeRedis()
    bus = redis_bus(server)
    _finish(bus, "seal.leaves", "cg-seal")
    bus.produce("seal.leaves", key="k", payload={"i": 1})
    check(bus.trim_stalled_by("seal.leaves") == [], "a group read just now is not reported")
    server.advance(3_600_001)
    check(bus.trim_stalled_by("seal.leaves") == ["cg-seal"], "unread for over an hour must be reported")
    with _groups_off("cg-seal"):
        check(bus.trim_stalled_by("seal.leaves") == [], "a group that is off is not reported")
    lines, stop = [], threading.Event()

    class Log:
        info = staticmethod(lambda msg, **kw: None)
        warn = staticmethod(lambda msg, **kw: lines.append(kw))

    t = start_stream_reaper(bus, Log(), stop, ["seal.leaves"], interval_s=0.01)
    end = time.monotonic() + 5
    while not lines and time.monotonic() < end:
        time.sleep(0.005)
    stop.set()
    t.join(timeout=5)
    check(bool(lines) and lines[0].get("group") == "cg-seal", f"the loop must warn, got {lines[:2]}")
    _finish(bus, "seal.leaves", "cg-seal")
    server.advance(3_600_001)
    check(bus.trim_stalled_by("seal.leaves") == [], "nothing waiting: nothing to report")


def test_start_names_the_ignored_groups_as_a_warning():
    from shared.runner import start_stream_reaper
    lines, stop = [], threading.Event()

    class Log:
        info = staticmethod(lambda msg, **kw: None)
        warn = staticmethod(lambda msg, **kw: lines.append(kw))

    stop.set()
    with _groups_off("cg-seal,cg-webhook"):
        start_stream_reaper(_MemoryBus(), Log(), stop, ["alerts"], interval_s=60).join(timeout=5)
    check([kw.get("groups") for kw in lines] == [["cg-seal", "cg-webhook"]],
          f"one warning naming the ignored groups, cg-webhook is a known name, got {lines}")


def _ws3_topics_not_in(source, contract_topics):
    """Topics WS-3 consumes (its ``TOPICS`` list) that the contract's main table lacks."""
    import ast
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "TOPICS":
            return set(ast.literal_eval(node.value)) - contract_topics
    return {"<no TOPICS list found>"}


def test_a_topic_only_ws3_knows_is_noticed():
    check(_ws3_topics_not_in('TOPICS = ["alerts",  # c\n          "new.topic"]', {"alerts"}) == {"new.topic"},
          "a topic that only WS-3's TOPICS has must be named")


def test_real_redis_waits_for_an_expected_group():
    """The same on a real server, on a topic of its own (never on a live stack's `alerts`)."""
    from shared import bus_groups
    bus = _make_redis_bus()
    topic = _unique_topic("trim.expected")
    bus_groups.EXPECTED_GROUPS[topic] = ("cg-index", "cg-correlate")
    try:
        for i in range(4):
            bus.produce(topic, key="k", payload={"i": i})
        _finish(bus, topic, "cg-correlate")
        check(bus.trim_blocked_by(topic) == ["cg-index"], "real Redis: cg-index is the missing group")
        check(bus.trim_acked(topic) == 0, "real Redis: nothing may be trimmed before cg-index is registered")
        check(_finish(bus, topic, "cg-index") == [{"i": i} for i in range(4)],
              "real Redis: a group that comes late reads from the start")
        check(bus.trim_acked(topic) == 4, "real Redis: trimmed once both groups are done")
        check(bus.trim_blocked_by(topic) == [], "real Redis: nothing holds an empty topic back")
    finally:
        del bus_groups.EXPECTED_GROUPS[topic]
        bus.r.delete(topic)


def test_table_matches_contract_and_code():
    """The table is the contract's (contracts/bus-topics.md, "Consumer groups the clean-up waits
    for"), every group name in service code is in it, and WS-3's clean-up list is covered."""
    import re
    from shared import bus_groups
    text = (SERVICES.parent / "contracts" / "bus-topics.md").read_text(encoding="utf-8")
    section = text.split("## Consumer groups the clean-up waits for", 1)[1].split("\n## ", 1)[0]
    rows = {topic: tuple(re.findall(r"`(cg-[a-z-]+)`", groups))
            for topic, groups in re.findall(r"^\| `([a-z.]+)` \| (.+?) \|$", section, re.M)}
    check(rows == bus_groups.EXPECTED_GROUPS, f"contract table and shared/bus_groups.py differ: "
          f"{set(rows.items()) ^ set(bus_groups.EXPECTED_GROUPS.items())}")
    # Topics of the contract's main table that a group reads must all be there.
    topics = set(re.findall(r"^\| `([a-z.]+)`\s*\|", text.split("## Topics", 1)[1].split("\n## ", 1)[0], re.M))
    check(topics == set(rows), f"topics without a row in the group table (or the other way round): {topics ^ set(rows)}")
    ws3 = (SERVICES / "ws3-indexer" / "main.py").read_text(encoding="utf-8")
    unlisted = _ws3_topics_not_in(ws3, topics)
    check(not unlisted, f"WS-3 reads topics the contract's main table does not have: {unlisted}")
    known = {g for groups in rows.values() for g in groups} | set(bus_groups.OPTIONAL_GROUPS)
    for path in SERVICES.rglob("*.py"):
        if path.name.startswith(("test_", "demo_")) or "node_modules" in path.parts:
            continue
        for group in re.findall(r"""["'](cg-[a-z-]+)["']""", path.read_text(encoding="utf-8")):
            check(group in known or group == "cg-default", f"{path.name} uses {group}, which the table does not know")
    reaped = set(re.findall(r'"([a-z.]+)"', ws3.split("_ALL_BUS_TOPICS = [", 1)[1].split("]", 1)[0]))
    # seal.catchup carries an operator's one-shot command and is not on the timer.
    check(reaped == set(rows) - {"seal.catchup"}, f"WS-3's clean-up list and the table differ: {reaped ^ set(rows)}")


def test_reaper_warns_about_a_group_that_stays_away():
    """The clean-up loop: silent on its first pass (a normal start), then a warning that names the
    topic and the missing group; no warning once the group is there."""
    import threading
    from shared.runner import start_stream_reaper

    class Log:
        def __init__(self):
            self.lines = []

        def info(self, msg, **kw):
            self.lines.append(("info", msg, kw))

        warn = lambda self, msg, **kw: self.lines.append(("warn", msg, kw))  # noqa: E731

    def run_until(cond, bus, also=None):
        log, stop = Log(), threading.Event()
        t = start_stream_reaper(bus, log, stop, ["alerts"], interval_s=0.01, also_expected=also)
        end = time.monotonic() + 5
        while not cond(log) and time.monotonic() < end:
            time.sleep(0.005)
        stop.set()
        t.join(timeout=5)
        return log

    def blocked(log):
        return [kw for lvl, m, kw in log.lines if lvl == "warn" and "missing" in kw]

    bus = _MemoryBus()
    bus.produce("alerts", key="k", payload={"i": 1})
    for g in ("cg-correlate", "cg-entity"):
        _finish(bus, "alerts", g)
    log = run_until(blocked, bus)
    check(blocked(log) and blocked(log)[0]["topic"] == "alerts" and blocked(log)[0]["missing"] == ["cg-index"],
          f"the clean-up must name the topic and the missing group, got {log.lines[:3]}")

    # Exactly one pass: no warning yet (every start looks like this for a moment).
    log, stop = Log(), threading.Event()
    t = start_stream_reaper(bus, log, stop, ["alerts"], interval_s=60)
    time.sleep(0.1)
    stop.set()
    t.join(timeout=5)
    check(not blocked(log), f"the first pass must not warn, got {log.lines}")

    _finish(bus, "alerts", "cg-index")
    log = run_until(blocked, bus, {"alerts": ("cg-webhook",)})
    check(blocked(log) and blocked(log)[0]["missing"] == ["cg-webhook"], "a configured webhook reader is waited for")
    log = run_until(lambda lg: any(m == "trimmed acked stream entries" for _l, m, _k in lg.lines), bus)
    check(not blocked(log) and any(kw.get("trimmed") == 1 for _l, _m, kw in log.lines),
          f"with every group done the topic is trimmed without a warning, got {log.lines}")


def main():
    test_memory_bus_trim_acked_is_noop()
    for test in (test_every_contract_topic_waits_for_its_late_group, test_group_registers_on_an_empty_topic,
                 test_group_declared_off_does_not_hold_the_topic, test_table_matches_contract_and_code,
                 test_reaper_warns_about_a_group_that_stays_away, test_the_only_reader_declared_off_frees_the_topic,
                 test_group_declared_off_that_ran_before_holds_nothing_back,
                 test_reaper_warns_about_a_group_nobody_reads_with, test_start_names_the_ignored_groups_as_a_warning,
                 test_a_topic_only_ws3_knows_is_noticed):
        try:
            test()
        except Exception as exc:  # noqa: BLE001 -- one broken case must not hide the others
            FAILS.append(f"{test.__name__}: {type(exc).__name__}: {exc}")

    if not _redis_reachable():
        print("[SKIP] test_bus_trim_acked: BUS_BACKEND=redis + a reachable broker "
              "required for the tests on a real server (memory bus and in-process fake ran)")
        return _report()

    test_no_groups_never_trims()
    test_fully_acked_by_all_groups_trims_everything()
    test_partially_acked_group_blocks_trim_past_its_pending_entries()
    test_deadletter_topics_are_never_swept_by_the_generic_call()
    test_real_redis_waits_for_an_expected_group()
    _report()


def _report():
    if FAILS:
        print(f"\n[FAIL] bus trim_acked: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] bus trim_acked (P0-5) tests PASS")


if __name__ == "__main__":
    main()
