"""A Redis that filled up during an outage empties again without help.

The whole way of an event, on the real Redis bus code over
tools/fake_redis_streams.py with a ``maxmemory``: an intake with a spool,
stand-ins for WS-2, WS-4 and WS-10 that write one message for each they read,
WS-3's real handlers and seal leaves, the runner's real topic worker and the
clean-up. Virtual time; not a proof about a real Redis (the live runs are in
docs/reports/redis-full-recovery-2026-12-25-cloud.md).

``test_without_shares_it_stays_stuck`` is the counter-check: the same chain
without the shares of ``bus.FILL_UP_TO`` does not move any more.

Run: python services/ws3-indexer/test_full_redis.py
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
os.environ["BUS_BACKEND"] = "memory"

try:
    import redis
except ImportError:
    print("[SKIP] test_full_redis: redis-py is not installed (it is in the gate's requirements)")
    sys.exit(0)

import seal  # noqa: E402
from fake_redis_streams import FakeRedis, Sim, _parts, redis_bus  # noqa: E402
from main import _ALL_BUS_TOPICS, build_handlers  # noqa: E402
from shared import bus as bus_module, runner  # noqa: E402
from shared.tenant_gate import TenantGate  # noqa: E402
from test_store_outage import FakeOpenSearch, event  # noqa: E402

FAILS: list[str] = []
MAXMEMORY = 600_000
# each reader is its own process, with its own idea of how full Redis is
STAGES = ("ws2", "ws4", "ws3 normalized", "ws3 scored", "ws10")


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class Chain:
    def __init__(self):
        self.server, self.search = FakeRedis(), FakeOpenSearch()
        self.server.maxmemory = MAXMEMORY
        self.sim = Sim(self.server)
        self.search.sleep = self.sim.sleep
        self.bus = {name: redis_bus(self.server) for name in (*STAGES, "ws1", "reaper")}
        self.off: set[str] = set()
        self.sent, self.spool = 0, []       # type: ignore[var-annotated]
        ws3 = {}
        for name in ("ws3 normalized", "ws3 scored"):
            bus = self.bus[name]
            ws3[name] = build_handlers(self.search.store(), leaves=seal.LeafPublisher(bus),
                                       gate=TenantGate("ws3-indexer", {}), bus_factory=lambda bus=bus: bus)

        def copy_to(name, topic):
            return lambda payload: self.bus[name].produce(topic, key="k", payload=payload)
        self.stages = {
            "ws2": ("raw.events", "cg-normalize", copy_to("ws2", "normalized.events")),
            "ws4": ("normalized.events", "cg-detect", copy_to("ws4", "scored.events")),
            "ws3 normalized": ("normalized.events", *ws3["ws3 normalized"]["normalized.events"]),
            "ws3 scored": ("scored.events", *ws3["ws3 scored"]["scored.events"]),
            "ws10": ("seal.leaves", "cg-seal", lambda leaf: self.bus["ws10"].produce(
                "seal.receipts", key="k", payload={"receipt_for": leaf["doc_sha256"], "path": "0" * 200})),
        }
        for topic, group, _h in self.stages.values():
            self.bus["reaper"]._ensure_group(topic, group)

    def intake(self, new: int):
        """ws1: what waits in the spool goes first and takes any room there is."""
        self.spool += [event(n) for n in range(self.sent, self.sent + new)]
        self.sent += new
        with self.sim.clock():
            while self.spool:
                try:
                    self.bus["ws1"].produce("raw.events", key="k", payload=self.spool[0])
                except redis.exceptions.OutOfMemoryError:
                    break
                del self.spool[0]

    def round(self, new: int = 0):
        self.intake(new)
        for name, (topic, group, handler) in self.stages.items():
            if name not in self.off:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.sim.run(self.bus[name], topic, group, handler, 1.0, claim_idle_ms=0)
        # the receipts' reader is not part of this chain
        self.server.streams["seal.receipts"] = []
        self.server.used = sum(self.server._size(e) for s in self.server.streams.values() for e in s)
        with self.sim.clock():
            runner._reap_under_pressure(self.bus["reaper"], _ALL_BUS_TOPICS, {})

    def fill(self):
        """Until the intake is refused, and as much again for the spool."""
        for _ in range(400):
            self.round(50)
            if self.spool:
                break
        check(bool(self.spool), "the stream never filled up: the test proves nothing")
        for _ in range(5):
            self.round(100)

    def empty(self, rounds: int = 400) -> int:
        for n in range(rounds):
            if not self.spool and not any(self.lag(name) for name in self.stages):
                return n
            self.round()
        return -1

    def lag(self, name: str) -> int:
        topic, group, _h = self.stages[name]
        g = self.server.groups[topic][group]
        return len(g.pending) + sum(_parts(i) > _parts(g.last) for i, _f in self.server.streams.get(topic, []))

    def everything_arrived(self, what: str):
        events = {doc["event_id"] for doc, _seq in self.search.docs.values()}
        check(events == {f"evt-{n}" for n in range(self.sent)}, f"{what}: {len(events)} of {self.sent} events stored")
        dead = [t for t, s in self.server.streams.items() if t.endswith(".deadletter") and s]
        check(not dead, f"{what}: dead letters in {dead}")


@contextlib.contextmanager
def small_steps(**shares):
    """The fake Redis is a thousandth of a real one, so it is asked a thousand times as often."""
    with mock.patch.object(bus_module, "_ROOM_BYTES", 1000), \
            mock.patch.object(bus_module, "FILL_UP_TO", shares.get("shares", bus_module.FILL_UP_TO)):
        yield


def test_the_store_was_down():
    with small_steps():
        c = Chain()
        leaves: set = set()
        publish = seal.LeafPublisher.publish

        def seen(self, doc):
            publish(self, doc)
            leaves.add(doc["event_id"])
        with mock.patch.object(seal.LeafPublisher, "publish", seen):
            c.search.down = "refused"
            c.fill()
            check(not c.search.docs, "stored during the outage")
            c.search.down = None
            rounds = c.empty()
        check(rounds >= 0, f"still stuck: spool {len(c.spool)}, " + str({n: c.lag(n) for n in c.stages}))
        c.everything_arrived("store down")
        check(len(leaves) == c.sent, f"{len(leaves)} of {c.sent} events have a seal leaf")


def test_without_shares_it_stays_stuck():
    """The chain as it was. If this one gets through, the tests around it prove nothing."""
    with small_steps(shares={}):
        c = Chain()
        c.search.down = "refused"
        c.fill()
        c.search.down = None
        check(c.empty(100) == -1, "the chain without the shares got through")


def test_full_before_the_shares_came():
    """Updated while Redis was completely full: a higher limit (768 to 900 MB) is all the help it needs."""
    with small_steps(shares={}):
        c = Chain()
        c.search.down = "refused"
        c.fill()
    with small_steps():
        c.search.down = None
        c.server.maxmemory = MAXMEMORY * 900 // 768
        check(c.empty() >= 0, "still stuck with a higher limit")
        c.everything_arrived("updated while full")


def test_a_service_in_the_middle_was_down():
    """Every stage: what lies before it fills up to its share, and the stage still has room to write."""
    for name in STAGES:
        with small_steps():
            c = Chain()
            c.off = {name}
            c.fill()
            c.off = set()
            check(c.empty() >= 0, f"{name} was down, still stuck: spool {len(c.spool)}, "
                  + str({n: c.lag(n) for n in c.stages}))
            c.everything_arrived(f"{name} was down")


def test_nothing_is_acked_without_its_leaf():
    """Redis refuses even the leaf (something else filled it): the documents are stored, the messages stay."""
    with small_steps():
        c = Chain()
        c.round(20)
        c.off = {"ws10"}
        c.server.oom = True
        before = len(c.server.streams["seal.leaves"])
        for n in range(100, 110):
            entry = (f"{c.server.now_ms}-{9000 + n}", {"key": "k", "payload": json.dumps(event(n))})
            c.server.streams["scored.events"].append(entry)
        c.round()
        check(c.lag("ws3 scored") == 10, f"{c.lag('ws3 scored')} of 10 messages wait for their leaf")
        c.server.oom = False
        c.round()
        c.round()
        check(c.lag("ws3 scored") == 0 and len(c.server.streams["seal.leaves"]) - before >= 10,
              "the leaves did not follow once there was room")


def test_who_may_write_how_far():
    server = FakeRedis()
    bus = redis_bus(server)

    def refused(topic, share):
        server.used, server.maxmemory = int(share * 1_000_000), 1_000_000
        bus._room_until = 0.0
        try:
            bus.produce(topic, key="k", payload={})
        except redis.exceptions.OutOfMemoryError:
            return True
        return False
    for topic, up_to in bus_module.FILL_UP_TO.items():
        check(not refused(topic, up_to - 0.01), f"{topic} refused below its share")
        check(refused(topic, up_to + 0.001), f"{topic} written above its share")
    for topic in ("seal.receipts", "seal.checkpoints", "incidents", "raw.events.deadletter"):
        check(not refused(topic, 0.999), f"{topic} has no share and must be written")
    order = ["raw.events", "normalized.events", "scored.events", "seal.leaves"]
    shares = [bus_module.FILL_UP_TO[t] for t in order]
    check(shares == sorted(set(shares)) and shares[-1] < 1, f"each stage needs more room than the one before: {shares}")
    check(runner._PRESSURE_SHARE < shares[0], "the clean-up must start before the first topic is refused")


def test_without_a_limit_or_the_right_to_ask():
    server = FakeRedis()
    bus = redis_bus(server)
    server.used = 10**12
    for _ in range(100):
        bus.produce("raw.events", key="k", payload={})
    asked = sum(name == "info" for name, _a in server.calls)
    check(asked <= 3, f"INFO asked {asked} times for 100 small messages")
    server, out = FakeRedis(), io.StringIO()
    bus = redis_bus(server)
    server.info = mock.Mock(side_effect=redis.exceptions.NoPermissionError("no permissions to run 'info'"))
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        for _ in range(3):
            bus._room_until = 0.0
            bus.produce("raw.events", key="k", payload={})
    check(server.xlen("raw.events") == 3 and server.info.call_count == 1, "without the right to INFO, writing goes on")
    check(out.getvalue().count("INFO") == 1, f"and the log says so once: {out.getvalue()!r}")


def test_the_clean_up_does_not_wait_for_its_turn():
    """The real thread: next regular pass in 5 minutes, Redis nearly full now."""
    class Log:
        info = warn = lambda self, *a, **k: None
    server = FakeRedis()
    bus = redis_bus(server)
    stop = threading.Event()
    bus._ensure_group("raw.events", "cg-normalize")

    def done(n):
        for _ in range(n):
            bus.produce("raw.events", key="k", payload={})
        for msg in list(bus.consume("raw.events", "cg-normalize", block_ms=0)):
            bus.ack(msg, "cg-normalize")
    check(all(callable(getattr(b, "memory_share", None)) for b in
              (bus_module._MemoryBus, bus_module._RedisBus, bus_module._RedisSentinelBus)),
          "a bus that cannot say how full Redis is gets no early clean-up")
    with mock.patch.object(runner, "_PRESSURE_EVERY_S", 0.02):
        t = runner.start_stream_reaper(bus, Log(), stop, ["raw.events"], interval_s=300)
        try:
            time.sleep(0.2)
            done(50)
            time.sleep(0.2)
            check(server.xlen("raw.events") == 50, "with room left, the clean-up waits for its regular pass")
            server.maxmemory = int(server.used / 0.9)
            until = time.monotonic() + 10
            while server.xlen("raw.events") and time.monotonic() < until:
                time.sleep(0.02)
            check(server.xlen("raw.events") == 0, "Redis is 90 % full and nothing was cleaned up")
        finally:
            stop.set()
            t.join(timeout=5)


def main():
    tests = [fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - one broken test must not hide the others
            FAILS.append(f"{fn.__name__}: {type(exc).__name__}: {exc}")
    if FAILS:
        print(f"[FAIL] full Redis: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] full Redis: {len(tests)} tests; a chain of 5 stages empties by itself, whichever stage was down")


if __name__ == "__main__":
    main()
