"""The runner while a dependency does not take a handler's messages
(shared/dependency.py), the bus's give_back(), and shared/record_versions.py.

Valid messages wait on the bus: their delivery counter does not rise and nothing
is dead-lettered. When nothing can get through, the topic stops and keeps its
order; when single messages are refused, the others go on. A message that fails
for its own sake is still dead-lettered after the cap.

Virtual time (tools/fake_redis_streams.py): the real topic worker on the memory
bus and, when redis-py is installed, on the real Redis bus code over an
in-process stand-in for the server.

Run: python services/shared/test_dependency_outage.py
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import random
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[1] / "tools"))
os.environ["BUS_BACKEND"] = "memory"

from fake_redis_streams import FakeRedis, Sim, redis, redis_bus  # noqa: E402
from shared import runner  # noqa: E402
from shared.bus import _MemoryBus  # noqa: E402
from shared.deadletter import failed_entry  # noqa: E402
from shared.dependency import DependencyUnavailable, as_unavailable  # noqa: E402
from shared.record_versions import RecordVersions  # noqa: E402

FAILS: list[str] = []
TOPIC, GROUP = "normalized.events", "cg-index"
HOUR = 3600


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class Handler:
    """Processes ``{"n": n}``; ``fault(n)`` may return an exception to fail with."""

    def __init__(self, fault=lambda n: None):
        self.fault, self.done, self.calls = fault, [], 0
        self.tried: dict[int, int] = {}
        self.sizes: list[int] = []      # of the batches

    def __call__(self, payload):
        self.calls += 1
        self.tried[payload["n"]] = self.tried.get(payload["n"], 0) + 1
        exc = self.fault(payload["n"])
        if exc is not None:
            raise exc
        self.done.append(payload["n"])


class BatchHandler(Handler):
    batch_max = 40

    def handle_batch(self, payloads):
        self.calls += 1
        self.sizes.append(len(payloads))
        out = []
        for p in payloads:
            self.tried[p["n"]] = self.tried.get(p["n"], 0) + 1
            exc = self.fault(p["n"])
            out.append(exc)
            if exc is None:
                self.done.append(p["n"])
        return out


class Rig:
    def __init__(self, kind: str):
        self.kind = kind
        self.server = FakeRedis() if kind == "redis" else None
        self.bus = redis_bus(self.server) if self.server is not None else _MemoryBus()
        self.bus._pel_cap = 10**6           # of the memory bus only
        self.sim = Sim(self.server)
        self.out = ""

    def send(self, *numbers):
        for n in numbers:
            self.bus.produce(TOPIC, key="k", payload={"n": n})

    def go(self, handler, seconds, **kwargs):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sim.run(self.bus, TOPIC, GROUP, handler, seconds, **kwargs)
        self.out = out.getvalue()

    @property
    def dead(self) -> list:
        return [m.payload for m in self.bus.drain(f"{TOPIC}.deadletter")] if self.server is None else [
            json.loads(f["payload"]) for _i, f in self.server.streams.get(f"{TOPIC}.deadletter", [])]

    @property
    def waiting(self) -> list[int]:
        pending = (self.server.groups[TOPIC][GROUP].pending.values() if self.server is not None
                   else [{"fields": {"payload": m.wire}} for m, _t, _c in self.bus._pel[TOPIC].get(GROUP, {}).values()])
        return [json.loads(e["fields"]["payload"])["n"] for e in pending]

    @property
    def counts(self) -> list[int]:
        if self.server is not None:
            return list(self.server.counts(TOPIC, GROUP).values())
        return [count for _m, _t, count in self.bus._pel[TOPIC].get(GROUP, {}).values()]


KINDS = ("memory", "redis") if redis is not None else ("memory",)


def down(everything):
    return lambda _n: DependencyUnavailable("Store: down", everything=everything)


def test_nothing_is_lost():
    for kind in KINDS:
        for cls in (Handler, BatchHandler):
            for everything in (True, False):
                where = f"{kind}, {cls.__name__}, everything={everything}"
                rig, handler = Rig(kind), cls(down(everything))
                rig.send(*range(130))
                for n in range(60):                     # more arrive while it is down
                    rig.sim.at(30 * n, lambda n=n: rig.send(130 + n))
                rig.go(handler, HOUR)
                check(not rig.dead, f"{where}: {len(rig.dead)} dead letters during the outage")
                check(not handler.done, f"{where}: processed {handler.done}")
                check(rig.counts and max(rig.counts) == 0, f"{where}: delivery counters rose: {sorted(rig.counts)[-3:]}")
                if everything:
                    check(handler.calls < 140, f"{where}: {handler.calls} tries in an hour")
                    check(set(handler.sizes[1:]) <= {1}, f"{where}: tried {max(handler.sizes[1:], default=0)} at a time")
                else:                                   # every message once at first, then at most twice a minute
                    per_message = max(handler.tried.values())
                    check(per_message < 140, f"{where}: a message was tried {per_message} times in an hour")
                handler.fault = lambda _n: None
                rig.go(handler, 120)
                check(sorted(handler.done) == list(range(190)), f"{where}: after the recovery {len(handler.done)} of 190")
                check(not everything or handler.done == sorted(handler.done), f"{where}: the order changed")
                check(not rig.dead and not rig.counts, f"{where}: left over: {rig.dead} {rig.counts}")


def test_a_full_stop_keeps_the_order_of_what_was_refused_before():
    """First refused one by one, then nothing gets through: the oldest goes first."""
    for kind in KINDS:
        rig, handler = Rig(kind), Handler(down(False))
        rig.send(*range(20))
        rig.sim.at(30, lambda: setattr(handler, "fault", down(True)))
        rig.sim.at(35, lambda: rig.send(*range(20, 30)))
        rig.sim.at(200, lambda: setattr(handler, "fault", lambda _n: None))
        rig.go(handler, 300)
        check(handler.done == list(range(30)), f"{kind}: {handler.done}")


def test_a_pass_goes_on_where_the_last_one_ended():
    """More messages wait than one pass takes: every one must get its turn."""
    small, runner._PASS_REFUSALS = runner._PASS_REFUSALS, 7
    try:
        for kind in KINDS:
            for cls in (Handler, BatchHandler):
                rig, handler = Rig(kind), cls(down(False))
                rig.send(*range(50))
                rig.go(handler, 900)
                tries = [handler.tried.get(n, 0) for n in range(50)]
                check(min(tries) >= 2, f"{kind} {cls.__name__}: some were never tried again: {tries}")
                handler.fault = lambda n: None if n == 49 else DependencyUnavailable("Store: read-only")
                rig.go(handler, 900)
                check(handler.done == [49], f"{kind} {cls.__name__}: the last one waits behind the refused: {handler.done}")
    finally:
        runner._PASS_REFUSALS = small


def small_passes(refusals):
    """A pass that ends after so many refusals: the same course with fewer messages."""
    @contextlib.contextmanager
    def patched():
        real, runner._PASS_REFUSALS = runner._PASS_REFUSALS, refusals
        try:
            yield
        finally:
            runner._PASS_REFUSALS = real
    return patched()


def limited(hours):
    @contextlib.contextmanager
    def patched():
        os.environ["BUS_REFUSED_MAX_WAIT_HOURS"] = str(hours)
        try:
            yield
        finally:
            del os.environ["BUS_REFUSED_MAX_WAIT_HOURS"]
    return patched()


def test_nothing_is_given_up_while_more_are_refused_than_get_through():
    """3 refused and 1 accepted a second. Refusals come faster than they can be tried
    again, so the runner never sees all that wait in one go."""
    for kind in KINDS:
        for refusals in (50, 10_000):
            with limited(0.05), small_passes(refusals):
                rig, handler = Rig(kind), BatchHandler(lambda n: DependencyUnavailable("Store: full") if n % 4 else None)
                handler.batch_max = 50
                for t in range(0, 800, 10):
                    rig.sim.at(t, lambda t=t: rig.send(*range(4 * t, 4 * t + 40)))
                rig.go(handler, 800)
                check(not rig.dead, f"{kind}, {refusals} a pass: {len(rig.dead)} of 2400 dead-lettered, "
                                    f"{len(handler.done)} got through")


def test_catching_up_after_an_outage_gives_nothing_up():
    """Half an hour of 503, then the store takes 5 messages a second and refuses three in
    ten at random. The limit is shorter than the time it needs to catch up. Every
    message is good: what is refused now is taken at another try."""
    for kind in KINDS:
        with limited(0.05):
            rig, dice, busy = Rig(kind), random.Random(7), [True]

            def fault(_n):
                if busy[0]:
                    return DependencyUnavailable("Store: HTTP 503")
                rig.sim.sleep(0.2)
                return DependencyUnavailable("Store: HTTP 429") if dice.random() < 0.3 else None
            rig.send(*range(1800))          # so that the time runs for all of them from the start
            rig.sim.at(1800, lambda: busy.__setitem__(0, False))
            handler = BatchHandler(fault)
            rig.go(handler, 1800 + 1200)
            check(not rig.dead, f"{kind}: {len(rig.dead)} of 1800 good messages dead-lettered")
            check(len(set(handler.done)) == 1800, f"{kind}: {len(set(handler.done))} of 1800 processed")


def sentinel_bus(server):
    """The real Sentinel bus with its real failover wrapper; the server is its primary."""
    from shared.bus import _RedisSentinelBus
    bus = object.__new__(_RedisSentinelBus)
    bus._url, bus._password, bus._sentinel, bus._master_name = "redis://primary:6379/0", "", None, "mymaster"
    bus._bus = redis_bus(server)
    return bus


def test_a_slow_catch_up_gives_no_valid_message_up():
    """20 minutes of 503, then the store takes 40 messages a minute and 20 arrive: the
    oldest wait far longer than half of the limit, but older ones get through before them.
    All the time others arrive that are refused for ever (negative numbers): given up later."""
    def run(kind, blocked, workers=1):
        rig = Rig("memory" if kind == "memory" else "redis")
        if kind == "sentinel":
            rig.bus = sentinel_bus(rig.server)
        if workers > 1:
            rig.sim = Turns(rig.server)
        sim, start, taken = rig.sim, rig.sim.now, {}

        def fault(n):
            sim.sleep(0.02)
            minute = int((sim.now - start) // 60)
            if n < 0:
                return DependencyUnavailable("Store: read-only")
            if minute < 20 or taken.get(minute, 0) >= 40:
                return DependencyUnavailable("Store: busy")
            taken[minute] = taken.get(minute, 0) + 1
            return None
        handlers = [BatchHandler(fault) for _ in range(workers)]
        for k in range(78):                 # for 39 minutes
            sim.at(1 + 30 * k, lambda k=k: rig.send(*range(10 * k, 10 * k + 10)))
        for k in range(blocked):
            sim.at(70 * k, lambda k=k: rig.send(-1 - k))
        with limited(0.1):
            if workers == 1:
                rig.go(handlers[0], 3000)
            else:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    sim.run_all(rig.bus, handlers, 3000)
        where = f"{kind}, {workers} workers, {blocked} refused for ever"
        dead = [d["payload"]["n"] for d in rig.dead]
        lost, done = [n for n in dead if n >= 0], {n for h in handlers for n in h.done}
        check(not lost, f"{where}: {len(lost)} of 780 valid messages given up")
        check(len(done) == 780, f"{where}: {len(done)} of 780 processed")
        check(not blocked or -1 in dead, f"{where}: the first one was never given up: {len(dead)} dead")
    for kind in ("memory",) if redis is None else ("memory", "redis", "sentinel"):
        for blocked in (0, 1, 20):
            run(kind, blocked)
        run(kind, 20, workers=2)
    run("memory", 20, workers=3)


def test_waiting_for_a_turn_without_an_outage():
    """The store takes 40 messages a minute. For 20 minutes 60 arrive, otherwise 20. Each
    waiting message is refused again and again, but only until the older ones are taken.
    Five others are refused for ever, and one of them is older than all that wait."""
    for kind in KINDS:
        rig, taken = Rig(kind), {}
        sim, start = rig.sim, rig.sim.now

        def fault(n):
            sim.sleep(0.02)
            minute = int((sim.now - start) // 60)
            if n < 0 or taken.get(minute, 0) >= 40:
                return DependencyUnavailable("Store: refused")
            taken[minute] = taken.get(minute, 0) + 1
            return None
        sent = 0
        for tick in range(330):             # every 10 s for 55 minutes
            count = 10 if 30 <= tick < 150 else 3 + (tick % 3 == 0)
            sim.at(10 * tick + 1, lambda a=sent, b=count: rig.send(*range(a, a + b)))
            sent += count
        for k in range(5):
            sim.at(290 + 240 * k, lambda k=k: rig.send(-1 - k))
        handler = BatchHandler(fault)
        with limited(0.1):
            rig.go(handler, 3600)
        dead = [d["payload"]["n"] for d in rig.dead]
        check(not [n for n in dead if n >= 0], f"{kind}: {sum(n >= 0 for n in dead)} of {sent} valid messages given up")
        check(len(set(handler.done)) == sent, f"{kind}: {len(set(handler.done))} of {sent} processed")
        check(sorted(dead) == [-5, -4, -3, -2, -1], f"{kind}: given up of those refused for ever: {dead}")


def test_refusals_at_random_give_hardly_anything_up():
    """One try in a hundred gets through for 30 minutes, then 40 messages a minute. Only
    the oldest may be given up, when it was unlucky all the time."""
    for kind in KINDS:
        for seed in range(3):
            rig, taken, dice = Rig(kind), {}, random.Random(seed)
            sim, start = rig.sim, rig.sim.now

            def fault(n):
                sim.sleep(0.005)
                minute = int((sim.now - start) // 60)
                if dice.random() >= 0.01 if minute < 30 else taken.get(minute, 0) >= 40:
                    return DependencyUnavailable("Store: refused")
                taken[minute] = taken.get(minute, 0) + 1
                return None
            for tick in range(140):         # 20 a minute for 70 minutes
                sim.at(30 * tick + 1, lambda tick=tick: rig.send(*range(10 * tick, 10 * tick + 10)))
            handler = BatchHandler(fault)
            with limited(0.25):
                rig.go(handler, 5400)
            check(len(rig.dead) <= 2, f"{kind}, seed {seed}: {len(rig.dead)} of 1400 valid messages given up")
            check(len(rig.dead) + len(set(handler.done)) == 1400, f"{kind}, seed {seed}: {len(set(handler.done))} processed")


def test_how_many_tries_a_message_gets_at_least():
    """Three sweeps, or ten when refused messages do get through at a later try."""
    for retried, sweeps in ((False, 3), (True, 10)):
        rig = Rig("memory")
        rig.send(0, 1)
        with rig.sim.clock(), limited(1), contextlib.redirect_stdout(io.StringIO()):
            waiting = runner._Waiting(rig.bus, TOPIC, GROUP, Handler(), 60_000, 5, "x", None, None)
            msgs = list(rig.bus.consume(TOPIC, group=GROUP))
            waiting.judge(msgs[0], DependencyUnavailable("Store: read-only"))
            waiting.begin_sweep()
            count = 0
            while waiting.give_up_to is None and count < 20:
                waiting.new_pass(retry=retried)
                for _ in range(4):              # 12 minutes a sweep: the time is up after three
                    rig.sim.sleep(180)
                    waiting.got_through([msgs[1]])
                waiting.begin_sweep()
                count += 1
        check(count == sweeps, f"retried ones get through: {retried}: given up after {count} sweeps")


def test_each_refused_message_gets_its_own_time():
    """One that is refused right after another was given up waits as long as that one did."""
    for kind in KINDS:
        rig, given_up = Rig(kind), {}
        start, produce = rig.sim.now, rig.bus.produce

        def noticed(topic, key=None, payload=None):
            if topic.endswith(".deadletter"):
                given_up[payload["payload"]["n"]] = rig.sim.now - start
            return produce(topic, key=key, payload=payload)
        rig.bus.produce = noticed
        handler = BatchHandler(lambda n: DependencyUnavailable("Store: read-only") if n < 0 else None)
        for t in range(0, 7000, 10):
            rig.sim.at(t, lambda t=t: rig.send(t))
        sent = {-1: 0, -2: 1700, -3: 2400}  # -2 waits when -1 is given up, so the next time runs for it
        for n, t in sent.items():
            rig.sim.at(t, lambda n=n: rig.send(n))
        with limited(1):
            rig.go(handler, 7000)
        waited = {n: given_up.get(n, 0) - t for n, t in sent.items()}
        check(all(1800 <= w <= 3700 for w in waited.values()), f"{kind}: given up after (seconds): {waited}")


def test_no_question_to_redis_while_nothing_waits():
    if redis is None:
        return
    rig, handler = Rig("redis"), BatchHandler()
    for t in range(0, 600, 10):
        rig.sim.at(t, lambda t=t: rig.send(*range(t, t + 10)))
    rig.go(handler, 600)
    asked = sum(1 for name, _a in rig.server.calls if name == "xpending")
    check(len(handler.done) == 600 and not asked, f"{len(handler.done)} done, {asked} times asked how many wait")


def test_a_refused_message_does_not_hold_its_topic_for_ever():
    """One, or a steady stream of them, next to more that get through."""
    for kind in KINDS:
        for every in (10**9, 5):
            with limited(0.2):
                rig = Rig(kind)
                handler = BatchHandler(lambda n: DependencyUnavailable("Store: read-only") if n % every == 1 else None)
                for t in range(0, 4000, 10):
                    rig.sim.at(t, lambda t=t: rig.send(*range(t, t + 10)))
                rig.go(handler, 4000)
                given_up, oldest = [d["payload"]["n"] for d in rig.dead], min(rig.waiting, default=4000)
                check(given_up and oldest > 4000 - 0.2 * HOUR * 1.2,
                      f"{kind}, one in {every}: the oldest waiting is {oldest}, {len(given_up)} given up")
                check(all(n % every == 1 for n in given_up), f"{kind}: others were given up: {given_up[:5]}")


def test_giving_up_keeps_pace_with_many_refusals():
    """20 of 100 messages a second are refused, at a tenth of the scale."""
    for kind in KINDS:
        with limited(0.05), small_passes(500):
            rig, handler = Rig(kind), BatchHandler(lambda n: DependencyUnavailable("Store: read-only") if n % 10 < 2 else None)
            for t in range(0, 900, 2):
                rig.sim.at(t, lambda t=t: rig.send(*range(10 * t, 10 * t + 20)))
            rig.go(handler, 900)
            oldest = min(rig.waiting) / 10
            check(oldest > 900 - 0.05 * HOUR * 1.3, f"{kind}: the oldest has been waiting for {900 - oldest:.0f} s")


def test_slow_refusals_leave_time_for_new_messages():
    for kind in KINDS:
        rig, sent, done = Rig(kind), [], []

        def fault(n):
            if n < 100:
                rig.sim.sleep(10)
                return DependencyUnavailable("Store: no answer")
            done.append(rig.sim.now)
            return None
        rig.send(*range(100))
        rig.sim.at(1100, lambda: (rig.send(100), sent.append(rig.sim.now)))     # all have been tried once by then
        rig.go(Handler(fault), 1300)
        check(len(done) == 1 and done[0] - sent[0] < 60, f"{kind}: a new message waited behind slow retries: {sent} {done}")


def test_waiting_messages_are_not_claimed_over_and_over():
    if redis is None:
        return
    rig, handler = Rig("redis"), BatchHandler(down(True))
    rig.send(*range(2000))
    rig.go(handler, HOUR)
    claims = sum(1 for name, _a in rig.server.calls if name == "xautoclaim")
    reads = sum(1 for name, _a in rig.server.calls if name == "xreadgroup")
    check(claims < 140 and reads < 5, f"{claims} claims and {reads} reads in an hour of waiting")
    check(len(rig.counts) <= 100, f"{len(rig.counts)} messages were taken from the stream although none can be processed")


def test_restarts_during_an_outage():
    for kind in KINDS:
        rig = Rig(kind)
        rig.send(*range(30))
        for _ in range(20):
            rig.go(Handler(down(True)), 100)
        check(not rig.dead, f"{kind}: {len(rig.dead)} dead letters after 20 restarts")
        handler = Handler()
        rig.go(handler, 120)
        check(handler.done == list(range(30)), f"{kind}: {handler.done}")


def test_the_dependency_fails_in_the_middle_of_a_read():
    for kind in KINDS:
        rig, handler = Rig(kind), Handler()
        rig.send(*range(50))
        handler.fault = lambda n: DependencyUnavailable("Store: down", everything=True) if handler.calls > 10 else None
        rig.go(handler, 2)
        check(handler.done == list(range(10)), f"{kind}: {handler.done}")
        check(handler.calls <= 13, f"{kind}: {handler.calls} calls: tried the rest of the read against a dead dependency")
        check(set(rig.counts) == {0} and len(rig.counts) == 40, f"{kind}: counters {rig.counts}")


def test_a_poison_message_is_still_dead_lettered():
    for kind in KINDS:
        for cls in (Handler, BatchHandler):
            rig, handler = Rig(kind), cls(lambda n: ValueError("bad") if n == 5 else None)
            rig.send(*range(20))
            rig.go(handler, HOUR)
            check([(d["payload"], d["delivery_count"]) for d in rig.dead] == [({"n": 5}, 6)], f"{kind}: {rig.dead}")
            check(sorted(handler.done) == [n for n in range(20) if n != 5], f"{kind}: it held up others: {handler.done}")


def test_a_poison_message_next_to_an_outage():
    """It fails on its own while the store is down. That says nothing about the
    others, whose redeliveries must stay unused."""
    for kind in KINDS:
        for cls in (Handler, BatchHandler):
            rig = Rig(kind)
            handler = cls(lambda n: ValueError("bad") if n == 5 else DependencyUnavailable("Store: down"))
            rig.send(*range(20))
            rig.go(handler, HOUR)
            check([d["payload"] for d in rig.dead] in ([], [{"n": 5}]), f"{kind}: {rig.dead}")
            handler.fault = lambda n: ValueError("bad") if n == 5 else None
            rig.go(handler, HOUR)
            check([d["payload"] for d in rig.dead] == [{"n": 5}], f"{kind}: {rig.dead}")
            check(sorted(handler.done) == [n for n in range(20) if n != 5], f"{kind}: {handler.done}")


def test_a_refusal_that_hangs_on_one_message_does_not_stop_the_others():
    for kind in KINDS:
        for cls in (Handler, BatchHandler):
            rig, handler = Rig(kind), cls(lambda n: DependencyUnavailable("Store: no answer") if n == 0 else None)
            rig.send(*range(30))
            rig.go(handler, 300)
            check(sorted(handler.done) == list(range(1, 30)), f"{kind} {cls.__name__}: only {handler.done} got through")
            check(not rig.dead and len(rig.counts) == 1, f"{kind}: the refused one: {rig.dead} {rig.counts}")


def test_redis_failures_inside_a_handler():
    if redis is None:
        return
    e = redis.exceptions
    everything = {e.ConnectionError("Error 111 connecting to 10.0.0.5:6379"): True, e.OutOfMemoryError("OOM"): True,
                  e.BusyLoadingError("loading"): True, e.ReadOnlyError("replica"): True,
                  e.NoPermissionError("this user has no permissions to run the 'xadd' command"): True,
                  e.ResponseError("BUSY Redis is busy running a script. You can only call SCRIPT KILL"): True,
                  e.ResponseError("The stream has exhausted the last possible ID, unable to add more items"): True,
                  e.ResponseError("MISCONF Redis is configured to save"): True, e.TimeoutError("t"): False}
    for exc, want in everything.items():
        got = as_unavailable(exc)
        check(got is not None and got.everything is want, f"{exc!r}: {got!r}")
        check(got is not None and "10.0.0.5" not in got.what, f"the reason names an address: {got}")
    for own in (e.ResponseError("WRONGTYPE"), e.ResponseError("BUSYGROUP Consumer Group name already exists"), e.DataError("x"),
                ValueError("x"),
                ConnectionError("x"), RuntimeError()):
        check(as_unavailable(own) is None, f"{own!r} is not known to be a dependency's failure")

    # A service whose results do not fit into a full Redis: its input must wait, not be given up on.
    rig = Rig("redis")
    handler = Handler()
    rig.send(*range(20))
    produce = rig.bus.produce

    def forward(payload):
        produce("scored.events", key="k", payload=payload)
        handler(payload)
    rig.server.oom = True
    rig.sim.at(HOUR, lambda: setattr(rig.server, "oom", False))
    rig.go(forward, HOUR + 120)
    check(handler.done == list(range(20)) and not rig.dead, f"{len(handler.done)} of 20, dead {len(rig.dead)}")


def test_a_missing_redis_right_loses_nothing():
    """The service's own Redis user lacks a right (tools/redis_rights.py): nothing is given up on or acknowledged."""
    if redis is None:
        return
    refusal = redis.exceptions.NoPermissionError("this user has no permissions to access one of the keys")

    def refuse(*_a, **_k):
        raise refusal
    # an unreadable entry whose way into the dead letters is refused stays pending
    rig = Rig("redis")
    rig.server.xadd(TOPIC, {"not": "a message"})
    real = rig.bus.r.xadd
    rig.bus.r.xadd = refuse
    try:
        list(rig.bus.consume(TOPIC, group=GROUP))
        check(False, "the refusal was swallowed")
    except redis.exceptions.NoPermissionError:
        pass
    rig.bus.r.xadd = real
    check(rig.bus.pending_count(TOPIC, GROUP) == 1, "the unreadable entry was acknowledged without a copy")
    # the backlog, the clean-up and its two questions do not turn a refusal into "nothing there"
    for name, call in (("xinfo_groups", rig.bus.lag), ("xinfo_groups", rig.bus.trim_acked),
                       ("xinfo_groups", rig.bus.trim_blocked_by), ("xinfo_groups", lambda t: rig.bus.trim_stalled_by(t))):
        real = getattr(rig.bus.r, name)
        setattr(rig.bus.r, name, refuse)
        try:
            call(TOPIC)
            check(False, "a refused XINFO reads as an empty stream")
        except redis.exceptions.NoPermissionError:
            pass
        setattr(rig.bus.r, name, real)


def test_claimed_but_never_handed_out():
    """A caller that stops after the first of a round has not delivered the rest."""
    for kind in KINDS:
        rig = Rig(kind)
        rig.send(*range(45))
        real = time.monotonic
        time.monotonic = lambda: rig.sim.now
        try:
            list(rig.bus.consume(TOPIC, group=GROUP))
            for _ in range(8):
                rig.sim.sleep(61)
                claims = rig.bus.claim_pending(TOPIC, GROUP, 60_000)
                next(claims)
                claims.close()
            check(sorted(rig.counts) == [1] * 44 + [9], f"{kind}: counters {sorted(rig.counts)}")
            again = [m.payload["n"] for m, _t in rig.bus.claim_pending(TOPIC, GROUP, 60_000)]
            check(again == list(range(1, 45)), f"{kind}: not claimable at once: {again}")
        finally:
            time.monotonic = real


def second_consumer(rig):
    """Another process of the same group, on the same server."""
    if rig.server is None:
        return rig.bus
    bus = redis_bus(rig.server)
    bus._consumer_name = lambda group: f"{group}-other"
    return bus


def owner(rig, n=0):
    """(consumer, idle seconds, count) of the pending message at place ``n``."""
    if rig.server is None:
        _entry, at, count = list(rig.bus._pel[TOPIC][GROUP].values())[n]
        return None, rig.sim.now - at, count
    entry = list(rig.server.groups[TOPIC][GROUP].pending.values())[n]
    return entry["consumer"], (rig.server.now_ms - entry["since_ms"]) / 1000, entry["count"]


def test_give_back():
    for kind in KINDS:
        rig = Rig(kind)
        rig.send(1, 2, 3)
        with rig.sim.clock():
            msgs = list(rig.bus.consume(TOPIC, group=GROUP))
            rig.bus.ack(msgs[2], GROUP)
            rig.bus.give_back(TOPIC, GROUP, msgs, idle_ms=59_000)
            check(rig.counts == [0, 0], f"{kind}: {rig.counts}: an acknowledged message must not come back")
            check(not list(rig.bus.claim_pending(TOPIC, GROUP, 60_000)), f"{kind}: claimable too early")
            rig.sim.sleep(1.1)
            check([t for _m, t in rig.bus.claim_pending(TOPIC, GROUP, 60_000)] == [1, 1], f"{kind}: not claimable")


def test_give_back_takes_nothing_from_another_consumer():
    """A handler hangs for longer than the claim window, so another consumer has
    claimed the message and is working on it when it is given back."""
    for kind, hangs, window_ms, working in [(k, *case) for k in KINDS for case in ((61, 60_000, 20), (0.5, 0, 0.2))]:
        rig = Rig(kind)
        rig.send(1)
        other = second_consumer(rig)
        with rig.sim.clock():
            mine, = rig.bus.consume(TOPIC, group=GROUP)
            rig.sim.sleep(hangs)
            (theirs, count), = other.claim_pending(TOPIC, GROUP, window_ms)
            check(count == 2, f"{kind}: {count}")
            rig.sim.sleep(working)
            before = owner(rig)
            rig.bus.give_back(TOPIC, GROUP, [mine], idle_ms=60_000)
            who, idle, count = owner(rig)
            check(who == before[0] and abs(idle - working) < 0.1, f"{kind}: taken away: {before} -> {who, idle}")
            check(count == 1, f"{kind}: my delivery is still counted: {count}")
            check(not list(rig.bus.claim_pending(TOPIC, GROUP, 60_000)), f"{kind}: claimable while they work on it")
            other.give_back(TOPIC, GROUP, [theirs], idle_ms=60_000)
            check(owner(rig)[2] == 0, f"{kind}: {owner(rig)}")


def test_two_consumers_with_a_hanging_dependency_use_up_nothing():
    """Each try hangs for 81 s, the claim window is 60 s: the two take turns, and
    neither ever gives back what it alone has claimed last."""
    for kind in KINDS:
        rig = Rig(kind)
        rig.send(1)
        buses = [rig.bus, second_consumer(rig)]
        with rig.sim.clock():
            held = [[], []]
            held[0] = [(m, rig.sim.now + 81) for m in buses[0].consume(TOPIC, group=GROUP)]
            highest = 0
            for _second in range(3600):
                rig.sim.sleep(1)
                for i, bus in enumerate(buses):
                    if held[i] and held[i][0][1] <= rig.sim.now:
                        bus.give_back(TOPIC, GROUP, [m for m, _until in held[i]], idle_ms=60_000)
                        held[i] = []
                    if not held[i]:
                        held[i] = [(m, rig.sim.now + 81) for m, _t in bus.claim_pending(TOPIC, GROUP, 60_000)]
                highest = max([highest, *rig.counts])
            check(highest <= 2, f"{kind}: the delivery counter rose to {highest} within an hour")


def test_two_workers_with_a_hanging_dependency():
    """The same with two real workers in real time, the claim window scaled to 0.1 s."""
    first, longest = runner._WAIT_FIRST_S, runner._WAIT_MAX_S
    runner._WAIT_FIRST_S, runner._WAIT_MAX_S = 0.01, 0.05
    bus, stop = _MemoryBus(), threading.Event()
    for n in range(3):
        bus.produce(TOPIC, key="k", payload={"n": n})

    def hang(_payload):
        time.sleep(0.135)
        raise DependencyUnavailable("Store: no answer")
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            workers = [threading.Thread(target=runner._topic_worker, args=(lambda: bus, TOPIC, GROUP, hang), daemon=True,
                                        kwargs=dict(max_redeliveries=5, shutdown=stop, claim_idle_ms=100,
                                                    idle_sleep_s=0.01, consume_block_ms=0, service_name="x"))
                       for _ in range(2)]
            for w in workers:
                w.start()
                time.sleep(0.03)
            time.sleep(4)
            stop.set()
            for w in workers:
                w.join(10)
    finally:
        runner._WAIT_FIRST_S, runner._WAIT_MAX_S = first, longest
    dead = [m.payload["payload"]["n"] for m in bus.drain(f"{TOPIC}.deadletter")]
    check(not dead, f"two workers dead-lettered {dead} although the dependency only hung")


class Turns(Sim):
    """Virtual time for several workers of one group. Each has its own thread, but only
    one runs at a time: the one whose wait ends first."""

    def __init__(self, server=None):
        super().__init__(server)
        self.waits: dict = {}           # thread -> when its wait ends
        self.working, self.turn, self.changed = 0, None, threading.Condition()

    def sleep(self, seconds):
        me = threading.get_ident()
        with self.changed:
            self.waits[me] = self.now + max(0.0, seconds)
            self._next()
            self.changed.wait_for(lambda: self.turn == me)

    def _next(self):
        if self.working and len(self.waits) == self.working:
            self.turn = min(self.waits, key=self.waits.__getitem__)
            super().sleep(self.waits.pop(self.turn) - self.now)
            self.changed.notify_all()

    def run_all(self, bus, handlers, seconds):
        self._end, self.working = self.now + seconds, len(handlers)

        def work(place, handler):
            try:
                self.sleep(7.3 * place)
                runner._topic_worker(lambda: bus, TOPIC, GROUP, handler, max_redeliveries=5, shutdown=self,
                                     claim_idle_ms=60_000, idle_sleep_s=0.5, consume_block_ms=0, service_name="sim")
            except Killed:
                pass
            finally:
                with self.changed:
                    self.working -= 1
                    self._next()
        with self.clock():
            threads = [threading.Thread(target=work, args=pair, daemon=True) for pair in enumerate(handlers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()


class Killed(BaseException):
    """The process ends here: nothing is given back or acknowledged."""


def test_several_workers_give_up_as_one_does():
    """One of them often finds nothing to try again, because another one holds the
    refused message at that moment. It must not conclude that nothing waits any more."""
    def run(kind, workers, takes, dies_at=None):
        rig = Rig(kind)
        rig.sim = sim = Turns(rig.server)
        start, given_up, done = sim.now, [], []
        produce = rig.bus.produce

        def noticed(topic, key=None, payload=None):
            if topic.endswith(".deadletter"):
                given_up.append((payload["payload"]["n"], (sim.now - start) / HOUR))
            return produce(topic, key=key, payload=payload)
        rig.bus.produce = noticed

        def handler(place):
            def fault(n):
                sim.sleep(takes if n < 0 else 0.05)
                if n < 0 and place == 0 and dies_at is not None and sim.now - start > dies_at * HOUR:
                    raise Killed
                if n < 0:
                    return DependencyUnavailable("Store: read-only")
                done.append(n)
            return BatchHandler(fault)
        rig.send(-1)
        for n in range(380):
            sim.at(1 + 3 * n, lambda n=n: rig.send(n))
        out = io.StringIO()
        with limited(0.3), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            sim.run_all(rig.bus, [handler(place) for place in range(workers)], 1200)
        where = f"{kind}, {workers} workers, a try takes {takes} s" + (", one dies" if dies_at else "")
        latest = 0.18 if takes < 10 else 0.24
        check([n for n, _at in given_up] == [-1] and 0.15 <= given_up[0][1] <= latest,
              f"{where}: given up (hours): {given_up}")
        check(sorted(done) == list(range(380)) and not rig.waiting, f"{where}: {len(done)} others done, waiting {rig.waiting}")
        early = [line for line in out.getvalue().splitlines() if "no message waits" in line][:-(workers - bool(dies_at))]
        check(not early, f"{where}: concluded {len(early)} times too often that nothing waits")
    for kind in KINDS:
        for workers in (2, 3):
            for takes in (1, 3.4):
                run(kind, workers, takes)
                run(kind, workers, takes, dies_at=0.08)
        run(kind, 2, 45)            # the last try, too, falls into a time when the other one holds it


def test_several_workers_while_nothing_gets_through():
    """Not over either while another worker holds what stopped this one."""
    for kind in KINDS:
        rig = Rig(kind)
        rig.sim = sim = Turns(rig.server)
        rig.send(0)

        def hang(_n):
            sim.sleep(3.4)
            return DependencyUnavailable("Store: no answer", everything=True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            sim.run_all(rig.bus, [BatchHandler(hang), BatchHandler(hang)], 900)
        check("no message waits" not in out.getvalue(), f"{kind}: concluded during the outage that nothing waits")
        check(rig.waiting == [0] and not rig.dead, f"{kind}: waiting {rig.waiting}, dead {rig.dead}")


def test_the_last_try_waits_for_the_other_consumer():
    """The message to give up is held by another consumer: it stays given up until that
    one is done with it, but not into an outage. When the bus does not answer the
    question, nothing is concluded."""
    def nothing_waits(rig, waiting, msgs):
        rig.bus.ack(msgs[0], GROUP)

    def outage(rig, waiting, msgs):
        waiting.new_round()
        waiting.judge(msgs[1], DependencyUnavailable("Store: down"))
        waiting.end_round(True, False)

    def bus_error(rig, waiting, msgs):
        def fail(*_args):
            raise ConnectionError("bus")
        rig.bus.is_pending_up_to = fail
    for kind in KINDS:
        for event, stays in ((nothing_waits, False), (outage, False), (bus_error, True)):
            rig = Rig(kind)
            rig.send(0, 1)
            with rig.sim.clock(), limited(1), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                waiting = runner._Waiting(rig.bus, TOPIC, GROUP, Handler(), 60_000, 5, "x", None, None)
                msgs = list(rig.bus.consume(TOPIC, group=GROUP))
                waiting.judge(msgs[0], DependencyUnavailable("Store: read-only"))
                waiting.end_round(True, False)
                for _ in range(11):             # others get through for more than half of the limit
                    waiting.begin_sweep()
                    check(waiting.give_up_to is None, f"{kind}: given up too early")
                    rig.sim.sleep(170)
                    waiting.new_round()
                    waiting.got_through([msgs[1]])
                    waiting.end_round(True, False)
                for _ in range(3):              # nothing new meanwhile
                    waiting.begin_sweep()
                    check(waiting.give_up_to == msgs[0].id, f"{kind}: no longer given up")
                event(rig, waiting, msgs)
                waiting.begin_sweep()
                check((waiting.give_up_to is not None) == stays, f"{kind}, {event.__name__}: {waiting.give_up_to}")


def test_what_the_group_has_not_finished():
    for kind in KINDS:
        rig = Rig(kind)
        rig.send(*range(12))
        other = second_consumer(rig)
        with rig.sim.clock():
            msgs = list(other.consume(TOPIC, group=GROUP))
            for msg in msgs[:9]:
                rig.bus.ack(msg, GROUP)
            answers = [rig.bus.is_pending_up_to(TOPIC, GROUP, msg.id) for msg in msgs]
        check(answers == [False] * 9 + [True] * 3, f"{kind}: {answers}")


def test_undoing_a_claim_leaves_other_consumers_alone():
    """The caller stops in the middle of a round after a long time; another consumer
    has claimed the rest meanwhile."""
    for kind in KINDS:
        rig = Rig(kind)
        rig.send(*range(5))
        other = second_consumer(rig)
        with rig.sim.clock():
            list(rig.bus.consume(TOPIC, group=GROUP))
            rig.sim.sleep(61)
            claims = rig.bus.claim_pending(TOPIC, GROUP, 60_000)
            next(claims)
            rig.sim.sleep(61)
            check(len(list(other.claim_pending(TOPIC, GROUP, 60_000))) == 5, f"{kind}: set-up")
            rig.sim.sleep(5)
            before = owner(rig, 3)
            claims.close()
            after = owner(rig, 3)
            check(after[:2] == before[:2] and after[2] == before[2] - 1, f"{kind}: {before} -> {after}")


def test_versions_of_a_record():
    """RecordVersions against the topic itself. Requeued dead letters count with
    the place they had before."""
    for kind in KINDS:
        rig = Rig(kind)

        def record_of(payload):
            return payload.get("r")

        def send(payload):
            rig.bus.produce(TOPIC, key="k", payload=payload)
        with rig.sim.clock():
            for payload in ({"r": "a", "v": 1}, {"r": "b", "v": 1}, {"r": "a", "v": 2}, {"x": 1}, {"r": "a", "v": 3}):
                send(payload)
            a1, b1, a2, none, a3 = rig.bus.consume(TOPIC, group=GROUP)
            versions = RecordVersions(rig.bus, TOPIC, GROUP, record_of)

            def replaced(*msgs):
                versions.new_pass()
                return [versions.replaced(m) for m in msgs]
            check(replaced(a1, b1, a2, none, a3) == [False] * 5, f"{kind}: nothing has been processed yet")
            rig.bus.ack(a2, GROUP)
            check(replaced(a1, b1, a3) == [True, False, False], f"{kind}: version 2 has been processed")
            check(replaced(a1) == [True], f"{kind}: forgotten in the next pass")
            send({"r": "b", "v": 9})
            check(replaced(b1) == [False], f"{kind}: a version nobody has read yet counts as processed")
            b9, = rig.bus.consume(TOPIC, group=GROUP)
            check(replaced(b1) == [False], f"{kind}: a version that was only read counts as processed")
            rig.bus.produce(f"{TOPIC}.deadletter", key="k", payload=failed_entry(TOPIC, GROUP, b9.id, 6, b9.payload))
            rig.bus.ack(b9, GROUP)
            fresh = RecordVersions(rig.bus, TOPIC, GROUP, record_of)
            check([fresh.replaced(a3), fresh.replaced(b1), fresh.replaced(a1)] == [False, False, True],
                  f"{kind}: after a restart, asked for a younger one first")

            # version 3 goes to the dead letters: it was not stored; then it is requeued and stored
            rig.bus.produce(f"{TOPIC}.deadletter", key="k", payload=failed_entry(TOPIC, GROUP, a3.id, 6, a3.payload))
            rig.bus.ack(a3, GROUP)
            send({"r": "b", "v": 2})
            b2, = rig.bus.consume(TOPIC, group=GROUP)
            rig.bus.produce(f"{TOPIC}.deadletter", key="k", payload=failed_entry(TOPIC, GROUP, b2.id, 6, b2.payload))
            rig.bus.ack(b2, GROUP)
            check(replaced(b1) == [False], f"{kind}: a dead letter counts as stored")
            send({"r": "b", "v": 3})
            send(failed_entry(TOPIC, GROUP, b1.id, 6, {"r": "b", "v": 1}))
            send(failed_entry(TOPIC, "cg-other", b1.id, 6, {"r": "b", "v": 1}))
            b3, old, foreign = rig.bus.consume(TOPIC, group=GROUP)
            check(replaced(old, foreign) == [False, False], f"{kind}: nothing newer is stored")
            rig.bus.ack(old, GROUP)
            check(replaced(b3) == [False], f"{kind}: a requeued old version counts as newer than version 3")
            rig.bus.ack(b3, GROUP)
            check(replaced(old, b1) == [True, True], f"{kind}: version 3 is stored")


def test_a_bus_without_give_back_works_as_before():
    rig, handler = Rig("memory"), Handler(down(True))
    inner = rig.bus

    class Old:
        def __getattr__(self, name):
            if name == "give_back":
                raise AttributeError(name)
            return getattr(inner, name)
    rig.send(1)
    rig.bus = Old()
    rig.go(handler, HOUR)
    rig.bus = inner
    check([d["payload"] for d in rig.dead] == [{"n": 1}], f"{rig.dead}")


def test_what_the_operator_sees_in_the_log():
    rig, handler = Rig("memory"), Handler(down(True))
    rig.send(*range(3))
    rig.sim.at(600, lambda: setattr(handler, "fault", lambda _n: None))
    rig.go(handler, 700)
    lines = [json.loads(line) for line in rig.out.splitlines() if line.startswith("{")]
    errors = [ln for ln in lines if ln["level"] == "error"]
    check(9 <= len(errors) <= 12, f"{len(errors)} error lines in ten minutes, want one a minute")
    check(errors[0]["topic"] == TOPIC and errors[0]["waiting_for"] == "Store: down", f"{errors[0]}")
    infos = [ln for ln in lines if ln["level"] == "info"]
    check(len(infos) == 1 and infos[0]["waited_s"] >= 600, f"{infos}")


def _get(port, path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def test_a_setting_that_cannot_be_read_stops_the_start():
    os.environ["BUS_REFUSED_MAX_WAIT_HOURS"] = "one"
    shutdown = threading.Event()
    shutdown.set()
    try:
        runner.serve({TOPIC: (GROUP, Handler(down(True)))}, shutdown=shutdown, bus_factory=_MemoryBus,
                     install_signal_handlers=False)
        check(False, "started with BUS_REFUSED_MAX_WAIT_HOURS=one")
    except ValueError:
        pass
    finally:
        del os.environ["BUS_REFUSED_MAX_WAIT_HOURS"]


def test_ready_health_and_metrics():
    """Real time and real HTTP: serve() on one shared memory bus."""
    bus, shutdown, ports = _MemoryBus(), threading.Event(), []
    handler = Handler(down(True))
    bus.produce(TOPIC, key="k", payload={"n": 1})
    saved = runner._WAIT_FIRST_S, runner._WAIT_MAX_S, runner._STUCK_S
    runner._WAIT_FIRST_S, runner._WAIT_MAX_S, runner._STUCK_S = 0.05, 0.05, 0.5
    with contextlib.redirect_stdout(io.StringIO()):
        thread = threading.Thread(target=runner.serve, args=({TOPIC: (GROUP, handler)},), daemon=True, kwargs=dict(
            health_port=0, on_health_bound=ports.append, shutdown=shutdown, bus_factory=lambda: bus,
            service_name="svc", install_signal_handlers=False, claim_idle_ms=100, idle_sleep_s=0.02,
            metrics_provider=lambda: {"own": 1}))
        thread.start()

        def until(wanted):
            """The first answer of /ready for which wanted(status, body) holds, else the last one."""
            end, got = time.monotonic() + 15, (0, {})
            while time.monotonic() < end:
                if ports:
                    status, body = _get(ports[0], "/ready")
                    got = status, json.loads(body)
                    if wanted(*got):
                        break
                time.sleep(0.02)
            return got
        try:
            status, body = until(lambda st, b: st == 503)
            shown = body.get("waiting", {}).get(TOPIC, {})
            check(status == 503 and body["status"] == "waiting" and shown["for"] == "Store: down"
                  and shown["others_pass"] is False, f"/ready when nothing gets through: {status} {body}")
            check(_get(ports[0], "/health")[0] == 200, "/health must stay 200: a restart does not bring the store back")
            metrics = json.loads(_get(ports[0], "/metrics")[1])
            check(metrics["topics"].get(TOPIC, {}).get("unavailable", 0) >= 1 and metrics["extra"].get("own") == 1
                  and f"{TOPIC}.waiting_s" in metrics["extra"], f"/metrics: {metrics}")
            check(f'field="{TOPIC}.waiting_s"' in _get(ports[0], "/metrics/prom")[1], "/metrics/prom lacks waiting_s")

            handler.fault = lambda n: DependencyUnavailable("Store: read-only") if n == 1 else None
            bus.produce(TOPIC, key="k", payload={"n": 2})
            status, body = until(lambda st, b: st == 200 and "waiting" in b)
            check(status == 200 and body["status"] == "ready" and body["waiting"][TOPIC]["for"] == "Store: read-only"
                  and body["waiting"][TOPIC]["others_pass"] is True, f"/ready when one is refused: {status} {body}")
            status, body = until(lambda st, b: st == 503)
            check(status == 503, f"/ready when nothing has got through for a while: {status} {body}")

            handler.fault = lambda _n: None
            status, body = until(lambda st, b: b == {"status": "ready", "service": "svc"})
            check((status, body) == (200, {"status": "ready", "service": "svc"}), f"/ready afterwards: {status} {body}")
            check(sorted(handler.done) == [1, 2], f"{handler.done}")
        finally:
            shutdown.set()
            thread.join(10)
            runner._WAIT_FIRST_S, runner._WAIT_MAX_S, runner._STUCK_S = saved


def main():
    tests = [fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - one broken test must not hide the others
            FAILS.append(f"{fn.__name__}: {type(exc).__name__}: {exc}")
    if FAILS:
        print(f"[FAIL] dependency outage: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] dependency outage: {len(tests)} tests on {' and '.join(KINDS)}"
          + ("" if redis is not None else " (redis-py is not installed: the Redis bus code was not run)"))


if __name__ == "__main__":
    main()
