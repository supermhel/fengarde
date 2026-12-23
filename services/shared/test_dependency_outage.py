"""The runner while a dependency of the handler is down (shared/dependency.py).

Valid messages wait on the bus: their delivery counter does not rise, nothing is
dead-lettered, and they are processed in order once the dependency is back. A
message that fails for its own sake is still dead-lettered after the cap.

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
from shared.bus import _MemoryBus, _RedisSentinelBus  # noqa: E402
from shared.dependency import DependencyUnavailable, as_unavailable  # noqa: E402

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
        self.sizes: list[int] = []      # of the batches

    def __call__(self, payload):
        self.calls += 1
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
    def counts(self) -> list[int]:
        if self.server is not None:
            return list(self.server.counts(TOPIC, GROUP).values())
        return [count for _m, _t, count in self.bus._pel[TOPIC].get(GROUP, {}).values()]


KINDS = ("memory", "redis") if redis is not None else ("memory",)


def down(everything):
    return lambda _n: DependencyUnavailable("Store: down", everything=everything)


def test_nothing_is_lost_and_the_order_stays():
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
                check(handler.calls < 140, f"{where}: {handler.calls} tries in an hour")
                check(set(handler.sizes[1:]) <= {1}, f"{where}: tried {max(handler.sizes[1:], default=0)} at a time")
                handler.fault = lambda _n: None
                rig.go(handler, 120)
                check(handler.done == list(range(190)) if everything else sorted(handler.done) == list(range(190)),
                      f"{where}: after the recovery {len(handler.done)} of 190, in order: "
                      f"{handler.done == sorted(handler.done)}")
                check(not rig.dead and not rig.counts, f"{where}: left over: {rig.dead} {rig.counts}")


def test_a_short_refusal_keeps_the_order_too():
    for kind in KINDS:
        rig, handler = Rig(kind), BatchHandler(down(False))
        rig.send(*range(100))
        rig.sim.at(20, lambda: setattr(handler, "fault", lambda _n: None))
        rig.go(handler, 90)
        check(handler.done == list(range(100)), f"{kind}: {len(handler.done)} of 100 in order, 20 s of 503")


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
                  e.ResponseError("MISCONF Redis is configured to save"): True, e.TimeoutError("t"): False}
    for exc, want in everything.items():
        got = as_unavailable(exc)
        check(got is not None and got.everything is want, f"{exc!r}: {got!r}")
        check(got is not None and "10.0.0.5" not in got.what, f"the reason names an address: {got}")
    for own in (e.ResponseError("WRONGTYPE"), e.DataError("x"), ValueError("x"), ConnectionError("x"), RuntimeError()):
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


def test_give_back():
    for kind in KINDS:
        rig = Rig(kind)
        rig.send(1, 2, 3)
        real = time.monotonic
        time.monotonic = lambda: rig.sim.now
        try:
            msgs = list(rig.bus.consume(TOPIC, group=GROUP))
            rig.bus.ack(msgs[2], GROUP)
            rig.bus.give_back(TOPIC, GROUP, [(m.id, 0) for m in msgs], idle_ms=59_000)
            check(rig.counts == [0, 0], f"{kind}: {rig.counts}: an acknowledged message must not come back")
            check(not list(rig.bus.claim_pending(TOPIC, GROUP, 60_000)), f"{kind}: claimable too early")
            rig.sim.sleep(1.1)
            check([t for _m, t in rig.bus.claim_pending(TOPIC, GROUP, 60_000)] == [1, 1], f"{kind}: not claimable")
        finally:
            time.monotonic = real
    check(callable(getattr(_RedisSentinelBus, "give_back", None)), "the Sentinel bus does not pass give_back on")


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


def test_ready_health_and_metrics():
    """Real time and real HTTP: serve() on one shared memory bus."""
    bus, shutdown, ports = _MemoryBus(), threading.Event(), []
    handler = Handler(down(False))
    bus.produce(TOPIC, key="k", payload={"n": 1})
    first, runner._WAIT_FIRST_S = runner._WAIT_FIRST_S, 0.05
    quiet = contextlib.redirect_stdout(io.StringIO())
    with quiet:
        thread = threading.Thread(target=runner.serve, args=({TOPIC: (GROUP, handler)},), daemon=True, kwargs=dict(
            health_port=0, on_health_bound=ports.append, shutdown=shutdown, bus_factory=lambda: bus,
            service_name="svc", install_signal_handlers=False, claim_idle_ms=100, idle_sleep_s=0.02,
            metrics_provider=lambda: {"own": 1}))
        thread.start()

        def until(path, code):
            end = time.monotonic() + 10
            while time.monotonic() < end:
                if ports:
                    got = _get(ports[0], path)
                    if got[0] == code:
                        return got[1]
                time.sleep(0.02)
            return ""
        try:
            body = json.loads(until("/ready", 503) or "{}")
            check(body.get("status") == "waiting" and body.get("waiting", {}).get(TOPIC, {}).get("for") == "Store: down",
                  f"/ready while waiting: {body}")
            check(_get(ports[0], "/health")[0] == 200, "/health must stay 200: a restart does not bring the store back")
            metrics = json.loads(_get(ports[0], "/metrics")[1])
            check(metrics["topics"].get(TOPIC, {}).get("unavailable", 0) >= 1 and metrics["extra"].get("own") == 1
                  and f"{TOPIC}.waiting_s" in metrics["extra"], f"/metrics: {metrics}")
            check(f'field="{TOPIC}.waiting_s"' in _get(ports[0], "/metrics/prom")[1], "/metrics/prom lacks waiting_s")
            handler.fault = lambda _n: None
            body = json.loads(until("/ready", 200) or "{}")
            check(body == {"status": "ready", "service": "svc"}, f"/ready afterwards: {body}")
            check(handler.done == [1], f"{handler.done}")
        finally:
            shutdown.set()
            thread.join(10)
            runner._WAIT_FIRST_S = first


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
