"""Acknowledgement through the daemon path: serve() from outside, the pending list read back.

A second guard beside test_ack_batching.py, built differently: no spy, no private bus state.
It starts ``runner.serve()``, stops it, and asks the bus which messages are still pending
(``claim_pending`` with no idle time). Contract under test (runner.py, design point 2): a
message is acknowledged after its handler returned, and only then.

Three scenarios run with a one-message handler and with a ``handle_batch`` handler; two more
are about ``handle_batch`` alone (it raises, or returns too few results). All run on the memory
bus, and on Redis when BUS_BACKEND=redis and a broker answers (the CI redis-integration job),
with a skip line otherwise.

Not covered: dead-lettering after too many deliveries; a bus error during a pass; a killed
process (only a clean stop); several topics or several workers on one topic; a stop inside one
``handle_batch`` call; a ``handle_batch`` that returns too many results.
"""
from __future__ import annotations

import os
import sys
import threading
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("BUS_BACKEND", "memory")

from shared import runner  # noqa: E402
from shared.bus import _MemoryBus, _RedisBus  # noqa: E402

GROUP = "cg-ack-daemon"
ALL = [0, 1, 2, 3, 4]
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class _Run:
    """One topic with five messages, and serve() runs over it."""

    def __init__(self, make_bus, batched):
        self.make_bus = make_bus
        self.batched = batched
        self.bus = make_bus()
        self.topic = f"ack-daemon.{uuid.uuid4().hex}"
        for n in ALL:
            self.bus.produce(self.topic, key=str(n), payload={"n": n})

    def pending(self):
        """The messages delivered and not acknowledged. It claims them, which counts as a delivery:
        call it between two serve() runs, or from the handler on the worker's own thread."""
        claimed = self.bus.claim_pending(self.topic, GROUP, min_idle_ms=0)
        return sorted(msg.payload["n"] for msg, _times in claimed)

    def serve(self, *, until=(), fail=(), stop_at=None, claim_idle_ms=3_600_000, reply=None):
        """Serve until every number in ``until`` was handled, or the handler reaches
        ``stop_at`` and stops the service itself. ``reply`` turns the results of ``handle_batch``
        into what it really returns, or raises. Returns (handled, acked too early)."""
        shutdown, enough = threading.Event(), threading.Event()
        handled: list[int] = []
        early: list[int] = []

        def handle(payload):
            n = payload["n"]
            # Still pending while it is being handled: a crash here must not lose it.
            if n not in self.pending():
                early.append(n)
            handled.append(n)
            if n == stop_at:
                shutdown.set()
            if stop_at is None and set(until) <= set(handled):
                enough.set()
            if n in fail:
                raise RuntimeError(f"planned failure on {n}")

        if self.batched:
            def handle_batch(payloads):
                results = []
                for payload in payloads:
                    try:
                        handle(payload)
                        results.append(None)
                    except RuntimeError as exc:
                        results.append(exc)
                return results if reply is None else reply(results)

            handle.handle_batch = handle_batch
            handle.batch_max = 2 if stop_at is not None else 100  # a stop falls between two batches

        service = threading.Thread(target=runner.serve, daemon=True, args=({self.topic: (GROUP, handle)},),
                                   kwargs=dict(shutdown=shutdown, bus_factory=self.make_bus,
                                               install_signal_handlers=False, claim_idle_ms=claim_idle_ms,
                                               # each look at the pending list counts as a delivery
                                               max_redeliveries=1000,
                                               idle_sleep_s=0.01, consume_block_ms=100))
        service.start()
        if stop_at is None:
            enough.wait(10)
        else:
            shutdown.wait(10)
        shutdown.set()
        service.join(15)
        check(not service.is_alive(), "serve() did not return after shutdown")
        return handled, early

    def cleanup(self):
        if hasattr(self.bus, "r"):
            self.bus.r.delete(self.topic, f"{self.topic}.deadletter")


def scenario_whole_batch(run, name):
    handled, early = run.serve(until=ALL)
    check(handled == ALL, f"{name}: handled {handled}, expected {ALL}")
    check(early == [], f"{name}: acknowledged before processing: {early}")
    left = run.pending()
    check(left == [], f"{name}: processed but still pending: {left}")


def scenario_failure_in_the_middle(run, name):
    # Message 1, not 2: the middle one of five keeps its place when the results come back reversed.
    handled, early = run.serve(until=ALL, fail={1})
    check(handled == ALL, f"{name}: handled {handled}, expected {ALL}")
    check(early == [], f"{name}: acknowledged before processing: {early}")
    left = run.pending()
    check(left == [1], f"{name}: only the failed message 1 may be pending, got {left}")
    again, _ = run.serve(until=[1], claim_idle_ms=0)
    check(again == [1], f"{name}: the failed message alone must be delivered again, got {again}")
    left = run.pending()
    check(left == [], f"{name}: still pending after the redelivery succeeded: {left}")


def scenario_stop_in_the_middle(run, name):
    # A handle_batch handler is given two at a time, so the batch that holds 2 also holds 3.
    done = [0, 1, 2, 3] if run.batched else [0, 1, 2]
    rest = [n for n in ALL if n not in done]
    handled, early = run.serve(stop_at=2)
    check(handled == done, f"{name}: handled {handled} before the stop, expected {done}")
    check(early == [], f"{name}: acknowledged before processing: {early}")
    left = run.pending()
    check(left == rest, f"{name}: pending after the stop must be {rest}, got {left}")
    again, _ = run.serve(until=rest, claim_idle_ms=0)
    check(sorted(again) == rest, f"{name}: the restart must deliver {rest}, got {again}")
    left = run.pending()
    check(left == [], f"{name}: still pending after the restart: {left}")


def _nothing_is_acknowledged(run, name, **first_run):
    """The first run gives no usable result: all five stay pending and come back."""
    handled, early = run.serve(until=ALL, **first_run)
    check(handled == ALL, f"{name}: handled {handled}, expected {ALL}")
    check(early == [], f"{name}: acknowledged before processing: {early}")
    left = run.pending()
    check(left == ALL, f"{name}: all of {ALL} must stay pending, got {left}")
    again, _ = run.serve(until=ALL, claim_idle_ms=0)
    check(sorted(again) == ALL, f"{name}: all of {ALL} must be delivered again, got {again}")
    left = run.pending()
    check(left == [], f"{name}: still pending after the redelivery succeeded: {left}")


def scenario_handle_batch_raises(run, name):
    def reply(results):
        raise RuntimeError("planned failure of the whole batch")

    _nothing_is_acknowledged(run, name, reply=reply)


def scenario_result_missing(run, name):
    # Without the count check the failure of message 1 would land on message 0, and 1 would be acknowledged.
    _nothing_is_acknowledged(run, name, fail={1}, reply=lambda results: results[1:])


SCENARIOS = [(scenario, batched)
             for scenario in (scenario_whole_batch, scenario_failure_in_the_middle, scenario_stop_in_the_middle)
             for batched in (False, True)]
SCENARIOS += [(scenario_handle_batch_raises, True), (scenario_result_missing, True)]


def _redis_factory():
    """A factory for Redis buses, or None: the gate of the other live tests here."""
    if os.getenv("BUS_BACKEND", "memory").lower() != "redis":
        return None
    url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    try:
        _RedisBus(url).r.ping()
    except Exception:
        return None
    return lambda: _RedisBus(url)


def run_all() -> None:
    shared = _MemoryBus()  # one instance: the worker must see what the test produced
    backends = [("memory", lambda: shared), ("redis", _redis_factory())]
    ran = 0
    for backend, make_bus in backends:
        if make_bus is None:
            print(f"  [SKIP] {backend}: no reachable Redis / BUS_BACKEND!=redis")
            continue
        for scenario, batched in SCENARIOS:
            name = f"{scenario.__name__}[{backend},{'handle_batch' if batched else 'single'}]"
            run = _Run(make_bus, batched)
            before = len(FAILS)
            try:
                scenario(run, name)
            finally:
                run.cleanup()
            ran += 1
            if len(FAILS) == before:
                print(f"  . {name}")
    if FAILS:
        for failure in FAILS:
            print(f"  FAIL: {failure}")
        raise SystemExit(f"[FAIL] {len(FAILS)} acknowledgement assertion(s) failed")
    print(f"[OK] shared ack daemon path PASS ({ran} scenarios)")


if __name__ == "__main__":
    run_all()
