"""R3-1: WS-6's bus consumer is supervised and restarted when it dies.

Before the fix, app.py ran bus_consumer.run_forever on a daemon thread. If
Bus() raised (Sentinel still electing a master) or the runner's worker thread
died, the consumer was gone for good: the HTTP API kept the process alive, so
the container restart policy never fired, and inventory updates stopped.

Zero-infra (BUS_BACKEND=memory). Each check below fails when the fix is
reverted:

* runner.serve(fail_on_worker_death=True) raises WorkerDied when its worker
  thread ends (without the flag it blocks forever: the wedge).
* run_supervised restarts a dead consumer, which then consumes again.
* /health stops answering while the consumer is down and answers again after
  the restart, reporting the restart count.
* A message in flight when the consumer died is redelivered after the restart
  and announced exactly once.
* Failures in a row back off with a capped delay and then give up; a Bus()
  that never comes up never binds /health.
* The default give-up exits the whole process, from a side thread, with code 1.
* An attempt that ran long enough resets the failure streak.

Run with:
    python services/ws6-inventory/test_bus_supervisor.py
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"
os.environ["INVENTORY_BASELINE_SECONDS"] = "0"

from shared.bus import _MemoryBus  # noqa: E402
from shared.runner import WorkerDied, serve  # noqa: E402
from store import InventoryStore  # noqa: E402
from bus_consumer import (  # noqa: E402
    SupervisorStatus, backoff_delay, run_supervised, supervise,
)

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class _Fatal(BaseException):
    """Escapes the runner's ``except Exception`` nets, so the worker thread
    really dies -- the "unexpected exception" case of R3-1."""


_orig_excepthook = threading.excepthook


def _quiet_excepthook(args):
    if isinstance(args.exc_value, _Fatal):
        return  # expected: the thread death under test
    _orig_excepthook(args)


threading.excepthook = _quiet_excepthook


class _DyingBus(_MemoryBus):
    """One shared in-memory bus (so the test thread sees what the consumer
    produces) that can kill the consumer on demand."""

    def __init__(self):
        super().__init__()
        self.kill_next_consume = False
        self.kill_next_produce_to: str | None = None

    def consume(self, topic, group=None, block_ms=0):
        if self.kill_next_consume and topic == "assets.updates":
            self.kill_next_consume = False
            raise _Fatal("worker killed by test")
        return super().consume(topic, group=group, block_ms=block_ms)

    def produce(self, topic, key, payload):
        if self.kill_next_produce_to == topic:
            self.kill_next_produce_to = None
            raise _Fatal("worker killed mid-message by test")
        return super().produce(topic, key, payload)


def _health(port: int):
    """(status, body) from /health, or None when nothing answers."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
    except (urllib.error.URLError, ConnectionError, OSError):
        return None


def _wait_for(pred, timeout=10.0, step=0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())


def _start_supervised(store, bus, ports, status, stop, **kw):
    t = threading.Thread(
        target=run_supervised, args=(store,),
        kwargs=dict(health_port=0, stop=stop, status=status,
                    bus_factory=lambda: bus, on_health_bound=ports.append,
                    claim_idle_ms=0, max_consecutive_failures=0, **kw),
        daemon=True)
    t.start()
    return t


def test_runner_raises_when_worker_dies() -> None:
    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        raise ConnectionError("sentinel has no master yet")

    # Without the flag: serve() keeps blocking with no worker left (the wedge).
    stop_old = threading.Event()
    t_old = threading.Thread(target=serve, args=({"assets.updates": ("cg", lambda p: None)},),
                             kwargs=dict(install_signal_handlers=False, bus_factory=factory,
                                         shutdown=stop_old), daemon=True)
    t_old.start()
    time.sleep(1.0)
    check(t_old.is_alive(), "control: without fail_on_worker_death, serve() keeps blocking")
    stop_old.set()
    t_old.join(5)

    # With the flag: serve() raises WorkerDied.
    raised: list[BaseException] = []

    def run():
        try:
            serve({"assets.updates": ("cg", lambda p: None)}, install_signal_handlers=False,
                  bus_factory=factory, fail_on_worker_death=True)
        except BaseException as exc:  # noqa: BLE001
            raised.append(exc)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(5)
    check(not t.is_alive(), "serve(fail_on_worker_death=True) returns when its worker died")
    check(bool(raised) and isinstance(raised[0], WorkerDied),
          f"serve() raises WorkerDied, got {raised!r}")


def test_restart_health_and_resumed_consumption() -> None:
    bus = _DyingBus()
    store = InventoryStore(":memory:")
    ports: list[int] = []
    status = SupervisorStatus()
    stop = threading.Event()
    # A 2 s back-off leaves a clear window to see /health down.
    t = _start_supervised(store, bus, ports, status, stop,
                          backoff_initial_s=2.0, backoff_max_s=2.0)
    try:
        check(_wait_for(lambda: len(ports) == 1), "first attempt binds /health")
        first = _health(ports[0]) if ports else None
        check(first is not None and first[0] == 200, f"/health is 200 while consuming, got {first}")

        bus.kill_next_consume = True
        check(_wait_for(lambda: status.restarts == 1), "the dead consumer is scheduled for restart")
        check(not status.running, "status shows the consumer down during the back-off")
        check(_health(ports[0]) is None, "/health stops answering while the consumer is down")
        check(status.last_error_class == "WorkerDied",
              f"the restart names the cause, got {status.last_error_class!r}")

        check(_wait_for(lambda: len(ports) == 2), "the consumer is restarted and binds /health again")
        again = _health(ports[1]) if len(ports) == 2 else None
        check(again is not None and again[0] == 200, f"/health is 200 after the restart, got {again}")
        check(again is not None and again[1].get("bus_consumer_restarts") == 1,
              f"/health reports the restart count, got {again}")

        mac = "AA:BB:CC:51:51:51"
        bus.produce("assets.updates", key=mac,
                    payload={"mac": mac, "ip": "10.9.0.1", "seen_at": "2026-12-16T10:00:00+00:00"})
        check(_wait_for(lambda: store.get(mac) is not None),
              "the restarted consumer consumes assets.updates again")
    finally:
        stop.set()
        t.join(10)
    check(not t.is_alive(), "setting stop ends the supervisor and its attempt")


def test_in_flight_message_redelivered_once() -> None:
    bus = _DyingBus()
    store = InventoryStore(":memory:")
    ports: list[int] = []
    status = SupervisorStatus()
    stop = threading.Event()
    t = _start_supervised(store, bus, ports, status, stop,
                          backoff_initial_s=0.2, backoff_max_s=0.2)
    try:
        check(_wait_for(lambda: len(ports) == 1), "attempt 1 is up")
        mac = "AA:BB:CC:52:52:52"
        # The worker dies inside the handler, while publishing the new-device
        # notification: the upsert rolls back and the message stays unacked.
        bus.kill_next_produce_to = "raw.events"
        bus.produce("assets.updates", key=mac,
                    payload={"mac": mac, "ip": "10.9.0.2", "seen_at": "2026-12-16T10:00:00+00:00"})
        check(_wait_for(lambda: status.restarts >= 1), "the consumer died mid-message and restarts")
        check(_wait_for(lambda: store.get(mac) is not None),
              "the in-flight message is redelivered and stored after the restart")
        time.sleep(1.5)  # several more claim/consume passes: nothing may repeat
        notes = [m for m in bus.consume("raw.events", group="cg-test") if m.key == mac]
        check(len(notes) == 1, f"the new device is announced exactly once, got {len(notes)}")
        check(status.restarts == 1, f"exactly one restart, got {status.restarts}")
    finally:
        stop.set()
        t.join(10)


def test_repeated_failures_back_off_and_give_up() -> None:
    check([backoff_delay(n, 1.0, 4.0) for n in range(1, 6)] == [1.0, 2.0, 4.0, 4.0, 4.0],
          "back-off doubles and is capped")
    # Review L2 on #337: a streak past 1024 (MAX_RESTARTS=0, ~8.5 h down) made
    # 2**n overflow a float and raise outside supervise()'s try.
    for n in (1025, 10_000, 10**9):
        try:
            got_delay: float | str = backoff_delay(n, 1.0, 30.0)
        except OverflowError:
            got_delay = "OverflowError"
        check(got_delay == 30.0, f"backoff_delay({n}, 1.0, 30.0) stays at the cap, got {got_delay}")
    # ...and supervise() survives such a streak end to end.
    status_long = SupervisorStatus(consecutive_failures=10_000)
    long_delays: list[float] = []

    def fail_once(_ev):
        raise ConnectionError("still down")

    def stop_after_one(d: float) -> bool:
        long_delays.append(d)
        return True

    try:
        supervise(fail_once, status=status_long, backoff_initial_s=1.0, backoff_max_s=30.0,
                  max_consecutive_failures=0, wait=stop_after_one)
        long_error = ""
    except BaseException as exc:  # noqa: BLE001
        long_error = type(exc).__name__
    check(long_error == "" and long_delays == [30.0],
          f"supervise() keeps going after 10 000 failures in a row, got {long_delays} {long_error}")

    delays: list[float] = []
    gave_up: list[int] = []
    status = SupervisorStatus()

    def attempt(_ev):
        raise ConnectionError("still no master")

    def record_wait(d: float) -> bool:
        delays.append(d)
        return False

    supervise(attempt, status=status, backoff_initial_s=1.0, backoff_max_s=4.0,
              max_consecutive_failures=5, wait=record_wait,
              on_give_up=lambda: gave_up.append(status.consecutive_failures))
    check(delays == [1.0, 2.0, 4.0, 4.0], f"capped back-off between restarts, got {delays}")
    check(gave_up == [5], f"gives up once, after 5 failures in a row, got {gave_up}")
    check(status.gave_up and status.restarts == 4,
          f"status shows the give-up and 4 restarts, got {status}")
    check(status.last_error_class == "ConnectionError", "status names the last error class")

    # Through run_supervised: a Bus() that never comes up never binds /health,
    # so the container stays unhealthy until the give-up exits the process.
    ports: list[int] = []
    status2 = SupervisorStatus()
    gave_up2: list[bool] = []

    def broken_factory():
        raise ConnectionError("MasterNotFoundError stand-in")

    run_supervised(InventoryStore(":memory:"), health_port=0, status=status2,
                   bus_factory=broken_factory, on_health_bound=ports.append,
                   backoff_initial_s=0.01, backoff_max_s=0.02, max_consecutive_failures=3,
                   on_give_up=lambda: gave_up2.append(True))
    check(ports == [], f"/health never binds while Bus() keeps failing, got {ports}")
    check(gave_up2 == [True] and status2.consecutive_failures == 3,
          f"run_supervised gives up after 3 failures in a row, got {status2}")


def test_default_give_up_exits_process() -> None:
    script = (
        "import sys, threading, time\n"
        f"sys.path[:0] = [{str(HERE)!r}, {str(SERVICES)!r}]\n"
        "from bus_consumer import supervise\n"
        "def attempt(_ev):\n"
        "    raise ConnectionError('no master')\n"
        "threading.Thread(target=supervise, args=(attempt,), daemon=True,\n"
        "                 kwargs=dict(backoff_initial_s=0.01, max_consecutive_failures=2)).start()\n"
        "time.sleep(15)\n"
        "sys.exit(0)\n"
    )
    env = {**os.environ, "BUS_BACKEND": "memory"}
    started = time.monotonic()
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                          timeout=60, env=env)
    check(proc.returncode == 1,
          f"the default give-up exits the process with 1 from a side thread, got "
          f"{proc.returncode}: {proc.stderr[-400:]}")
    check(time.monotonic() - started < 14, "it exits on give-up, not when the main thread ends")
    check("giving up" in proc.stdout, "the give-up is logged")


def test_stable_run_resets_streak() -> None:
    # Every attempt "runs" 100 s before failing: each failure is a fresh streak.
    ticks = iter(range(0, 10_000, 100))
    delays: list[float] = []
    status = SupervisorStatus()

    def attempt(_ev):
        raise ConnectionError("failover")

    def record_wait(d: float) -> bool:
        delays.append(d)
        return len(delays) >= 4  # stop after 4 restarts

    supervise(attempt, status=status, backoff_initial_s=1.0, backoff_max_s=30.0,
              max_consecutive_failures=2, stable_after_s=60.0, wait=record_wait,
              clock=lambda: float(next(ticks)), on_give_up=lambda: FAILS.append(
                  "an attempt that ran past stable_after_s must not count toward give-up"))
    check(delays == [1.0, 1.0, 1.0, 1.0], f"back-off restarts from the initial delay, got {delays}")
    check(status.consecutive_failures == 1 and not status.gave_up,
          f"the streak resets after a stable run, got {status}")


_DEFAULT_DELAYS = [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0, 30.0]  # 10 failures, cap 30


def _supervised_under_env(name: str, value: str) -> tuple[list[float], SupervisorStatus, str]:
    """run_supervised with a Bus() that never comes up, ``name=value`` in the
    env and no real sleeping. Returns (delays, status, error); error is the
    class name of anything that escaped run_supervised, or ""."""
    delays: list[float] = []
    status = SupervisorStatus()

    def record_wait(d: float) -> bool:
        delays.append(d)
        return len(delays) >= 50  # safety stop if the give-up never comes

    def broken_factory():
        raise ConnectionError("no master")

    saved = os.environ.get(name)
    os.environ[name] = value
    try:
        run_supervised(InventoryStore(":memory:"), health_port=0, status=status,
                       bus_factory=broken_factory, wait=record_wait,
                       on_give_up=lambda: None)
        error = ""
    except BaseException as exc:  # noqa: BLE001 -- any escape is the failure under test
        error = type(exc).__name__
    finally:
        if saved is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = saved
    return delays, status, error


def test_bad_env_settings_fall_back() -> None:
    # Review L1 on #337: a raise while parsing the settings would kill the
    # supervisor thread before supervise() starts (the R3-1 wedge again), and
    # a nan/negative cap would remove the back-off.
    for value in ("inf", "-inf", "nan", "-1", "2.5", "ten", "1e400"):
        delays, status, error = _supervised_under_env("INVENTORY_BUS_MAX_RESTARTS", value)
        check(error == "", f"INVENTORY_BUS_MAX_RESTARTS={value} must not raise, got {error}")
        check(status.gave_up and status.consecutive_failures == 10 and delays == _DEFAULT_DELAYS,
              f"INVENTORY_BUS_MAX_RESTARTS={value} falls back to the default of 10, "
              f"got {status} delays={delays}")
    for value in ("nan", "-1", "-inf", "inf", "ten", "1e400"):
        delays, status, error = _supervised_under_env("INVENTORY_BUS_RESTART_BACKOFF_MAX_S", value)
        check(error == "", f"INVENTORY_BUS_RESTART_BACKOFF_MAX_S={value} must not raise, got {error}")
        check(delays == _DEFAULT_DELAYS,
              f"INVENTORY_BUS_RESTART_BACKOFF_MAX_S={value} falls back to the default cap of 30, "
              f"got {delays}")
    # Valid values still apply: a cap below the first delay is raised to it.
    delays, status, error = _supervised_under_env("INVENTORY_BUS_MAX_RESTARTS", "3")
    check(error == "" and status.consecutive_failures == 3 and delays == [1.0, 2.0],
          f"INVENTORY_BUS_MAX_RESTARTS=3 applies, got {status} delays={delays} {error}")
    delays, status, error = _supervised_under_env("INVENTORY_BUS_RESTART_BACKOFF_MAX_S", "0")
    check(error == "" and delays == [1.0] * 9,
          f"a cap of 0 is raised to the first delay (1 s), got {delays} {error}")

    # supervise() itself, called with bad numbers directly.
    # Non-finite -> the default cap (30); below the first delay -> raised to it.
    for cap, want in ((float("nan"), [1.0, 2.0, 4.0]), (float("inf"), [1.0, 2.0, 4.0]),
                      (-1.0, [1.0, 1.0, 1.0]), (0.0, [1.0, 1.0, 1.0])):
        got: list[float] = []

        def attempt(_ev):
            raise ConnectionError("x")

        def record(d: float, got: list[float] = got) -> bool:
            got.append(d)
            return False

        supervise(attempt, backoff_initial_s=1.0, backoff_max_s=cap,
                  max_consecutive_failures=4, wait=record, on_give_up=lambda: None)
        check(got == want,
              f"supervise(backoff_max_s={cap}) gives back-off {want}, got {got}")


def main() -> None:
    err = io.StringIO()
    # The supervisor prints each failure's traceback to stderr; keep the gate
    # output readable and show it only on failure.
    with contextlib.redirect_stderr(err):
        test_runner_raises_when_worker_dies()
        test_restart_health_and_resumed_consumption()
        test_in_flight_message_redelivered_once()
        test_repeated_failures_back_off_and_give_up()
        test_stable_run_resets_streak()
        test_bad_env_settings_fall_back()
    test_default_give_up_exits_process()
    if FAILS:
        print(f"[FAIL] ws6 bus supervisor: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        print("--- captured stderr (tail) ---")
        print(err.getvalue()[-3000:])
        sys.exit(1)
    print("[OK] ws6 bus supervisor (R3-1: dead consumer restarted, /health down while it is down, "
          "in-flight message announced once, capped back-off, give-up exits the process)")


if __name__ == "__main__":
    main()
