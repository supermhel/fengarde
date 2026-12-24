"""WS-6's bus consumer is detected when it HANGS, not only when it dies (roadmap D4).

A worker blocked for good in a call that never returns (a dead connection, a
stuck lock) kept its thread alive: serve() saw a worker, /health said 200, and
nothing was consumed. Now the worker's bus calls are a progress stamp: past
INVENTORY_BUS_STALL_S without one, /health is 503; past twice that, the process
exits so the restart policy recovers the container. No second consumer is ever
started next to the hung one.

Zero-infra (shared in-memory bus).

Run with:
    python services/ws6-inventory/test_bus_stall.py
"""
from __future__ import annotations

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
for _name in ("INVENTORY_BUS_STALL_S", "INVENTORY_BUS_MAX_RESTARTS", "FENGARDE_TENANTS",
              "FENGARDE_TENANTS_FILE"):
    os.environ.pop(_name, None)

from shared.bus import _MemoryBus  # noqa: E402
from store import InventoryStore  # noqa: E402
import bus_consumer  # noqa: E402
from bus_consumer import SupervisorStatus, run_supervised  # noqa: E402

FAILS: list[str] = []
STALL_S = 1.0  # /health 503 after 1 s without progress, exit after 2 s


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _wait_for(pred, timeout=10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return bool(pred())


def _get(port: int, path: str = "/health"):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
    except (urllib.error.URLError, ConnectionError, OSError):
        return None


class _HangingBus(_MemoryBus):
    """One shared bus whose chosen call blocks until ``release`` is set."""

    def __init__(self, hang: str | None = None):
        super().__init__()
        self.hang = hang
        self.release = threading.Event()
        self.hung = threading.Event()
        self.hung_calls = 0

    def _maybe_hang(self, name: str) -> None:
        if self.hang == name and not self.release.is_set():
            self.hung_calls += 1
            self.hung.set()
            self.release.wait()

    def consume(self, topic, group=None, block_ms=0):
        self._maybe_hang("consume")
        yield from super().consume(topic, group=group, block_ms=block_ms)

    def claim_pending(self, topic, group=None, min_idle_ms=0, max_redeliveries=5):
        self._maybe_hang("claim_pending")
        yield from super().claim_pending(topic, group, min_idle_ms, max_redeliveries)

    def ack_batch(self, msgs, group=None):
        self._maybe_hang("ack_batch")
        return super().ack_batch(msgs, group=group)

    def produce(self, topic, key, payload):
        if topic == "raw.events":
            self._maybe_hang("produce")
        return super().produce(topic, key, payload)


class _Consumer:
    def __init__(self, bus, store=None, factory=None, **kw):
        self.bus = bus
        self.store = store or InventoryStore(":memory:")
        self.ports: list[int] = []
        self.stalls: list[float] = []
        self.status = SupervisorStatus()
        self.stop = threading.Event()
        kwargs = dict(health_port=0, stop=self.stop, status=self.status,
                      bus_factory=factory or (lambda: bus), on_health_bound=self.ports.append,
                      stall_s=STALL_S, on_stall=lambda: self.stalls.append(time.monotonic()))
        kwargs.update(kw)
        self.thread = threading.Thread(target=run_supervised, args=(self.store,),
                                       kwargs=kwargs, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.bus.release.set()
        self.stop.set()
        self.thread.join(10)

    def up(self) -> bool:
        return _wait_for(lambda: bool(self.ports))

    def health(self):
        return _get(self.ports[0]) if self.ports else None

    def status_code(self):
        got = self.health()
        return got[0] if got else None


def _observe(bus, n: int) -> None:
    mac = f"AA:BB:CC:D4:00:{n:02d}"
    bus.produce("assets.updates", key=mac,
                payload={"mac": mac, "ip": f"10.4.0.{n}", "seen_at": "2026-12-24T10:00:00+00:00"})


def test_hang_is_seen_and_exits() -> None:
    for call in ("consume", "claim_pending", "ack_batch", "produce"):
        with _Consumer(_HangingBus(call)) as c:
            check(c.up(), f"[{call}] the consumer comes up")
            if call in ("ack_batch", "produce"):
                _observe(c.bus, 1)
            check(c.bus.hung.wait(5), f"[{call}] the worker is blocked")
            hung_at = time.monotonic()
            check(_wait_for(lambda: c.status_code() == 503, 4), f"[{call}] /health turns 503")
            got = c.health()
            check(bool(got) and "no progress" in got[1].get("error", ""),
                  f"[{call}] /health says why, got {got}")
            # A /metrics scrape uses the bus from another thread; it is not progress.
            _get(c.ports[0], "/metrics")
            check(c.status_code() == 503, f"[{call}] still 503 after a scrape")
            check(_wait_for(lambda: bool(c.stalls), 5), f"[{call}] the process is told to exit")
            if c.stalls:
                check(c.stalls[0] - hung_at >= 1.5 * STALL_S,
                      f"[{call}] exit only well after /health turned 503, after {c.stalls[0] - hung_at:.1f} s")
            time.sleep(1.0)
            check(len(c.stalls) <= 1, f"[{call}] exit is asked once, got {len(c.stalls)}")
            check(c.bus.hung_calls == 1 and c.status.restarts == 0,
                  f"[{call}] no second consumer beside the hung one, got {c.bus.hung_calls} "
                  f"calls, {c.status.restarts} restarts")


def test_hang_before_the_health_port() -> None:
    bus = _HangingBus()

    def factory():
        bus.release.wait()
        return bus

    with _Consumer(bus, factory=factory) as c:
        check(_wait_for(lambda: bool(c.stalls), 5), "a Bus() that never returns ends the process too")
        check(c.ports == [], "and /health was never bound")


def test_quiet_system_is_not_a_hang() -> None:
    with _Consumer(_HangingBus()) as c:
        check(c.up(), "the consumer comes up")
        end = time.monotonic() + 3.5 * STALL_S
        seen = set()
        while time.monotonic() < end:
            seen.add(c.status_code())
            time.sleep(0.1)
        check(seen == {200}, f"no messages: /health stays 200, got {seen}")
        check(c.stalls == [], "no messages: no exit")


class _SlowStore(InventoryStore):
    def upsert_with_diff(self, obs, on_new_device=None):
        time.sleep(0.4 * STALL_S)
        return super().upsert_with_diff(obs, on_new_device=on_new_device)


def test_slow_progressing_batch_is_not_a_hang() -> None:
    # Eight sightings of one device in one read: 3.2 x STALL_S of work, no produce
    # after the first, never more than 0.4 x STALL_S without finishing one.
    bus = _HangingBus()
    store = _SlowStore(":memory:")
    for _ in range(8):
        _observe(bus, 2)
    with _Consumer(bus, store=store) as c:
        check(c.up(), "the consumer comes up")
        seen = set()
        deadline = time.monotonic() + 15
        while bus.lag("assets.updates") and time.monotonic() < deadline:
            seen.add(c.status_code())
            time.sleep(0.1)
        check(bus.lag("assets.updates") == 0, "the batch is consumed")
        check(seen == {200}, f"a slow batch: /health stays 200, got {seen}")
        check(c.stalls == [], "a slow batch: no exit")


def test_hang_that_ends_recovers() -> None:
    with _Consumer(_HangingBus("consume"), stall_s=2.0) as c:
        check(c.up() and c.bus.hung.wait(5), "the worker is blocked")
        check(_wait_for(lambda: c.status_code() == 503, 5), "/health turns 503")
        c.bus.release.set()
        check(_wait_for(lambda: c.status_code() == 200, 3), "/health is 200 again once the call returns")
        time.sleep(2.5)
        check(c.stalls == [], "a call that returned in time causes no exit")


def test_never_exit_and_off() -> None:
    with _Consumer(_HangingBus("consume"), max_consecutive_failures=0) as c:
        check(c.up() and c.bus.hung.wait(5), "the worker is blocked")
        check(_wait_for(lambda: c.status_code() == 503, 4), "MAX_RESTARTS=0: /health still turns 503")
        time.sleep(2 * STALL_S)
        check(c.stalls == [], "MAX_RESTARTS=0: the process is never exited")
    with _Consumer(_HangingBus("consume"), stall_s=0) as c:
        check(c.up() and c.bus.hung.wait(5), "the worker is blocked")
        time.sleep(1.5)
        check(c.status_code() == 200 and c.stalls == [], "stall_s=0 turns the detection off")


def test_back_off_is_not_a_hang() -> None:
    def broken_factory():
        raise ConnectionError("no master")

    with _Consumer(_HangingBus(), factory=broken_factory, backoff_initial_s=3.0,
                   backoff_max_s=3.0, on_give_up=lambda: None) as c:
        time.sleep(3 * STALL_S)
        check(c.stalls == [], "waiting out a restart back-off is not a hang")


def test_setting() -> None:
    saved = os.environ.get("INVENTORY_BUS_STALL_S")
    try:
        for raw, want in ((None, 120.0), ("", 120.0), ("0", 0.0), ("300", 300.0), ("1", 10.0),
                          ("nan", 120.0), ("-5", 120.0), ("soon", 120.0)):
            os.environ.pop("INVENTORY_BUS_STALL_S", None)
            if raw is not None:
                os.environ["INVENTORY_BUS_STALL_S"] = raw
            got = bus_consumer.stall_setting()
            check(got == want, f"INVENTORY_BUS_STALL_S={raw!r} -> {want}, got {got}")
    finally:
        os.environ.pop("INVENTORY_BUS_STALL_S", None)
        if saved is not None:
            os.environ["INVENTORY_BUS_STALL_S"] = saved


def test_default_exits_the_process() -> None:
    script = (
        "import sys, threading, time\n"
        f"sys.path[:0] = [{str(HERE)!r}, {str(SERVICES)!r}]\n"
        "from shared.bus import _MemoryBus\n"
        "from store import InventoryStore\n"
        "from bus_consumer import run_supervised\n"
        "class Hung(_MemoryBus):\n"
        "    def consume(self, *a, **k):\n"
        "        time.sleep(60)\n"
        "        yield from ()\n"
        "threading.Thread(target=run_supervised, args=(InventoryStore(':memory:'),), daemon=True,\n"
        f"                 kwargs=dict(health_port=0, bus_factory=Hung, stall_s={STALL_S})).start()\n"
        "time.sleep(20)\n"
        "sys.exit(0)\n"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                          timeout=40, env={**os.environ, "BUS_BACKEND": "memory"})
    check(proc.returncode == 1, f"a hung consumer exits the process with 1, got "
                                f"{proc.returncode}: {proc.stderr[-400:]}")
    check("no progress" in proc.stdout, "the exit is logged with the reason")


def main() -> None:
    for name, test in list(globals().items()):
        if name.startswith("test_") and callable(test):
            try:
                test()
            except Exception as exc:  # noqa: BLE001
                FAILS.append(f"{name}: {type(exc).__name__}: {exc}")
    if FAILS:
        print(f"[FAIL] ws6 bus stall: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws6 bus stall (D4: hung consumer -> /health 503 then exit, quiet and slow are not "
          "hangs, no second consumer)")


if __name__ == "__main__":
    main()
