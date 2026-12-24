"""WS-6's bus consumer is detected when it HANGS, not only when it dies (roadmap D4).

A worker blocked for good in a call that never returns (a stuck lock, a read
with no timeout) kept its thread alive: serve() saw a worker, /health said 200, and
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
# Where the test asserts that nothing is seen, the margin is what a frozen or busy machine may add.
CALM_STALL_S = 3.0


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _wait_for(pred, timeout=30.0) -> bool:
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
        self.hung_at = 0.0
        self.hung_calls = 0

    def _maybe_hang(self, name: str) -> None:
        if self.hang == name and not self.release.is_set():
            self.hung_calls += 1
            self.hung_at = time.monotonic()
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
            check(c.bus.hung.wait(30), f"[{call}] the worker is blocked")
            check(_wait_for(lambda: c.status_code() == 503), f"[{call}] /health turns 503")
            got = c.health()
            check(bool(got) and "no progress" in got[1].get("error", ""),
                  f"[{call}] /health says why, got {got}")
            # A /metrics scrape uses the bus from another thread; it is not progress.
            _get(c.ports[0], "/metrics")
            check(c.status_code() == 503, f"[{call}] still 503 after a scrape")
            check(_wait_for(lambda: bool(c.stalls)), f"[{call}] the process is told to exit")
            if c.stalls:
                check(c.stalls[0] - c.bus.hung_at >= 1.5 * STALL_S,
                      f"[{call}] exit only well after /health turned 503, after {c.stalls[0] - c.bus.hung_at:.1f} s")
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
        check(_wait_for(lambda: bool(c.stalls)), "a Bus() that never returns ends the process too")
        check(c.ports == [], "and /health was never bound")


def test_quiet_system_is_not_a_hang() -> None:
    with _Consumer(_HangingBus(), stall_s=CALM_STALL_S) as c:
        check(c.up(), "the consumer comes up")
        end = time.monotonic() + 1.5 * CALM_STALL_S
        seen = set()
        while time.monotonic() < end:
            seen.add(c.status_code())
            time.sleep(0.1)
        check(seen == {200}, f"no messages: /health stays 200, got {seen}")
        check(c.stalls == [], "no messages: no exit")


class _SlowStore(InventoryStore):
    def upsert_with_diff(self, obs, on_new_device=None):
        time.sleep(0.7)
        return super().upsert_with_diff(obs, on_new_device=on_new_device)


def test_slow_progressing_batch_is_not_a_hang() -> None:
    # Eight sightings of one device in one read: 5.6 s of work, longer than CALM_STALL_S,
    # no produce after the first, never more than 0.7 s without finishing one.
    bus = _HangingBus()
    store = _SlowStore(":memory:")
    for _ in range(8):
        _observe(bus, 2)
    with _Consumer(bus, store=store, stall_s=CALM_STALL_S) as c:
        check(c.up(), "the consumer comes up")
        seen = set()
        deadline = time.monotonic() + 40
        while bus.lag("assets.updates") and time.monotonic() < deadline:
            seen.add(c.status_code())
            time.sleep(0.1)
        check(bus.lag("assets.updates") == 0, "the batch is consumed")
        check(seen == {200}, f"a slow batch: /health stays 200, got {seen}")
        check(c.stalls == [], "a slow batch: no exit")


def test_hang_that_ends_recovers() -> None:
    with _Consumer(_HangingBus("consume"), stall_s=CALM_STALL_S) as c:
        check(c.up() and c.bus.hung.wait(30), "the worker is blocked")
        check(_wait_for(lambda: c.status_code() == 503), "/health turns 503")
        c.bus.release.set()
        check(_wait_for(lambda: c.status_code() == 200, 3), "/health is 200 again once the call returns")
        time.sleep(1.5)
        check(c.stalls == [], "a call that returned in time causes no exit")


def test_never_exit_and_off() -> None:
    with _Consumer(_HangingBus("consume"), max_consecutive_failures=0) as c:
        check(c.up() and c.bus.hung.wait(30), "the worker is blocked")
        check(_wait_for(lambda: c.status_code() == 503), "MAX_RESTARTS=0: /health still turns 503")
        time.sleep(2 * STALL_S)
        check(c.stalls == [], "MAX_RESTARTS=0: the process is never exited")
    with _Consumer(_HangingBus("consume"), stall_s=0) as c:
        check(c.up() and c.bus.hung.wait(30), "the worker is blocked")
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


def test_run_supervised_reads_the_setting() -> None:
    saved = bus_consumer.MIN_STALL_S
    bus_consumer.MIN_STALL_S = STALL_S  # the floor of 10 s would make this test slow
    os.environ["INVENTORY_BUS_STALL_S"] = str(STALL_S)
    try:
        with _Consumer(_HangingBus("consume"), stall_s=None) as c:
            check(c.up() and c.bus.hung.wait(30), "the worker is blocked")
            check(_wait_for(lambda: c.status_code() == 503),
                  "INVENTORY_BUS_STALL_S is what run_supervised uses")
    finally:
        os.environ.pop("INVENTORY_BUS_STALL_S", None)
        bus_consumer.MIN_STALL_S = saved


def test_clock_is_monotonic() -> None:
    # A wall clock set forward would make every healthy consumer look hung.
    check(bus_consumer.Progress()._clock is time.monotonic, "progress ages by the monotonic clock")


def test_one_old_look_is_not_enough() -> None:
    # A paused process resumes with an old stamp; the worker stamps again before the next look.
    ages = iter([99.0, 0.0, 99.0, 0.0, 99.0, 99.0])
    looks: list[float] = []

    class _Ages(bus_consumer.Progress):
        def age(self) -> float:
            looks.append(next(ages, 99.0))
            return looks[-1]

    called: list[int] = []
    bus_consumer._watch_progress(_Ages(), 0.8, threading.Event(), lambda: called.append(len(looks)))
    check(called == [6], f"exit only after two old looks in a row, got it after look {called}")


def test_compose_restarts_and_passes_the_setting() -> None:
    text = (SERVICES.parent / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    block = text.split("\n  ws6-inventory:\n", 1)[1].split("\n  ws7-dashboard:\n", 1)[0]
    for needed in ("\n    restart: unless-stopped\n",
                   "\n      - INVENTORY_BUS_STALL_S=${INVENTORY_BUS_STALL_S:-}\n"):
        check(needed in block, f"compose ws6-inventory has {needed.strip()}")


# A child whose stdout and stderr nobody reads, as with a stalled Docker log reader.
_FLOOD = """
def flood(stream):
    stream.write('x' * 4_000_000)
    stream.flush()
def fill_the_pipes():
    for stream in (sys.stdout, sys.stderr):
        threading.Thread(target=flood, args=(stream,), daemon=True).start()
    time.sleep(0.3)
"""


def _exits_with_stuck_output(what: str, body: str) -> None:
    script = (
        "import sys, threading, time\n"
        f"sys.path[:0] = [{str(HERE)!r}, {str(SERVICES)!r}]\n"
        "from shared.bus import _MemoryBus\n"
        "from store import InventoryStore\n"
        "from bus_consumer import run_supervised, supervise\n"
        + _FLOOD + body +
        "time.sleep(120)\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env={**os.environ, "BUS_BACKEND": "memory"})
    try:
        code: int | None = proc.wait(timeout=40)
    except subprocess.TimeoutExpired:
        code = None
    finally:
        proc.kill()
        proc.communicate()
    check(code == 1, f"{what}: the process exits with 1 although nobody reads its output, got {code}")


def test_hang_exits_with_stuck_output() -> None:
    _exits_with_stuck_output("a hung consumer", (
        "class Hung(_MemoryBus):\n"
        "    def consume(self, *a, **k):\n"
        "        time.sleep(120)\n"
        "        yield from ()\n"
        "ports = []\n"
        "threading.Thread(target=run_supervised, args=(InventoryStore(':memory:'),), daemon=True,\n"
        f"                 kwargs=dict(health_port=0, bus_factory=Hung, stall_s={STALL_S},\n"
        "                             on_health_bound=ports.append)).start()\n"
        "while not ports:\n"
        "    time.sleep(0.02)\n"
        "time.sleep(0.3)\n"
        "fill_the_pipes()\n"))


def test_give_up_exits_with_stuck_output() -> None:
    _exits_with_stuck_output("the give-up", (
        "def attempt(_ev):\n"
        "    raise ConnectionError('no master')\n"
        "fill_the_pipes()\n"
        "threading.Thread(target=supervise, args=(attempt,), daemon=True,\n"
        "                 kwargs=dict(max_consecutive_failures=1)).start()\n"))


def test_restarts_go_on_with_stuck_output() -> None:
    # Several failures: every line before a back-off is written while nothing watches the supervisor. The
    # invalid setting adds the warning written before the first attempt.
    _exits_with_stuck_output("a Bus() that keeps failing", (
        "import os\n"
        "os.environ['INVENTORY_BUS_RESTART_BACKOFF_MAX_S'] = 'nan'\n"
        "def broken():\n"
        "    raise ConnectionError('no master')\n"
        "fill_the_pipes()\n"
        "threading.Thread(target=run_supervised, args=(InventoryStore(':memory:'),), daemon=True,\n"
        "                 kwargs=dict(health_port=0, bus_factory=broken, backoff_initial_s=0.05,\n"
        "                             max_consecutive_failures=4)).start()\n"))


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
