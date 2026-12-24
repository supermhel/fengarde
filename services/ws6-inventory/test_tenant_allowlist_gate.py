"""The tenant allow-list on WS-6's assets.updates consumer (roadmap C15).

Same gate as ws3-indexer and ws4-detection (shared/tenant_gate.py). Runs the
real consumer (run_supervised) on one shared in-memory bus.

Run with:
    python services/ws6-inventory/test_tenant_allowlist_gate.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"
os.environ["INVENTORY_BASELINE_SECONDS"] = "0"
for _name in ("FENGARDE_TENANTS", "FENGARDE_TENANTS_FILE", "FENGARDE_TENANT_DEADLETTER_MAX"):
    os.environ.pop(_name, None)

from shared.bus import _MemoryBus  # noqa: E402
from shared.tenant_allowlist import TenantListError  # noqa: E402
from shared.tenant_gate import REASON, TenantGate  # noqa: E402
from store import InventoryStore  # noqa: E402
from bus_consumer import run_supervised  # noqa: E402

FAILS: list[str] = []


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


def _obs(n: int, **extra) -> dict:
    return {"mac": f"AA:BB:CC:15:00:{n:02d}", "ip": f"10.15.0.{n}",
            "seen_at": "2026-12-24T10:00:00+00:00", **extra}


def _drain(bus, topic: str) -> list:
    return [m.payload for m in bus.consume(topic, group="cg-test")]


class _Consumer:
    """The supervised consumer on one shared bus, with ``gate``."""

    def __init__(self, gate):
        self.bus = _MemoryBus()
        self.store = InventoryStore(":memory:")
        self.ports: list[int] = []
        self.stop = threading.Event()
        self.thread = threading.Thread(
            target=run_supervised, args=(self.store,),
            kwargs=dict(health_port=0, stop=self.stop, bus_factory=lambda: self.bus,
                        on_health_bound=self.ports.append, gate=gate),
            daemon=True)

    def __enter__(self):
        self.thread.start()
        check(_wait_for(lambda: bool(self.ports)), "the consumer comes up")
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(10)

    def feed(self, *payloads) -> None:
        """Publish, then wait until every one is consumed and acked."""
        for p in payloads:
            self.bus.produce("assets.updates", key=str(p.get("mac")), payload=p)
        check(_wait_for(lambda: self.bus.lag("assets.updates") == 0),
              "every message is acked (nothing left pending)")

    def extra(self) -> dict:
        url = f"http://127.0.0.1:{self.ports[0]}/metrics"
        with urllib.request.urlopen(url, timeout=2) as r:
            return json.loads(r.read()).get("extra", {})


def test_listed_and_unlisted() -> None:
    gate = TenantGate("ws6-inventory", env={"FENGARDE_TENANTS": "acme"})
    with _Consumer(gate) as c:
        c.feed(_obs(1, tenant_id="acme"), _obs(2, tenant_id="evil"), _obs(3),
               _obs(4, tenant_id="NOT/valid"), _obs(5, tenant_id=["acme"]))
        check(c.store.get(_obs(1)["mac"], tenant_id="acme") is not None, "a listed tenant is stored")
        check(c.store.list(limit=100, tenant_id="evil") == [], "an unlisted tenant is not stored")
        check(len(c.store.list(limit=100, tenant_id="acme")) == 1
              and c.store.list(limit=100, tenant_id="default") == [],
              "nothing is filed under the listed tenant or default for a refused message")
        notes = _drain(c.bus, "raw.events")
        check([n["meta"]["tenant_id"] for n in notes] == ["acme"],
              f"only the listed tenant's device is announced, got {notes}")
        dead = _drain(c.bus, "assets.updates.deadletter")
        check(len(dead) == 4, f"the four refused messages are dead-lettered, got {len(dead)}")
        check(all(set(d) == {"topic", "group", "reason", "payload"} and d["reason"] == REASON
                  and d["group"] == "cg-inventory" and d["topic"] == "assets.updates" for d in dead),
              f"in the shared dead-letter shape, got {dead[:1]}")
        extra = c.extra()
        check(extra.get("unknown_tenant_deadlettered") == 4 and extra.get("tenant_allow_list_enforced") == 1,
              f"/metrics counts them, got {extra}")


def test_requeued_entry_is_unwrapped() -> None:
    gate = TenantGate("ws6-inventory", env={"FENGARDE_TENANTS": "acme"})
    with _Consumer(gate) as c:
        c.feed({"topic": "assets.updates", "group": "cg-inventory", "reason": REASON,
                "payload": _obs(6, tenant_id="acme")})
        check(c.store.get(_obs(6)["mac"], tenant_id="acme") is not None,
              "a requeued dead-letter entry is stored once the tenant is listed")


def test_without_a_list_nothing_changes() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # An empty variable counts as unset; TENANT_ID alone enforces nothing.
        gate = TenantGate("ws6-inventory", env={"FENGARDE_TENANTS": "", "TENANT_ID": "acme"})
        with _Consumer(gate) as c:
            c.feed(_obs(7, tenant_id="anyone"), _obs(8))
            check(c.store.get(_obs(7)["mac"], tenant_id="anyone") is not None, "no list: any tenant")
            check(c.store.get(_obs(8)["mac"]) is not None, "no list: no tenant is default")
            extra = c.extra()
            check(extra.get("tenant_allow_list_enforced") == 0, f"/metrics says not enforced, got {extra}")

        for name, text in (("empty", "# nobody\n"), ("malformed", "Not Valid\n")):
            path = Path(tmp) / name
            path.write_text(text, encoding="utf-8")
            try:
                TenantGate("ws6-inventory", env={"FENGARDE_TENANTS_FILE": str(path)})
                check(False, f"an {name} list file is refused")
            except TenantListError:
                pass


def test_app_refuses_to_start_on_an_unusable_list() -> None:
    env = {**os.environ, "BUS_BACKEND": "memory", "PORT": "0", "INVENTORY_BUS_HEALTH_PORT": "0",
           "FENGARDE_TENANTS_FILE": str(HERE / "no-such-tenant-list.txt")}
    try:
        proc = subprocess.run([sys.executable, str(HERE / "app.py")], capture_output=True,
                              text=True, timeout=30, env=env)
    except subprocess.TimeoutExpired:
        check(False, "app.py refuses to start on a configured list that is missing; it kept running")
        return
    check(proc.returncode == 2, f"app.py exits 2, got {proc.returncode}: {proc.stderr[-300:]}")


def test_app_enforces_the_list_from_the_environment() -> None:
    """The wiring of app.py's __main__: the gate it builds reaches the consumer."""
    script = (
        "import json, os, runpy, sys, threading, time\n"
        f"sys.path[:0] = [{str(HERE)!r}, {str(SERVICES)!r}]\n"
        "import bus_consumer\n"
        "def fake(store, **kw):\n"
        # One write: print() makes two, and the app's main thread logs meanwhile.
        "    sys.stdout.write('GATE ' + json.dumps(kw['gate'].metrics()) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    os._exit(0)\n"
        "bus_consumer.run_supervised = fake\n"
        f"runpy.run_path({str(HERE / 'app.py')!r}, run_name='__main__')\n"
    )
    env = {**os.environ, "BUS_BACKEND": "memory", "PORT": "0", "FENGARDE_TENANTS": "acme"}
    try:
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                              timeout=30, env=env)
    except subprocess.TimeoutExpired:
        check(False, "app.py hands the consumer a tenant gate; it did not")
        return
    line = next((x for x in proc.stdout.splitlines() if x.startswith("GATE ")), "")
    got = json.loads(line[5:]) if line else {}
    check(got.get("tenant_allow_list_enforced") == 1 and got.get("tenants_allowed") == 1,
          f"app.py enforces FENGARDE_TENANTS, got {got} {proc.stderr[-300:]}")


def test_app_writes_each_record_in_one_call() -> None:
    """app.py shares stdout with the consumer thread's logger: a record and its
    newline written separately let another line in between."""
    script = (
        "import json, sys\n"
        f"sys.path[:0] = [{str(HERE)!r}, {str(SERVICES)!r}]\n"
        "import app\n"
        "class Server:\n"
        "    def __init__(self, *a): pass\n"
        "    def serve_forever(self): pass\n"
        "class Recorder:\n"
        "    writes = []\n"
        "    def write(self, s): self.writes.append(s)\n"
        "    def flush(self): pass\n"
        "app.ThreadingHTTPServer = Server\n"
        "app.MIGRATED_TENANTS = ['acme']\n"
        "sys.stdout = Recorder()\n"
        "app._log_http_line('warning', 'x')\n"
        "app.serve(port=0)\n"
        "sys.__stdout__.write(json.dumps(Recorder.writes))\n"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("FENGARDE_")}
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                          timeout=30, env=env)
    check(proc.returncode == 0, f"the app's log calls run, got {proc.stderr[-300:]}")
    writes = json.loads(proc.stdout or "[]")
    check(len(writes) >= 3 and all(w.startswith("{") and w.endswith("}\n") for w in writes),
          f"every write is one whole record with its newline, got {writes}")


def test_compose_gives_ws6_the_list() -> None:
    text = (SERVICES.parent / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    block = text.split("\n  ws6-inventory:\n", 1)[1].split("\n  ws7-dashboard:\n", 1)[0]
    for needed in ("FENGARDE_TENANTS=${FENGARDE_TENANTS:-}",
                   "FENGARDE_TENANTS_FILE=${FENGARDE_TENANTS_FILE:-}",
                   "FENGARDE_TENANT_DEADLETTER_MAX=${FENGARDE_TENANT_DEADLETTER_MAX:-}",
                   "tenants-config:/app/contracts/tenants:ro"):
        check(needed in block, f"compose ws6-inventory has {needed}")


def main() -> None:
    for name, test in list(globals().items()):
        if name.startswith("test_") and callable(test):
            try:
                test()
            except Exception as exc:  # noqa: BLE001
                FAILS.append(f"{name}: {type(exc).__name__}: {exc}")
    if FAILS:
        print(f"[FAIL] ws6 tenant allow-list: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws6 tenant allow-list (unlisted refused and dead-lettered, no list = no change, "
          "unusable list refuses the start, compose passes the list)")


if __name__ == "__main__":
    main()
