"""Zero-infra controls for the ORDER of the live OpenSearch HA kill test (2026-12-16 CI audit).

ha-live failed on main 714f6f0e because test_opensearch_ha_failover_live.py killed opensearch-1 0.34 s after the
baseline write auto-created its index: the replica was still recovering from the primary on that node, so the
shard had no started copy left and the cluster stayed RED until the node returned. That is a test-order defect,
not a writer defect, and it made a non-required job red on main.

This drives the live test's own ``_test_writer_survives_node_kill`` against a fake store (no Docker, no
OpenSearch) and checks:
  1. no node is killed while the index is not green, and that case FAILS (never a skip or a pass);
  2. an index with 0 replicas is refused before any kill;
  3. once green (after 408 "not yet" answers), the kill happens, and the run passes;
  4. a post-kill count below what was acknowledged before the kill FAILS (a lost write is caught).

Run: python services/ws3-indexer/storage/test_opensearch_ha_failover_order.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

_spec = importlib.util.spec_from_file_location("ha_live", HERE / "test_opensearch_ha_failover_live.py")
assert _spec and _spec.loader
live: Any = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(live)

PROBLEMS: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        PROBLEMS.append(msg)


class _HTTP408(urllib.error.HTTPError):
    def __init__(self, body: dict):
        super().__init__(url="", code=408, msg="Request Timeout", hdrs=None, fp=None)  # type: ignore[arg-type]
        self._body = json.dumps(body).encode()

    def read(self, n: int = -1) -> bytes:
        return self._body


class FakeStore:
    """Answers the calls the live test makes. ``green_after`` = health polls answered 408/yellow first."""

    def __init__(self, *, replicas: int = 1, green_after: int = 0, lose_on_kill: bool = False):
        self.replicas, self.green_after, self.lose_on_kill = replicas, green_after, lose_on_kill
        self.docs: set[str] = set()
        self.events: list[str] = []
        self.killed = False

    def index(self, index: str, doc_id: str, document: dict) -> bool:
        self.events.append(f"index:{document.get('stage')}")
        self.docs.add(doc_id)
        return True

    def count(self, index: str) -> int:
        return len(self.docs)

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        if path.endswith("/_refresh"):
            return {}
        if path.endswith("/_settings"):
            return {"events-ha-livetest": {"settings": {"index": {"number_of_replicas": str(self.replicas)}}}}
        if path.startswith("/_cluster/health/"):
            self.events.append("health")
            if self.green_after > 0:
                self.green_after -= 1
                raise _HTTP408({"status": "yellow", "timed_out": True, "initializing_shards": 1})
            return {"status": "green", "timed_out": False}
        raise AssertionError(f"unexpected request {method} {path}")


def _run(store: FakeStore) -> list[str]:
    """Run the live test's body against ``store`` with docker and reachability faked; return its failures."""
    live.FAILS.clear()
    up = {"n": True}

    def kill(container: str) -> None:
        store.events.append("kill")
        store.killed = True
        up["n"] = False
        if store.lose_on_kill:
            store.docs.clear()

    def start(container: str) -> None:
        up["n"] = True

    def reachable(url: str) -> bool:
        return up["n"] or url != "http://n1"

    saved = (live._kill_container, live._start_container, live._reachable, getattr(live, "GREEN_TIMEOUT_S", 60),
             live.time.sleep)
    live._kill_container, live._start_container, live._reachable = kill, start, reachable
    live.GREEN_TIMEOUT_S = 2
    live.time.sleep = lambda s: None
    try:
        live._test_writer_survives_node_kill(store, "events-ha-livetest", ["http://n1", "http://n2", "http://n3"])
    finally:
        (live._kill_container, live._start_container, live._reachable, live.GREEN_TIMEOUT_S,
         live.time.sleep) = saved
    return list(live.FAILS)


def main() -> int:
    # 1. never green -> no kill, and a failure that names it
    s = FakeStore(green_after=10**9)
    fails = _run(s)
    check(not s.killed, "a node was killed while the index was never green (the 714f6f0e defect)")
    check(any("was not green" in f for f in fails), f"a never-green index did not fail the run: {fails}")

    # 2. zero replicas -> refused before any kill
    s = FakeStore(replicas=0)
    fails = _run(s)
    check(not s.killed, "a node was killed on an index with 0 replicas")
    check(any("0 replicas" in f for f in fails), f"a 0-replica index did not fail the run: {fails}")

    # 3. green after two 'not yet' answers -> the kill comes after green, and the run passes
    s = FakeStore(green_after=2)
    fails = _run(s)
    check(not fails, f"a healthy run failed: {fails}")
    check(s.killed, "the node was never killed on a green index")
    if "kill" in s.events:
        before = s.events[:s.events.index("kill")]
        check(before.count("health") == 3, f"the kill did not wait for green: events before it {before}")

    # 4. a write acknowledged before the kill and gone after it -> FAIL
    s = FakeStore(lose_on_kill=True)
    fails = _run(s)
    check(any("acknowledged before it" in f for f in fails), f"a lost pre-kill write was not caught: {fails}")

    if PROBLEMS:
        print(f"[FAIL] OpenSearch HA kill-test order: {len(PROBLEMS)} problem(s)")
        for p in PROBLEMS:
            print("   -", p)
        return 1
    print("[OK] OpenSearch HA kill-test order: no kill before green (or on 0 replicas), a lost pre-kill write fails")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
