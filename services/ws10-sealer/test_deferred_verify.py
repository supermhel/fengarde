"""WS-10: deferred signing at start, the periodic re-check, and the tenant
allow-list (owner decisions 2026-12-15, the follow-up to ADR-013 WP-3).

Signing uses `insecure_test_signer.InsecureTestSigner` (TEST ONLY, an HMAC),
as in test_sealer_core.py.

Covers:
  1. Fast open: a stored log opens without streaming `leaves.bin` (no
     TreeStream is built), takes leaves at once, and is not vouched for:
     `tick` signs and publishes nothing for it, `Sealer.checkpoint` refuses.
  2. Acks during verification: leaves sent while the background verify runs
     are appended, fsynced, acked and get receipts; no checkpoint is signed
     meanwhile; /health says ingesting but not vouching, /metrics shows the
     progress. After the verify passes the next tick signs one checkpoint over
     every leaf, with the same root as the in-memory reference.
  3. A tampered leaf under a fast-opened log (a change the fast open cannot
     see): the background verify halts the sealer, writes HALT, and the next
     start refuses the log. A tamper that also rewrites `nodes.bin` to match
     is caught by the fast open itself, which falls back to the full open and
     refuses.
  4. Only `nodes.bin` differs at start: the log is reopened in full (rebuilt),
     vouched, and the sealer keeps running.
  5. The periodic re-check halts on a changed leaf and on a changed
     `nodes.bin` of a log that was already vouched for.
  6. A torn leaf, a longer `nodes.bin` and a torn checkpoint line are set
     aside by the fast open too; a shorter `nodes.bin` opens in full; a reopen
     during the verify makes its result stale (the reopen verified in full).
  7. Tenant allow-list: a tenant not on it is dead-lettered and acked with a
     reason, gets no directory and no log; a flood of 20,000 made-up tenant ids
     leaves the store and the memory where they were and logs at most
     UNKNOWN_LOG_PER_MIN lines a minute; adding the tenant to the file lets its
     next message through after a tick; a bad file keeps the old list.
     Near-miss ids (case, whitespace, fullwidth, zero-width, empty) are
     dead-lettered too.
  8. A verify that fails in a way `verify_files` does not report (review
     F1, owner decision: fail closed): an unparseable checkpoint line (deep
     JSON nesting, an over-long line) and any unexpected exception, at start
     or in the periodic re-check, halt and write HALT; nothing more is
     signed. An I/O error is not a verdict: the log is un-vouched (nothing
     signed) until the next full verify passes; its retries back off on their
     own (doubling, capped; `verify_backoff_s`), and the other logs keep their
     periodic re-checks (review of #329, D2-2).
  9. `main.verify_loop`: the start pass, then periodic re-checks; a halt
     ends the loop; an exception escaping `verify_all` stops the sealer.
     `main.interval_problems` refuses NaN, infinity, zero and values past
     30 days (review F4), and `/health`'s `vouching` answers while the
     service lock is held (review F3).

  10. Requeue: a dead-lettered leaf re-produced verbatim to `seal.leaves`
     (`tools/dlq_peek.py --requeue`) is sealed once its tenant is allowed;
     one wrapper level only. A list file that goes away keeps the last good
     list, counts `tenant_list_errors` and sets `tenant_list_stale`; so does a
     restart while it is missing (the last good list is saved in the store).
Run: python services/ws10-sealer/test_deferred_verify.py
"""
from __future__ import annotations

import gc
import hashlib
import os
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("BUS_BACKEND", "memory")

from shared import sealing  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared.tenant_allowlist import TenantAllowList  # noqa: E402

import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import main as ws10main  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402
import tile_store  # noqa: E402

FAILS: list[str] = []
K1 = its.InsecureTestSigner(b"deployment-key")
T0 = 1_750_000_000_000
NONE_STOPPED = {"tenants_halted": 0, "tenants_unreadable": 0}


def check(cond: Any, msg: str) -> None:
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def keys() -> sl.KeyMap:
    return sl.KeyMap(K1, its.verifier(K1))


def sealer(root: Path, *, defer: bool) -> sl.Sealer:
    return sl.Sealer(root, keys(), allow_test_signer=True, defer_verify=defer)


def leaf_msg(tenant: str, doc_id: str) -> dict:
    return {"v": 1, "tenant_id": tenant, "doc_type": "event", "doc_id": doc_id,
            "doc_sha256": hashlib.sha256(f"{tenant}/{doc_id}".encode()).hexdigest(), "recorded_at_ms": T0}


def unread(bus: Bus, topic: str) -> list[dict]:
    msgs = list(bus.consume(topic, group="test-reader"))
    for m in msgs:
        bus.ack(m, group="test-reader")
    return [m.payload for m in msgs]


def build(root: Path, tenant: str = "acme", n: int = 64, checkpoints: int = 4) -> list[bytes]:
    """A stored log of `n` leaves with `checkpoints` signed checkpoints, written
    through the full-open sealer; returns the leaf hashes."""
    s = sealer(root, defer=False)
    inputs = [sealing.doc_leaf_input(tenant, "event", f"e{i}", hashlib.sha256(b"%d" % i).hexdigest())
              for i in range(n)]
    step = n // checkpoints
    for c in range(checkpoints):
        s.append(tenant, inputs[c * step:(c + 1) * step], T0)
        s.tenant(tenant).sync()
        s.checkpoint(tenant, T0 + c * 60_000)
    return [sealing.leaf_hash(x) for x in inputs]


def flip(path: Path, offset: int) -> None:
    with open(path, "r+b") as f:
        f.seek(offset)
        b = f.read(1)
        f.seek(offset)
        f.write(bytes([b[0] ^ 0x01]))


class Clock:
    def __init__(self) -> None:
        self.now = T0 + 10 * 60_000

    def __call__(self) -> int:
        return self.now


def test_fast_open_and_acks_during_verify(tmp: Path) -> None:
    root = tmp / "s1"
    leaves = build(root)
    streams: list[int] = []
    real_init = tile_store.TreeStream.__init__

    def counting(self: Any, *a: Any, **kw: Any) -> None:
        streams.append(1)
        real_init(self, *a, **kw)

    with mock.patch.object(tile_store.TreeStream, "__init__", counting):
        s = sealer(root, defer=True)
    log = s.tenant("acme")
    check(streams == [] and log.open_mode == "fast" and not log.vouched and log.size == 64,
          f"a stored log opens fast: no stream over leaves.bin, size known, not vouched "
          f"({len(streams)}, {log.open_mode}, {log.vouched})")
    try:
        s.checkpoint("acme", T0 + 3_600_000)
        refused = None
    except sl.NotVouched as exc:
        refused = str(exc)
    check(refused is not None, "Sealer.checkpoint refuses a log that has not passed its full verify")

    bus, clock = Bus(), Clock()
    service = svc.SealerService(s, bus, clock=clock)
    service.tick()
    check(unread(bus, svc.TOPIC_CHECKPOINTS) == [] and len(log.checkpoints) == 4,
          "the first tick neither signs nor publishes anything for the unvouched log")
    check(service.health_info() == {"ingesting": True, "vouching": False, **NONE_STOPPED},
          f"/health: ingesting, not vouching ({service.health_info()})")

    during: dict[str, Any] = {"results": [], "ticks": [], "metrics": None, "health": None}
    real_sleep = log_store.time.sleep

    def hook(_: float) -> None:          # runs inside verify_files, between two reads, without the lock
        if during["metrics"] is None:
            during["metrics"] = service.metrics()
            during["health"] = service.health_info()
        n = len(during["results"])
        during["results"].append(service.handle_batch([leaf_msg("acme", f"late{n}")]))
        clock.now += 120_000
        during["ticks"].append(service.tick())

    with mock.patch.object(tile_store, "READ_CHUNK", 8 * sealing.HASH_SIZE), \
            mock.patch.object(log_store.time, "sleep", hook):
        res = service.verify_tenant("acme", pause_s=0.001)
    log_store.time.sleep = real_sleep
    acked = all(r == [None] for r in during["results"]) and len(during["results"]) >= 3
    check(res == "ok" and acked, f"the verify passes while leaves keep arriving; each is acked ({res}, {during['results']})")
    receipts = unread(bus, svc.TOPIC_RECEIPTS)
    check(len(receipts) == len(during["results"]) and receipts[0]["leaves"][0]["leaf_index"] == 64,
          f"each leaf sent during the verify got its receipt after fsync ({len(receipts)})")
    check(all(t["written"] == 0 and t["published"] == 0 for t in during["ticks"]),
          f"no checkpoint is signed or published while the verify runs ({during['ticks']})")
    m = during["metrics"] or {}
    shown = {k: m.get(k) for k in ("vouching", "verify_progress_leaves", "verify_total_leaves")}
    check(m.get("vouching") is False and m.get("ingesting") is True and m.get("tenants_unvouched") == 1
          and 0 < m.get("verify_progress_leaves", 0) <= m.get("verify_total_leaves", 0) == 64,
          f"/metrics shows the progress of the running verify ({shown})")
    check(during["health"] == {"ingesting": True, "vouching": False, **NONE_STOPPED}, f"health during the verify ({during['health']})")
    check(log.vouched and service.health_info() == {"ingesting": True, "vouching": True, **NONE_STOPPED},
          "after the verify the log is vouched for")
    m = service.metrics()
    check(m["last_full_verify_ms"] == clock.now and m["verify_total_leaves"] == 0 and m["vouching"] is True,
          f"/metrics: the last full verify time, nothing running ({m['last_full_verify_ms']}, {clock.now})")
    out = service.tick()
    cps = unread(bus, svc.TOPIC_CHECKPOINTS)
    ref = sealing.MerkleLog()
    for h in leaves:
        ref.append_hash(h)
    for i in range(len(during["results"])):
        ref.append_hash(sealing.leaf_hash(svc.parse_leaf(leaf_msg("acme", f"late{i}"))["leaf_input"]))
    check(out["written"] == 1 and [c["tree_size"] for c in cps] == [1 * 16, 2 * 16, 3 * 16, 64, ref.size]
          and cps[-1]["root_hash"] == ref.root().hex(),
          f"the next tick publishes the stored checkpoints and signs one over every leaf, root as the reference "
          f"({out}, {[c['tree_size'] for c in cps]})")


def test_tampered_leaf_halts(tmp: Path) -> None:
    root = tmp / "s3"
    build(root)
    d = log_store.tenant_dir(root, "acme")
    flip(d / log_store.LEAVES, 0)                   # leaf 0: under the last checkpoint, not in the frontier
    s = sealer(root, defer=True)
    check(s.tenant("acme").open_mode == "fast", "the fast open does not see a changed leaf below the frontier")
    fatal: list[str] = []
    bus = Bus()
    service = svc.SealerService(s, bus, clock=Clock(), on_fatal=fatal.append)
    check(service.handle_batch([leaf_msg("acme", "x")]) == [None], "leaves are taken before the verify has run")
    res = service.verify_all()
    check(res == {"acme": "halted"} and fatal and "start-up verify failed" in fatal[0]
          and "do not match checkpoint" in fatal[0] and (d / log_store.HALT).exists(),
          f"the background verify halts on the changed leaf and writes HALT ({res}, {fatal})")
    check(service.tick() == {"written": 0, "published": 0, "errors": {}} and unread(bus, svc.TOPIC_CHECKPOINTS) == [],
          "nothing was signed or published for the tampered log")
    check(service.metrics()["verify_failures"] == 1 and service.health_info()["ingesting"] is False,
          "metrics count the failure; the sealer no longer ingests")
    try:
        sealer(root, defer=True)
        refused = None
    except log_store.LogIntegrityError as exc:
        refused = str(exc)
    check(refused is not None and "is halted" in refused, f"the next start refuses the halted log ({refused})")

    # a tamper that rewrites nodes.bin to match the changed leaves is seen by the fast open
    root2 = tmp / "s3b"
    build(root2)
    d2 = log_store.tenant_dir(root2, "acme")
    flip(d2 / log_store.LEAVES, 0)
    (d2 / log_store.NODES).unlink()
    data = (d2 / log_store.LEAVES).read_bytes()
    t = tile_store.DiskTree(d2 / log_store.LEAVES, d2 / log_store.NODES)
    t.append_hashes([data[i:i + 32] for i in range(0, len(data), 32)])    # nodes.bin rebuilt over the changed leaf
    try:
        sealer(root2, defer=True)
        refused = None
    except log_store.LogIntegrityError as exc:
        refused = str(exc)
    check(refused is not None and "do not match checkpoint" in refused,
          f"a consistent rewrite of leaves.bin and nodes.bin fails the fast open's last-checkpoint check, "
          f"falls back to the full open and is refused ({refused})")


def test_nodes_only_rebuilt(tmp: Path) -> None:
    root = tmp / "s4"
    build(root)
    d = log_store.tenant_dir(root, "acme")
    flip(d / log_store.NODES, 0)                     # node (1, 0): not on the frontier of 64 leaves
    s = sealer(root, defer=True)
    check(s.tenant("acme").open_mode == "fast", "a changed interior node off the frontier passes the fast open")
    fatal: list[str] = []
    service = svc.SealerService(s, Bus(), clock=Clock(), on_fatal=fatal.append)
    res = service.verify_all()
    log = s.tenant("acme")
    check(res == {"acme": "rebuilt"} and not fatal and log.vouched and log.open_mode == "full"
          and log.nodes_rebuilt > 0 and service.counters["nodes_rebuild_reopens"] == 1,
          f"only nodes.bin differs: reopened in full, rebuilt, vouched, no halt ({res}, {fatal})")
    check(sealer(root, defer=False).tenant("acme").nodes_rebuilt == 0, "nodes.bin is right afterwards")


def test_periodic(tmp: Path) -> None:
    for what in ("leaf", "node"):
        root = tmp / f"s5-{what}"
        build(root)
        s = sealer(root, defer=True)
        fatal: list[str] = []
        clock = Clock()
        service = svc.SealerService(s, Bus(), clock=clock, on_fatal=fatal.append)
        check(service.verify_all() == {"acme": "ok"}, "the start-up verify passes")
        check(service.verify_all(periodic=True) == {"acme": "ok"}, "the periodic re-check passes on an unchanged log")
        d = log_store.tenant_dir(root, "acme")
        flip(d / (log_store.LEAVES if what == "leaf" else log_store.NODES), 0)
        res = service.verify_all(periodic=True, pause_s=0.0)
        check(res == {"acme": "halted"} and fatal and "periodic verify failed" in fatal[0]
              and (d / log_store.HALT).exists(),
              f"the periodic re-check halts on a changed {what} and writes HALT ({res}, {fatal})")


def test_fallbacks_and_stale(tmp: Path) -> None:
    cases = {
        "torn leaf": lambda d: open(d / log_store.LEAVES, "ab").write(b"\x01\x02\x03"),
        "nodes size": lambda d: open(d / log_store.NODES, "ab").write(b"\x00" * 32),
        "torn checkpoint": lambda d: open(d / log_store.CHECKPOINTS, "ab").write(b'{"body": "x'),
    }
    root = tmp / "s6-short-nodes"
    build(root)
    nodes = log_store.tenant_dir(root, "acme") / log_store.NODES
    nodes.write_bytes(nodes.read_bytes()[:-32])
    log = sealer(root, defer=True).tenant("acme")
    check(log.open_mode == "full" and log.vouched and log.fast_fallback,
          f"nodes.bin too short: the fast open falls back to the full one, which rebuilds and vouches ({log.fast_fallback})")
    for name, damage in cases.items():
        root = tmp / f"s6-{name.replace(' ', '-')}"
        build(root)
        damage(log_store.tenant_dir(root, "acme"))
        log = sealer(root, defer=True).tenant("acme")
        check(log.open_mode == "fast" and not log.vouched and log.verify_files(log.verify_job()).ok
              and (name == "nodes size" or [r for r in log.repairs if "moved to" in r]),
              f"{name}: the fast open sets aside what lies past the tail record; the verify passes "
              f"({log.open_mode}, {log.fast_fallback}, {log.repairs})")
    root = tmp / "s6-stale"
    build(root)
    s = sealer(root, defer=True)
    service = svc.SealerService(s, Bus(), clock=Clock())

    def reopen_meanwhile(_: float) -> None:
        with service.lock:
            log = s.open_log("acme")
            if log is not None and not log.vouched:
                s.reopen("acme")

    with mock.patch.object(tile_store, "READ_CHUNK", 8 * sealing.HASH_SIZE), \
            mock.patch.object(log_store.time, "sleep", reopen_meanwhile):
        res = service.verify_tenant("acme", pause_s=0.001)
    check(res == "stale" and s.tenant("acme").vouched,
          f"a reopen during the verify makes its result stale; the reopened log was verified in full ({res})")


class DiscardBus:
    """Counts produces and keeps nothing (the flood test measures the sealer, not the bus)."""

    def __init__(self) -> None:
        self.n: dict[str, int] = {}
        self.last: dict[str, Any] = {}

    def produce(self, topic: str, key: str = "", payload: Any = None) -> None:
        self.n[topic] = self.n.get(topic, 0) + 1
        self.last[topic] = payload


def test_allow_list(tmp: Path) -> None:
    root = tmp / "s7"
    allowed = TenantAllowList({"FENGARDE_TENANTS": "default,acme"})
    s = sealer(root, defer=True)
    bus = Bus()
    service = svc.SealerService(s, bus, clock=Clock(), tenants=allowed)
    res = service.handle_batch([leaf_msg("acme", "a1"), leaf_msg("evil", "e1"), leaf_msg("default", "d1")])
    dead = unread(bus, svc.DEADLETTER)
    check(res == [None, None, None] and s.tenants() == ["acme", "default"],
          f"an allowed tenant is sealed, an unknown one is acked without a log ({res}, {s.tenants()})")
    check(len(dead) == 1 and dead[0]["reason"] == svc.UNKNOWN_REASON and dead[0]["payload"]["tenant_id"] == "evil"
          and service.counters["unknown_tenant_deadlettered"] == 1
          and not log_store.tenant_dir(root, "evil").exists(),
          f"the unknown tenant goes to {svc.DEADLETTER} with the reason, counted, and gets no directory ({dead})")
    near = ["ACME", " acme", "acme ", "\uff41cme", "acme\u200b", "", "acme\n", "Default"]
    res_near = service.handle_batch([leaf_msg(t, f"n{i}") for i, t in enumerate(near)])
    dead_near = unread(bus, svc.DEADLETTER)
    check(res_near == [None] * len(near) and len(dead_near) == len(near) and s.tenants() == ["acme", "default"],
          f"near-miss tenant ids are dead-lettered and get no log ({res_near}, {len(dead_near)}, {s.tenants()})")

    # a flood of made-up tenant ids: no directory, no log, no memory, few log lines
    flood_root = tmp / "s7-flood"
    fs = sealer(flood_root, defer=True)
    db = DiscardBus()
    fservice = svc.SealerService(fs, db, clock=Clock(), tenants=allowed)
    lines: list[int] = []
    real_error = svc._log.error

    def counting_error(*a: Any, **kw: Any) -> None:
        lines.append(1)

    svc._log.error = counting_error  # type: ignore[method-assign]
    try:
        batch = 500
        fservice.handle_batch([leaf_msg(f"warm-{i}", "x") for i in range(batch)])   # warm up caches
        gc.collect()
        tracemalloc.start()
        base = tracemalloc.get_traced_memory()[0]
        for b in range(40):
            fservice.handle_batch([leaf_msg(f"flood-{b}-{i}", "x") for i in range(batch)])
        gc.collect()
        grown = tracemalloc.get_traced_memory()[0] - base
        tracemalloc.stop()
    finally:
        svc._log.error = real_error  # type: ignore[method-assign]
    entries = list(flood_root.iterdir()) if flood_root.exists() else []
    check(fs.tenants() == [] and [e for e in entries if log_store.is_tenant_dir_name(e.name) and e.is_dir()] == []
          and fservice.counters["unknown_tenant_deadlettered"] == 41 * batch and db.n.get(svc.DEADLETTER) == 41 * batch,
          f"20,000 made-up tenants: every message dead-lettered, no log opened, no directory "
          f"({fs.tenants()[:3]}, {len(entries)}, {fservice.counters['unknown_tenant_deadlettered']})")
    check(grown < 64 * 1024, f"memory stays where it was under the flood ({grown} bytes held)")
    check(len(lines) == svc.UNKNOWN_LOG_PER_MIN, f"at most {svc.UNKNOWN_LOG_PER_MIN} error lines a minute ({len(lines)})")

    # the file: a new tenant is let through after a tick; a bad file keeps the old list
    lst = tmp / "allowed-tenants.txt"
    lst.write_text("# tenants\ndefault\n", encoding="utf-8")
    file_list = TenantAllowList({"FENGARDE_TENANTS_FILE": str(lst)})
    bus3 = Bus()
    s3 = svc.SealerService(sealer(tmp / "s7-file", defer=True), bus3, clock=Clock(), tenants=file_list)
    s3.handle_batch([leaf_msg("beta", "b1")])
    check(len(unread(bus3, svc.DEADLETTER)) == 1, "beta is not on the file yet")
    lst.write_text("# tenants\ndefault\nbeta   # added\n", encoding="utf-8")
    os.utime(lst, ns=(T0 * 1_000_000, T0 * 1_000_000))
    s3.tick()
    s3.handle_batch([leaf_msg("beta", "b2")])
    check(unread(bus3, svc.DEADLETTER) == [] and "beta" in s3.sealer.tenants(),
          "after the file names beta and a tick has run, beta is sealed")
    lst.write_text("Not A Tenant!\n", encoding="utf-8")
    os.utime(lst, ns=(T0 * 1_000_000 + 1, T0 * 1_000_000 + 1))
    s3.tick()
    check(file_list.tenants == frozenset({"default", "beta"}), f"a bad file keeps the previous list ({file_list.tenants})")


def test_requeue_and_stale_list(tmp: Path) -> None:
    root = tmp / "s10"
    lst = tmp / "s10-allowed-tenants.txt"
    lst.write_text("default\n", encoding="utf-8")
    allowed = TenantAllowList({"FENGARDE_TENANTS_FILE": str(lst)})
    s = sealer(root, defer=True)
    bus = Bus()
    clock = Clock()
    service = svc.SealerService(s, bus, clock=clock, tenants=allowed)
    check(service.verify_all() == {}, "no log yet")
    service.handle_batch([leaf_msg("acme", "a1"), leaf_msg("acme", "a2")])
    dead = unread(bus, svc.DEADLETTER)
    check(len(dead) == 2 and s.tenants() == [], f"acme is not allowed yet: dead-lettered, no log ({len(dead)})")

    # the operator adds acme, the tick reloads the list, then `dlq_peek --requeue` re-produces each entry verbatim
    lst.write_text("default\nacme\n", encoding="utf-8")
    service.tick()
    for entry in dead:
        bus.produce(svc.TOPIC_IN, key="acme", payload=entry)
    msgs = list(bus.consume(svc.TOPIC_IN, group=svc.GROUP))
    res = service.handle_batch([m.payload for m in msgs])
    receipts = unread(bus, svc.TOPIC_RECEIPTS)
    sealed_ids = sorted(x["id"] for r in receipts for x in r["leaves"])
    check(res == [None, None] and s.tenants() == ["acme"] and sealed_ids == ["a1", "a2"]
          and service.counters["requeued_leaves"] == 2 and not unread(bus, svc.DEADLETTER),
          f"requeued dead-letter entries are sealed once the tenant is allowed ({res}, {sealed_ids})")
    again = service.handle_batch([dead[0]])
    check(again == [None] and service.counters["duplicates_suppressed"] >= 1 and not unread(bus, svc.DEADLETTER),
          "requeueing the same entry twice is absorbed by the dedupe map")
    nested = {"topic": svc.TOPIC_IN, "group": svc.GROUP, "reason": "x", "payload": dead[0]}
    other = dict(dead[0], topic="alerts")
    res2 = service.handle_batch([nested, other])
    dead2 = unread(bus, svc.DEADLETTER)
    check(res2 == [None, None] and len(dead2) == 2 and service.counters["requeued_leaves"] == 3
          and all(d["reason"] != svc.UNKNOWN_REASON for d in dead2),
          f"only one wrapper level, and only seal.leaves' own wrapper, is unwrapped ({[d['reason'] for d in dead2]})")

    # restart while the list file is missing (review of #329, M1): main loads the last good list kept in the
    # store, stale, with the metric and an error count, never `default` alone
    store = tmp / "s10-store"
    store.mkdir()
    lst2 = tmp / "s10-list2.txt"
    lst2.write_text("default\nacme\n", encoding="utf-8")
    first = ws10main.load_tenants({"FENGARDE_TENANTS_FILE": str(lst2)}, store=store)
    check(first.stale is None and (store / ws10main.PERSIST_NAME).exists(), "the first start keeps the list in the store")
    lst2.unlink()
    for env in ({"FENGARDE_TENANTS_FILE": str(lst2)}, {}):
        with mock.patch("shared.tenant_allowlist.default_file", return_value=lst2):
            again = ws10main.load_tenants(env, store=store)
        root2 = tmp / f"s10-restart-{len(env)}"
        restarted = svc.SealerService(sealer(root2, defer=True), Bus(), clock=Clock(), tenants=again)
        restarted.verify_all()
        res3 = restarted.handle_batch([leaf_msg("acme", f"r{len(env)}")])
        m3 = restarted.metrics()
        check(again.allows("acme") and m3["tenant_list_stale"] == 1 and m3["tenant_list_errors"] == 1
              and res3 == [None] and restarted.counters["unknown_tenant_deadlettered"] == 0,
              f"restart with the list file missing ({'configured' if env else 'default path'}): the last good list, "
              f"stale, acme still sealed ({again.source}, {m3['tenant_list_stale']})")
    nothing = tmp / "s10-empty-store"
    nothing.mkdir()
    try:
        ws10main.load_tenants({"FENGARDE_TENANTS_FILE": str(lst2)}, store=nothing)
        refused_start = False
    except ws10main.StartupRefused:
        refused_start = True
    check(refused_start, "a configured file missing with nothing saved still refuses the start")

    # a failed save of the last good list (review of #329, D2-1): logged and counted once as a save
    # failure, the new list in use, `tenant_list_unsaved` while it lasts, retried every tick
    store4 = tmp / "s10-store4"
    store4.mkdir()
    lst4 = tmp / "s10-list4.txt"
    lst4.write_text("default\n", encoding="utf-8")
    allowed4 = ws10main.load_tenants({"FENGARDE_TENANTS_FILE": str(lst4)}, store=store4)
    service4 = svc.SealerService(sealer(tmp / "s10-root4", defer=True), Bus(), clock=Clock(), tenants=allowed4)
    service4.verify_all()
    lst4.write_text("default\ngamma\n", encoding="utf-8")
    import shared.tenant_allowlist as ta
    with mock.patch.object(ta.os, "replace", side_effect=OSError(28, "No space left on device")):
        service4.tick()
        service4.tick()
        m4 = service4.metrics()
    check(allowed4.allows("gamma") and m4["tenant_list_unsaved"] == 1 and m4["tenant_list_stale"] == 0
          and m4["tenant_list_errors"] == 1, f"a failed save is counted once and shown ({m4['tenant_list_errors']})")
    service4.tick()
    check(service4.metrics()["tenant_list_unsaved"] == 0
          and "gamma" in (store4 / ws10main.PERSIST_NAME).read_text(encoding="utf-8"),
          "the next tick saves it once the disk works")

    # the list file goes away: the last good list stays, an error is counted, the metric says stale
    lst.unlink()
    service.tick()
    m = service.metrics()
    check(allowed.allows("acme") and m.get("tenant_list_stale") == 1 and service.counters["tenant_list_errors"] == 1,
          f"a missing list file keeps the last good list and raises the metric ({m.get('tenant_list_stale')})")
    service.handle_batch([leaf_msg("acme", "a3")])
    check(not unread(bus, svc.DEADLETTER), "acme is still sealed while the file is missing")
    lst.write_text("default\nacme\n", encoding="utf-8")
    service.tick()
    check(service.metrics().get("tenant_list_stale") == 0, "the file back clears the metric")


def test_unexpected_failures(tmp: Path) -> None:
    # an unparseable checkpoint line (deep nesting: RecursionError in json) halts the periodic re-check
    for what in ("nested", "long"):
        root = tmp / f"s8-{what}"
        build(root)
        s = sealer(root, defer=True)
        fatal: list[str] = []
        clock = Clock()
        service = svc.SealerService(s, Bus(), clock=clock, on_fatal=fatal.append)
        check(service.verify_all() == {"acme": "ok"}, "the start-up verify passes")
        cps = log_store.tenant_dir(root, "acme") / log_store.CHECKPOINTS
        lines = cps.read_bytes().split(b"\n")
        lines[1] = (b"[" * 5000 + b"]" * 5000) if what == "nested" else b" " * (log_store.MAX_CHECKPOINT_LINE + 10)
        cps.write_bytes(b"\n".join(lines))
        res = service.verify_all(periodic=True)
        check(res == {"acme": "halted"} and fatal and (log_store.tenant_dir(root, "acme") / log_store.HALT).exists()
              and not service.verify_progress,
              f"an unparseable checkpoint line ({what}) halts the periodic re-check and writes HALT ({res}, {fatal})")
        if what == "nested":
            (log_store.tenant_dir(root, "acme") / log_store.HALT).unlink()
            try:
                log_store.TenantLog(root, "acme", its.verifier(K1), lambda: K1)
                refused = ""
            except log_store.LogIntegrityError as exc:
                refused = str(exc)
            check("line 2 unreadable" in refused, f"the full open refuses the line cleanly ({refused[:120]})")

    # any other exception out of verify_files halts like a failed verify (owner decision: fail closed)
    for where in ("start-up", "periodic"):
        root = tmp / f"s8-raise-{where}"
        build(root)
        s1 = sealer(root, defer=True)
        clock = Clock()
        fatal = []
        service = svc.SealerService(s1, Bus(), clock=clock, on_fatal=fatal.append)
        if where == "periodic":
            check(service.verify_all() == {"acme": "ok"} and service.vouching(), "the start-up verify passes")
        service.handle_batch([leaf_msg("acme", "late1")])

        def boom(self: Any, *a: Any, **kw: Any) -> Any:
            raise MemoryError("simulated")

        with mock.patch.object(log_store.TenantLog, "verify_files", boom):
            res = service.verify_all(periodic=where == "periodic")
        clock.now += 10 * 60_000
        out = service.tick()
        check(res == {"acme": "halted"} and fatal and "failed unexpectedly" in fatal[0]
              and (log_store.tenant_dir(root, "acme") / log_store.HALT).exists()
              and not service.vouching() and not service.verify_progress and out["written"] == 0,
              f"an unexpected {where} verify failure halts, writes HALT and signs nothing ({res}, {out}, {fatal})")

    # an exception outside verify_files (in verify_tenant itself) halts too
    root = tmp / "s8-raise-outer"
    build(root)
    s2 = sealer(root, defer=True)
    fatal2: list[str] = []
    service2 = svc.SealerService(s2, Bus(), clock=Clock(), on_fatal=fatal2.append)
    with mock.patch.object(log_store.TenantLog, "verify_job", side_effect=RuntimeError("simulated")):
        res2 = service2.verify_all()
    check(res2 == {"acme": "halted"} and fatal2 and (log_store.tenant_dir(root, "acme") / log_store.HALT).exists(),
          f"an exception in verify_tenant halts and writes HALT ({res2}, {fatal2})")

    # an I/O error while reading is not a verdict: no HALT, but nothing is signed until a full verify passes
    root = tmp / "s8-io"
    build(root)
    s3 = sealer(root, defer=True)
    clock3 = Clock()
    fatal3: list[str] = []
    service3 = svc.SealerService(s3, Bus(), clock=clock3, on_fatal=fatal3.append)
    check(service3.verify_all() == {"acme": "ok"}, "the start-up verify passes")
    service3.handle_batch([leaf_msg("acme", "late1")])
    with mock.patch.object(log_store.TenantLog, "verify_files",
                           return_value=log_store.VerifyResult(False, "error", "simulated read error")):
        res3 = service3.verify_all(periodic=True)
    clock3.now += 10 * 60_000
    out3 = service3.tick()
    check(res3 == {"acme": "error"} and not fatal3 and not s3.tenant("acme").vouched and out3["written"] == 0
          and not (log_store.tenant_dir(root, "acme") / log_store.HALT).exists(),
          f"an I/O error un-vouches the log without HALT and nothing is signed ({res3}, {out3})")
    res4 = service3.verify_all()
    clock3.now += 10 * 60_000
    out4 = service3.tick()
    check(res4 == {"acme": "ok"} and service3.vouching() and out4["written"] == 1,
          f"the next full verify vouches again and signing resumes ({res4}, {out4})")


def test_verify_loop_and_settings(tmp: Path) -> None:
    root = tmp / "s9"
    build(root)
    s = sealer(root, defer=True)
    fatal: list[str] = []
    shutdown = threading.Event()

    def on_fatal(reason: str) -> None:
        fatal.append(reason)
        shutdown.set()

    service = svc.SealerService(s, Bus(), clock=Clock(), on_fatal=on_fatal)
    calls: list[bool] = []
    real_tenant = service.verify_tenant

    def spy(tenant: str, **kw: Any) -> str:
        calls.append(kw.get("periodic", False))
        return real_tenant(tenant, **kw)

    service.verify_tenant = spy  # type: ignore[method-assign]
    th = threading.Thread(target=ws10main.verify_loop, args=(service, shutdown, 0.05, 0.0), daemon=True)
    with mock.patch.object(ws10main, "START_RETRY_S", 0.05):
        th.start()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and calls.count(True) < 2:
            time.sleep(0.02)
        check(calls[:1] == [False] and calls.count(True) >= 2 and service.vouching(),
              f"verify_loop runs the start pass, then periodic re-checks ({calls[:6]})")
        flip(log_store.tenant_dir(root, "acme") / log_store.LEAVES, 0)
        th.join(timeout=20)
    check(not th.is_alive() and fatal and "periodic verify failed" in fatal[0],
          f"a halt ends the loop ({th.is_alive()}, {fatal})")
    shutdown.set()

    # an exception escaping verify_all ends the loop fail closed: the sealer stops
    s9 = sealer(tmp / "s9-outer", defer=True)
    fatal9: list[str] = []
    service9 = svc.SealerService(s9, Bus(), clock=Clock(), on_fatal=fatal9.append)
    with mock.patch.object(service9, "verify_all", side_effect=RuntimeError("simulated")):
        th9 = threading.Thread(target=ws10main.verify_loop, args=(service9, threading.Event(), 0.05, 0.0),
                               daemon=True)
        th9.start()
        th9.join(timeout=10)
    check(not th9.is_alive() and service9.fatal is not None and fatal9 and "failed unexpectedly" in fatal9[0]
          and not service9.vouching(),
          f"an unexpected exception in the verify loop stops the sealer ({fatal9})")

    # a persistent I/O error backs off instead of re-reading the log back to back
    build(tmp / "s9-backoff")
    s10 = sealer(tmp / "s9-backoff", defer=True)
    service10 = svc.SealerService(s10, Bus(), clock=Clock())
    runs: list[float] = []
    seen: list[float] = []            # the back-off in force at each try: deterministic, unlike wall-clock gaps

    def io_error(self: Any, *a: Any, **kw: Any) -> Any:
        runs.append(time.monotonic())
        seen.append(service10.verify_backoff_s)
        return log_store.VerifyResult(False, "error", "simulated read error")

    def doubling(values: list[float], start: float, cap: float) -> bool:
        want = [0.0] + [min(start * 2 ** i, cap) for i in range(len(values) - 1)]
        return len(values) >= 3 and all(abs(a - b) < 1e-9 for a, b in zip(values, want))

    stop10 = threading.Event()
    with mock.patch.object(log_store.TenantLog, "verify_files", io_error), \
            mock.patch.object(ws10main, "START_RETRY_S", 0.02):
        th10 = threading.Thread(target=ws10main.verify_loop, args=(service10, stop10, 1.0, 0.0), daemon=True)
        th10.start()
        time.sleep(1.5)
        stop10.set()
        th10.join(timeout=5)
        backoff_during = service10.metrics()["verify_backoff_s"]
    check(3 <= len(runs) <= 9 and doubling(seen, 0.02, 3600.0) and not service10.vouching()
          and service10.fatal is None and backoff_during > 0.02,
          f"a persistent I/O error backs off, doubling ({len(runs)} runs in 1.5 s, back-offs {seen}, "
          f"verify_backoff_s={backoff_during})")
    runs.clear()
    seen.clear()
    service10._backoff.clear()           # start the cap run from a fresh back-off (it is kept per tenant)
    service10.verify_backoff_s = 0.0
    stop11 = threading.Event()
    with mock.patch.object(log_store.TenantLog, "verify_files", io_error), \
            mock.patch.object(ws10main, "START_RETRY_S", 0.02), mock.patch.object(ws10main, "MAX_VERIFY_BACKOFF_S", 0.08):
        th11 = threading.Thread(target=ws10main.verify_loop, args=(service10, stop11, 60.0, 0.0), daemon=True)
        th11.start()
        time.sleep(1.0)
        capped = service10.metrics()["verify_backoff_s"]
        stop11.set()
        th11.join(timeout=5)
    check(capped == 0.08 and len(runs) >= 5 and doubling(seen, 0.02, 0.08),
          f"the back-off stops at MAX_VERIFY_BACKOFF_S ({len(runs)} runs, back-offs {seen}, verify_backoff_s={capped})")
    with mock.patch.object(ws10main, "START_RETRY_S", 0.02):
        stop12 = threading.Event()
        th12 = threading.Thread(target=ws10main.verify_loop, args=(service10, stop12, 60.0, 0.0), daemon=True)
        th12.start()
        deadline = time.monotonic() + 10
        while not service10.vouching() and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)
        cleared = service10.metrics()["verify_backoff_s"]
        stop12.set()
        th12.join(timeout=5)
    check(service10.vouching() and cleared == 0.0, f"a clean verify clears the back-off ({cleared})")

    # each log on its own schedule (review of #329, D2-2): a log failing with I/O errors does not hold back
    # the periodic re-check of another
    two = tmp / "s9-two"
    build(two, "acme")
    build(two, "beta")
    service13 = svc.SealerService(sealer(two, defer=True), Bus(), clock=Clock())
    per_tenant: dict[str, int] = {"acme": 0, "beta": 0}
    acme_seen: list[float] = []
    real_verify = log_store.TenantLog.verify_files

    def acme_fails(self: Any, *a: Any, **kw: Any) -> Any:
        per_tenant[self.tenant_id] += 1
        if self.tenant_id == "acme":
            acme_seen.append(service13._backoff.get("acme", (0.0, 0.0))[0])
            return log_store.VerifyResult(False, "error", "simulated read error")
        return real_verify(self, *a, **kw)

    stop13 = threading.Event()
    # beta every 0.1 s; acme backs off 0.05, 0.1, 0.2, 0.4, 0.8 s (cap patched to 1 s) on its own,
    # so beta's re-checks must neither stop nor wake acme early (the reviewer's probe)
    with mock.patch.object(log_store.TenantLog, "verify_files", acme_fails), \
            mock.patch.object(ws10main, "START_RETRY_S", 0.05), mock.patch.object(ws10main, "MAX_VERIFY_BACKOFF_S", 1.0):
        th13 = threading.Thread(target=ws10main.verify_loop, args=(service13, stop13, 0.1, 0.0), daemon=True)
        th13.start()
        time.sleep(2.0)
        backoff13 = service13.metrics()["verify_backoff_s"]
        stop13.set()
        th13.join(timeout=5)
    beta_log = service13.sealer.open_log("beta")
    check(per_tenant["beta"] >= 5 and 3 <= per_tenant["acme"] <= 8 and beta_log is not None and beta_log.vouched
          and service13.fatal is None and doubling(acme_seen, 0.05, 1.0) and backoff13 >= 0.2,
          f"beta keeps its re-checks while acme backs off on its own (beta {per_tenant['beta']}, "
          f"acme {per_tenant['acme']}, back-offs {acme_seen}, verify_backoff_s={backoff13})")

    # a back-off ends when the log is vouched again by any route, e.g. a full reopen (review D4-1)
    with mock.patch.object(log_store.TenantLog, "verify_files", acme_fails):
        service13._backoff.clear()
        acme_log = service13.sealer.open_log("acme")
        assert acme_log is not None
        acme_log.vouched = False
        service13.verify_all(reverify_s=60.0, retry_s=5.0)
        failing = service13.metrics()["verify_backoff_s"]
    acme_log.vouched = True                      # what a full reopen of the log does
    service13.verify_all(reverify_s=60.0, retry_s=5.0)
    after = service13.metrics()["verify_backoff_s"]
    check(failing == 5.0 and after == 0.0 and "acme" not in service13._backoff,
          f"a log vouched again ends its back-off and the metric ({failing} -> {after})")

    # /health's vouching does not wait for the service lock (a long reopen holds it)
    s2 = sealer(tmp / "s9-lock", defer=True)
    service2 = svc.SealerService(s2, Bus(), clock=Clock())
    got: list[Any] = []
    with service2.lock:
        t = threading.Thread(target=lambda: got.append(service2.health_info()), daemon=True)
        t.start()
        t.join(timeout=2)
    check(got == [{"ingesting": True, "vouching": True, **NONE_STOPPED}], f"/health answers while the lock is held ({got})")

    bad = [(float("inf"), "SEAL_TICK_S"), (float("nan"), "SEAL_TICK_S")]
    for tick_s, name in bad:
        check(name in (ws10main.interval_problems(tick_s, 60.0, 0.1) or ""), f"{name}={tick_s} is refused")
    for reverify in (float("inf"), float("nan"), 0.0, -1.0, 31 * 86_400.0):
        check("SEAL_REVERIFY_S" in (ws10main.interval_problems(5.0, reverify, 0.1) or ""),
              f"SEAL_REVERIFY_S={reverify} is refused")
    for pause in (float("nan"), -0.1, 61.0):
        check("SEAL_REVERIFY_PAUSE_S" in (ws10main.interval_problems(5.0, 60.0, pause) or ""),
              f"SEAL_REVERIFY_PAUSE_S={pause} is refused")
    check(ws10main.interval_problems(5.0, 86_400.0, 0.0) is None
          and ws10main.interval_problems(5.0, 30 * 86_400.0, 60.0) is None, "the defaults and the bounds are accepted")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ws10-deferred-"))
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn(tmp)
            except Exception as exc:  # noqa: BLE001
                FAILS.append(f"{name} raised {exc!r}")
                print(f"  [FAIL] {name} raised {exc!r}")
    if FAILS:
        print(f"[FAIL] ws10 deferred verify: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] ws10 deferred verify: fast open without streaming, leaves acked and receipted during the verify, "
          "nothing signed or published before it passes, /health and /metrics split ingesting from vouching; "
          "a changed leaf halts (HALT, next start refused), a consistent rewrite refused by the fast open, nodes.bin "
          "alone rebuilt; periodic re-check halts on a changed leaf or node; torn files fall back to the full open; "
          "a reopen makes a verify stale; tenant allow-list: unknown and near-miss tenants dead-lettered, no log, a "
          "20,000-id flood costs no memory, log lines capped, the file reloaded on a tick; an unparseable checkpoint "
          "line or any unexpected verify failure halts, an I/O error un-vouches; verify_loop start/periodic/halt; bad intervals "
          "refused; /health answers under the lock; dead-lettered leaves requeue; a missing list file keeps the last list")
    return 0


if __name__ == "__main__":
    sys.exit(main())
