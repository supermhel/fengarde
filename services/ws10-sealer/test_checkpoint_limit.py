"""WS-10: a checkpoint covers at most `seal_index.MAX_CHECKPOINT_LEAVES` new
leaves and as many catch-up lines (ADR-013, Part 6).

1. a backlog is signed in steps, and each step signs exactly what a reference
   over the inputs gives: tree root, map root, size and `map_from`, with gaps
   and new versions of documents in it;
2. inclusion, consistency and map proofs of every step verify, also after a
   restart (fast and full open), which finds the same cut points;
3. catch-up lines are applied in steps too;
4. a changed input, leaf or `nodes.bin` never gets signed;
5. a log that keeps up is cut as before, and one checkpoint over far more
   leaves, as older versions wrote, still opens, verifies and goes on;
6. memory for signing and for the check at a start has a fixed limit;
7. the service goes on without waiting for the next tick, and not after an error.

Run: python services/ws10-sealer/test_checkpoint_limit.py
"""
from __future__ import annotations

import errno
import gc
import hashlib
import json
import os
import random
import shutil
import sys
import tempfile
import threading
import tracemalloc
from pathlib import Path
from typing import Sequence, cast
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing  # noqa: E402

import fault_disk  # noqa: E402
import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import seal_index  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402
import tile_store  # noqa: E402

FAILS: list[str] = []
T0 = 1_750_000_000_000
MiB = 1 << 20
K1 = its.InsecureTestSigner(b"deployment-key")


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def fresh(root: Path, **kw) -> sl.Sealer:
    return sl.Sealer(root, sl.KeyMap(K1, its.verifier(K1)), allow_test_signer=True, **kw)


def limit(n: int):
    return mock.patch.object(seal_index, "MAX_CHECKPOINT_LEAVES", n)


def sha(x) -> str:
    return hashlib.sha256(str(x).encode()).hexdigest()


def doc(doc_id, version=0) -> bytes:
    return sealing.doc_leaf_input("t1", "event", f"e{doc_id}", sha(f"{doc_id}/{version}"))


def drain(s: sl.Sealer, now: int = T0, most: int = 10_000) -> list[dict]:
    """Tick until nothing is due; the checkpoints written."""
    out: list[dict] = []
    for _ in range(most):
        res = s.tick(now)
        assert not res.errors, res.errors
        if not res.checkpoints:
            return out
        out += res.checkpoints
    raise AssertionError("the ticks never end")


def reference(inputs: Sequence[bytes | None], size: int, start: int = 0) -> tuple[dict, int]:
    """The map over the leaves [start, size) and its `map_from`, from the inputs alone."""
    ref: dict[bytes, tuple[int, str]] = {}
    gap = start - 1
    for i, x in enumerate(inputs[start:size], start):
        if x is None:
            gap = i
            continue
        _, tenant, dtype, did, h = json.loads(x)
        ref[sealing.map_key(tenant, dtype, did)] = (i, h)
    return ref, gap + 1


def signs_the_reference(cp: dict, inputs: Sequence[bytes | None], leaves: list[bytes]) -> bool:
    ref, map_from = reference(inputs, cp["tree_size"])
    tree = sealing.MerkleLog()
    for h in leaves[:cp["tree_size"]]:
        tree.append_hash(h)
    return (cp["root_hash"], cp["map_root"], cp["map_size"], cp["map_from"]) == (
        tree.root().hex(), sealing.map_root(ref).hex(), len(ref), map_from)


def load(s: sl.Sealer, inputs: Sequence[bytes | None], rng: random.Random) -> list[bytes]:
    """Append in batches of random size; None becomes a leaf stored without its input."""
    log, leaves, i = s.tenant("t1"), [], 0
    while i < len(inputs):
        part = inputs[i:i + rng.randrange(1, 60)]
        hashes = [sealing.leaf_hash(x if x is not None else b"lost%d" % (i + k)) for k, x in enumerate(part)]
        log.append(hashes, inputs=list(part))
        leaves += hashes
        i += len(part)
    log.sync()
    return leaves


def test_backlog_in_steps(root: Path) -> None:
    for seed in range(4):
        for cap in (1, 7, 64, 100):
            rng = random.Random(seed * 1000 + cap)
            n = rng.randrange(3 * cap, 4 * cap + 60)
            inputs = [None if rng.random() < 0.03 else doc(rng.randrange(n), i) for i in range(n)]
            d = root / f"steps-{seed}-{cap}"
            with limit(cap):
                s = fresh(d)
                leaves = load(s, inputs, rng)
                first = s.tick(T0).checkpoints
                mode = rng.choice(["same", "fast", "full"])
                if mode != "same":                         # a restart in the middle of the backlog
                    fault_disk.close_logs()
                    s = fresh(d, defer_verify=mode == "fast")
                    if mode == "fast":
                        log = s.tenant("t1")
                        check(log.open_mode == "fast" and s.tick(T0) == ([], {}), "nothing is signed before the verify")
                        check(log.verify_files(log.verify_job()).ok, "the log verifies")
                        log.vouched = True
                cps = first + drain(s)
                what = f"seed {seed}, limit {cap}, {mode}"
                want = [min(k, n) for k in range(cap, n + cap, cap)]
                check([c["tree_size"] for c in cps] == want, f"{what}: the backlog is signed in steps of the limit")
                check(all(signs_the_reference(c, inputs, leaves) for c in (cps if cap > 1 else cps[::9])),
                      f"{what}: every step signs the roots, size and map_from of the reference")
                fault_disk.close_logs()
                again = fresh(d)                           # the full open recomputes all of it
                check(again.pending("t1") == 0 and again.tick(T0) == ([], {}),
                      f"{what}: the full open verifies every step")
                prove(d, again, cps, inputs, leaves, what, rng)
            with limit(10**9):                             # a version without the limit reads the same log
                fault_disk.close_logs()
                check(fresh(d).tenant("t1").size == n, f"{what}: the log opens without the limit")
            fault_disk.close_logs()


def prove(d: Path, s: sl.Sealer, cps: list[dict], inputs: list, leaves: list[bytes], what: str, rng) -> None:
    tree, bad = s.tenant("t1").log, 0
    prev = None
    for cp in cps[-6:]:
        n, r = cp["tree_size"], bytes.fromhex(cp["root_hash"])
        i = rng.randrange(n)
        bad += not sealing.verify_inclusion(i, n, leaves[i], tree.inclusion_proof(i, n), r)
        if prev is not None:
            m = prev["tree_size"]
            bad += not sealing.verify_consistency(m, n, bytes.fromhex(prev["root_hash"]), r, tree.consistency_proof(m, n))
        prev = cp
        ref, _ = reference(inputs, n)
        for key in [*rng.sample(sorted(ref), min(3, len(ref))), hashlib.sha256(b"absent").digest()]:
            pr = st.IndexReader(d, "t1").map_lookup(_stored(d, cp), key)
            bad += not (pr["found"] == ref.get(key) and sealing.verify_map_lookup(
                key, pr["siblings"], pr["found"], pr["other"], bytes.fromhex(cp["map_root"])))
    check(bad == 0, f"{what}: inclusion, consistency and map proofs of the steps verify ({bad} do not)")


def _stored(d: Path, cp: dict) -> dict:
    line = (log_store.tenant_dir(d, "t1") / "checkpoints.jsonl").read_bytes().splitlines()[cp["_line"] - 1]
    rec = json.loads(line)
    return {**cp, "_local": rec["local"], "local": rec["local"]}


def test_new_leaves_while_a_backlog_waits(root: Path) -> None:
    """Leaves that come between the steps wait their turn; every step is still the reference."""
    rng = random.Random(3)
    inputs: list = []
    leaves: list[bytes] = []
    with limit(50):
        s = fresh(root / "mixed")
        cps = []
        for r in range(12):
            new = [doc(rng.randrange(200), len(inputs) + k) for k in range(rng.choice([0, 20, 130]))]
            inputs += new
            leaves += load(s, new, rng)
            cps += s.tick(T0 + r).checkpoints
        cps += drain(s, T0 + 20)
        sizes = [0] + [c["tree_size"] for c in cps]
        check(sizes[-1] == len(inputs) and all(0 < b - a <= 50 for a, b in zip(sizes, sizes[1:])),
              f"no step passes the limit, and nothing stays unsigned ({sizes})")
        check(all(signs_the_reference(c, inputs, leaves) for c in cps), "each step signs the reference")


def test_catchup_in_steps(root: Path) -> None:
    """A log whose index starts at leaf 180: the first checkpoint signs the old leaves, the catch-up comes in steps."""
    d = root / "catchup"
    inputs = [doc(i % 70, i) for i in range(300)]
    with limit(50):
        s = fresh(d)                                       # a log from before the per-document index
        s.append("t1", inputs[:180], T0)
        s.tenant("t1").sync()
        (log_store.tenant_dir(d, "t1") / st.INPUTS).unlink()
        fault_disk.accept(d, sl.KeyMap(K1, its.verifier(K1)))
        s = fresh(d)
        check(s.tenant("t1").index.N == 180, "the index starts behind the old leaves")
        s.append("t1", inputs[180:], T0)
        got = s.add_catchup("t1", [(i, inputs[i]) for i in range(179, 19, -1)], T0)
        check(set(got) == {"accepted"}, "the catch-up lines are accepted")
        cps = drain(s, T0 + 60_000)
        check([(c["tree_size"], c["map_from"]) for c in cps] == [(230, 130), (280, 80), (300, 30), (300, 20)],
              f"leaves and catch-up lines, both at most 50 a step ({[(c['tree_size'], c['map_from']) for c in cps]})")
        for c in cps:
            ref, _ = reference(inputs, c["tree_size"], c["map_from"])
            check((c["map_root"], c["map_size"]) == (sealing.map_root(ref).hex(), len(ref)), "a step signs its map")
        fault_disk.close_logs()
        check(fresh(d).tick(T0 + 10**6) == ([], {}), "the full open agrees")


def test_a_change_is_never_signed(root: Path) -> None:
    """A changed byte in what waits: the step that reads it refuses, the steps before it are right."""
    rng = random.Random(8)
    inputs = [None if i % 40 == 9 else doc(i % 90, i) for i in range(260)]
    for name in ("inputs.log", "leaves.bin", "nodes.bin"):
        for t in range(25):
            d = root / f"change-{name}-{t}"
            with limit(60):
                s = fresh(d)
                leaves = load(s, inputs, rng)
                cps = s.tick(T0).checkpoints
                path = log_store.tenant_dir(d, "t1") / name
                raw = bytearray(path.read_bytes())
                at = rng.randrange(len(raw) // 3, len(raw))
                raw[at] ^= 1 << rng.randrange(8)
                path.write_bytes(raw)
                refused = False
                for _ in range(10):
                    res = s.tick(T0)
                    cps += res.checkpoints
                    if res.errors:
                        refused = isinstance(res.errors["t1"], log_store.MapMismatch)
                        break
                    if not res.checkpoints:
                        break
                check(all(signs_the_reference(c, inputs, leaves) for c in cps), f"{name}, {t}: only right roots are signed")
                check(refused or name == "nodes.bin", f"{name}, {t}: the change is refused")
            fault_disk.close_logs()
    # an input that became a gap, with the length of the file kept: every leaf hash still fits
    d = root / "lost-input"
    with limit(60):
        s = fresh(d)
        load(s, inputs, rng)
        s.tick(T0)
        path = log_store.tenant_dir(d, "t1") / "inputs.log"
        lines = path.read_bytes().splitlines(keepends=True)
        i = next(k for k, x in enumerate(lines) if x.startswith(b"70 "))
        cut = len(lines[i]) - len(b"70 -\n")
        lines[i] = b"70 -\n"
        path.write_bytes(b"".join(lines) + b"x" * cut)
        res = s.tick(T0)
        check(isinstance(res.errors.get("t1"), log_store.MapMismatch) and not res.checkpoints,
              "a leaf that lost its input is noticed by the step that covers it, not by the last one")
    fault_disk.close_logs()


def test_below_the_limit_nothing_changes(root: Path) -> None:
    """The same bytes with the limit and without, for a log that keeps up; and a log with a checkpoint far over it."""
    rng = random.Random(5)
    rounds = [[doc(rng.randrange(300), (r, i)) for i in range(rng.randrange(1, 101))] for r in range(15)]
    got = []
    for cap in (100, 10**9):
        d = root / f"same-{cap}"
        with limit(cap):
            s = fresh(d)
            for r, batch in enumerate(rounds):
                s.append("t1", batch, T0 + r * 60_000)
                s.checkpoint("t1", T0 + r * 60_000)
            tdir = log_store.tenant_dir(d, "t1")
            got.append({p.name: p.read_bytes() for p in sorted(tdir.iterdir()) if p.is_file()})
        fault_disk.close_logs()
    names = ("leaves.bin", "nodes.bin", "inputs.log", "map.bin", "checkpoints.jsonl")
    check(all(got[0][x] == got[1][x] for x in names), "up to the limit the files are byte for byte the same")

    d = root / "old"
    inputs = [doc(i % 200, i) for i in range(900)]
    with limit(10**9):
        s = fresh(d)
        leaves = load(s, inputs[:500], rng)
        s.checkpoint("t1", T0)                             # one checkpoint over 500 leaves
        leaves += load(s, inputs[500:], rng)               # and 400 more that wait
    fault_disk.close_logs()
    with limit(60):
        s = fresh(d)
        cps = drain(s)
        sizes = [c["tree_size"] for c in cps]
        check(sizes == [560, 620, 680, 740, 800, 860, 900], f"an old log goes on in steps ({sizes})")
        check(all(signs_the_reference(c, inputs, leaves) for c in cps), "and signs the reference")
        prove(d, s, cps, inputs, leaves, "an old log", rng)
    fault_disk.close_logs()


def test_memory(root: Path) -> None:
    """30,000 leaves wait and the limit is 1,000: signing and the check at a start stay under a fixed limit."""
    d = root / "memory"
    with limit(1000):
        s = fresh(d)
        for i in range(0, 30_000, 500):
            s.append("t1", [doc(k // 2, k) for k in range(i, i + 500)], T0)
        peaks = []
        for what in (lambda: drain(s), lambda: fresh(d)):
            gc.collect()
            tracemalloc.start()
            try:
                what()
                peaks.append(tracemalloc.get_traced_memory()[1])
            finally:
                tracemalloc.stop()
            fault_disk.close_logs()
        check(max(peaks) < 6 * MiB, f"30 steps of 1,000 leaves stay under 6 MiB (signing, start check: {peaks} bytes)")


def test_the_root_of_a_step_is_checked(root: Path) -> None:
    """`root_after` on its own: it takes neither the start nor a leaf from the files without a check."""
    leaves = [sealing.leaf_hash(b"%d" % i) for i in range(200)]
    tree = sealing.MerkleLog.from_leaf_hashes(leaves[:150])
    signed = sealing.MerkleLog.from_leaf_hashes(leaves[:100]).root()
    s = fresh(root / "root")
    log = s.tenant("t1")
    log.append(leaves)
    log.sync()
    check(log.log.root_after(100, signed, 150, 20) == tree.root(), "the root of a step is the reference's")
    check(log.log.root_after(0, sealing.EMPTY_ROOT, 150, 20) == tree.root(), "also without a checkpoint before it")
    # the last node that 64 leaves complete is the first of the frontier at 100
    for name, at in (("nodes.bin", tile_store.interior_count(64) * 32 - 1), ("leaves.bin", 120 * 32)):
        path = log.dir / name
        good = path.read_bytes()
        bad = bytearray(good)
        bad[at] ^= 1
        path.write_bytes(bad)
        for what, given in (("checked", log.log.checked_leaves), ("not checked", None)):
            if given is None and name == "leaves.bin":
                continue                                   # nothing but this check covers a leaf
            fake = given or (lambda ranges: leaves.__getitem__)
            with mock.patch.object(tile_store.DiskTree, "checked_leaves", lambda self, r, fake=fake: fake(r)):
                try:
                    log.log.root_after(100, signed, 150, 20)
                    check(False, f"a changed {name} gives a root to sign (leaves {what})")
                except tile_store.TreeReadError:
                    pass
        path.write_bytes(good)
    fault_disk.close_logs()


def test_a_stale_step_is_not_written(root: Path) -> None:
    with limit(50):
        s = fresh(root / "stale")
        s.append("t1", [doc(i) for i in range(30)], T0)
        log = s.tenant("t1")
        prep = log.prepare_checkpoint()
        assert prep is not None and prep.root is not None
        s.append("t1", [doc(i) for i in range(30, 40)], T0)
        body = sealing.checkpoint_body_v2(tenant_id="t1", kind="regular", store=s.store_kind, tree_size=30,
                                          root_hash=prep.root.hex(), time_ms=T0, key_id=K1.key_id,
                                          map_root=prep.delta.root_hash.hex(), map_size=prep.delta.size, map_from=0)
        try:
            log.write_checkpoint(body, K1.sign(body), prep)
            check(False, "a checkpoint that leaves out leaves without a full step is written")
        except ValueError as exc:
            check("stale" in str(exc), f"refused as stale ({exc})")
        s.append("t1", [doc(i) for i in range(40, 240)], T0)
        check(len(log.index.cuts) == 4, "a cut per 50 waiting leaves")
        drain(s, T0 + 60_000)
        check(not log.index.cuts and s.pending("t1") == 0, "a signed cut is dropped")
    fault_disk.close_logs()


def test_after_a_v1_checkpoint(root: Path) -> None:
    """A v1 checkpoint applies no inputs: the next one starts at the index, and never signs a smaller tree."""
    with limit(50):
        s = fresh(root / "v1")
        inputs = [doc(i) for i in range(170)]
        s.append("t1", inputs[:120], T0)
        log = s.tenant("t1")
        body = sealing.checkpoint_body(tenant_id="t1", kind="regular", store=s.store_kind, tree_size=120,
                                       root_hash=log.log.root().hex(), time_ms=T0, key_id=K1.key_id)
        log.write_checkpoint(body, K1.sign(body))
        s.append("t1", inputs[120:], T0)
        cps = drain(s, T0 + 60_000)
        check([c["tree_size"] for c in cps] == [150, 170], f"the steps go on after it ({[c['tree_size'] for c in cps]})")
        check(all(signs_the_reference(c, inputs, [sealing.leaf_hash(x) for x in inputs]) for c in cps), "with the right roots")
    fault_disk.close_logs()


def test_the_service_says_that_more_waits(root: Path) -> None:
    class Bus:
        def produce(self, *a, **kw):
            pass

    with limit(50):
        s = fresh(root / "service", every_leaves=50)
        service = svc.SealerService(s, Bus(), clock=lambda: T0)
        s.append("t1", [doc(i) for i in range(170)], T0)
        got = [(service.tick()["written"], service.backlog) for _ in range(5)]
        check(got == [(1, True), (1, True), (1, False), (1, False), (0, False)], f"it says when more waits ({got})")
    fault_disk.close_logs()


def test_the_value(root: Path) -> None:
    """10,000, the leaf limit of the policy: the memory figures in INTERFACE.md and the thresholds in ADR-013 are for it."""
    check(seal_index.MAX_CHECKPOINT_LEAVES == 10_000 == sl.CHECKPOINT_EVERY_LEAVES,
          "the limit is 10,000 leaves, as many as the policy waits for")
    s = fresh(root / "value")
    for i in range(0, 10_001, 500):
        s.append("t1", [doc(k) for k in range(i, min(i + 500, 10_001))], T0)
    check([c["tree_size"] for c in drain(s, T0 + 60_000)] == [10_000, 10_001], "10,001 leaves take two checkpoints")
    fault_disk.close_logs()


def test_catchup_while_leaves_arrive(root: Path) -> None:
    """A long catch-up does not wait a minute per part because new leaves come in, and other tenants keep their turn."""
    class Bus:
        def produce(self, *a, **kw):
            pass

    d, clock = root / "catchup-busy", [T0]
    inputs = [doc(i) for i in range(1000)]
    with limit(50):
        s = fresh(d)
        s.append("t1", inputs, T0)
        s.tenant("t1").sync()
        (log_store.tenant_dir(d, "t1") / st.INPUTS).unlink()
        fault_disk.accept(d, sl.KeyMap(K1, its.verifier(K1)))
        service = svc.SealerService(fresh(d, every_leaves=50), Bus(), clock=lambda: clock[0])
        s = service.sealer
        while s.pending("t1"):
            service.tick()
        clock[0] += 1000
        got = s.add_catchup("t1", [(i, inputs[i]) for i in range(999, -1, -1)], clock[0])
        check(set(got) == {"accepted"}, "the catch-up lines are accepted")
        s.append("t2", [sealing.doc_leaf_input("t2", "event", "a", sha(1))], clock[0])
        map_from, n, start, said = [], 0, clock[0], []
        while clock[0] - start < 60_000:                   # a new leaf before every tick, one tick a second
            n += 1
            s.append("t1", [doc(f"new{n}")], clock[0])
            before = len(s.tenant("t1").checkpoints)
            service.tick()
            if len(s.tenant("t1").checkpoints) > before:
                map_from.append(s.tenant("t1").checkpoints[-1]["map_from"])
                said.append(service.backlog)
            clock[0] += 1000
        check(map_from == list(range(950, -1, -50)), f"one part per tick, although leaves arrive ({map_from})")
        check(said == [True] * 19 + [False], f"and the timer goes on at once while a full part waits ({said})")
        service.tick()
        check(s.pending("t2") == 0, "the other tenant is signed when its minute is over")
    fault_disk.close_logs()


def test_cuts_are_not_read_through_a_link(root: Path) -> None:
    """The pass that finds the cuts opens `inputs.log` itself. Linux: Windows has no O_NOFOLLOW."""
    if not hasattr(os, "O_NOFOLLOW"):
        return
    s = fresh(root / "link")
    s.append("t1", [doc(i) for i in range(20)], T0)
    log = s.tenant("t1")
    log.sync()
    index = log.index.fresh()
    with open(log.dir / "leaves.bin", "rb") as leaves:
        check(index.scan_rest(20, leaves)["forward_end"] == 20, "the lines are read")
        path = log.dir / st.INPUTS
        path.rename(root / "elsewhere")
        path.symlink_to(root / "elsewhere")
        try:
            index.scan_rest(20, leaves)
            check(False, "inputs.log was read through a link")
        except OSError as exc:
            check(exc.errno == errno.ELOOP, f"refused as a link ({exc!r})")
    fault_disk.close_logs()


def test_the_loop_goes_on(root: Path) -> None:
    waits: list[float] = []

    class Service:
        backlog = True
        ticks = 0

        def tick(self):
            self.ticks += 1
            if self.ticks == 4:
                self.backlog = False
            if self.ticks == 6:
                raise OSError("made up")

    class Stop(threading.Event):
        def wait(self, timeout=None):
            waits.append(timeout)
            return len(waits) == 7

    ws10.tick_loop(cast(svc.SealerService, Service()), Stop(), 5.0)
    check(all(w < 1 for w in waits[:3]) and waits[3:] == [5.0] * 4,
          f"with more to sign the loop goes on, otherwise it waits for the next tick ({waits})")


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="checkpoint-limit-"))
    try:
        for name, fn in sorted(globals().items()):
            if name.startswith("test_") and callable(fn):
                try:
                    fn(root)
                except Exception as exc:  # noqa: BLE001 -- a crash is a failure, and the others still run
                    check(False, f"{name} raised {type(exc).__name__}: {exc}")
    finally:
        fault_disk.close_logs()
        shutil.rmtree(root, ignore_errors=True)
    if FAILS:
        print(f"[FAIL] ws10 checkpoint limit: {len(FAILS)} checks failed")
        return 1
    print("[OK] ws10 checkpoint limit: a backlog is signed in steps, each one the reference's roots, every proof verifies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
