"""WS-10 tile store tests (ADR-013: the sealer's tree and checkpoints on disk).

Signing uses `insecure_test_signer.InsecureTestSigner` (TEST ONLY, an HMAC), as
in test_sealer_core.py.

Covers:
  1. Same hashes as the in-memory reference (`shared.sealing.MerkleLog`): the
     `nodes.bin` layout and offsets, the root of every size, and every inclusion
     and consistency proof up to 33 leaves (two power-of-two boundaries) and at 70.
     Leaves read back for a checkpoint (`checked_leaves`): every range gives its
     leaves; over any changed leaf or node, those same leaves or an error.
  2. Restart: a log reopened from disk has the same size, roots, proofs and
     checkpoints, and `nodes.bin` is left alone when it is right.
  3. Repair at open: `nodes.bin` missing (a log written before the store), cut,
     too long, or with a changed hash is rebuilt from `leaves.bin`, leaving no
     temporary file. A log that is refused is left as it was found (no
     `nodes.bin` written, no temporary file).
  4. Checkpoints read from the file: indexing, slicing and iteration match what
     was written; one offset per 256 lines is kept; a line changed on disk after
     open is refused when read back.
  5. Bounded memory (tracemalloc):
     - an open log holds the same few hashes at 40,000 and 160,000 leaves;
     - reopening the larger log peaks no higher than reopening the smaller one
       (both stream through the same 1 MiB read buffer);
     - appending 50,000 more leaves leaves memory where it was;
     - the reference in-memory tree for the same 160,000 leaves takes over
       four times that peak.
  6. The service across a restart: the dedupe map comes from one bulk read and
     catches a redelivery after the restart; a lost publish watermark
     republishes at most PUBLISH_MAX_PER_TICK checkpoints per tick, in order.

Run: python services/ws10-sealer/test_tile_store.py
"""
from __future__ import annotations

import gc
import hashlib
import os
import sys
import tracemalloc
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("BUS_BACKEND", "memory")

from shared import sealing  # noqa: E402
from shared.bus import Bus  # noqa: E402

import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402
from fault_disk import temp_store  # noqa: E402
import service as svc  # noqa: E402
import tile_store  # noqa: E402

FAILS: list[str] = []
K1 = its.InsecureTestSigner(b"deployment-key")
T0 = 1_750_000_000_000
MiB = 1 << 20


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def keys() -> sl.KeyMap:
    return sl.KeyMap(K1, its.verifier(K1))


def fresh(root: Path, **kw) -> sl.Sealer:
    return sl.Sealer(root, keys(), allow_test_signer=True, **kw)


def hashes(n: int, start: int = 0) -> list[bytes]:
    return [hashlib.sha256(b"leaf-%d" % i).digest() for i in range(start, start + n)]


def open_log(root: Path, tenant: str = "t1") -> log_store.TenantLog:
    return log_store.TenantLog(root, tenant, its.verifier(K1), lambda: K1)


# --- 1. same hashes as the reference --------------------------------------------

def test_layout_and_proofs_match_reference():
    with temp_store() as tmp:
        log = open_log(Path(tmp))
        ref = sealing.MerkleLog()
        hs = hashes(70)
        for i, h in enumerate(hs):
            log.append([h])
            ref.append_hash(h)
            n = i + 1
            check(log.log.root() == ref.root(), f"root after {n} leaves")
        nodes = (log.dir / log_store.NODES).read_bytes()
        expected = b"".join(ref._levels[h][i] for h, i in _completion_order(70))
        check(nodes == expected, "nodes.bin holds every interior node in completion order")
        check(len(nodes) == tile_store.interior_count(70) * 32, "nodes.bin size is n - popcount(n) hashes")
        for h in range(1, len(ref._levels)):
            for i, node in enumerate(ref._levels[h]):
                off = tile_store.node_offset(h, i)
                if nodes[off:off + 32] != node:
                    check(False, f"node_offset({h}, {i}) points at its node")
        bad = 0
        for n in list(range(0, 34)) + [70]:
            if log.log.root(n) != ref.root(n):
                bad += 1
            for m in range(0, n + 1):
                if log.log.consistency_proof(m, n) != ref.consistency_proof(m, n):
                    bad += 1
            for i in range(n):
                if log.log.inclusion_proof(i, n) != ref.inclusion_proof(i, n):
                    bad += 1
        check(bad == 0, f"every root, inclusion and consistency proof up to 33 leaves and at 70 matches the reference "
                        f"({bad} differ)")
        check(log.log.leaf_hashes(10, 20) == hs[10:20] and log.log.leaf_hash_at(69) == hs[69], "leaf reads")
        check(log.log.frontier_hashes() == bin(70).count("1"), "in memory: one hash per set bit of the size")


def _completion_order(n: int) -> list[tuple[int, int]]:
    order = []
    for k in range(1, n + 1):
        tz = (k & -k).bit_length() - 1
        for h in range(1, tz + 1):
            order.append((h, (k >> h) - 1))
    return order


def test_checked_leaves():
    """Every pair of ranges gives its own leaves; with one bit of any leaf or
    node changed on disk, a read is refused or still gives the right leaves."""
    def read(log: log_store.TenantLog, ranges: list[tuple[int, int]]) -> list[bytes] | None:
        try:
            leaf = log.log.checked_leaves(ranges)
        except tile_store.TreeReadError:
            return None
        return [leaf(i) for lo, hi in ranges for i in range(lo, hi)]

    with temp_store() as tmp:
        hs = hashes(23)
        for n in (1, 2, 3, 7, 8, 13, 23):
            log = open_log(Path(tmp), f"t{n}")
            log.append(hs[:n])
            cuts = range(n + 1)
            ranges = [[(a, b)] for a in cuts for b in cuts if a < b]
            ranges += [[(a, b), (c, d)] for a in cuts for b in cuts for c in cuts for d in (n,) if a < b <= c < d]
            bad = sum(read(log, r) != [h for lo, hi in r for h in hs[lo:hi]] for r in ranges)
            check(bad == 0, f"{n} leaves: {bad} of {len(ranges)} reads of unchanged files are wrong or refused")
        for name in (log_store.LEAVES, log_store.NODES):
            path = log.dir / name
            good = path.read_bytes()
            refused = wrong = missed = 0
            for at in range(len(good) // 32):
                path.write_bytes(_flip(good, at * 32 + at % 32))
                for r in ([(20, 23)], [(5, 12)], [(3, 9), (17, 23)]):
                    got = read(log, r)
                    refused += got is None
                    wrong += got is not None and got != [h for lo, hi in r for h in hs[lo:hi]]
                    missed += name == log_store.LEAVES and got is not None and any(lo <= at < hi for lo, hi in r)
            path.write_bytes(good)
            check(wrong == 0 and missed == 0 and refused > 0,
                  f"a changed bit in {name}: {wrong} wrong leaves given out, {missed} changed leaves not refused "
                  f"({refused} refused)")
            path.unlink()
            check(read(log, [(5, 12)]) is None, f"{name} gone: refused")
            path.write_bytes(good)
        leaf = log.log.checked_leaves([(5, 9)])
        try:
            leaf(9)
            check(False, "a leaf outside the ranges is not given out")
        except tile_store.TreeReadError:
            pass
        check(log.log.checked_leaves([]) is not None, "no range: nothing is read")


# --- 2. restart ------------------------------------------------------------------

def test_restart_restores_everything():
    with temp_store() as tmp:
        root = Path(tmp)
        s = fresh(root)
        hs = hashes(1000)
        for b in range(0, 1000, 100):
            s.tenant("t1").append(hs[b:b + 100])
            if b % 300 == 0 and b < 900:
                s.checkpoint("t1", T0 + b)
        log = s.tenant("t1")
        log.sync()
        size, root_now, cps = log.size, log.log.root(), [(c["tree_size"], c["root_hash"]) for c in log.checkpoints]
        proof = log.log.consistency_proof(cps[0][0], cps[-1][0])
        s2 = fresh(root)
        log2 = s2.tenant("t1")
        check(log2.size == size and log2.log.root() == root_now, "a restart restores the size and the root")
        check([(c["tree_size"], c["root_hash"]) for c in log2.checkpoints] == cps, "and every checkpoint, in order")
        check(log2.log.consistency_proof(cps[0][0], cps[-1][0]) == proof, "and the same proofs")
        check(log2.nodes_rebuilt == 0 and log2.repairs == [], "nodes.bin is left alone when it is right")
        check(s2.pending("t1") == 300 and s2.due("t1", T0), "uncovered leaves are due at once after the restart")
        cp = s2.checkpoint("t1", T0 + 10_000)
        check(cp["tree_size"] == 1000 and fresh(root).tenant("t1").last_checkpoint["root_hash"] == cp["root_hash"],
              "a checkpoint cut after the restart verifies at the next one")


# --- 3. repair at open -------------------------------------------------------------

def _build(root: Path, n: int = 500) -> tuple[bytes, bytes]:
    s = fresh(root)
    s.tenant("t1").append(hashes(n))
    s.checkpoint("t1", T0)
    log = s.tenant("t1")
    return log.log.root(), (log.dir / log_store.NODES).read_bytes()


def test_nodes_repaired_at_open():
    cases = {
        "missing (a log written before the store)": lambda p: p.unlink(),
        "cut": lambda p: p.write_bytes(p.read_bytes()[:-100]),
        "too long": lambda p: p.write_bytes(p.read_bytes() + b"\x00" * 64),
        "a changed hash in the middle": lambda p: p.write_bytes(_flip(p.read_bytes(), 32 * 200 + 5)),
        "emptied": lambda p: p.write_bytes(b""),
    }
    for name, damage in cases.items():
        with temp_store() as tmp:
            root = Path(tmp)
            want_root, want_nodes = _build(root)
            nodes = log_store.tenant_dir(root, "t1") / log_store.NODES
            damage(nodes)
            log = fresh(root).tenant("t1")
            check(log.log.root() == want_root and nodes.read_bytes() == want_nodes and log.nodes_rebuilt > 0,
                  f"nodes.bin {name}: rebuilt from leaves.bin at open")
            if name == "too long":
                check(log.nodes_rebuilt == 2, f"two extra hashes cut, counted once ({log.nodes_rebuilt})")
            if name == "emptied":
                n = tile_store.interior_count(500)
                check(log.nodes_rebuilt == n, f"an emptied nodes.bin counts each node once ({log.nodes_rebuilt}/{n})")
            check(not list(log.dir.glob(".*rebuild*")), f"nodes.bin {name}: no temporary file left")
            check(log.log.consistency_proof(250, 500) == sealing.MerkleLog.from_leaf_hashes(hashes(500))
                  .consistency_proof(250, 500), f"nodes.bin {name}: proofs right after the repair")


def test_refused_log_left_as_found():
    with temp_store() as tmp:
        root = Path(tmp)
        _build(root)
        d = log_store.tenant_dir(root, "t1")
        (d / log_store.NODES).unlink()
        leaves = d / log_store.LEAVES
        leaves.write_bytes(_flip(leaves.read_bytes(), 32 * 7))
        before = sorted((p.name, p.stat().st_size) for p in d.iterdir())
        try:
            fresh(root)
            check(False, "a changed leaf is refused at open")
        except log_store.LogIntegrityError as exc:
            check("do not match" in str(exc), f"a changed leaf is refused at open ({exc})")
        check(sorted((p.name, p.stat().st_size) for p in d.iterdir()) == before,
              "a refused log is left as it was found: no nodes.bin, no temporary file")


def _flip(b: bytes, i: int) -> bytes:
    return b[:i] + bytes([b[i] ^ 0xFF]) + b[i + 1:]


# --- 4. checkpoints read from the file -------------------------------------------------

def test_checkpoints_from_file():
    saved = log_store.CheckpointIndex.MARK_EVERY
    log_store.CheckpointIndex.MARK_EVERY = 16             # 100 lines cross 6 marks (256 in the service)
    try:
        _checkpoints_from_file()
    finally:
        log_store.CheckpointIndex.MARK_EVERY = saved


def _checkpoints_from_file():
    with temp_store() as tmp:
        root = Path(tmp)
        s = fresh(root, every_leaves=1)
        written = []
        for i in range(100):
            s.tenant("t1").append(hashes(1, i))
            written.append(s.checkpoint("t1", T0 + i)["tree_size"])
        for log in (s.tenant("t1"), fresh(root).tenant("t1")):
            cps = log.checkpoints
            check(len(cps) == 100 and [c["tree_size"] for c in cps] == written, "iteration reads every checkpoint")
            check(cps[0]["tree_size"] == 1 and cps[50]["tree_size"] == 51 and cps[-1]["tree_size"] == 100
                  and cps[-2]["tree_size"] == 99, "indexing")
            check([c["tree_size"] for c in cps[15:18]] == [16, 17, 18] and cps[98:] == [cps[98], cps[99]],
                  "slicing across a mark")
            check(len(cps._marks) == 7, f"one offset per MARK_EVERY lines in memory ({len(cps._marks)})")
        log = fresh(root).tenant("t1")
        path = log.dir / log_store.CHECKPOINTS
        original = path.read_bytes()
        lines = original.split(b"\n")
        j = lines[10].rindex(b'"') - 1                     # last hex digit of the signature
        lines[10] = lines[10][:j] + (b"1" if lines[10][j:j + 1] != b"1" else b"2") + lines[10][j + 1:]
        path.write_bytes(b"\n".join(lines))
        try:
            log.checkpoints[10]
            check(False, "a line changed on disk after open is refused when read back")
        except log_store.LogIntegrityError:
            pass
        path.write_bytes(original)
        log = fresh(root).tenant("t1")                    # lines 21 and 22 swapped after open:
        lines = original.split(b"\n")             # each still a valid signed checkpoint
        lines[20], lines[21] = lines[21], lines[20]
        path.write_bytes(b"\n".join(lines))
        try:
            list(log.checkpoints.iter_from(18, 25))
            check(False, "checkpoints reordered on disk after open are refused when read back")
        except log_store.LogIntegrityError as exc:
            check("out of order" in str(exc), f"reordered read-back names the line ({exc})")


def test_equal_size_checkpoints_read_back():
    """Open and read-back apply the same order rule: a size may repeat, never go back."""
    with temp_store() as tmp:
        root = Path(tmp)
        s = fresh(root)
        s.tenant("t1").append(hashes(5))
        s.checkpoint("t1", T0)
        s.checkpoint("t1", T0 + 1)                         # same size, a later time
        log = fresh(root).tenant("t1")
        sizes = [c["tree_size"] for c in log.checkpoints.iter_from(0)]
        check(sizes == [5, 5], f"two checkpoints at one size open and read back ({sizes})")


# --- 5. bounded memory -------------------------------------------------------------------

def _measure(fn):
    gc.collect()
    tracemalloc.start()
    try:
        base = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        out = fn()
        cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return out, cur - base, peak - base


def _grow(root: Path, n: int) -> None:
    s = fresh(root)
    log = s.tenant("t1")
    for b in range(0, n, 5000):
        log.append(hashes(5000, b))
    s.checkpoint("t1", T0)


def test_memory_bounded():
    with temp_store() as a, temp_store() as b:
        small, big = Path(a), Path(b)
        _grow(small, 40_000)                              # both files exceed the 1 MiB read buffer
        _grow(big, 160_000)
        log_s, held_s, peak_s = _measure(lambda: open_log(small))
        log_b, held_b, peak_b = _measure(lambda: open_log(big))
        check(log_s.size == 40_000 and log_b.size == 160_000, "both logs reopen")
        check(held_b < 64 * 1024 and held_b - held_s < 16 * 1024,
              f"an open log holds the same few KiB at 40,000 and 160,000 leaves ({held_s} / {held_b} bytes)")
        check(peak_b < 3 * MiB and peak_b - peak_s < 64 * 1024,
              f"reopening 4x more leaves peaks no higher (1 MiB read buffer) ({peak_s} / {peak_b} bytes)")
        log = log_b

        def more():
            for i in range(160_000, 210_000, 5000):
                log.append(hashes(5000, i))
        _, held_more, peak_more = _measure(more)
        check(log.size == 210_000 and held_more < 16 * 1024 and peak_more < 2 * MiB,
              f"appending 50,000 leaves leaves memory where it was ({held_more} bytes held, {peak_more} peak)")
        hs = hashes(160_000)
        ref, ref_held, _ = _measure(lambda: sealing.MerkleLog.from_leaf_hashes(hs))
        check(ref.size == 160_000 and ref_held > 4 * peak_b,
              f"the in-memory reference holds {ref_held // MiB} MiB for the same 160,000 leaves, "
              f"the disk tree peaks at {peak_b // 1024} KiB to reopen them")


def test_checkpoint_leaves_nothing_for_the_garbage_collector():
    """A finished checkpoint frees its data at once. Data in a reference cycle waits for a full pass of
    Python's cyclic garbage collector, which looks at the number of objects and not at their size: under
    load the process then grows by hundreds of megabytes before one comes."""
    clock = [T0]
    with temp_store() as tmp:
        service = svc.SealerService(fresh(Path(tmp)), Bus(), clock=lambda: clock[0])

        def seal(first: int) -> None:                      # one new document and one new version of it per pair
            check(not any(service.handle_batch([dict(_leaf_msg(i), doc_id=f"e{i // 2}") for i in range(first, first + 400)])),
                  "the leaves are acked")
            clock[0] += 60_000
            check(service.tick()["written"] == 1, "one checkpoint per round")

        seal(0)                                            # what is set up once does not count
        gc.collect()
        gc.disable()
        try:
            for i in range(1, 5):
                seal(400 * i)
            gc.set_debug(gc.DEBUG_SAVEALL)                 # keep what only the collector can free, to name it
            gc.collect()
            left = list(gc.garbage)
        finally:
            gc.set_debug(0)
            gc.garbage.clear()
            gc.enable()
        ours = [o for o in left if getattr(o, "__module__", None) in ("seal_index", "tile_store", "log_store", "sealer", "service")]
        names = sorted({getattr(o, "__qualname__", type(o).__name__) for o in ours})
        data = sum(len(b) for o in left if isinstance(o, (list, tuple)) for b in o if isinstance(b, bytes))
        check(not ours and data == 0, f"four checkpoints left {len(left)} objects in reference cycles, with {data} bytes of "
                                      f"records and leaves: {names}")


def test_start_check_peak_over_many_checkpoints():
    """The full check at a start recomputes the map of every stored checkpoint. It needs the memory of one of them,
    not of all: a fixed limit over 30 checkpoints of 1,000 leaves."""
    clock = [T0]
    with temp_store() as tmp:
        service = svc.SealerService(fresh(Path(tmp)), Bus(), clock=lambda: clock[0])
        for r in range(30):
            service.handle_batch([dict(_leaf_msg(i), doc_id=f"e{i // 2}") for i in range(r * 1000, r * 1000 + 1000)])
            clock[0] += 60_000
            service.tick()
        log, held, peak = _measure(lambda: open_log(Path(tmp)))
        check(log.size == 30_000 and len(log.checkpoints) == 30, "the log reopens with its 30 checkpoints")
        check(peak < 6 * MiB and held < 1 * MiB,
              f"the start check of 30 checkpoints stays under 6 MiB and holds under 1 MiB after it ({peak} peak, {held} held, bytes)")


# --- 6. the service across a restart --------------------------------------------------------

def _leaf_msg(i: int) -> dict:
    return {"v": 1, "tenant_id": "t1", "doc_type": "event", "doc_id": f"e{i}",
            "doc_sha256": hashlib.sha256(b"%d" % i).hexdigest(), "recorded_at_ms": T0}


def test_service_restart():
    saved = svc.PUBLISH_MAX_PER_TICK
    svc.PUBLISH_MAX_PER_TICK = 50                          # 500 in the service
    try:
        _service_restart()
    finally:
        svc.PUBLISH_MAX_PER_TICK = saved


def _service_restart():
    with temp_store() as tmp:
        root = Path(tmp)
        bus = Bus()
        clock = [T0]
        service = svc.SealerService(fresh(root, every_leaves=1), bus, dedupe_window=50, clock=lambda: clock[0])
        results = []
        for i in range(0, 120):
            results += service.handle_batch([_leaf_msg(i)])
            service.sealer.tick(clock[0])
        check(results == [None] * 120, "every leaf sealed and acked")
        log = service.sealer.tenant("t1")
        check(log.size == 120 and len(log.checkpoints) == 120, f"120 leaves, 120 checkpoints ({log.size})")
        (log.dir / log_store.PUBLISHED).unlink(missing_ok=True)
        # restart
        service2 = svc.SealerService(fresh(root, every_leaves=1), bus, dedupe_window=50, clock=lambda: clock[0])
        check(len(service2._dedupe["t1"]) == 50 and list(service2._dedupe["t1"].values())[-1] == 119,
              "the dedupe map is rebuilt from the last 50 leaves on disk")
        service2.handle_batch([_leaf_msg(119)])
        check(service2.sealer.tenant("t1").size == 120, "a redelivery after the restart is a duplicate")
        consumed = []
        for _ in range(4):
            consumed.append(service2.tick()["published"])
        check(consumed == [50, 50, 20, 0],
              f"a lost watermark republishes {svc.PUBLISH_MAX_PER_TICK} per tick, then the rest ({consumed})")
        msgs = [m.payload for m in bus.consume(svc.TOPIC_CHECKPOINTS, group="t")]
        sizes = [m["tree_size"] for m in msgs][-120:]
        check(sizes == list(range(1, 121)), "in order, none skipped")
        last = msgs[-1]
        ok = sealing.verify_consistency(last["prev_tree_size"], last["tree_size"],
                                        bytes.fromhex(msgs[-2]["root_hash"]), bytes.fromhex(last["root_hash"]),
                                        sealing.proof_from_hex(last["consistency_proof"]))
        check(ok, "the consistency proof from the disk tree verifies")


def bench(n: int) -> None:
    """`python services/ws10-sealer/test_tile_store.py --bench 1000000`: build an
    n-leaf log, reopen it (every checkpoint re-verified) and print the time and
    the tracemalloc peak; then the service's fast open (`fast=True`) and its
    background `verify_files`.

    Measures BARE HASHES only: no leaf inputs, so no per-document index (map,
    ADR-013 Amendment 1) is built or verified. Its times do not hold for a log
    of documents; use `--bench-docs` for those."""
    import time
    with temp_store() as tmp:
        root = Path(tmp)
        s = fresh(root)
        log = s.tenant("t1")
        for b in range(0, n, 10_000):                 # one checkpoint per 10,000 leaves, as the policy cuts
            log.append(hashes(min(10_000, n - b), b))
            s.checkpoint("t1", T0 + b)
        sizes = {p.name: p.stat().st_size for p in log.dir.iterdir()}
        t = time.perf_counter()
        open_log(root)
        took = time.perf_counter() - t
        _, held, peak = _measure(lambda: open_log(root))
        print(f"[bench] {n} leaves: reopen {took:.1f} s; held {held // 1024} KiB, peak {peak // 1024} KiB; "
              f"files {sizes}")
        t = time.perf_counter()
        fast = log_store.TenantLog(root, "t1", its.verifier(K1), lambda: K1, fast=True)
        took_fast = time.perf_counter() - t
        t = time.perf_counter()
        res = fast.verify_files(fast.verify_job())
        took_verify = time.perf_counter() - t
        print(f"[bench] {n} leaves: fast open {took_fast * 1000:.0f} ms ({fast.open_mode}); "
              f"background verify {took_verify:.1f} s ({'ok' if res.ok else res.kind})")


def _evict(folder: Path) -> None:
    """Drop the folder's files from this machine's page cache (Linux). A cloud host may still hold them in its own."""
    for p in folder.iterdir():
        fd = os.open(p, os.O_RDONLY)
        try:
            os.fsync(fd)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)


def bench_docs(n: int, per: int, versions: int = 1, cold: bool = False) -> None:
    """`... test_tile_store.py --bench-docs 40000 [--per 10000] [--versions 1] [--cold]`: a log of n
    document leaves (leaf inputs, so the per-document map is built), `versions`
    leaves in a row per document id, one checkpoint per `per` leaves; then the fast open, its background `verify_files` without
    pauses, and a full open, each in CPU and wall time. `--cold` (Linux) drops the files from the page cache before
    the fast open and before the full open, and prints how much was read from the disk. The source of the
    start-time figures in the docs."""
    import time

    def disk_bytes() -> int:
        return int(Path("/proc/self/io").read_text().split("read_bytes:")[1].split()[0]) if cold else 0

    def timed(fn):
        r, c, w = disk_bytes(), time.process_time(), time.perf_counter()
        out = fn()
        took = f"cpu {time.process_time() - c:.2f} s, wall {time.perf_counter() - w:.2f} s"
        return out, took + (f", read from disk {(disk_bytes() - r) / 1e6:.1f} MB" if cold else "")

    with temp_store() as tmp:
        root = Path(tmp)
        s = fresh(root)
        for b in range(0, n, per):
            docs = [sealing.doc_leaf_input("t1", "event", f"{i // versions:036d}", hashlib.sha256(b"%d" % i).hexdigest())
                    for i in range(b, min(n, b + per))]
            s.append("t1", docs, T0 + b)
            s.checkpoint("t1", T0 + b)
        folder = s.tenant("t1").dir
        sizes = {p.name: p.stat().st_size for p in folder.iterdir()}
        if cold:
            _evict(folder)
        fast, t_open = timed(lambda: log_store.TenantLog(root, "t1", its.verifier(K1), lambda: K1, fast=True))
        res, t_verify = timed(lambda: fast.verify_files(fast.verify_job()))
        if cold:
            _evict(folder)
        full, t_full = timed(lambda: open_log(root))
        print(f"[bench-docs] {n} leaves, {versions} per document, {len(full.checkpoints)} checkpoints: open mode {fast.open_mode} "
              f"({t_open}); verify {'ok' if res.ok else res.kind} ({t_verify}); full open ({t_full}); "
              f"{sum(sizes.values()) / n:.0f} bytes/leaf, files {sizes}")


def main() -> int:
    if "--bench-docs" in sys.argv:
        per = int(sys.argv[sys.argv.index("--per") + 1]) if "--per" in sys.argv else 10_000
        versions = int(sys.argv[sys.argv.index("--versions") + 1]) if "--versions" in sys.argv else 1
        bench_docs(int(sys.argv[sys.argv.index("--bench-docs") + 1]), per, versions, "--cold" in sys.argv)
        return 0
    if "--bench" in sys.argv:
        bench(int(sys.argv[sys.argv.index("--bench") + 1]))
        return 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001
                FAILS.append(f"{name} raised {exc!r}")
                print(f"  [FAIL] {name} raised {exc!r}")
    if FAILS:
        print(f"[FAIL] ws10 tile store: {len(FAILS)} failure(s)")
        return 1
    print("[OK] ws10 tile store: same hashes and proofs as the in-memory reference, restart restores the log, "
          "nodes.bin rebuilt at open, refused log left as found, checkpoints read from the file, "
          "memory bounded at 4x the leaves (open, reopen, append), a checkpoint leaves no reference cycle, "
          "the start check needs the memory of one checkpoint, "
          "service dedupe and capped republish after a restart")
    return 0


if __name__ == "__main__":
    sys.exit(main())
