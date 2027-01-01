"""WS-10 per-document index tests (ADR-013 Amendment 1, WP-4b).

Covers:
- the map on disk equals the reference map (`shared.sealing.map_root`) after
  every checkpoint, documents updated many times included; every member and
  absence lookup read from disk (`shared.seal_tiles.IndexReader`) verifies
  against the signed `map_root`, and names the newest leaf;
- `map_from`: 0 for a new tenant, one above a gap, the index start for a log
  that existed before it;
- reopen (full and fast) restores the state, and later checkpoints still
  replay;
- tampering refused at the full open and by the background verify: a map
  byte, an input line, a catch-up line, the local pointers, a deleted
  inputs.log, a dropped input line;
- crash repairs: leaves past the stored inputs cut, input lines past the
  leaves cut, map records past the last checkpoint cut;
- the gap-free catch-up (owner answer 2): accepted in order, duplicates,
  forged receipts refused, a missing receipt stops it there, and the owner's
  case: a newer receipt deleted before the catch-up never yields a map entry
  that names the older version; restart in the middle; a checkpoint is due
  for catch-up lines alone; the service handler counts each outcome;
- `IndexReader.inputs_after`: a version WS-10 received but did not
  checkpoint yet is found; a line that does not match its leaf is not;
- a checkpoint never signs over a changed map record (section 8): an entry,
  an inner node's hash or pointer, a sibling's hash, the root record, a
  record replaced by another valid one, changed single bits; also after a
  restart, and through the service (`HALT`, health and metrics as after a
  failed verify, the next starts). What a cut does not read is pinned too;
- the reader refuses a changed record on its path, the root record included
  (section 9), and unchanged logs give the roots and `map.bin` bytes of the
  code before the check (section 10);
- a checkpoint never signs over a leaf or an input that changed on disk while
  it waited (section 11), new leaves and caught-up ones, through the service
  and after a restart; an I/O error is no verdict; random runs with gaps,
  catch-up, restarts, reopens and unfinished writes are never refused;
- a reopened log holds exactly what the open one had fsynced (section 12): a
  waiting entry changed or lost halts it, also before the start-up verify has
  run and after a reopen that failed; leaves never fsynced are cut; a stray
  byte, a torn or failed write, a failed fsync and a damaged `nodes.bin` do
  not halt it.

`python test_seal_index.py --bench [docs]` measures map growth and checkpoint
time (ADR-013 Amendment 1, owner answer 4 thresholds) instead.
"""
from __future__ import annotations

import hashlib
import json
import mmap
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing, tail_record  # noqa: E402

import fault_disk  # noqa: E402
import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import seal_index  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402
import tile_store  # noqa: E402

FAILS: list[str] = []
T0 = 1_750_000_000_000
K1 = its.InsecureTestSigner(b"deployment-key")
KEYS = sl.KeyMap(K1, its.verifier(K1))


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def raises(exc, fn, *a, **kw) -> str | None:
    try:
        fn(*a, **kw)
    except exc as e:
        return str(e)
    except Exception as e:  # noqa: BLE001 -- the wrong exception type is a failure
        print(f"  (raised {type(e).__name__}: {e})")
        return None
    return None


def fresh(root: Path, **kw) -> sl.Sealer:
    return sl.Sealer(root, sl.KeyMap(K1, its.verifier(K1)), allow_test_signer=True, **kw)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def doc(tenant: str, doc_id: str, version: int, doc_type: str = "event") -> bytes:
    return sealing.doc_leaf_input(tenant, doc_type, doc_id, sha(f"{doc_id}/v{version}"))


def lookup_ok(root: Path, tenant: str, cp: dict, key: bytes):
    """(verified, proof) for key in the map of checkpoint cp, read from disk."""
    pr = st.IndexReader(root, tenant).map_lookup(cp, key)
    ok = sealing.verify_map_lookup(key, pr["siblings"], pr["found"], pr["other"], bytes.fromhex(cp["map_root"]))
    return ok, pr


def latest(root: Path, tenant: str) -> dict:
    cp = st.IndexReader(root, tenant).latest_checkpoint()
    assert cp is not None
    return cp


tmp = Path(tempfile.mkdtemp(prefix="seal-index-"))


def bench(n_docs: int) -> None:
    """Measure: map.bin bytes per document and per checkpoint, checkpoint time."""
    root = tmp / "bench"
    s = fresh(root)
    rng = random.Random(4)
    per_cp = 600                                  # one checkpoint a minute at 10 leaves/s
    t_cp: list[float] = []
    now = T0
    written = 0
    while written < n_docs:
        batch = [doc("t1", f"e{written + i}", 0) for i in range(per_cp)]
        # a third of each batch re-seals an older document (a scored copy, an alert re-emission)
        batch += [doc("t1", f"e{rng.randrange(written + per_cp)}", 1) for _ in range(per_cp // 3)]
        s.append("t1", batch, now)
        t = time.perf_counter()
        s.checkpoint("t1", now)
        t_cp.append(time.perf_counter() - t)
        written += per_cp
        now += 60_000
    d = log_store.tenant_dir(root, "t1")
    mb = (d / st.MAP).stat().st_size
    cp = latest(root, "t1")
    live = 2 * cp["map_size"] * st.MAP_REC
    print(f"bench: {cp['map_size']} documents, {len(t_cp)} checkpoints of {per_cp + per_cp // 3} leaves")
    print(f"  map.bin {mb / 1e6:.1f} MB ({mb / cp['map_size']:.0f} B per document; live part about "
          f"{live / 1e6:.1f} MB), inputs.log {(d / st.INPUTS).stat().st_size / 1e6:.1f} MB")
    print(f"  checkpoint time: median {sorted(t_cp)[len(t_cp) // 2] * 1000:.1f} ms, "
          f"max {max(t_cp) * 1000:.1f} ms")
    t = time.perf_counter()
    fresh(root)                                   # the full open: re-hash every input, replay every checkpoint
    print(f"  full open (verify + replay of {len(t_cp)} checkpoints): {time.perf_counter() - t:.1f} s")
    per_day = mb / len(t_cp) * 1440
    print(f"  at one checkpoint a minute: map.bin grows about {per_day / 1e6:.0f} MB a day "
          f"(1 GB in about {1e9 / per_day:.1f} days)")


if "--bench" in sys.argv:
    n = int(sys.argv[sys.argv.index("--bench") + 1]) if len(sys.argv) > sys.argv.index("--bench") + 1 else 60_000
    bench(n)
    fault_disk.close_logs()
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0)

try:
    # --- 1. the map on disk equals the reference, every checkpoint ---------------
    root = tmp / "ref"
    s = fresh(root)
    rng = random.Random(1216)
    ref: dict[bytes, tuple[int, str]] = {}
    keys_of: dict[bytes, str] = {}
    leaf = 0
    now = T0
    for round_ in range(12):
        batch = []
        for _ in range(rng.randrange(1, 40)):
            did = f"e{rng.randrange(60)}"
            dtype = rng.choice(["event", "alert"])
            v = rng.randrange(5)
            batch.append(sealing.doc_leaf_input("t1", dtype, did, sha(f"{dtype}/{did}/v{v}")))
        idx = s.append("t1", batch, now)
        for i, x in zip(idx, batch):
            _, tenant, dtype, did, h = json.loads(x)
            k = sealing.map_key(tenant, dtype, did)
            ref[k] = (i, h)
            keys_of[k] = f"{dtype}/{did}"
        leaf += len(batch)
        s.checkpoint("t1", now)
        cp = latest(root, "t1")
        check(cp["scheme"] == sealing.CHECKPOINT_SCHEME_V2 and cp["map_from"] == 0,
              f"round {round_}: a v2 checkpoint, map_from 0 for a new tenant")
        check(cp["map_root"] == sealing.map_root(ref).hex() and cp["map_size"] == len(ref),
              f"round {round_}: the signed map root and size equal the reference map")
        bad = 0
        for k, (li, h) in ref.items():
            ok, pr = lookup_ok(root, "t1", cp, k)
            if not ok or pr["found"] != (li, h):
                bad += 1
        check(bad == 0, f"round {round_}: every document's lookup from disk verifies and names its newest leaf "
                        f"({bad} bad)")
        for i in range(3):
            k = hashlib.sha256(b"absent%d" % i).digest()
            ok, pr = lookup_ok(root, "t1", cp, k)
            check(ok and pr["found"] is None, f"round {round_}: an absent key reads absent, proven")
        now += 60_000
    check(len(ref) > 50, f"the test map is not trivial ({len(ref)} documents)")
    # a newer version re-sealed replaces the entry; an older leaf of the same document never does
    k = next(iter(ref))
    dtype, did = keys_of[k].split("/")
    old_li, old_h = ref[k]
    s.append("t1", [sealing.doc_leaf_input("t1", dtype, did, sha("newest"))], now)
    s.checkpoint("t1", now)
    cp = latest(root, "t1")
    ok, pr = lookup_ok(root, "t1", cp, k)
    check(ok and pr["found"] == (leaf, sha("newest")), "the newest leaf of a document is its map entry")

    # --- 2. reopen: full and fast; later checkpoints still replay ---------------------
    s2 = fresh(root)
    check(s2.tenant("t1").index.root_hash.hex() == cp["map_root"], "a full reopen replays to the signed root")
    s3 = fresh(root, defer_verify=True)
    t3 = s3.tenant("t1")
    check(t3.open_mode == "fast" and t3.index.root_hash.hex() == cp["map_root"] and t3.index.records > 0,
          f"a fast open loads the map state from the last checkpoint ({t3.open_mode}, {t3.fast_fallback})")
    res = t3.verify_files(t3.verify_job())
    check(res.ok, f"the background verify replays every checkpoint's map ({res.reason})")
    t3.vouched = True
    s3.append("t1", [doc("t1", "after-fast", 1)], now + 1)
    s3.checkpoint("t1", now + 1)
    check(fresh(root).tenant("t1").size == leaf + 2, "a checkpoint after a fast open replays at the next full open")

    # --- 3. map_from: a gap, and a log older than the index -----------------------------
    root = tmp / "gap"
    g = fresh(root)
    g.append("t1", [doc("t1", "a", 1), doc("t1", "b", 1)], T0)
    g.append("t1", [b"not a leaf input"], T0)                      # leaf 2: stored as a gap
    g.append("t1", [doc("t1", "a", 2), doc("t1", "c", 1)], T0)      # leaves 3, 4
    g.checkpoint("t1", T0)
    cp = latest(root, "t1")
    check(cp["map_from"] == 3, f"a leaf without a stored input is a gap: map_from is one above it ({cp['map_from']})")
    ok, pr = lookup_ok(root, "t1", cp, sealing.map_key("t1", "event", "b"))
    check(ok and pr["found"] == (1, sha("b/v1")),
          "a document seen only below the gap is in the map, but below map_from (the verifier: newest not proven)")
    ok, pr = lookup_ok(root, "t1", cp, sealing.map_key("t1", "event", "a"))
    check(ok and pr["found"] == (3, sha("a/v2")), "a document with a leaf above the gap is proven newest")
    check(fresh(root).tenant("t1").index.map_from_now() == 3, "map_from survives a reopen")

    def legacy_log(root: Path, docs: list[bytes]) -> sl.Sealer:
        """A log written before the index: its leaves have no stored input."""
        lg = fresh(root)
        lg.append("t1", docs, T0)
        lg.tenant("t1").sync()
        (log_store.tenant_dir(root, "t1") / st.INPUTS).unlink()
        fault_disk.accept(root, KEYS)            # starts the index at the current size
        return fresh(root)

    root = tmp / "legacy"
    docs = [doc("t1", "x", 1), doc("t1", "x", 2), doc("t1", "y", 1), doc("t1", "z", 1), doc("t1", "y", 2),
            doc("t1", "w", 1)]
    lg = legacy_log(root, docs)
    check(lg.tenant("t1").index.N == 6, "the index of an existing log starts at its size")
    lg.append("t1", [doc("t1", "z", 2)], T0 + 1)
    lg.checkpoint("t1", T0 + 1)
    cp = latest(root, "t1")
    check(cp["map_from"] == 6 and cp["map_size"] == 1, f"map_from = the index start; only leaf 6 is in the map ({cp})")
    ok, pr = lookup_ok(root, "t1", cp, sealing.map_key("t1", "event", "x"))
    check(ok and pr["found"] is None, "a document sealed only before the index has no map entry (proven absent)")

    # --- 4. the gap-free catch-up (owner answer 2) ---------------------------------------
    def receipts_of(docs: list[bytes]) -> list[tuple[int, bytes]]:
        return [(i, x) for i, x in enumerate(docs)]

    root = tmp / "catchup"
    c = legacy_log(root, docs)
    c.append("t1", [doc("t1", "z", 2)], T0 + 1)
    c.checkpoint("t1", T0 + 1)
    r = list(reversed(receipts_of(docs)))        # newest first: 5, 4, ..., 0
    out = c.add_catchup("t1", r[:3], T0 + 2)
    check(out == ["accepted"] * 3, f"catch-up records taken in order, newest first ({out})")
    check(c.add_catchup("t1", r[:2], T0 + 2) == ["duplicate"] * 2, "records already held are duplicates")
    forged = (2, sealing.doc_leaf_input("t1", "event", "y", sha("y/forged")))
    check(c.add_catchup("t1", [forged], T0 + 2) == ["refused"], "a receipt that does not match the leaf is refused")
    check(c.add_catchup("t1", [(0, docs[0])], T0 + 2) == ["gap"], "a record below the next needed leaf is a gap")
    check(c.due("t1", T0 + 2) is False and c.due("t1", T0 + 2 + sl.CHECKPOINT_EVERY_MS) is True,
          "catch-up lines alone make a checkpoint due one interval later")
    # restart in the middle of the catch-up: the frontier comes back from catchup.log
    c = fresh(root, defer_verify=True)
    tc = c.tenant("t1")
    check(tc.open_mode == "fast" and tc.index.frontier == 3, f"a fast open restores the frontier ({tc.index.frontier}, "
                                                             f"{tc.fast_fallback})")
    check(tc.verify_files(tc.verify_job()).ok, "the background verify accepts the catch-up lines")
    tc.vouched = True
    check(c.add_catchup("t1", r[3:], T0 + 3) == ["accepted"] * 3, "the rest of the catch-up after a restart")
    c.checkpoint("t1", T0 + 3)
    cp = latest(root, "t1")
    full = {}
    for i, x in enumerate(docs + [doc("t1", "z", 2)]):
        _, t, dt, di, h = json.loads(x)
        full[sealing.map_key(t, dt, di)] = (i, h)
    check(cp["map_from"] == 0 and cp["map_root"] == sealing.map_root(full).hex() and cp["map_size"] == len(full),
          "a complete catch-up: map_from 0, the map equals the one built from every leaf")
    ok, pr = lookup_ok(root, "t1", cp, sealing.map_key("t1", "event", "z"))
    check(ok and pr["found"] == (6, sha("z/v2")), "an older catch-up leaf never replaces a newer entry")
    check(fresh(root).tenant("t1").index.map_from_now() == 0, "the full open replays the catch-up checkpoint")

    # the owner's test: a newer receipt deleted before the catch-up
    root = tmp / "deleted-receipt"
    #          leaf 0: x v1      leaf 1: x v2 (its receipt is deleted)   leaves 2..3 other documents
    docs2 = [doc("t1", "x", 1), doc("t1", "x", 2), doc("t1", "y", 1), doc("t1", "z", 1)]
    d2 = legacy_log(root, docs2)
    d2.append("t1", [doc("t1", "w", 1)], T0 + 1)
    receipts = [rc for rc in reversed(receipts_of(docs2)) if rc[0] != 1]      # 3, 2, 0
    out = d2.add_catchup("t1", receipts, T0 + 2)
    check(out == ["accepted", "accepted", "gap"], f"the catch-up stops at the deleted receipt's leaf ({out})")
    d2.checkpoint("t1", T0 + 2)
    cp = latest(root, "t1")
    check(cp["map_from"] == 2, f"map_from stays above the gap ({cp['map_from']})")
    ok, pr = lookup_ok(root, "t1", cp, sealing.map_key("t1", "event", "x"))
    check(ok and pr["found"] is None,
          "the owner's test: with the newer receipt deleted, no map entry names the older version (x is absent)")
    for i in range(len(docs2) + 1):
        ok_entry = all(not (pr2["found"] and pr2["found"][0] == 0)
                       for pr2 in [lookup_ok(root, "t1", cp, sealing.map_key("t1", "event", n))[1]
                                   for n in ("x", "y", "z", "w")])
    check(ok_entry, "no map entry names leaf 0 at all")
    out = d2.add_catchup("t1", [(1, docs2[1]), (0, docs2[0])], T0 + 3)
    check(out == ["accepted", "accepted"], "the missing receipt found later closes the gap, in order")
    d2.checkpoint("t1", T0 + 3)
    cp = latest(root, "t1")
    ok, pr = lookup_ok(root, "t1", cp, sealing.map_key("t1", "event", "x"))
    check(cp["map_from"] == 0 and ok and pr["found"] == (1, sha("x/v2")),
          "once the gap is closed, the map names x's newer version, never the older one")

    # the service handler counts every outcome and acks
    root = tmp / "catchup-svc"
    sv = legacy_log(root, docs2)
    class NoBus:                                  # the catch-up produces nothing
        def produce(self, *a, **kw):
            raise AssertionError("the catch-up publishes nothing")
    service = svc.SealerService(sv, NoBus(), clock=lambda: T0)
    handler = svc.CatchupHandler(service)

    def msg(i, x, **kw):
        _, t, dt, di, h = json.loads(x)
        return {"v": 1, "tenant_id": t, "leaf_index": i, "doc_type": dt, "doc_id": di, "doc_sha256": h, **kw}
    acks = handler.handle_batch([msg(3, docs2[3]), msg(2, docs2[2]), msg(2, docs2[2]), msg(0, docs2[0]),
                                {"v": 2}, msg(5, docs2[0], tenant_id="nobody")])
    check(acks == [None] * 6, f"the catch-up handler acks every record it does not take ({acks})")
    cnt = service.counters
    check(service.metrics()["map_bytes"] == 0, "no checkpoint yet: map_bytes 0")
    check((cnt["catchup_accepted"], cnt["catchup_duplicate"], cnt["catchup_gap"], cnt["catchup_invalid"],
           cnt["catchup_no_log"]) == (2, 1, 1, 1, 1), f"and counts each outcome ({cnt})")

    # --- 5. inputs_after: received, not yet checkpointed -----------------------------------
    root = tmp / "pending"
    pd = fresh(root)
    pd.append("t1", [doc("t1", "p", 1)], T0)
    pd.checkpoint("t1", T0)
    pd.append("t1", [doc("t1", "p", 2), doc("t1", "q", 1)], T0 + 1)
    cp = latest(root, "t1")
    got = list(st.IndexReader(root, "t1").inputs_after(cp))
    check([(i, d[2], d[3]) for i, d in got] == [(1, "p", sha("p/v2")), (2, "q", sha("q/v1"))],
          f"inputs_after names the versions WS-10 received after the checkpoint ({got})")
    d = log_store.tenant_dir(root, "t1")
    raw = (d / st.INPUTS).read_bytes()
    (d / st.INPUTS).write_bytes(raw.replace(sha("q/v1").encode(), sha("q/forged").encode()))
    got = list(st.IndexReader(root, "t1").inputs_after(cp))
    check([i for i, _ in got] == [1], "an input line that does not match its leaf is not read as pending")
    (d / st.INPUTS).write_bytes(raw)

    # --- 6. tampering is refused at the full open and by the background verify -------------
    def tamper_case(name: str, mutate) -> None:
        root = tmp / f"tamper-{name}"
        tg = fresh(root)
        tg.append("t1", [doc("t1", f"d{i}", 1) for i in range(20)], T0)
        tg.checkpoint("t1", T0)
        tg.append("t1", [doc("t1", f"d{i}", 2) for i in range(5)], T0 + 1)
        tg.checkpoint("t1", T0 + 1)
        tl = tg.tenant("t1")
        job = tl.verify_job()
        mutate(log_store.tenant_dir(root, "t1"))
        res = tl.verify_files(job)
        check(not res.ok and res.kind == "log", f"{name}: the background verify refuses it ({res})")
        msg_ = raises(log_store.LogIntegrityError, fresh, root)
        check(msg_ is not None, f"{name}: the full open refuses it ({msg_})")

    def flip_map_byte(d: Path) -> None:
        b = bytearray((d / st.MAP).read_bytes())
        b[40] ^= 1
        (d / st.MAP).write_bytes(bytes(b))

    def edit_input(d: Path) -> None:
        t = (d / st.INPUTS).read_bytes()
        (d / st.INPUTS).write_bytes(t.replace(sha("d3/v1").encode(), sha("d3/edited").encode()))

    def edit_local(d: Path) -> None:
        lines = (d / "checkpoints.jsonl").read_bytes().split(b"\n")
        rec = json.loads(lines[0])
        rec["local"]["map_ptr"] -= 1
        lines[0] = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode()
        (d / "checkpoints.jsonl").write_bytes(b"\n".join(lines))

    def delete_inputs(d: Path) -> None:
        (d / st.INPUTS).unlink()

    def drop_input_line(d: Path) -> None:
        lines = (d / st.INPUTS).read_bytes().split(b"\n")
        del lines[5]
        (d / st.INPUTS).write_bytes(b"\n".join(lines))

    def swap_map_records(d: Path) -> None:
        b = (d / st.MAP).read_bytes()
        r = st.MAP_REC
        (d / st.MAP).write_bytes(b[r:2 * r] + b[:r] + b[2 * r:])

    for name, fn in [("a map byte", flip_map_byte), ("an input line", edit_input),
                     ("the local map pointer", edit_local), ("inputs.log deleted", delete_inputs),
                     ("an input line dropped", drop_input_line), ("two map records swapped", swap_map_records)]:
        tamper_case(name, fn)

    root = tmp / "tamper-catchup"
    tcu = legacy_log(root, docs)
    tcu.add_catchup("t1", list(reversed(receipts_of(docs)))[:4], T0)
    tcu.checkpoint("t1", T0)
    dd = log_store.tenant_dir(root, "t1")
    t = (dd / st.CATCHUP).read_bytes()
    (dd / st.CATCHUP).write_bytes(t.replace(b"\"y\"", b"\"Y\"", 1))
    check(raises(log_store.LogIntegrityError, fresh, root) is not None, "an edited catch-up line is refused at open")

    # --- 7. crash repairs -------------------------------------------------------------------
    root = tmp / "orphans"
    o = fresh(root)
    o.append("t1", [doc("t1", f"o{i}", 1) for i in range(4)], T0)
    o.checkpoint("t1", T0)
    o.append("t1", [doc("t1", f"o{i}", 2) for i in range(3)], T0)
    d = log_store.tenant_dir(root, "t1")
    lines = (d / st.INPUTS).read_bytes().split(b"\n")
    (d / st.INPUTS).write_bytes(b"\n".join(lines[:-3]) + b"\n")     # the last two inputs never reached the disk
    o = fresh(root)
    to = o.tenant("t1")
    check(to.size == 4 and any("3 leaves not covered by the tail record" in x for x in to.repairs),
          f"leaves of an unfinished batch are cut at open, and the repair is listed ({to.size}, {to.repairs})")
    o.append("t1", [doc("t1", "o9", 1)], T0 + 1)
    o.checkpoint("t1", T0 + 1)
    check(fresh(root).tenant("t1").size == 5, "after the cut the log takes leaves and checkpoints again")

    root = tmp / "inputs-past-leaves"
    ip = fresh(root)
    ip.append("t1", [doc("t1", f"i{i}", 1) for i in range(4)], T0)
    ip.checkpoint("t1", T0)
    ip.append("t1", [doc("t1", "i9", 1)], T0)
    d = log_store.tenant_dir(root, "t1")
    (d / "leaves.bin").write_bytes((d / "leaves.bin").read_bytes()[:4 * 32])   # the leaf never reached the disk
    ip = fresh(root)
    check(ip.tenant("t1").size == 4 and ip.tenant("t1").index.fwd_end == 4
          and any("input lines past the kept leaves" in x for x in ip.tenant("t1").repairs),
          f"input lines past the leaves are cut at open ({ip.tenant('t1').repairs})")

    root = tmp / "map-past-checkpoint"
    mp = fresh(root)
    mp.append("t1", [doc("t1", f"m{i}", 1) for i in range(4)], T0)
    mp.checkpoint("t1", T0)
    d = log_store.tenant_dir(root, "t1")
    with open(d / st.MAP, "ab") as f:
        f.write(st.map_record_entry(bytes(32), 9, sha("x")))
    mp = fresh(root)
    check(any("map records that no stored checkpoint covers" in x for x in mp.tenant("t1").repairs)
          and (d / st.MAP).stat().st_size == mp.tenant("t1").index.records * st.MAP_REC,
          "map records no checkpoint points at are cut at open")
    fb = fresh(root, defer_verify=True)
    check(fb.tenant("t1").open_mode == "fast", "after the repair the next start opens fast again")

    # --- 8. a checkpoint never signs over a map record that was changed on disk ----------------
    class CountingSigner:
        test_only = True
        key_id = K1.key_id

        def __init__(self) -> None:
            self.signed = 0

        def sign(self, body: bytes) -> bytes:
            self.signed += not body.startswith(tail_record.TAG)      # checkpoints, not tail records
            return K1.sign(body)

    D7 = sealing.map_key("t1", "event", "d7")

    class MapCase:
        """A log whose document d7 has version 2 (leaf 71) as its newest: the sealer, and
        what `map.bin` holds (`path`: the record numbers from the root to d7's entry;
        `old`: the entry of d7's version 1; `root1`: the root record of checkpoint 1)."""

        def __init__(self, name: str) -> None:
            self.root = tmp / f"mapcheck-{name}"
            self.signer = CountingSigner()
            self.keys = sl.KeyMap(self.signer, its.verifier(K1))
            self.s = self.open()
            self.s.append("t1", [doc("t1", f"d{i}", 1) for i in range(64)], T0)
            self.s.checkpoint("t1", T0)
            self.root1 = latest(self.root, "t1")["_local"]["map_ptr"]
            self.s.append("t1", [doc("t1", f"d{i}", 2) for i in range(10)], T0 + 1)
            self.s.checkpoint("t1", T0 + 1)
            self.cp = latest(self.root, "t1")
            self.dir = log_store.tenant_dir(self.root, "t1")
            self.map = self.dir / st.MAP
            self.good = self.map.read_bytes()
            self.recs = [self.good[i:i + st.MAP_REC] for i in range(0, len(self.good), st.MAP_REC)]
            self.path = [self.cp["_local"]["map_ptr"]]
            while (r := st.decode_map_record(self.recs[self.path[-1]], self.path[-1]))[0] == "inner":
                self.path.append(r[4] if sealing.key_bit(D7, len(self.path) - 1) else r[3])
            self.old = self.recs.index(st.map_record_entry(D7, 7, sha("d7/v1")))

        def open(self, **kw) -> sl.Sealer:
            return sl.Sealer(self.root, self.keys, allow_test_signer=True, **kw)

        def new_doc(self, where: str) -> str:
            """An unused document id whose key ends "on" d7's entry, or "beside" it (the
            other child of the same parent)."""
            same = len(self.path) - 1 if where == "on" else len(self.path) - 2
            for i in range(100_000):
                k = sealing.map_key("t1", "event", f"n{i}")
                if (all(sealing.key_bit(k, b) == sealing.key_bit(D7, b) for b in range(same))
                        and (where == "on" or sealing.key_bit(k, same) != sealing.key_bit(D7, same))):
                    return f"n{i}"
            raise AssertionError("no such id")

        def child(self, level: int, *, h: bytes | None = None, ptr: int | None = None, other: bool = False) -> bytes:
            """The inner record at `path[level]` with the hash or pointer of d7's side (or the other) changed."""
            _, lh, rh, lp, rp = st.decode_map_record(self.recs[self.path[level]], self.path[level])
            if bool(sealing.key_bit(D7, level)) != other:
                rh, rp = h or rh, rp if ptr is None else ptr
            else:
                lh, lp = h or lh, lp if ptr is None else ptr
            return st.map_record_inner(lh, rh, lp, rp)

        def write(self, changes: dict[int, bytes]) -> None:
            recs = list(self.recs)
            for n, rec in changes.items():
                recs[n] = rec
            tail = self.map.read_bytes()[len(self.good):]
            self.map.write_bytes(b"".join(recs) + tail)

        def d7(self) -> str:
            try:
                ok, pr = lookup_ok(self.root, "t1", latest(self.root, "t1"), D7)
            except st.TileError as exc:
                return f"d7's lookup is refused ({exc})"
            name = {sha("d7/v1"): "version 1", sha("d7/v2"): "version 2"}
            found = "absent" if pr["found"] is None else name.get(pr["found"][1], "another version")
            return f"the map says d7 is {found}, lookup verifies: {ok}"

    V1 = sealing.map_entry_hash(D7, 7, sha("d7/v1"))
    GAP = b"not a leaf input"                    # stored as a gap: a checkpoint with no map update
    changed: list[tuple[str, str, Callable[[MapCase], dict[int, bytes]]]] = [
        ("an entry set back to its older version", "on", lambda mc: {mc.path[-1]: mc.recs[mc.old]}),
        ("an entry replaced by another document's", "on", lambda mc: {
            mc.path[-1]: next(r for r in mc.recs if r[0] == 1 and r[1:33] != D7)}),
        ("two records swapped", "on", lambda mc: {mc.path[-1]: mc.recs[mc.old], mc.old: mc.recs[mc.path[-1]]}),
        ("a child hash of an inner node", "on", lambda mc: {mc.path[2]: mc.child(2, h=bytes(31) + b"\x01")}),
        ("a child pointer to an older record", "on", lambda mc: {mc.path[-2]: mc.child(-2 + len(mc.path), ptr=mc.old)}),
        ("a child pointer to no record", "on", lambda mc: {
            mc.path[-2]: mc.child(-2 + len(mc.path), ptr=st.MAP_NONE)}),
        ("a child pointer to no record, near the root", "on", lambda mc: {mc.path[1]: mc.child(1, ptr=st.MAP_NONE)}),
        ("a sibling set back, and its hash in the parent", "beside", lambda mc: {
            mc.path[-1]: mc.recs[mc.old], mc.path[-2]: mc.child(-2 + len(mc.path), h=V1)}),
        ("a sibling's hash in the parent", "beside", lambda mc: {mc.path[-2]: mc.child(-2 + len(mc.path), h=V1)}),
        ("the root record: the hash of one side", "on", lambda mc: {mc.path[0]: mc.child(0, h=V1, other=True)}),
        ("the root record of an older checkpoint", "on", lambda mc: {mc.path[0]: mc.recs[mc.root1]}),
        ("the root record, no map update", "gap", lambda mc: {mc.path[0]: mc.recs[mc.root1]}),
    ]
    for n, (what, where, change) in enumerate(changed):
        mc = MapCase(str(n))
        mc.write(change(mc))
        mc.s.append("t1", [GAP if where == "gap" else doc("t1", mc.new_doc(where), 1)], T0 + 2)
        before = (mc.dir / st.CHECKPOINTS).read_bytes(), mc.map.read_bytes(), mc.signer.signed
        msg_ = raises(log_store.MapMismatch, mc.s.checkpoint, "t1", T0 + 2)
        same = before == ((mc.dir / st.CHECKPOINTS).read_bytes(), mc.map.read_bytes(), mc.signer.signed)
        check(msg_ is not None and st.MAP in msg_ and same,
              f"{what}: the checkpoint is refused, nothing signed or written ({msg_ or 'signed; ' + mc.d7()})")
        if msg_ is not None:                     # the refusal changed no state: with the record back, it is cut
            mc.write({})
            mc.s.checkpoint("t1", T0 + 3)
            check(fresh(mc.root).tenant("t1").index.records == mc.s.tenant("t1").index.records
                  and "version 2, lookup verifies: True" in mc.d7(), f"{what}: with the record back, sealing goes on")

    # after a restart the state comes from the last checkpoint line, not from this process
    mc = MapCase("restart")
    mc.s = mc.open(defer_verify=True)
    tl = mc.s.tenant("t1")
    check(tl.open_mode == "fast" and tl.verify_files(tl.verify_job()).ok, "the restarted log is verified")
    tl.vouched = True
    mc.write({mc.path[-1]: mc.recs[mc.old]})
    mc.s.append("t1", [doc("t1", mc.new_doc("on"), 1)], T0 + 2)
    msg_ = raises(log_store.MapMismatch, mc.s.checkpoint, "t1", T0 + 2)
    check(msg_ is not None, f"a record changed after a restart is refused too ({msg_ or 'signed; ' + mc.d7()})")

    # the service: HALT, exit, health and metrics as after a failed verify; the next starts
    class ListBus:
        def __init__(self) -> None:
            self.sent: list[tuple[str, dict]] = []

        def produce(self, topic: str, key: str, payload: dict) -> None:
            self.sent.append((topic, payload))

    for what, record in (("set back", None), ("unreadable", bytes(st.MAP_REC))):
        mc = MapCase(f"service-{'back' if record is None else 'unreadable'}")
        bus, clock = ListBus(), [T0 + 2]
        fatal: list[str] = []
        mc.s = mc.open(defer_verify=True)
        service = svc.SealerService(mc.s, bus, clock=lambda: clock[0], on_fatal=fatal.append)
        check(service.verify_all() == {"t1": "ok"}, "the start-up verify passes")
        service.tick()
        published = len([t for t, _ in bus.sent if t == svc.TOPIC_CHECKPOINTS])
        mc.write({mc.path[-1]: record or mc.recs[mc.old]})
        new_id = mc.new_doc("on")
        check(service.handle_batch([{"v": 1, "tenant_id": "t1", "doc_type": "event", "doc_id": new_id,
                                     "doc_sha256": sha(f"{new_id}/v1"), "recorded_at_ms": T0}]) == [None],
              "the leaf is taken and acked")
        clock[0] += 61_000
        ticked = service.tick()
        halt = (mc.dir / log_store.HALT).read_text() if (mc.dir / log_store.HALT).exists() else ""
        check(ticked["written"] == 0 and list(ticked["errors"]) == ["t1"]
              and (mc.dir / log_store.CHECKPOINTS).read_bytes().count(b"\n") == 2
              and len([t for t, _ in bus.sent if t == svc.TOPIC_CHECKPOINTS]) == published == 2,
              f"{what}: the tick signs and publishes nothing ({ticked}, {mc.d7()})")
        check(len(fatal) == 1 and "checkpoint refused" in fatal[0] and st.MAP in fatal[0] and "'t1'" in fatal[0]
              and "checkpoint refused" in halt, f"{what}: the service stops and HALT holds the reason ({fatal}, {halt!r})")
        m = service.metrics()
        check(m["verify_failures"] == 1 and m["fatal"] is True and m["vouching"] is False and m["ingesting"] is False
              and str(service.health(5.0)).startswith("stopped: ")
              and service.health_info() == {"ingesting": False, "vouching": False, "tenants_halted": 1, "tenants_unreadable": 0},
              f"{what}: health and metrics as after a failed verify ({m['verify_failures']}, {service.health(5.0)})")
        msg_ = raises(log_store.LogIntegrityError, mc.open, defer_verify=True)
        check(msg_ is not None and "is halted" in msg_, f"{what}: the next start refuses the log ({msg_})")
        # HALT removed, the record still changed: the start-up verify halts the log again
        (mc.dir / log_store.HALT).unlink(missing_ok=True)
        signed = mc.signer.signed
        service = svc.SealerService(mc.open(defer_verify=True), ListBus(), clock=lambda: clock[0])
        service.tick()
        check(service.verify_all() == {"t1": "halted"} and service.tick()["written"] == 0 and mc.signer.signed == signed
              and (mc.dir / log_store.HALT).exists(), f"{what}: with the record still changed, the next start halts too")
        # HALT removed and the record put back: the leaf that waited is sealed
        (mc.dir / log_store.HALT).unlink(missing_ok=True)
        mc.write({})
        service = svc.SealerService(mc.open(defer_verify=True), ListBus(), clock=lambda: clock[0])
        check(service.verify_all() == {"t1": "ok"} and service.tick()["written"] == 1
              and "version 2, lookup verifies: True" in mc.d7(), f"{what}: with the record back, the leaf is sealed")

    # any changed bit: the update is refused, or its root is the right one
    mc = MapCase("bits")
    tl = mc.s.tenant("t1")
    mc.s.append("t1", [doc("t1", mc.new_doc("on"), 1), doc("t1", mc.new_doc("beside"), 1), doc("t1", "d20", 2)], T0 + 2)

    def prepared() -> seal_index.MapDelta:
        prep = tl.prepare_checkpoint()
        assert prep is not None
        return prep.delta

    want = prepared()
    rng = random.Random(1222)
    spots = [(mc.path[0], b) for b in range(65)] + [(rng.randrange(len(mc.recs)), rng.randrange(st.MAP_REC))
                                                  for _ in range(400)]
    refused = wrong = missed = 0
    for rec_no, byte in spots:
        raw = bytearray(mc.recs[rec_no])
        raw[byte] ^= 1 << rng.randrange(8)
        mc.write({rec_no: bytes(raw)})
        try:
            got_delta = prepared()
        except log_store.MapMismatch:
            refused += 1
            continue
        wrong += got_delta.root_hash != want.root_hash
        missed += rec_no == mc.path[0] and byte < 65
    mc.write({})
    check(wrong == 0 and missed == 0 and refused > 65 and prepared() == want,
          f"{len(spots)} single changed bits: {refused} refused, {wrong} signed with a wrong root, {missed} in the hash "
          "part of the root record not refused")

    # how the cut reads map.bin: mapped, while another process holds the file open (WS-3 does), and
    # unmapped before anything is written (Windows refuses to truncate a mapped file)
    mc = MapCase("held-open")
    holder = subprocess.Popen([sys.executable, "-c", "import sys; f = open(sys.argv[1], 'rb'); f.read(81); "
                               "print('open', flush=True); sys.stdin.read()", str(mc.map)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == b"open"
        tl = mc.s.tenant("t1")
        with tl.index._mapped() as opened:      # type: ignore[union-attr]
            check(isinstance(opened, mmap.mmap) and len(opened) == len(mc.good), "the cut maps map.bin")
        for i in range(3):
            with open(mc.map, "ab") as f:         # records of a cut whose line was never written: cut off again
                f.write(mc.recs[0] * (i + 1))
            mc.s.append("t1", [doc("t1", f"held{i}", 1), doc("t1", "d7", 3 + i)], T0 + 2 + i)
            mc.s.checkpoint("t1", T0 + 2 + i)
            ok, pr = lookup_ok(mc.root, "t1", latest(mc.root, "t1"), D7)
            check(ok and pr["found"] == (75 + 2 * i, sha(f"d7/v{3 + i}"))
                  and mc.map.stat().st_size == tl.index.records * st.MAP_REC,
                  f"cut {i} while another process holds map.bin open: appended, leftover records cut off ({pr['found']})")
    finally:
        holder.communicate()
    check(fresh(mc.root).tenant("t1").index.records == tl.index.records, "and the log opens in full")
    for what, content in (("empty", b""), ("cut short", None), ("missing", None)):
        mc = MapCase(f"file-{what.replace(' ', '-')}")
        mc.s.append("t1", [doc("t1", "d7", 3)], T0 + 2)
        if what == "missing":
            mc.map.unlink()
        else:
            mc.map.write_bytes(mc.good[:-10] if content is None else content)
        msg_ = raises(log_store.MapMismatch, mc.s.checkpoint, "t1", T0 + 2)
        check(msg_ is not None and st.MAP in msg_, f"map.bin {what}: the checkpoint is refused ({msg_})")
    mc = MapCase("no-mmap")                       # a file system that cannot map: read as usual, checked the same

    class NoMmap(mmap.mmap):
        def __new__(cls, *a, **kw):
            raise OSError(19, "No such device")
    with mock.patch.object(seal_index.mmap, "mmap", NoMmap):
        mc.write({mc.path[-1]: mc.recs[mc.old]})
        mc.s.append("t1", [doc("t1", mc.new_doc("on"), 1)], T0 + 2)
        msg_ = raises(log_store.MapMismatch, mc.s.checkpoint, "t1", T0 + 2)
        mc.write({})
        mc.s.checkpoint("t1", T0 + 3)
    check(msg_ is not None and "version 2, lookup verifies: True" in mc.d7(), f"without mmap the check is the same ({msg_})")

    msg_ = raises(seal_index.MapRecordChanged, seal_index.apply_updates, mc.recs.__getitem__, 0, -1, mc.cp["map_root"], 64, {})
    check(msg_ is not None, "no root record, but a signed root that is not the empty map's: refused")

    # A pointer to no record beside a hash: every document below it would read as absent. The record
    # does not decode, and an update does not start an empty subtree there even if it did.
    mc = MapCase("no-child")
    level = len(mc.path) - 2
    cut_off = mc.child(level, ptr=st.MAP_NONE)
    msg_ = raises(st.TileError, st.decode_map_record, cut_off, mc.path[level])
    check(msg_ is not None and "an empty child with a hash" in msg_, f"a pointer to no record beside a hash: refused ({msg_})")
    mc.write({mc.path[level]: cut_off})
    check("refused" in mc.d7(), f"and the reader does not call the document absent ({mc.d7()})")
    recs = {**dict(enumerate(mc.recs)), mc.path[level]: cut_off}
    update = {sealing.map_key("t1", "event", mc.new_doc("on")): (74, sha("new"))}

    def lenient(rec: bytes, ptr: int) -> tuple:
        return ("inner", rec[1:33], rec[33:65], int.from_bytes(rec[65:73], "big"), int.from_bytes(rec[73:81], "big"))
    with mock.patch.object(st, "decode_map_record", lenient):
        msg_ = raises(seal_index.MapRecordChanged, seal_index.apply_updates, recs.__getitem__, len(mc.recs), mc.path[0],
                      bytes.fromhex(mc.cp["map_root"]), 64, update)
    check(msg_ is not None and "no record" in msg_, f"the update checks it on its own ({msg_})")

    # What the cut does not read it does not check: a record off the changed path, or a pointer it
    # only copies (a node's hash does not cover its pointers). The signed root is right all the
    # same, a lookup through the changed record is refused, and the next verify halts.
    for what, change in (("a sibling's own record", lambda mc: {mc.path[-1]: mc.recs[mc.old]}),
                         ("the pointer to a sibling", lambda mc: {mc.path[-2]: mc.child(-2 + len(mc.path), ptr=mc.old)})):
        mc = MapCase("limit-" + what.replace(" ", "-").replace("'", ""))
        mc.write(change(mc))
        new_id = mc.new_doc("beside")
        mc.s.append("t1", [doc("t1", new_id, 1)], T0 + 2)
        mc.s.checkpoint("t1", T0 + 2)
        want_map = {sealing.map_key("t1", "event", f"d{i}"): (64 + i, sha(f"d{i}/v2")) if i < 10 else (i, sha(f"d{i}/v1"))
                    for i in range(64)}
        want_map[sealing.map_key("t1", "event", new_id)] = (74, sha(f"{new_id}/v1"))
        check(latest(mc.root, "t1")["map_root"] == sealing.map_root(want_map).hex() and "refused" in mc.d7(),
              f"{what} changed, not read by the cut: the signed root names version 2, and d7's lookup fails ({mc.d7()})")
        tl = mc.s.tenant("t1")
        res = tl.verify_files(tl.verify_job())
        check(not res.ok and res.kind == "log", f"{what}: the next background verify refuses the log ({res})")
        mc.write({})                               # the original records back; the new checkpoint's stay
        res = tl.verify_files(tl.verify_job())
        check(res.ok == ("own record" in what), f"{what}: put back, a copied pointer stays wrong, a record is right ({res})")

    # --- 9. the reader checks every record on its path, the root record included --------------
    mc = MapCase("reader")
    reader = st.IndexReader(mc.root, "t1")
    genuine = {k: reader.map_lookup(mc.cp, k) for k in (D7, sealing.map_key("t1", "event", "d40"),
                                                       sealing.map_key("t1", "event", "absent"))}
    spots = [(mc.path[0], b) for b in range(65)] + [(rng.choice(mc.path), rng.randrange(st.MAP_REC)) for _ in range(100)]
    bad = missed = 0
    for rec_no, byte in spots:
        raw = bytearray(mc.recs[rec_no])
        raw[byte] ^= 1 << rng.randrange(8)
        mc.write({rec_no: bytes(raw)})
        for k, proof in genuine.items():
            try:
                bad += reader.map_lookup(mc.cp, k) != proof
                missed += rec_no == mc.path[0] and byte < 65
            except st.TileError:
                pass
    mc.write({})
    check(bad == 0 and missed == 0, f"a changed bit on the path: the reader refuses it or gives the genuine proof ({bad} "
                                    f"false proofs, {missed} changed root records read)")
    mc.write({mc.path[0]: mc.recs[mc.root1]})
    msg_ = raises(st.TileError, reader.map_lookup, mc.cp, D7)
    check(msg_ is not None and "signed map root" in msg_, f"an older root record in place of the newest is refused ({msg_})")
    mc.write({})
    for ptr in (-1, mc.root1, mc.path[1], mc.path[-1]):
        moved = {**mc.cp, "_local": {**mc.cp["_local"], "map_ptr": ptr}}
        check(raises(st.TileError, reader.map_lookup, moved, D7) is not None,
              f"a map position (unsigned) that does not lead to the signed root is refused ({ptr})")
    check(raises(st.TileError, reader.map_lookup, {k: v for k, v in mc.cp.items() if k != "map_root"}, D7) is not None,
          "a checkpoint that signs no map root gives no lookup")

    # --- 10. unchanged logs: the roots and map.bin of the code before the record check --------
    def map_state(root: Path) -> tuple:
        cp, m = latest(root, "t1"), log_store.tenant_dir(root, "t1") / st.MAP
        raw = m.read_bytes() if m.exists() else b""
        return (cp["map_root"][:16], cp["map_size"], cp["map_from"], len(raw) // st.MAP_REC,
                hashlib.sha256(raw).hexdigest()[:32])

    root = tmp / "golden"
    s = fresh(root)
    states = []
    for n, step in enumerate([[GAP], [doc("t1", f"g{i}", 1) for i in range(40)],
                              [doc("t1", f"g{i}", 2) for i in range(0, 40, 3)] + [doc("t1", f"h{i}", 1) for i in range(5)],
                              [b"another gap"], [doc("t1", "g0", 1)]]):
        s.append("t1", step, T0 + n)
        s.checkpoint("t1", T0 + n)
        states.append(map_state(root))
        if n == 0:
            pr = st.IndexReader(root, "t1").map_lookup(latest(root, "t1"), D7)
            check(pr == {"siblings": [], "found": None, "other": None}, "a lookup in the empty map reads absent")
    root = tmp / "golden-catchup"
    old_docs = [doc("t1", f"c{i % 7}", i) for i in range(20)]
    s = legacy_log(root, old_docs)
    s.append("t1", [doc("t1", "c3", 99), doc("t1", "new", 1)], T0 + 1)
    s.checkpoint("t1", T0 + 1)
    states.append(map_state(root))
    for n, part in enumerate((range(19, 9, -1), range(9, -1, -1))):
        s.add_catchup("t1", [(i, old_docs[i]) for i in part], T0 + 2 + n)
        s.checkpoint("t1", T0 + 2 + n)
        states.append(map_state(root))
    check(states == [                            # computed with main at 6977d7fb
        ("0000000000000000", 0, 1, 0, "e3b0c44298fc1c149afbf4c8996fb924"),
        ("907c84c921aa9c6d", 40, 1, 89, "908725ca3af80e2acd51f04a5c3ca423"),
        ("173377942255bc8a", 45, 1, 164, "84467d17002d624b4a03850878d5e8ab"),
        ("173377942255bc8a", 45, 61, 164, "84467d17002d624b4a03850878d5e8ab"),
        ("f85adaa14491addc", 45, 61, 174, "e0e8033495f442f96b1456f821248f6b"),
        ("de215d1e1a19679d", 2, 20, 3, "fa47aa6e8b7b901cc20ce51efb774645"),
        ("ad322ae4dd5724e1", 8, 10, 22, "89b805b573fd19ff6b239cac04446a3d"),
        ("ad322ae4dd5724e1", 8, 0, 22, "89b805b573fd19ff6b239cac04446a3d")],
        f"same inputs, same signed map and the same map.bin bytes as before ({states})")

    # --- 11. a checkpoint takes leaves and inputs from the disk only as the sealer holds them --------
    def leaf_msg(x: bytes, **kw) -> dict:
        _, t, dt, di, h = json.loads(x)
        return {"v": 1, "tenant_id": t, "doc_type": dt, "doc_id": di, "doc_sha256": h, "recorded_at_ms": T0, **kw}

    X = sealing.map_key("t1", "event", "x")

    class WaitCase:
        """The running service with leaves received, acked and waiting for their first checkpoint, the
        newest version of document x (leaf `at`) among them. `forward`: new leaves (in inputs.log).
        `catch-up`: leaves older than the index, recovered from receipts (in catchup.log)."""
        dir: Path
        good: dict[str, bytes]

        def __init__(self, name: str, kind: str, restart: bool, unverified: str = "") -> None:
            """`unverified`: a restart whose start-up verify has not run, "early" (before the waiting leaves
            came) or "late" (after)."""
            self.root = tmp / f"wait-{name}-{kind}-{restart}{unverified}"
            self.signer = CountingSigner()
            self.keys = sl.KeyMap(self.signer, its.verifier(K1))
            self.clock, self.fatal = [T0], []       # type: ignore[var-annotated]
            older = [doc("t1", "x", 1), doc("t1", "a", 1), doc("t1", "x", 2), doc("t1", "b", 1), doc("t1", "c", 1)]
            if kind == "forward":
                self.start()
                self.take([doc("t1", "x", 1), doc("t1", "a", 1), doc("t1", "b", 1), doc("t1", "c", 1)])
                check(self.tick()["written"] == 1, f"{name}: the first checkpoint")
                if unverified == "early":
                    self.start(verify=False)
                self.take([doc("t1", "d", 1), doc("t1", "x", 2), doc("t1", "e", 1)])
                self.at, self.lines, self.entries = 5, st.INPUTS, 6
            else:
                legacy_log(self.root, older)
                self.start()
                self.take([doc("t1", "d", 1)])
                check(self.tick()["written"] == 1, f"{name}: the first checkpoint")
                acks = svc.CatchupHandler(self.service).handle_batch(
                    [leaf_msg(older[i], leaf_index=i) for i in range(4, -1, -1)])
                check(acks == [None] * 5 and self.service.counters["catchup_accepted"] == 5, f"{name}: caught up")
                self.at, self.lines, self.entries = 2, st.CATCHUP, 5
            self.dir = log_store.tenant_dir(self.root, "t1")
            self.files = (st.LEAVES, st.NODES, st.INPUTS, st.CATCHUP)
            if restart or unverified == "late":
                self.start(verify=restart)
            self.good = {f: (self.dir / f).read_bytes() for f in self.files if (self.dir / f).exists()}

        def start(self, verify: bool = True) -> None:
            self.service = svc.SealerService(sl.Sealer(self.root, self.keys, allow_test_signer=True, defer_verify=True),
                                             ListBus(), clock=lambda: self.clock[0], on_fatal=self.fatal.append)
            if not verify:
                return
            verified = self.service.verify_all()
            check(set(verified.values()) <= {"ok"}, f"the start-up verify passes ({verified})")

        def take(self, docs: list[bytes]) -> None:
            check(self.service.handle_batch([leaf_msg(x) for x in docs]) == [None] * len(docs), "leaves taken and acked")

        def tick(self) -> dict:
            self.clock[0] += 61_000
            return self.service.tick()

        def set_line(self, content: bytes) -> None:
            """The stored input of x's newest version replaced in the file that holds it."""
            old, now = st.input_line(self.at, doc("t1", "x", 2)), (self.dir / self.lines).read_bytes()
            assert now.count(old) == 1
            (self.dir / self.lines).write_bytes(now.replace(old, st.input_line(self.at, content)))

        def set_leaf(self, content: bytes, nodes: bool = False) -> None:
            """x's newest leaf replaced in leaves.bin (`nodes`: nodes.bin recomputed to match)."""
            b = (self.dir / st.LEAVES).read_bytes()
            (self.dir / st.LEAVES).write_bytes(b[:self.at * 32] + sealing.leaf_hash(content) + b[(self.at + 1) * 32:])
            if nodes:
                (self.dir / st.NODES).unlink()
                stream = tile_store.DiskTree(self.dir / st.LEAVES, self.dir / st.NODES).stream(len(b) // 32,
                                                                                              self.dir / "tmp")
                stream.finish()
                stream.commit()

        def restore(self) -> None:
            for name, content in self.good.items():
                (self.dir / name).write_bytes(content)

        def newest(self) -> str:
            cp = latest(self.root, "t1")
            ok, pr = lookup_ok(self.root, "t1", cp, X)
            name = {sha("x/v1"): "version 1", sha("x/v2"): "version 2"}
            return (f"{cp['tree_size']} leaves, map_from {cp['map_from']}, {cp['map_size']} documents, x is at "
                    f"{name.get(pr['found'][1]) if pr['found'] else 'no version'}, lookup verifies: {ok}")

    OTHER = doc("t1", "q", 2)                      # another document, an input of the same length
    assert len(OTHER) == len(doc("t1", "x", 2))

    def swap(wc: WaitCase, nodes: bool = False) -> None:
        wc.set_line(OTHER)
        wc.set_leaf(OTHER, nodes)
    disk_changes: list[tuple[str, tuple[str, ...], Callable[[WaitCase], None]]] = [
        ("the leaf and its input", (st.LEAVES,), swap),
        ("the leaf, its input and the nodes above it", (st.LEAVES,), lambda wc: swap(wc, nodes=True)),
        ("the leaf alone", (st.LEAVES,), lambda wc: wc.set_leaf(OTHER)),
        ("the input alone", ("stored input",), lambda wc: wc.set_line(OTHER)),
        ("the input dropped", (st.INPUTS, st.CATCHUP), lambda wc: wc.set_line(b"-")),
        ("the lines cut short", (st.INPUTS, st.CATCHUP),
         lambda wc: (wc.dir / wc.lines).write_bytes(wc.good[wc.lines][:-20])),   # type: ignore[arg-type,return-value]
        ("the file of inputs gone", (st.INPUTS, st.CATCHUP), lambda wc: (wc.dir / wc.lines).unlink()),
        ("leaves.bin gone", (st.LEAVES,), lambda wc: (wc.dir / st.LEAVES).unlink()),
    ]
    for kind in ("forward", "catch-up"):
        for n, (what, names, disk_change) in enumerate(disk_changes):
            for restart in ((False, True) if n in (0, 4) else (False,)):
                who = f"{kind}{', restarted' if restart else ''}: {what}"
                wc = WaitCase(str(n), kind, restart)
                signed, wc.service.bus.sent = wc.signer.signed, []    # type: ignore[union-attr]
                files = [(wc.dir / f).read_bytes() for f in (st.CHECKPOINTS, st.MAP)]
                disk_change(wc)
                ticked = wc.tick()
                wc.restore()                       # what a later reader of the files finds
                halt = (wc.dir / log_store.HALT).read_text() if (wc.dir / log_store.HALT).exists() else ""
                refused = (ticked["written"] == 0 and wc.signer.signed == signed and wc.service.bus.sent == []
                           and files == [(wc.dir / f).read_bytes() for f in (st.CHECKPOINTS, st.MAP)])
                check(refused, f"{who}: nothing is signed, written or published ({ticked['written']} written: "
                               f"{wc.newest()})")
                check("checkpoint refused" in halt and any(x in halt for x in names) and len(wc.fatal) == 1
                      and wc.fatal[0].startswith("checkpoint refused") and wc.service.metrics()["verify_failures"] == 1,
                      f"{who}: the service stops, HALT holds the reason ({wc.fatal}, {halt!r})")
                if not refused:
                    continue                       # there is nothing left to put right
                msg_ = raises(log_store.LogIntegrityError, wc.start)
                check(msg_ is not None and "is halted" in msg_, f"{who}: the next start refuses the log ({msg_})")
                (wc.dir / log_store.HALT).unlink(missing_ok=True)
                wc.start()                         # the files are as they were: the waiting leaves are sealed
                ticked = wc.tick()
                size = len(wc.good[st.LEAVES]) // 32
                check(ticked["written"] == 1 and wc.newest() == f"{size} leaves, map_from 0, {wc.entries} "
                      "documents, x is at version 2, lookup verifies: True",
                      f"{who}: with the files back, the waiting leaves are sealed ({ticked}, {wc.newest()})")
    wc = WaitCase("no-change", "forward", False)
    check(wc.tick()["written"] == 1 and "version 2" in wc.newest(), "the same steps without a change: signed")

    # a real gap above the changed line does not hide it, and a file that cannot be read is not a verdict
    root = tmp / "wait-two-gaps"
    s = fresh(root)
    s.append("t1", [doc("t1", "x", 1), doc("t1", "x", 2), GAP], T0)
    d = log_store.tenant_dir(root, "t1")
    raw = (d / st.INPUTS).read_bytes()
    (d / st.INPUTS).write_bytes(raw.replace(doc("t1", "x", 2), b"-"))
    msg_ = raises(log_store.MapMismatch, s.checkpoint, "t1", T0)
    check(msg_ is not None and st.INPUTS in msg_, f"an input dropped below a real gap: refused ({msg_})")
    (d / st.INPUTS).write_bytes(raw)
    s.checkpoint("t1", T0)
    s.append("t1", [doc("t1", "y", 1)], T0)
    with mock.patch.object(tile_store._Reader, "node", side_effect=OSError(5, "Input/output error")):
        try:
            s.checkpoint("t1", T0)
            check(False, "an I/O error while reading the tree: no checkpoint")
        except OSError as exc:                   # no LogIntegrityError: no verdict, and the next tick tries again
            check(exc.errno == 5, f"an I/O error stays one ({exc!r})")
    s.checkpoint("t1", T0)
    check(latest(root, "t1")["map_from"] == 3, "and the next try signs")

    # the highest gap counts on its own: a gap and an input that trade places leave the lines as long as they
    # were, but would raise map_from to the new gap
    def traded(name: str) -> tuple[sl.Sealer, Path]:
        root = tmp / f"traded-{name}"
        s, one, two = fresh(root), doc("t1", "x", 1), doc("t1", "x", 2)
        s.append("t1", [doc("t1", "a", 1)], T0)
        s.checkpoint("t1", T0)
        tl = s.tenant("t1")
        tl.append([sealing.leaf_hash(one), sealing.leaf_hash(two)], inputs=[None, two])
        tl.sync()
        lines = tl.dir / st.INPUTS
        raw, new = lines.read_bytes(), st.input_line(1, one) + st.input_line(2, b"-")
        lines.write_bytes(raw.replace(st.input_line(1, b"-") + st.input_line(2, two), new))
        assert new in lines.read_bytes() and lines.stat().st_size == len(raw)
        return s, tl.dir
    msg_ = raises(log_store.MapMismatch, traded("cut")[0].checkpoint, "t1", T0 + 1)
    check(msg_ is not None and st.INPUTS in msg_, f"a gap that moved: the checkpoint is refused ({msg_})")

    # --- 12. a reopened log holds exactly what the open one had fsynced -------------------------------
    def operate(wc: WaitCase) -> dict:
        """What comes next in operation: a new leaf, its redelivery, the verify of a log not verified yet, a
        tick that is due."""
        for _ in range(2):
            wc.service.handle_batch([leaf_msg(doc("t1", "n", 1))])
        wc.service.verify_all()
        return wc.tick()

    def stray(wc: WaitCase, name: str) -> None:
        """One byte too many in a file: the next write to it makes the sealer reopen the log."""
        with open(wc.dir / name, "ab") as f:
            f.write(b"\0")

    def reopens(wc: WaitCase) -> int:
        return wc.service.counters["poison_reopens"] + wc.service.counters["nodes_rebuild_reopens"]

    def expect_halt(wc: WaitCase, who: str, step: Callable[[WaitCase], dict] = operate) -> None:
        signed, wc.service.bus.sent = wc.signer.signed, []    # type: ignore[union-attr]
        files = [(wc.dir / f).read_bytes() for f in (st.CHECKPOINTS, st.MAP)]
        ticked = step(wc)
        halt = (wc.dir / log_store.HALT).read_text() if (wc.dir / log_store.HALT).exists() else ""
        check(ticked["written"] == 0 and wc.signer.signed == signed
              and [t for t, _ in wc.service.bus.sent if t == svc.TOPIC_CHECKPOINTS] == []    # type: ignore[union-attr]
              and files == [(wc.dir / f).read_bytes() for f in (st.CHECKPOINTS, st.MAP)],
              f"{who}: nothing is signed, written or published ({wc.newest()})")
        check(len(wc.fatal) == 1 and "'t1'" in halt and wc.service.metrics()["verify_failures"] == 1,
              f"{who}: the service stops and HALT holds the reason ({wc.fatal}, {halt!r})")
        msg_ = raises(log_store.LogIntegrityError, wc.start)
        check(msg_ is not None and "is halted" in msg_, f"{who}: the next start refuses the log ({msg_})")

    def expect_sealed(wc: WaitCase, who: str, step: Callable[[WaitCase], dict] = operate) -> None:
        size = len(wc.good[st.LEAVES]) // 32 + 1               # and the new leaf, once
        ticked = step(wc)
        check(not wc.fatal and not (wc.dir / log_store.HALT).exists() and ticked["written"] == 1
              and wc.newest() == f"{size} leaves, map_from 0, {wc.entries + 1} documents, x is at version 2, "
              "lookup verifies: True", f"{who}: no halt, and the right version is signed ({wc.fatal}, {wc.newest()})")
        check(raises(Exception, fresh, wc.root) is None, f"{who}: and the log opens in full")

    def dropped(wc: WaitCase) -> None:
        wc.set_line(b"-")

    changes: list[tuple[str, Callable[[WaitCase], None] | None]] = [
        ("an entry replaced", swap), ("an input dropped", dropped), ("no change", None)]
    n_case = 0
    for unverified in ("", "early", "late"):
        state = {"": "running", "early": "restarted, not verified yet", "late": "waiting since before a restart, not "
                 "verified yet"}[unverified]
        for trigger in ("", st.NODES, st.LEAVES, st.INPUTS):
            for what, damage in changes:
                n_case += 1
                wc = WaitCase(f"reopen{n_case}", "forward", False, unverified)
                if damage is not None:
                    damage(wc)
                if trigger:
                    stray(wc, trigger)
                who = f"{state}; {what}; {f'a stray byte on {trigger}' if trigger else 'ordinary traffic'}"
                (expect_sealed if damage is None else expect_halt)(wc, who)
                # a file of another size is found by the next write, a replaced entry by the verify after a start;
                # else by the checkpoint itself, without a reopen (section 11)
                check(bool(reopens(wc)) == bool(trigger or damage is dropped or damage is swap and unverified),
                      f"{who}: reopened ({reopens(wc)})")

    def last_line_gone(name: str) -> Callable[[WaitCase], None]:
        def change(wc: WaitCase) -> None:
            (wc.dir / name).write_bytes(b"".join((wc.dir / name).read_bytes().splitlines(True)[:-1]))
        return change

    def last_entry_gone(wc: WaitCase) -> None:
        last_line_gone(st.INPUTS)(wc)
        (wc.dir / st.LEAVES).write_bytes((wc.dir / st.LEAVES).read_bytes()[:-32])
    for n, (what, kind, lost) in enumerate([("the last entry gone", "forward", last_entry_gone),
                                            ("the last input line gone", "forward", last_line_gone(st.INPUTS)),
                                            ("a catch-up line gone", "catch-up", last_line_gone(st.CATCHUP))]):
        wc = WaitCase(f"lost{n}", kind, False)
        lost(wc)
        stray(wc, st.LEAVES)
        expect_halt(wc, what)
        check(reopens(wc) == 1, f"{what}: found at the reopen")

    def tick_twice(wc: WaitCase) -> dict:            # the first tick finds the byte in map.bin, and reopens the log
        check(operate(wc)["written"] == 0 and wc.service.counters["poison_reopens"] == 1, "reopened by the tick")
        return wc.tick()
    for name, steps in ((st.CATCHUP, operate), (st.MAP, tick_twice)):
        wc = WaitCase(f"stray-{name}", "catch-up", False)
        stray(wc, name)
        expect_sealed(wc, f"caught-up leaves waiting, a stray byte on {name}", steps)

    # nodes.bin is derived and never fsynced: damage to it is repaired, no halt
    wc = WaitCase("nodes", "forward", False)
    nodes = (wc.dir / st.NODES).read_bytes()
    (wc.dir / st.NODES).write_bytes(nodes[:-32] + bytes(32))
    wc.start(verify=False)
    check(wc.service.sealer.tenant("t1").open_mode == "fast" and wc.service.verify_all() == {"t1": "rebuilt"},
          "a node above the waiting leaves damaged before a start: rebuilt")
    expect_sealed(wc, "nodes.bin damaged before a start")

    # the reopen itself fails with an I/O error, twice: the open that works compares all the same
    def io_errors_first(wc: WaitCase) -> dict:
        with mock.patch.object(log_store.TenantLog, "_open_dir", side_effect=OSError(5, "Input/output error")):
            for _ in range(2):
                check(wc.service.handle_batch([leaf_msg(doc("t1", "n", 1))])[0] is not None, "not acked")
            check(wc.tick()["written"] == 0 and not wc.fatal and wc.service.counters["reopen_errors"] == 1,
                  "a reopen that fails with an I/O error is no verdict")
        check(wc.service._backoff["t1"][0] == 5.0, "the first one starts the back-off, the second waits")
        wc.service._backoff["t1"] = (5.0, 0.0)               # its 5 s are over
        return operate(wc)
    for n, (what, damage) in enumerate(changes):
        wc = WaitCase(f"io{n}", "forward", False)
        if damage is not None:
            damage(wc)
        stray(wc, st.NODES)
        (expect_sealed if damage is None else expect_halt)(wc, f"{what}, I/O errors first", io_errors_first)

    # one read error on the index files during the reopen is no verdict either: retried, and compared all the same
    def read_error_at(owner, name: str) -> Callable[[WaitCase], dict]:
        def step(wc: WaitCase) -> dict:
            with mock.patch.object(owner, name, side_effect=OSError(5, "Input/output error")) as broken:
                acks = wc.service.handle_batch([leaf_msg(doc("t1", "n", 1))])
                check(broken.called and acks[0] is not None and not wc.fatal
                      and wc.service.counters["reopen_errors"] == 1,
                      f"{name}: a read error during the reopen is no verdict ({broken.called}, {wc.fatal})")
            wc.service._backoff["t1"] = (5.0, 0.0)           # the 5 s until the next try are over
            return operate(wc)
        return step
    for n, (owner, name) in enumerate([(seal_index.DocIndex, "read_header"), (seal_index.DocIndex, "scan_rest")]):
        for what, damage in (changes[0], changes[-1]):
            wc = WaitCase(f"read{n}-{bool(damage)}", "forward", False)
            if damage is not None:
                damage(wc)
            stray(wc, st.NODES)
            (expect_sealed if damage is None else expect_halt)(wc, f"{what}, a read error in {name}",
                                                                read_error_at(owner, name))
        # at a start a read error still refuses, and a file that is gone is still a verdict
        wc = WaitCase(f"start{n}", "forward", False)
        for failure, expected in ((OSError(5, "Input/output error"), OSError),
                              (FileNotFoundError(2, "gone"), log_store.LogIntegrityError)):
            with mock.patch.object(owner, name, side_effect=failure):
                check(raises(expected, fresh, wc.root) is not None, f"{name} at a start: {expected.__name__}")

    # a write that fails after its leaves are in the file: the files hold more than was fsynced. The rest was
    # never acked, so it is cut and comes again; a change below it is refused as in a log of the right size
    for n, (what, damage) in enumerate(changes):
        def unfinished(wc: WaitCase, damage=damage) -> dict:
            def fails(tree: tile_store.DiskTree, hashes: list[bytes]) -> list[int]:
                if damage is not None:
                    damage(wc)
                raise OSError(28, "No space left on device")
            with mock.patch.object(tile_store.DiskTree, "append_hashes", fails):
                acks = wc.service.handle_batch([leaf_msg(doc("t1", "n", i)) for i in (0, 1)])
            check(isinstance(getattr(acks[0], "__cause__", None), log_store.LogPoisoned), f"a write that fails is not acked ({acks})")
            if damage is None:
                tl = wc.service.sealer.tenant("t1")
                check(tl.size == 7 and any("2 leaves not covered by the tail record" in r for r in tl.repairs)
                      and len(list(wc.dir.glob(f"{st.LEAVES}.torn-*"))) == 1,
                      f"leaves never fsynced are cut at the reopen, and the repair is listed ({tl.size}, {tl.repairs})")
            return operate(wc)
        wc = WaitCase(f"unfinished{n}", "forward", False)
        (expect_sealed if damage is None else expect_halt)(wc, f"an unfinished write; {what}", unfinished)

    def torn_write(wc: WaitCase) -> dict:            # half a leaf in the file, and the undo fails too
        real = log_store._write_all

        def half(f, data: bytes) -> None:
            real(f, data[:len(data) // 2])
            raise OSError(5, "Input/output error")

        def no_undo(tl: log_store.TenantLog, f, size: int, name: str, exc: BaseException) -> None:
            tl._poisoned = "test: a failed write that could not be undone"
        with mock.patch.object(log_store.TenantLog, "_undo", no_undo), mock.patch.object(log_store, "_write_all", half):
            wc.service.handle_batch([leaf_msg(doc("t1", "n", 1))])
        return operate(wc)
    expect_sealed(WaitCase("torn-write", "forward", False), "a torn write", torn_write)

    def failed_fsync(wc: WaitCase) -> dict:
        real, calls = log_store.os.fsync, []         # type: ignore[attr-defined,var-annotated]

        def second_fails(fd: int) -> None:           # inputs.log, then leaves.bin
            calls.append(fd)
            if len(calls) == 2:
                raise OSError(5, "Input/output error")
            real(fd)
        with mock.patch.object(log_store.os, "fsync", second_fails):    # type: ignore[attr-defined]
            wc.service.handle_batch([leaf_msg(doc("t1", "n", 1))])
        check(wc.service.counters["poison_reopens"] == 1, "a failed fsync: cut back and reopened")
        return operate(wc)
    expect_sealed(WaitCase("failed-fsync", "forward", False), "a failed fsync", failed_fsync)

    wc = WaitCase("added", "forward", False)         # a leaf and its input that the sealer did not write
    with open(wc.dir / st.LEAVES, "ab") as f:
        f.write(sealing.leaf_hash(OTHER))
    with open(wc.dir / st.INPUTS, "ab") as f:
        f.write(st.input_line(7, OTHER))
    expect_sealed(wc, "an entry added on disk is cut, not signed")

    # library level: a gap that moved; a log no checkpoint covers yet; catch-up lines, fsynced or not
    s, d = traded("reopen")
    msg_ = raises(log_store.LogChanged, s.reopen, "t1")
    check(msg_ is not None and st.INPUTS in msg_ and (d / log_store.HALT).exists(), f"a gap that moved: refused ({msg_})")
    for gone in ((st.INPUTS,), (st.LEAVES, st.INPUTS)):
        s = fresh(tmp / f"gone-{len(gone)}", defer_verify=True)
        s.append("t1", [doc("t1", "x", 1)], T0)
        d = s.tenant("t1").dir
        s.tenant("t1").sync()
        for name in gone:
            (d / name).unlink()
        msg_ = raises(log_store.LogChanged, s.reopen, "t1")
        (d / log_store.HALT).unlink(missing_ok=True)
        check(msg_ is not None and raises(log_store.LogChanged, s.open_all) is not None,
              f"{' and '.join(gone)} gone before the first checkpoint: refused, no new log starts ({msg_})")
    old_docs = [doc("t1", f"c{i}", 1) for i in range(5)]
    s = legacy_log(tmp / "held-catchup", old_docs)
    s.tenant("t1")
    s.append("t1", [doc("t1", "new", 1)], T0)        # not fsynced yet
    check(s.add_catchup("t1", [(4, old_docs[4]), (3, old_docs[3])], T0) == ["accepted"] * 2, "two lines caught up")
    with mock.patch.object(log_store.os, "fsync", side_effect=OSError(5, "Input/output error")):    # type: ignore[attr-defined]
        check(raises(log_store.LogPoisoned, s.add_catchup, "t1", [(2, old_docs[2])], T0) is not None, "a failed fsync")
    tl = s.reopen("t1")
    check((tl.size, tl.index.frontier) == (5, 3) and any("catch-up lines not covered by the tail record" in r for r in tl.repairs),
          f"the reopen keeps the fsynced lines and cuts the leaf and the line that were not ({tl.size}, "
          f"{tl.index.frontier}, {tl.repairs})")
    s.add_catchup("t1", [(i, old_docs[i]) for i in (2, 1, 0)], T0)
    s.checkpoint("t1", T0)
    cp = latest(s.root, "t1")
    check((cp["map_from"], cp["map_size"]) == (0, 5), f"and the catch-up goes on from there ({cp})")

    # no false alarm: random runs of leaves, gaps, catch-up, restarts, reopens and unfinished writes; every
    # checkpoint is cut, and its map is the reference map of the leaves it covers
    rng = random.Random(355)
    for run in range(12):
        root = tmp / f"runs-{run}"
        old_docs = [doc("t1", f"r{rng.randrange(8)}", 100 + i) for i in range(rng.choice([0, 0, 1, 7, 13]))]
        s = legacy_log(root, old_docs) if old_docs else fresh(root)
        d = log_store.tenant_dir(root, "t1")
        s.tenant("t1")
        taken: list[bytes] = list(old_docs)
        for turn in range(14):
            did = rng.choice(["one", "some", "gap", "catch-up", "idle", "restart", "torn", "failed write", "reopen"])
            tl = s.tenant("t1")
            new = [doc("t1", f"r{rng.randrange(30)}", 1000 * turn + i) for i in range(1 if did == "one" else 9)]
            if did in ("one", "some", "gap", "torn"):
                new = new + [GAP] if did == "gap" else new
                s.append("t1", new, T0)
                taken += new
                if did != "torn":
                    tl.sync()
            if did == "failed write":
                with mock.patch.object(log_store, "_open_append", side_effect=OSError(28, "No space left on device")):
                    check(raises(OSError, s.append, "t1", new, T0) is not None, "a write that fails")
            elif did == "catch-up" and tl.index.frontier:
                upto = tl.index.frontier
                part = range(upto - 1, max(-1, upto - 1 - rng.randrange(1, 6)), -1)
                check(s.add_catchup("t1", [(i, taken[i]) for i in part], T0) == ["accepted"] * len(part), "caught up")
            elif did == "reopen":                  # after a stray byte, or leaves that were never fsynced
                if rng.random() < 0.5:
                    with open(d / rng.choice([p.name for p in d.iterdir() if p.name.endswith((".bin", ".log"))]), "ab") as f:
                        f.write(b"\0")
                else:
                    with mock.patch.object(tile_store.DiskTree, "append_hashes", side_effect=OSError(28, "No space")):
                        check(raises(log_store.LogPoisoned, s.append, "t1", new, T0) is not None, "an unfinished write")
                taken = taken[:tl.durable_size]
                check(raises(Exception, s.reopen, "t1") is None and s.tenant("t1").size == len(taken), "reopened")
                tl = s.tenant("t1")
            elif did in ("torn", "restart"):
                if did == "torn":                  # a crash: the last leaf half written, or its input
                    last = rng.choice([st.LEAVES, st.INPUTS])
                    (d / last).write_bytes((d / last).read_bytes()[:-rng.randrange(1, 31)])
                    taken = taken[:tl.durable_size]
                s = fresh(root, defer_verify=rng.random() < 0.7)
                tl = s.tenant("t1")
                check(tl.size == len(taken) and tl.verify_files(tl.verify_job()).ok, f"restart after {did}")
                tl.vouched = True
            if taken and rng.random() < 0.7:
                msg_ = raises(Exception, s.checkpoint, "t1", T0 + turn)
                check(msg_ is None, f"run {run} turn {turn} ({did}): the checkpoint is cut ({msg_})")
                lo, gaps = tl.index.frontier, [i for i, x in enumerate(taken) if x == GAP]
                cp = latest(root, "t1")
                want_map = {sealing.map_key("t1", "event", json.loads(x)[3]): (i, json.loads(x)[4])
                            for i, x in enumerate(taken) if i >= lo and x != GAP}
                check((cp["map_root"], cp["map_from"], cp["tree_size"]) ==
                      (sealing.map_root(want_map).hex(), max([lo] + [i + 1 for i in gaps]), len(taken)),
                      f"run {run} turn {turn} ({did}): the signed map is the reference map")
        check(fresh(root).tenant("t1").size == len(taken), f"run {run}: the full open replays every checkpoint")
finally:
    fault_disk.close_logs()
    shutil.rmtree(tmp, ignore_errors=True)

if FAILS:
    print(f"[FAIL] ws10 seal index: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] ws10 seal index: map on disk = reference map after every checkpoint, member and absence lookups from "
      "disk verify against the signed root; map_from 0 / above a gap / index start; full and fast reopen; tamper "
      "(map byte, input, catch-up line, local pointer, deleted or dropped input, swapped records) refused at open and "
      "by the background verify; no checkpoint over a changed map record (entry, inner hash or pointer, sibling, root, "
      "swapped, any bit), through the service with HALT and across restarts; the reader refuses a changed path; "
      "unchanged logs give the same roots and map.bin bytes; no checkpoint over a waiting leaf or input changed on "
      "disk (new and caught-up leaves, across a restart), none refused in random runs with gaps, catch-up, "
      "restarts, reopens and unfinished writes; a reopened log holds exactly what was fsynced, else it halts; crash "
      "cuts (leaves past inputs, inputs past leaves, "
      "map past checkpoint); gap-free catch-up incl. a deleted newer receipt (no entry names the older "
      "version); catch-up handler; inputs_after")
