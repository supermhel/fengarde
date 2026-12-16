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
  checkpoint yet is found; a line that does not match its leaf is not.

`python test_seal_index.py --bench [docs]` measures map growth and checkpoint
time (ADR-013 Amendment 1, owner answer 4 thresholds) instead.
"""
from __future__ import annotations

import hashlib
import json
import random
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing  # noqa: E402

import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402

FAILS: list[str] = []
T0 = 1_750_000_000_000
K1 = its.InsecureTestSigner(b"deployment-key")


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
        d = log_store.tenant_dir(root, "t1")
        (d / st.INPUTS).unlink()
        return fresh(root)                       # the open starts the index at the current size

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
    check(to.size == 5 and any("without a stored input" in x for x in to.repairs),
          f"leaves past the stored inputs are cut at open, and the repair is listed ({to.size}, {to.repairs})")
    o.append("t1", [doc("t1", "o9", 1)], T0 + 1)
    o.checkpoint("t1", T0 + 1)
    check(fresh(root).tenant("t1").size == 6, "after the cut the log takes leaves and checkpoints again")

    root = tmp / "inputs-past-leaves"
    ip = fresh(root)
    ip.append("t1", [doc("t1", f"i{i}", 1) for i in range(4)], T0)
    ip.checkpoint("t1", T0)
    ip.append("t1", [doc("t1", "i9", 1)], T0)
    d = log_store.tenant_dir(root, "t1")
    (d / "leaves.bin").write_bytes((d / "leaves.bin").read_bytes()[:4 * 32])   # the leaf never reached the disk
    ip = fresh(root)
    check(ip.tenant("t1").size == 4 and ip.tenant("t1").index.fwd_end == 4
          and any("input lines past the stored leaves" in x for x in ip.tenant("t1").repairs),
          f"input lines past the leaves are cut at open ({ip.tenant('t1').repairs})")

    root = tmp / "map-past-checkpoint"
    mp = fresh(root)
    mp.append("t1", [doc("t1", f"m{i}", 1) for i in range(4)], T0)
    mp.checkpoint("t1", T0)
    d = log_store.tenant_dir(root, "t1")
    with open(d / st.MAP, "ab") as f:
        f.write(st.map_record_entry(bytes(32), 9, sha("x")))
    mp = fresh(root)
    check(any("map records past the last checkpoint" in x for x in mp.tenant("t1").repairs)
          and (d / st.MAP).stat().st_size == mp.tenant("t1").index.records * st.MAP_REC,
          "map records no checkpoint points at are cut at open")
    fb = fresh(root, defer_verify=True)
    check(fb.tenant("t1").open_mode == "fast", "after the repair the next start opens fast again")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

if FAILS:
    print(f"[FAIL] ws10 seal index: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] ws10 seal index: map on disk = reference map after every checkpoint, member and absence lookups from "
      "disk verify against the signed root; map_from 0 / above a gap / index start; full and fast reopen; tamper "
      "(map byte, input, catch-up line, local pointer, deleted or dropped input, swapped records) refused at open and "
      "by the background verify; crash cuts (leaves past inputs, inputs past leaves, map past checkpoint); gap-free "
      "catch-up incl. a deleted newer receipt (no entry names the older version); catch-up handler; inputs_after")
