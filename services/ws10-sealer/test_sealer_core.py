"""WS-10 sealer core tests (ADR-013 WP-2a).

Signing here uses `insecure_test_signer.InsecureTestSigner`: TEST ONLY, NOT A
SIGNATURE (an HMAC). It lets the store and the policy be tested without a
crypto dependency. Every Sealer below passes `allow_test_signer=True`; the
startup guard that refuses it otherwise is tested in section 0.

Covers: the test-signer guard; append + checkpoint + reopen; the 60 s /
10,000-leaf policy; restart recovery (partial leaf, partial checkpoint line);
tamper refusal at startup (leaf byte, root, signature, key, tenant, order,
canonical form, truncation, store label, time or size going back alone); the
documented local-store limit; the key map; proofs from a reopened log verifying
against the stored checkpoint; the owner's warning text. After the external
review: every log opened and verified at construction; a full disk mid-write
undone (or the log poisoned); write-time validation; crash repair only after
verification, with quarantine; tenant-id hygiene. After the second review:
fsync failures poison the log; one failing tenant does not stop `tick`.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import sealing  # noqa: E402

import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402
from fault_disk import close_logs, every_log, temp_store  # noqa: E402

FAILS: list[str] = []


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


HmacTestSigner = its.InsecureTestSigner


def make_keys(*signers: its.InsecureTestSigner, per_tenant=None) -> sl.KeyMap:
    return sl.KeyMap(signers[0], its.verifier(*signers), per_tenant)


K1 = HmacTestSigner(b"deployment-key")
K2 = HmacTestSigner(b"tenant-b-key")
T0 = 1_750_000_000_000


def leaves(n: int, start: int = 0) -> list[bytes]:
    return [sealing.doc_leaf_input("t1", "event", f"e{i}", hashlib.sha256(b"%d" % i).hexdigest())
            for i in range(start, start + n)]


def fresh(root: Path, **kw) -> sl.Sealer:
    return every_log(sl.Sealer(root, make_keys(K1, K2), allow_test_signer=True, **kw))


class StubRealSigner:
    """Stands in for a production signer (no test_only marker) to show the
    guard targets test signers only. It never signs in these tests."""

    key_id = "0" * 16

    def sign(self, body: bytes) -> bytes:
        raise AssertionError("not used")


with temp_store() as td:
    root = Path(td)

    # --- 0. the test-signer guard ---------------------------------------------
    check(its.LABEL == "test only, not a signature" and K1.label == its.LABEL and K1.test_only,
          "the test signer is labelled 'test only, not a signature'")
    msg = raises(sl.TestSignerRefused, sl.Sealer, root / "guard", make_keys(K1))
    check(msg is not None and "test only, not a signature" in msg, f"a Sealer refuses the test signer by default ({msg})")
    for bad_flag in (1, "yes", "true"):
        check(raises(sl.TestSignerRefused, sl.Sealer, root / "guard", make_keys(K1), allow_test_signer=bad_flag)
              is not None, f"only allow_test_signer=True (the bool) opens the guard, not {bad_flag!r}")
    real = StubRealSigner()
    check(raises(sl.TestSignerRefused, sl.Sealer, root / "guard",
                 sl.KeyMap(real, its.verifier(), {"tb": K2})) is not None,
          "a test signer hidden in the per-tenant map is refused too")
    class MarkedSigner(StubRealSigner):
        test_only = True                           # not an InsecureTestSigner, only the marker (review R3)
    check(raises(sl.TestSignerRefused, sl.Sealer, root / "guard", sl.KeyMap(MarkedSigner(), its.verifier()))
          is not None, "a signer of another class marked test_only = True is refused")
    check(raises(sl.TestSignerRefused, sl.Sealer, root / "guard",
                 sl.KeyMap(real, its.verifier(), {"tb": MarkedSigner()})) is not None,
          "a marked signer in the per-tenant map is refused")
    ok = sl.Sealer(root / "guard", sl.KeyMap(real, its.verifier()))
    check(ok.allow_test_signer is False, "a non-test signer starts without the flag")
    ok.keys = make_keys(K1)                        # swapped in after the startup check
    msg = raises(sl.TestSignerRefused, ok.append, "t1", [b"x"], T0)
    check(msg is not None, f"a test signer swapped in later is refused at signing time ({msg})")
    check(not log_store.tenant_dir(root / "guard", "t1").exists(),
          "no tail record, and so no log, was written by the refused signer")
    check(its.InsecureTestSigner(b"a").key_id != its.InsecureTestSigner(b"b").key_id, "distinct test keys, distinct ids")
    check(raises(ValueError, its.InsecureTestSigner, b"") is not None, "an empty test secret is rejected")

    # --- 1. append, checkpoint, reopen ---------------------------------------
    s = fresh(root)
    check(s.append("t1", leaves(5), T0) == [0, 1, 2, 3, 4], "append returns leaf indexes in order")
    check(s.pending("t1") == 5 and not s.due("t1", T0 + 59_999), "5 leaves are not due before 60 s")
    check(s.due("t1", T0 + 60_000), "due at 60 s")
    cp = s.checkpoint("t1", T0 + 60_000)
    check(cp["tree_size"] == 5 and cp["store"] == "local" and cp["kind"] == "regular", "checkpoint fields")
    check(cp["key_id"] == K1.key_id, "the deployment key signs")
    check(cp["root_hash"] == sealing.MerkleLog.from_leaf_hashes(
        [sealing.leaf_hash(x) for x in leaves(5)]).root().hex(), "checkpoint root = RFC 9162 root of the leaves")
    check(s.pending("t1") == 0 and not s.due("t1", T0 + 10**9), "nothing pending after a checkpoint")
    s.append("t1", leaves(3, 5), T0 + 61_000)
    s.checkpoint("t1", T0 + 121_000)

    r = fresh(root)
    t1 = r.tenant("t1")
    check(t1.size == 8 and len(t1.checkpoints) == 2, "reopen restores 8 leaves and 2 checkpoints")
    check(t1.log.root().hex() == t1.checkpoints[-1]["root_hash"], "reopened root matches the last checkpoint")
    first, last = t1.checkpoints
    proof = t1.log.consistency_proof(first["tree_size"], last["tree_size"])
    check(sealing.verify_consistency(first["tree_size"], last["tree_size"], bytes.fromhex(first["root_hash"]),
                                     bytes.fromhex(last["root_hash"]), proof), "consistency between stored checkpoints")
    inc = t1.log.inclusion_proof(6, last["tree_size"])
    check(sealing.verify_inclusion(6, 8, sealing.leaf_hash(leaves(8)[6]), inc, bytes.fromhex(last["root_hash"])),
          "inclusion of leaf 6 against the stored checkpoint")
    check(json.loads(first["_body"]) == {k: v for k, v in first.items() if not k.startswith("_")},
          "stored body is exactly the signed fields")
    check(r.store_kind == "local" and r.warning == sealing.LOCAL_STORE_WARNING
          == "local, not write-once: detects changes made through OpenSearch, not by the host admin",
          "local store carries the owner's exact warning")

    # --- 2. policy ------------------------------------------------------------
    p = fresh(root / "policy", every_leaves=10)
    check(sl.CHECKPOINT_EVERY_MS == 60_000 and sl.CHECKPOINT_EVERY_LEAVES == 10_000, "ADR-013 default intervals")
    p.append("t1", leaves(9), T0)
    check(not p.due("t1", T0 + 1), "9 of 10 leaves: not due")
    p.append("t1", leaves(1, 9), T0 + 2)
    check(p.due("t1", T0 + 2), "10 leaves: due at once")
    check([c["tree_size"] for c in p.tick(T0 + 2).checkpoints] == [10], "tick cuts the due checkpoint")
    check(p.tick(T0 + 10**7) == ([], {}), "tick with nothing pending cuts nothing")
    p.append("t1", leaves(1, 10), T0 + 5_000)
    p.append("t1", leaves(1, 11), T0 + 50_000)
    check(not p.due("t1", T0 + 64_999), "the 60 s clock starts at the first uncovered leaf")
    check(p.due("t1", T0 + 65_000), "due 60 s after the first uncovered leaf")
    check(raises(ValueError, sl.Sealer, root, make_keys(K1), every_ms=0) is not None, "zero interval rejected")

    # a restart with uncovered leaves: due at once
    p.tenant("t1").sync()
    p2 = fresh(root / "policy", every_leaves=10)
    check(p2.pending("t1") == 2 and p2.due("t1", 1), "leaves recovered after a restart are due at once, whatever the clock")
    # checkpoint time never goes backwards, even if the clock does
    back = p2.checkpoint("t1", T0 - 10**6)
    check(back["time_ms"] == T0 + 2, "a checkpoint keeps the previous time when the clock went back")

    # --- 3. key map -------------------------------------------------------------
    km = fresh(root / "keys")
    km.keys = make_keys(K1, K2, per_tenant={"tb": K2})
    km.append("ta", leaves(1), T0)
    km.append("tb", leaves(1), T0)
    check(km.checkpoint("ta", T0)["key_id"] == K1.key_id, "default key for tenants without an entry")
    check(km.checkpoint("tb", T0)["key_id"] == K2.key_id, "per-tenant key when the map has one")
    check((root / "keys" / log_store.tenant_dir(Path("."), "ta").name).is_dir(), "one directory per tenant")
    odd = fresh(root / "odd")
    odd.append("../../etc", leaves(1), T0)
    check(log_store.tenant_dir(root / "odd", "../../etc").parent == root / "odd", "tenant id cannot escape the root")
    check((log_store.tenant_dir(root / "odd", "../../etc") / "tenant").read_text() == "../../etc", "tenant id stored")
    check(raises(ValueError, log_store.tenant_dir, root, "") is not None, "empty tenant rejected")

    # --- 4. crash recovery -------------------------------------------------------
    c = fresh(root / "crash")
    c.append("t1", leaves(4), T0)
    c.checkpoint("t1", T0)
    d = log_store.tenant_dir(root / "crash", "t1")
    with open(d / "leaves.bin", "ab") as fb:
        fb.write(b"\x01" * 10)                      # a partial hash: crash mid-append
    with open(d / "checkpoints.jsonl", "a", encoding="utf-8") as ft:
        ft.write('{"body":"{\\"kind')             # a partial checkpoint line: crash mid-write
    c2 = fresh(root / "crash")
    t = c2.tenant("t1")
    check(t.size == 4 and len(t.checkpoints) == 1, "partial leaf and partial checkpoint line are dropped")
    check(t.repaired_bytes > 10, f"repair is reported ({t.repaired_bytes} bytes)")
    check(len(t.repairs) == 2 and all("moved to" in r for r in t.repairs), f"each repair is listed ({t.repairs})")
    torn = sorted(p.name for p in d.iterdir() if ".torn-" in p.name)
    check(len(torn) == 2 and (d / [n for n in torn if n.startswith("leaves")][0]).read_bytes() == b"\x01" * 10,
          f"torn bytes are quarantined, not deleted ({torn})")
    check((d / "leaves.bin").stat().st_size == 4 * 32, "leaves file cut back to whole leaves")
    c2.append("t1", leaves(2, 4), T0 + 1)
    c2.checkpoint("t1", T0 + 2)
    check(fresh(root / "crash").tenant("t1").size == 6, "the log keeps working after a repair")

    # --- 5. tampering is refused at startup ---------------------------------------
    def tampered(name: str, mutate) -> str | None:
        base = root / f"tamper-{name}"
        w = fresh(base)
        w.append("t1", leaves(6), T0)
        w.checkpoint("t1", T0)
        w.append("t1", leaves(2, 6), T0 + 1)
        w.checkpoint("t1", T0 + 1)
        mutate(log_store.tenant_dir(base, "t1"))
        return raises(log_store.LogIntegrityError, fresh, base)     # the Sealer itself refuses to start

    def flip_leaf(d: Path):
        b = bytearray((d / "leaves.bin").read_bytes())
        b[0] ^= 1
        (d / "leaves.bin").write_bytes(bytes(b))

    def edit_cp(fn):
        def go(d: Path):
            lines = (d / "checkpoints.jsonl").read_text().splitlines()
            lines = fn(lines)
            (d / "checkpoints.jsonl").write_bytes("".join(x + "\n" for x in lines).encode())
        return go

    def set_body_field(i, field, value, resign=None):
        def f(lines):
            rec = json.loads(lines[i])
            body = json.loads(rec["body"])
            body[field] = value
            text = sealing.canonical_json(body).decode()
            rec["body"] = text
            if resign:
                rec["sig"] = resign.sign(text.encode()).hex()
            lines[i] = json.dumps(rec)
            return lines
        return f

    msg = tampered("leaf", flip_leaf)
    check(msg is not None and "do not match checkpoint" in msg, f"a changed leaf is refused ({msg})")
    msg = tampered("root", edit_cp(set_body_field(0, "root_hash", "00" * 32)))
    check(msg is not None and "signature" in msg, f"a changed root without re-signing is refused ({msg})")
    msg = tampered("root-resigned-other-key",
                   edit_cp(set_body_field(0, "root_hash", "00" * 32, resign=HmacTestSigner(b"attacker"))))
    check(msg is not None and "signature" in msg, f"a root re-signed with an unknown key is refused ({msg})")
    msg = tampered("root-resigned", edit_cp(set_body_field(0, "root_hash", "00" * 32, resign=K1)))
    check(msg is not None and "do not match" in msg,
          f"even re-signed with the real key, a root that does not match the leaves is refused ({msg})")
    msg = tampered("store", edit_cp(set_body_field(0, "store", "object-lock")))
    check(msg is not None and "signature" in msg, f"relabelling local as object-lock is refused ({msg})")
    msg = tampered("store-resigned", edit_cp(set_body_field(0, "store", "object-lock", resign=K1)))
    check(msg is not None and "claims store 'object-lock'" in msg,
          f"even re-signed with the real key, a local log cannot claim object-lock (review S4) ({msg})")
    msg = tampered("order", edit_cp(lambda ls: [ls[1], ls[0]]))
    check(msg is not None and "backwards" in msg, f"reordered checkpoints are refused ({msg})")
    # review N2: each monotonic check on its own (time back at the same size, size back at the same time)
    msg = tampered("time-back", edit_cp(set_body_field(1, "time_ms", T0 - 1, resign=K1)))
    check(msg is not None and "backwards" in msg, f"a later checkpoint going back in time only is refused ({msg})")

    def size_back(lines):
        rec = json.loads(lines[1])
        body = json.loads(rec["body"])
        body["tree_size"], body["time_ms"] = 5, T0
        body["root_hash"] = sealing.MerkleLog.from_leaf_hashes([sealing.leaf_hash(x) for x in leaves(5)]).root().hex()
        rec["body"] = sealing.canonical_json(body).decode()
        rec["sig"] = K1.sign(rec["body"].encode()).hex()
        lines[1] = json.dumps(rec)
        return lines
    msg = tampered("size-back", edit_cp(size_back))
    check(msg is not None and "backwards" in msg, f"a later checkpoint going back in size only is refused ({msg})")
    msg = tampered("list-body", edit_cp(lambda ls: [ls[0], json.dumps({"body": "[1]", "sig": "00"})]))
    check(msg is not None and "unreadable" in msg, f"a JSON-list body is a LogIntegrityError (review N1) ({msg})")
    msg = tampered("non-ascii-body", edit_cp(lambda ls: [ls[0], json.dumps({"body": "{é}", "sig": "00"})]))
    check(msg is not None and "unreadable" in msg, f"a non-ASCII body is a LogIntegrityError ({msg})")
    msg = tampered("tenant", lambda d: (d / "tenant").write_text("t2"))
    check(msg is not None and "belongs to tenant" in msg, f"a directory of another tenant is refused ({msg})")
    msg = tampered("truncated", lambda d: (d / "leaves.bin").write_bytes((d / "leaves.bin").read_bytes()[:5 * 32]))
    check(msg is not None and "leaves.bin ends 96 bytes before the record says" in msg,
          f"leaves cut below the last checkpoint are refused ({msg})")
    msg = tampered("garbage", edit_cp(lambda ls: [ls[0], "not json"]))
    check(msg is not None and "unreadable" in msg, f"an unreadable checkpoint line is refused ({msg})")
    check(tampered("one-more", edit_cp(lambda ls: ls + ["not json"])) is None,
          "one unreadable line past those the tail record counts is a torn one: set aside")

    def noncanonical(lines):
        rec = json.loads(lines[0])
        rec["body"] = json.dumps(json.loads(rec["body"]), indent=1)
        lines[0] = json.dumps(rec)
        return lines
    msg = tampered("noncanonical", edit_cp(noncanonical))
    check(msg is not None and "canonical" in msg, f"a non-canonical body is refused ({msg})")

    # a valid, correctly signed checkpoint of ANOTHER tenant over identical leaves
    swap = root / "swap"
    sw = fresh(swap)
    for tn in ("ta", "tb"):
        sw.append(tn, leaves(3), T0)
        sw.checkpoint(tn, T0)
    da, db = log_store.tenant_dir(swap, "ta"), log_store.tenant_dir(swap, "tb")
    (db / "checkpoints.jsonl").write_bytes((da / "checkpoints.jsonl").read_bytes())
    msg = raises(log_store.LogIntegrityError, fresh, swap)
    check(msg is not None and "names tenant" in msg, f"another tenant's checkpoint is refused ({msg})")

    # Dropping the newest checkpoint and the leaves after the previous one is refused: the signed
    # tail record says what the log held. The limit that stays is an earlier state of the whole
    # directory, its record included. Exactly what the owner's warning says; the object-lock store
    # (WP-6) and the TSA/Rekor opt-ins (WP-7) are what close it.
    base = root / "limit"
    w = fresh(base)
    w.append("t1", leaves(6), T0)
    w.checkpoint("t1", T0)
    d = log_store.tenant_dir(base, "t1")
    shutil.copytree(d, root / "limit-earlier")
    w.append("t1", leaves(2, 6), T0 + 1)
    w.checkpoint("t1", T0 + 1)
    w.close()
    for name in ("checkpoints.jsonl", "leaves.bin", "inputs.log", "map.bin"):
        if (root / "limit-earlier" / name).exists():
            shutil.copyfile(root / "limit-earlier" / name, d / name)
    msg = raises(log_store.LogIntegrityError, fresh, base)
    check(msg is not None and "the signed tail record" in msg, f"a rollback of the log files is refused ({msg})")
    shutil.copyfile(root / "limit-earlier" / "tail.sig", d / "tail.sig")
    check(fresh(base).tenant("t1").size == 6, "local-store limit: an earlier state with its record opens cleanly")

    # write-side guards
    g = fresh(root / "guards")
    g.append("t1", leaves(1), T0)
    check(raises(ValueError, g.tenant("t1").append, [b"x" * 31]) is not None, "leaf hash must be 32 bytes")
    other = sealing.checkpoint_body(tenant_id="t2", kind="regular", store="local", tree_size=1,
                                    root_hash="00" * 32, time_ms=T0, key_id=K1.key_id)
    check(raises(ValueError, g.tenant("t1").write_checkpoint, other, b"") is not None,
          "a checkpoint for another tenant is refused")
    ahead = sealing.checkpoint_body(tenant_id="t1", kind="regular", store="local", tree_size=5,
                                    root_hash="00" * 32, time_ms=T0, key_id=K1.key_id)
    check(raises(ValueError, g.tenant("t1").write_checkpoint, ahead, b"") is not None,
          "a checkpoint over leaves the log lacks is refused")
    check(g.append("t1", [], T0) == [], "an empty append is a no-op")

    # --- 6. startup opens and verifies EVERY log (review B2) -------------------
    base = root / "startup"
    st = fresh(base)
    st.append("t1", leaves(3), T0)
    st.checkpoint("t1", T0)
    st.append("t2", leaves(3), T0)
    st.checkpoint("t2", T0)
    st.append("t3", leaves(5), T0)                 # acked leaves, no checkpoint yet; then a restart
    st.tenant("t3").sync()
    (base / "not-a-tenant").mkdir()                # unrelated entries in the root are ignored
    (base / "README").write_text("x")
    r2 = fresh(base)
    check(sorted(r2._logs) == ["t1", "t2", "t3"], f"every tenant log is opened at construction ({sorted(r2._logs)})")
    check(sorted(r2.open_all()) == ["t1", "t2", "t3"], "open_all lists them (and is idempotent)")
    check(sorted(r2.skipped_entries) == ["README", "not-a-tenant"], f"unrelated entries are listed ({r2.skipped_entries})")
    cut = r2.tick(T0).checkpoints
    check([(c["tenant_id"], c["tree_size"]) for c in cut] == [("t3", 5)],
          f"recovered uncovered leaves are checkpointed by the next tick, without new traffic ({cut})")
    flip_leaf(log_store.tenant_dir(base, "t2"))
    msg = raises(log_store.LogIntegrityError, fresh, base)
    check(msg is not None and "'t2'" in msg, f"a tampered log of a quiet tenant is found at startup ({msg})")
    bare = log_store.tenant_dir(root / "bare", "tx")
    bare.mkdir(parents=True)
    check(fresh(root / "bare")._logs == {}, "a tenant directory a crash left empty (no tenant file) is skipped")
    (bare / "leaves.bin").write_bytes(b"\x00" * 32)
    check(raises(log_store.LogIntegrityError, fresh, root / "bare") is not None,
          "a tenant directory with leaves but no tenant file is refused")

    # --- 7. a failed write is undone, never signed over (review B1) -----------
    class FailingFile:
        """Writes `budget` bytes, then raises ENOSPC, like a filling disk."""

        def __init__(self, real, budget, fail_truncate=False):
            self.real, self.budget, self.fail_truncate = real, budget, fail_truncate

        def write(self, b):
            if self.budget <= 0:
                raise OSError(28, "No space left on device")
            n = min(len(b), self.budget)
            self.budget -= n
            return self.real.write(bytes(b[:n]))

        def truncate(self, size):
            if self.fail_truncate:
                raise OSError(5, "I/O error")
            return self.real.truncate(size)

        def __getattr__(self, name):
            return getattr(self.real, name)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.real.close()

    real_open = log_store._open_append

    def failing(name, budget, fail_truncate=False):
        def opener(path):
            f = real_open(path)
            return FailingFile(f, budget, fail_truncate) if Path(path).name == name else f
        return opener

    base = root / "enospc"
    e = fresh(base)
    e.append("t1", leaves(2), T0)
    e.checkpoint("t1", T0)
    d = log_store.tenant_dir(base, "t1")
    log_store._open_append = failing("leaves.bin", 40)
    try:
        msg = raises(OSError, e.append, "t1", leaves(2, 2), T0 + 1)
    finally:
        log_store._open_append = real_open
    check(msg is not None and "No space" in msg, f"the write error surfaces ({msg})")
    check((d / "leaves.bin").stat().st_size == 2 * 32 and e.tenant("t1").size == 2,
          "the partial write is truncated away; file and tree still agree")
    check(e.append("t1", leaves(2, 2), T0 + 2) == [2, 3], "a retry appends at the right indexes")
    e.checkpoint("t1", T0 + 2)
    check(fresh(base).tenant("t1").size == 4, "after the retry the log reopens cleanly (signed root = stored leaves)")

    log_store._open_append = failing("checkpoints.jsonl", 10)
    try:
        e2 = fresh(base)
        e2.append("t1", leaves(1, 4), T0 + 3)
        before = (d / "checkpoints.jsonl").stat().st_size
        check(raises(OSError, e2.checkpoint, "t1", T0 + 3) is not None, "a failed checkpoint write surfaces")
    finally:
        log_store._open_append = real_open
    check((d / "checkpoints.jsonl").stat().st_size == before and len(e2.tenant("t1").checkpoints) == 2,
          "a failed checkpoint write leaves no partial line and no in-memory record")
    e2.checkpoint("t1", T0 + 4)
    check(len(fresh(base).tenant("t1").checkpoints) == 3, "the checkpoint is written on retry")

    log_store._open_append = failing("leaves.bin", 40, fail_truncate=True)
    try:
        e3 = fresh(base)
        raises(OSError, e3.append, "t1", leaves(2, 5), T0 + 5)
    finally:
        log_store._open_append = real_open
    t = e3.tenant("t1")
    check(t.poisoned is not None, "a write that cannot be undone poisons the log")
    check(raises(log_store.LogPoisoned, e3.append, "t1", leaves(1, 9), T0 + 6) is not None
          and raises(log_store.LogPoisoned, e3.checkpoint, "t1", T0 + 6) is not None,
          "a poisoned log refuses every further append and checkpoint")
    check(fresh(base).tenant("t1").size >= 5, "reopening re-verifies the poisoned log against its checkpoints")

    base = root / "drift"
    dr = fresh(base)
    dr.append("t1", leaves(2), T0)
    with open(log_store.tenant_dir(base, "t1") / "leaves.bin", "ab") as fb:
        fb.write(b"\x02" * 32)                     # the file changed underneath the log
    msg = raises(log_store.LogPoisoned, dr.append, "t1", leaves(1, 2), T0)
    check(msg is not None and "expects 64" in msg, f"an append refuses a file that is not the expected size ({msg})")
    check((log_store.tenant_dir(base, "t1") / "leaves.bin").stat().st_size == 96, "and writes nothing")

    # --- 8. write_checkpoint validates like load (review S1, S4) ----------------
    base = root / "wcheck"
    wc = fresh(base)
    wc.append("t1", leaves(3), T0)
    wc.checkpoint("t1", T0 + 10)
    tl = wc.tenant("t1")
    cps_file = log_store.tenant_dir(base, "t1") / "checkpoints.jsonl"
    size0 = cps_file.stat().st_size
    root3 = tl.log.root(3).hex()

    def body(**kw):
        f = dict(tenant_id="t1", kind="regular", store="local", tree_size=3, root_hash=root3,
                 time_ms=T0 + 20, key_id=K1.key_id)
        f.update(kw)
        return sealing.checkpoint_body(**f)
    unknown = HmacTestSigner(b"not-in-the-verify-map")
    b = body(key_id=unknown.key_id)
    check(raises(ValueError, tl.write_checkpoint, b, unknown.sign(b)) is not None, "a key the verify map lacks is refused at write")
    b = body(time_ms=T0)
    check(raises(ValueError, tl.write_checkpoint, b, K1.sign(b)) is not None, "a checkpoint going back in time is refused at write")
    b = body(root_hash="11" * 32)
    check(raises(ValueError, tl.write_checkpoint, b, K1.sign(b)) is not None,
          "a root that does not match the leaves is refused at write")
    b = body(store="object-lock")
    check(raises(ValueError, tl.write_checkpoint, b, K1.sign(b)) is not None, "a local log refuses to write an object-lock checkpoint")
    check(cps_file.stat().st_size == size0 and len(tl.checkpoints) == 1, "nothing was written by the refused checkpoints")
    keys_unknown = sl.KeyMap(unknown, its.verifier(K1))
    wc.keys = keys_unknown
    tl._verify = keys_unknown.verify
    wc.append("t1", leaves(1, 3), T0 + 30)
    check(raises(ValueError, wc.checkpoint, "t1", T0 + 30) is not None and len(tl.checkpoints) == 1,
          "a sealer whose signer is not trusted fails at signing time, not at the next restart")
    t = fresh(base).tenant("t1")
    check((t.size, t.tail_cut_leaves) == (3, 1), "and the log still opens, without the leaf no tail record could be signed for")

    # --- 9. crash repair runs after verification, and keeps a whole checkpoint (review S2)
    base = root / "s2"
    s2 = fresh(base)
    s2.append("t1", leaves(2), T0)
    s2.checkpoint("t1", T0)
    s2.append("t1", leaves(1, 2), T0 + 1)
    s2.tenant("t1").sync()
    d = log_store.tenant_dir(base, "t1")
    record = (d / "tail.sig").read_bytes()
    s2.checkpoint("t1", T0 + 1)
    s2.close()
    raw = (d / "checkpoints.jsonl").read_bytes()
    (d / "checkpoints.jsonl").write_bytes(raw[:-1])          # only the final newline is missing
    msg = raises(log_store.LogIntegrityError, fresh, base)
    check(msg is not None and "checkpoints is 1, not 2" in msg, f"no crash leaves that once the line is counted ({msg})")
    (d / "tail.sig").write_bytes(record)                     # a crash before the record that counts the line
    t = fresh(base).tenant("t1")
    check(len(t.checkpoints) == 2 and (d / "checkpoints.jsonl").read_bytes() == raw,
          f"a complete signed checkpoint missing only its newline is kept, not cut ({t.repairs})")
    check(len(t.repairs) == 1 and "kept" in t.repairs[0], "and the repair is listed")
    flip_leaf(d)
    with open(d / "leaves.bin", "ab") as fb:
        fb.write(b"\x05" * 5)
    sizes = ((d / "leaves.bin").stat().st_size, (d / "checkpoints.jsonl").stat().st_size)
    check(raises(log_store.LogIntegrityError, fresh, base) is not None, "a corrupt log with a torn tail is refused")
    check(((d / "leaves.bin").stat().st_size, (d / "checkpoints.jsonl").stat().st_size) == sizes
          and not [p for p in d.iterdir() if ".torn-" in p.name],
          "and nothing is cut or moved before the refusal (the evidence is left as found)")

    # --- 10. tenant ids (review S6, N3) -----------------------------------------
    for bad in ("a\rb", "a\nb", "a\r\nb", "a\x00b", "a\x7fb", "a\x85b", chr(0xD800)):
        check(raises(ValueError, log_store.tenant_dir, root, bad) is not None, f"tenant id {bad!r} rejected")
    uni = fresh(root / "unicode")
    uni.append("café \U0001F600", leaves(1), T0)
    uni.checkpoint("café \U0001F600", T0)
    check(fresh(root / "unicode").tenant("café \U0001F600").size == 1, "a non-ASCII tenant id reopens")
    check((log_store.tenant_dir(root / "unicode", "café \U0001F600") / "tenant").read_bytes()
          == "café \U0001F600".encode("utf-8"), "the tenant file holds the id's UTF-8 bytes, no newline translation")
    check(log_store.tenant_dir(root, "t1").name == hashlib.sha256(b"t1").hexdigest()[:32]
          and len(log_store.tenant_dir(root, "t1").name) == 32, "the tenant directory is sha256(tenant)[:32]")

    # --- 11. round-2 review: fsync failures poison (R2-S1, R2-N2) ----------------
    import os
    real_fsync = os.fsync

    def fsync_failing_on(*calls: int):
        count = [0]

        def fake(fd):
            count[0] += 1
            if count[0] in calls:
                raise OSError(5, "Input/output error")
            return real_fsync(fd)
        return fake

    base = root / "fsyncgate"
    fg = fresh(base)
    fg.append("t1", leaves(2), T0)
    d = log_store.tenant_dir(base, "t1")
    os.fsync = fsync_failing_on(2)                 # the leaves fsync before the checkpoint (1 is inputs.log)
    try:
        msg = raises(log_store.LogPoisoned, fg.checkpoint, "t1", T0)
    finally:
        os.fsync = real_fsync
    tl = fg.tenant("t1")
    check(msg is not None and "fsync of leaves.bin" in msg, f"a failed leaves fsync raises LogPoisoned ({msg})")
    check(tl.poisoned is not None and not (d / "checkpoints.jsonl").exists(),
          "the log is poisoned and no checkpoint was written over the unsynced leaves")
    check(raises(log_store.LogPoisoned, fg.checkpoint, "t1", T0 + 1) is not None,
          "a retry is refused (a second fsync may report success over lost pages)")
    check(raises(log_store.LogPoisoned, tl.sync) is not None, "sync() on a poisoned log is refused too")
    check(msg is not None and "cut back to its 0 fsynced leaves" in msg and (d / "leaves.bin").stat().st_size == 0,
          f"the failed fsync cut leaves.bin back to its fsynced leaves (none), so a reopen cannot read the "
          f"unsynced ones back from the page cache ({msg})")
    fg = fresh(base)
    check(fg.tenant("t1").size == 0 and fg.tenant("t1").poisoned is None,
          "a reopen re-verifies, clears the poison, and holds no leaf whose fsync failed")
    fg.append("t1", leaves(2), T0)
    fg.tenant("t1").sync()
    check(fg.tenant("t1").durable_size == 2, "a successful sync() makes every appended leaf durable")
    fg.append("t1", leaves(1, 2), T0)
    os.fsync = fsync_failing_on(2)                 # inputs.log, then leaves.bin
    try:
        msg = raises(log_store.LogPoisoned, fg.tenant("t1").sync)
    finally:
        os.fsync = real_fsync
    check(msg is not None and fg.tenant("t1").poisoned is not None and fg.tenant("t1").cut_back_failed is None
          and (d / "leaves.bin").stat().st_size == 64,
          f"a failed sync() (WP-2b per batch) poisons the log and cuts only the unsynced leaf ({msg})")
    check(fresh(base).tenant("t1").size == 2, "the reopen keeps the two fsynced leaves")
    fg = fresh(base)
    fg.append("t1", leaves(1, 2), T0)
    os.fsync = fsync_failing_on(2, 3)              # the leaves sync (after inputs.log), then the fsync of the cut
    try:
        msg = raises(log_store.LogPoisoned, fg.tenant("t1").sync)
    finally:
        os.fsync = real_fsync
    check(msg is not None and fg.tenant("t1").cut_back_failed is not None and "cutting" in msg,
          f"a cut that fails too is reported in cut_back_failed ({msg})")
    check(msg is not None and "HALT written" in msg and (d / log_store.HALT).exists()
          and "cutting" in (d / log_store.HALT).read_text(encoding="utf-8"),
          f"a failed cut-back persists the refusal: HALT, with the reason, in the tenant's directory ({msg})")
    halted = raises(log_store.LogIntegrityError, fresh, base)
    check(halted is not None and "is halted" in halted and "cutting" in halted and "remove HALT" in halted,
          f"a fresh open refuses the halted log, although its fsync at open would now succeed ({halted})")
    (d / log_store.HALT).unlink()                  # the operator's step
    fresh(base)                                    # its repairs (the input line past the cut leaves) done first
    os.fsync = fsync_failing_on(1)                 # an fsync of the open: an I/O error, no verdict on the log
    try:
        msg = raises(OSError, fresh, base)
    finally:
        os.fsync = real_fsync
    check(msg is not None and not (d / log_store.HALT).exists() and fresh(base).tenant("t1").size == 2,
          f"an fsync that fails at open is an I/O error; the next start writes the record again ({msg})")
    fg = fresh(base)
    fg.append("t1", leaves(1, 2), T0)
    os.fsync = fsync_failing_on(2, 3, 4)           # the leaves sync, the fsync of the cut, then the fsync of HALT
    try:
        msg = raises(log_store.LogPoisoned, fg.tenant("t1").sync)
    finally:
        os.fsync = real_fsync
    check(msg is not None and "writing HALT failed too" in msg and "operator must check" in msg,
          f"if HALT cannot be made durable either, the error says the operator has to check ({msg})")
    (d / log_store.HALT).unlink(missing_ok=True)
    (d / "leaves.bin").write_bytes((d / "leaves.bin").read_bytes()[:64])   # drop the unsynced leaf for what follows

    fg = fresh(base)
    fg.checkpoint("t1", T0 + 1)                    # writes map.bin, so the next checkpoint adds no file and no record
    os.fsync = fsync_failing_on(3)                 # the checkpoints.jsonl fsync, after the line is written
                                                   # (1 inputs.log, 2 leaves.bin; no new map record)
    try:
        msg = raises(log_store.LogPoisoned, fg.checkpoint, "t1", T0 + 2)
    finally:
        os.fsync = real_fsync
    check(msg is not None and fg.tenant("t1").poisoned is not None and len(fg.tenant("t1").checkpoints) == 1,
          f"a failed checkpoint fsync poisons the log, with no in-memory record ({msg})")
    check(len(fresh(base).tenant("t1").checkpoints) == 2, "the next start re-verifies the written line and keeps it")

    real_fsync_dir = log_store._fsync_dir

    def failing_fsync_dir(path):
        raise OSError(5, "Input/output error")

    base = root / "fsyncdir"
    fd2 = fresh(base)
    fd2.tenant("t1")                               # the tenant directory and file exist; leaves.bin does not
    log_store._fsync_dir = failing_fsync_dir
    try:
        msg = raises(log_store.LogPoisoned, fd2.append, "t1", leaves(2), T0)
    finally:
        log_store._fsync_dir = real_fsync_dir
    check(msg is not None and fd2.tenant("t1").poisoned is not None,
          f"a failed directory fsync after a new leaves.bin poisons the log ({msg})")
    fd2 = fresh(base)
    check(fd2.tenant("t1").size == 0 and fd2.tenant("t1").tail_cut_leaves == 2,
          "the next start sets the written leaves aside: no tail record holds them")
    fd2.append("t1", leaves(2), T0)
    log_store._fsync_dir = failing_fsync_dir
    try:
        msg = raises(log_store.LogPoisoned, fd2.checkpoint, "t1", T0)
    finally:
        log_store._fsync_dir = real_fsync_dir
    check(msg is not None and "map.bin" in msg and raises(log_store.LogPoisoned, fd2.checkpoint, "t1", T0 + 1) is not None,
          f"a failed directory fsync after a new map.bin poisons the log before the line, and a retry is refused ({msg})")
    fd2 = fresh(base)
    check(not fd2.tenant("t1").checkpoints and not (log_store.tenant_dir(base, "t1") / "map.bin").stat().st_size,
          "the next start has no checkpoint and cuts the map records no checkpoint points at")
    base = root / "fsyncdir2"
    fd3 = fresh(base)
    fd3.append("t1", [b"not a document leaf input", b"another"], T0)    # gaps: no map record, no map.bin
    log_store._fsync_dir = failing_fsync_dir
    try:
        msg = raises(log_store.LogPoisoned, fd3.checkpoint, "t1", T0)
    finally:
        log_store._fsync_dir = real_fsync_dir
    check(msg is not None and "checkpoints.jsonl" in msg and raises(log_store.LogPoisoned, fd3.checkpoint, "t1", T0 + 1)
          is not None, f"a failed directory fsync after a new checkpoints.jsonl poisons the log, and a retry is refused ({msg})")
    check(len(fresh(base).tenant("t1").checkpoints) == 1, "the next start keeps the written, valid checkpoint")

    # --- 12. round-2 review: one failing tenant does not stop tick (R2-S2) -------
    base = root / "tick"
    tk = fresh(base)
    for tn in ("a", "b", "c"):
        tk.append(tn, leaves(2), T0)
    tk.tenant("b")._poisoned = "test: b's disk failed"
    res = tk.tick(T0 + sl.CHECKPOINT_EVERY_MS)
    check([c["tenant_id"] for c in res.checkpoints] == ["a", "c"],
          f"the tenants before and after a failing one are checkpointed and returned ({res.checkpoints})")
    check(list(res.errors) == ["b"] and isinstance(res.errors["b"], log_store.LogPoisoned),
          f"the failing tenant's error is reported ({res.errors})")
    check(tk.pending("a") == 0 and tk.pending("c") == 0 and tk.pending("b") == 2, "only b is left uncovered")

    # --- 13. round-2 review: test gaps (R2-N4, R2-N5) and look-alike entries (R2-N1)
    base = root / "n4"
    fresh(base).append("ta", leaves(1), T0)
    (log_store.tenant_dir(base, "ta") / "tenant").write_bytes(b"tb")
    msg = raises(log_store.LogIntegrityError, log_store.TenantLog, base, "ta", make_keys(K1, K2).verify, lambda: K1)
    check(msg is not None and "belongs to tenant 'tb'" in msg,
          f"a TenantLog opened directly refuses a directory whose tenant file names another tenant ({msg})")

    base = root / "n5"
    n5 = fresh(base)
    n5.append("t1", leaves(2), T0)
    n5.checkpoint("t1", T0)
    n5.append("t1", leaves(1, 2), T0 + 1)
    n5.tenant("t1").sync()
    d = log_store.tenant_dir(base, "t1")
    record = (d / "tail.sig").read_bytes()                   # the last record before the line
    n5.checkpoint("t1", T0 + 1)
    n5.close()
    (d / "tail.sig").write_bytes(record)
    lines = (d / "checkpoints.jsonl").read_bytes().split(b"\n")[:-1]
    rec = json.loads(lines[1])
    rec["sig"] = ("0" if rec["sig"][0] != "0" else "1") + rec["sig"][1:]
    (d / "checkpoints.jsonl").write_bytes(lines[0] + b"\n" + json.dumps(rec, separators=(",", ":")).encode())
    t = fresh(base).tenant("t1")
    torn_files = [p for p in d.iterdir() if p.name.startswith("checkpoints.jsonl.torn-")]
    check(len(t.checkpoints) == 1 and len(torn_files) == 1 and "moved" in t.repairs[0],
          f"an unterminated, well-formed checkpoint with a bad signature is quarantined, not kept ({t.repairs})")
    check((d / "checkpoints.jsonl").read_bytes() == lines[0] + b"\n", "and cut from the log")

    base = root / "n1"
    fresh(base).append("t1", leaves(1), T0)
    close_logs()
    real_dir = log_store.tenant_dir(base, "t1")
    upper = real_dir.with_name(real_dir.name.upper())
    real_dir.rename(base / "tmp")
    (base / "tmp").rename(upper)                   # two steps, so it also works on a case-insensitive FS
    msg = raises(log_store.LogIntegrityError, fresh, base)
    check(msg is not None and "lower-case hex" in msg,
          f"an upper-case tenant directory is refused, not skipped into a fresh empty log ({msg})")
    (base / "tmp").mkdir()
    upper.rename(base / "tmp" / "x")
    (base / "tmp" / "x").rename(real_dir)
    (base / "tmp").rmdir()
    (base / ("1" * 32)).write_bytes(b"")
    msg = raises(log_store.LogIntegrityError, fresh, base)
    check(msg is not None and "not a directory" in msg, f"a file with a tenant directory's name is refused ({msg})")

if FAILS:
    print(f"[FAIL] ws10 sealer core: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] ws10 sealer core: append/checkpoint/reopen, 60 s and 10,000-leaf policy, every log verified at "
      "construction, failed writes undone or poisoned, write-time validation, crash repair after verification "
      "with quarantine, tampered logs refused at startup, documented local-store limit, key map, tenant-id "
      "hygiene, proofs against stored checkpoints")
