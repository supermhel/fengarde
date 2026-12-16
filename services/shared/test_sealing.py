"""shared/sealing.py tests (ADR-013 WP-1).

Covers:
- RFC 9162 tree hashing against the Certificate Transparency reference roots
  for the standard eight test leaves, and against an independent, naive
  implementation of the RFC's recursive definitions (MTH, PATH, PROOF) for
  every tree size up to 70;
- inclusion and consistency proofs: every (index, size) and (first, second)
  pair up to 40 leaves verifies, and every tampered proof element, leaf, root,
  index, size or proof length fails;
- leaf encodings: scheme separation, injectivity, input validation;
- checkpoint body: canonical bytes, signed `kind` and `store`, exact owner
  wording of the warning and the backfill label;
- the module stays pure: standard library only, no ws* import, no I/O.
"""
from __future__ import annotations

import ast
import hashlib
import itertools
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shared import sealing as s  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def raises(exc, fn, *args, **kwargs) -> bool:
    try:
        fn(*args, **kwargs)
    except exc:
        return True
    except Exception as other:  # noqa: BLE001 -- wrong exception type is a failure, reported below
        print(f"  (raised {type(other).__name__} instead of {exc.__name__}: {other})")
        return False
    return False


# --- naive reference: the RFC 9162 section 2.1 definitions, written directly --

def ref_mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < n:
        k *= 2
    return hashlib.sha256(b"\x01" + ref_mth(leaves[:k]) + ref_mth(leaves[k:])).digest()


def ref_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n == 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if m < k:
        return ref_path(m, leaves[:k]) + [ref_mth(leaves[k:])]
    return ref_path(m - k, leaves[k:]) + [ref_mth(leaves[:k])]


def ref_subproof(m: int, leaves: list[bytes], b: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if b else [ref_mth(leaves)]
    k = 1
    while k * 2 < n:
        k *= 2
    if m <= k:
        return ref_subproof(m, leaves[:k], b) + [ref_mth(leaves[k:])]
    return ref_subproof(m - k, leaves[k:], False) + [ref_mth(leaves[:k])]


def flip(h: bytes) -> bytes:
    return bytes([h[0] ^ 0x01]) + h[1:]


# --- 1. Certificate Transparency reference vectors ---------------------------
# The eight test leaf inputs and the expected roots for sizes 1..8 used by the
# CT reference implementations' Merkle tree tests (RFC 6962 hashing, which RFC
# 9162 keeps unchanged).
CT_LEAVES = [bytes.fromhex(h) for h in (
    "", "00", "10", "2021", "3031", "40414243", "5051525354555657",
    "606162636465666768696a6b6c6d6e6f")]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]

ct = s.MerkleLog()
check(ct.root() == s.EMPTY_ROOT, "empty log root = sha256('')")
check(s.EMPTY_ROOT.hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "EMPTY_ROOT is the well-known sha256 of the empty string")
for i, leaf in enumerate(CT_LEAVES):
    check(ct.append(leaf) == i, f"append returns index {i}")
    check(ct.root().hex() == CT_ROOTS[i], f"CT reference root for size {i + 1}")
for size in range(1, 9):
    check(ct.root(size).hex() == CT_ROOTS[size - 1], f"historic root at size {size} unchanged after more appends")

# --- 2. against the naive reference, every size up to 70 ----------------------
inputs = [f"leaf-{i}".encode() for i in range(70)]
log = s.MerkleLog()
for i, leaf in enumerate(inputs):
    log.append(leaf)
    check(log.root() == ref_mth(inputs[: i + 1]), f"incremental root == naive MTH at size {i + 1}")
for n in range(1, 71):
    for m in range(n):
        if log.inclusion_proof(m, n) != ref_path(m, inputs[:n]):
            check(False, f"inclusion proof ({m}, {n}) == naive PATH")
    for m in range(1, n):
        if log.consistency_proof(m, n) != ref_subproof(m, inputs[:n], True):
            check(False, f"consistency proof ({m}, {n}) == naive PROOF")

rebuilt = s.MerkleLog.from_leaf_hashes(log.leaf_hash_at(i) for i in range(log.size))
check(rebuilt.root() == log.root() and rebuilt.size == 70, "from_leaf_hashes rebuilds the same log")
check(log.leaf_hash_at(5) == s.leaf_hash(inputs[5]), "leaf_hash_at returns the RFC leaf hash")

# --- 3. inclusion: every pair verifies, every tamper fails --------------------
N = 40
roots = [log.root(n) for n in range(N + 2)]
ok_incl = bad_incl = 0
for n in range(1, N + 1):
    for m in range(n):
        leaf = log.leaf_hash_at(m)
        proof = log.inclusion_proof(m, n)
        if s.verify_inclusion(m, n, leaf, proof, roots[n]):
            ok_incl += 1
        else:
            check(False, f"inclusion ({m}, {n}) verifies")
        tampered = [
            ("leaf", (m, n, flip(leaf), proof, roots[n])),
            ("root", (m, n, leaf, proof, flip(roots[n]))),
            ("index+1", (m + 1, n, leaf, proof, roots[n])),
            # the proof alone does not bind the size (the signed checkpoint binds size to root),
            # so the meaningful tamper is an old proof against the next size's real root
            ("size+1 with its root", (m, n + 1, leaf, proof, roots[n + 1])),
            ("extra element", (m, n, leaf, proof + [roots[n]], roots[n])),
        ]
        if m > 0:
            tampered.append(("index-1", (m - 1, n, leaf, proof, roots[n])))
        if proof:
            tampered.append(("dropped element", (m, n, leaf, proof[:-1], roots[n])))
            for j in range(len(proof)):
                bad = list(proof)
                bad[j] = flip(bad[j])
                tampered.append((f"element {j}", (m, n, leaf, bad, roots[n])))
        if n > 1:
            tampered.append(("other leaf", (m, n, log.leaf_hash_at((m + 1) % n), proof, roots[n])))
        for label, args in tampered:
            if s.verify_inclusion(*args):
                check(False, f"inclusion ({m}, {n}) with tampered {label} must fail")
            else:
                bad_incl += 1
check(ok_incl == N * (N + 1) // 2, f"all {N * (N + 1) // 2} inclusion proofs verified (got {ok_incl})")
check(bad_incl > 5000, f"tampered inclusion cases all rejected ({bad_incl})")

# --- 4. consistency: every pair verifies, every tamper fails ------------------
ok_cons = bad_cons = 0
for n in range(1, N + 1):
    for m in range(1, n + 1):
        proof = log.consistency_proof(m, n)
        if s.verify_consistency(m, n, roots[m], roots[n], proof):
            ok_cons += 1
        else:
            check(False, f"consistency ({m}, {n}) verifies")
        if m == n:
            check(proof == [], f"consistency ({m}, {m}) is empty")
            check(not s.verify_consistency(m, n, roots[m], roots[n], [roots[m]]),
                  f"consistency ({m}, {m}) with a non-empty proof fails")
            continue
        tampered = [
            ("first root", (m, n, flip(roots[m]), roots[n], proof)),
            ("second root", (m, n, roots[m], flip(roots[n]), proof)),
            ("swapped sizes", (n, m, roots[n], roots[m], proof)),
            ("second+1 with its root", (m, n + 1, roots[m], roots[n + 1], proof)),
            ("empty proof", (m, n, roots[m], roots[n], [])),
            ("extra element", (m, n, roots[m], roots[n], proof + [roots[n]])),
            ("dropped element", (m, n, roots[m], roots[n], proof[:-1])),
        ]
        if m + 1 < n:
            tampered.append(("first+1", (m + 1, n, roots[m], roots[n], proof)))
        for j in range(len(proof)):
            bad = list(proof)
            bad[j] = flip(bad[j])
            tampered.append((f"element {j}", (m, n, roots[m], roots[n], bad)))
        for label, args in tampered:
            if s.verify_consistency(*args):
                check(False, f"consistency ({m}, {n}) with tampered {label} must fail")
            else:
                bad_cons += 1
check(ok_cons == N * (N + 1) // 2, f"all {N * (N + 1) // 2} consistency proofs verified (got {ok_cons})")
check(bad_cons > 3000, f"tampered consistency cases all rejected ({bad_cons})")

# A rewritten history is caught: same size, one leaf changed, old root kept.
forked = s.MerkleLog.from_leaf_hashes(log.leaf_hash_at(i) for i in range(20))
forked._levels = s.MerkleLog.from_leaf_hashes(
    [log.leaf_hash_at(i) if i != 7 else flip(log.leaf_hash_at(i)) for i in range(30)])._levels
check(not s.verify_consistency(20, 30, roots[20], forked.root(30), forked.consistency_proof(20, 30)),
      "a log that changed leaf 7 cannot prove it extends the original size-20 tree")
check(s.verify_consistency(0, 5, s.EMPTY_ROOT, roots[5], []), "every tree extends the empty tree")
check(not s.verify_consistency(0, 5, roots[1], roots[5], []), "size 0 needs the empty root")
check(not s.verify_consistency(0, 5, s.EMPTY_ROOT, roots[5], [roots[1]]), "size 0 needs an empty proof")
check(log.consistency_proof(0, 9) == [], "consistency proof from size 0 is empty")

# --- 5. bad input never raises in the verifiers; the log raises ProofError ----
BAD_INCLUSION: list[tuple[Any, ...]] = [(-1, 3, roots[1], [], roots[3]), (True, 3, roots[1], [], roots[3]),
             (0, 0, roots[1], [], roots[0]), (0, 1, b"short", [], roots[1]),
             (0, 2, roots[1], ["not bytes"], roots[2]), ("0", 2, roots[1], [], roots[2])]
for bad_args in BAD_INCLUSION:
    check(s.verify_inclusion(*bad_args) is False, f"verify_inclusion{bad_args[:2]} rejects bad input")
BAD_CONSISTENCY: list[tuple[Any, ...]] = [(-1, 3, roots[1], roots[3], []), (2, 1, roots[2], roots[1], []),
             (1, 2, b"x" * 31, roots[2], [roots[1]]), (1, 2, roots[1], roots[2], [b"x"]),
             (False, 2, roots[0], roots[2], [])]
for bad_args in BAD_CONSISTENCY:
    check(s.verify_consistency(*bad_args) is False, f"verify_consistency{bad_args[:2]} rejects bad input")
check(raises(s.ProofError, log.inclusion_proof, 70), "inclusion index == size raises")
check(raises(s.ProofError, log.inclusion_proof, 0, 0), "inclusion in the empty tree raises")
check(raises(s.ProofError, log.inclusion_proof, 0, 71), "size beyond the log raises")
check(raises(s.ProofError, log.root, -1), "negative size raises")
check(raises(s.ProofError, log.root, True), "bool size raises")
check(raises(s.ProofError, log.consistency_proof, 10, 5), "first > second raises")
check(raises(s.ProofError, log.consistency_proof, None, 5), "missing first size raises")
check(raises(s.ProofError, log.leaf_hash_at, 70), "leaf_hash_at out of range raises")
check(raises(ValueError, log.append_hash, b"x" * 31), "append_hash needs 32 bytes")
check(issubclass(s.ProofError, ValueError), "ProofError is a ValueError")

# --- 6. wire helpers ------------------------------------------------------------
p = log.inclusion_proof(3, 9)
check(s.proof_from_hex(s.proof_to_hex(p)) == p, "proof hex round-trip")
check(raises(ValueError, s.proof_from_hex, "ab" * 32), "proof must be a list")
check(raises(ValueError, s.proof_from_hex, ["AB" * 32]), "uppercase hex rejected")
check(raises(ValueError, s.proof_from_hex, ["zz" * 32]), "non-hex rejected")
check(raises(ValueError, s.proof_from_hex, ["ab" * 31]), "short element rejected")
check(raises(ValueError, s.proof_from_hex, [7]), "non-string element rejected")

# --- 7. content hashes and leaf encodings --------------------------------------
line = "Jun 10 13:55:01 db01 sshd[2154]: Failed password for root from 203.0.113.5 port 51000 ssh2"
check(s.raw_sha256(line) == hashlib.sha256(line.encode()).hexdigest(), "text raw = sha256 of its UTF-8 bytes")
check(s.raw_sha256(line.encode()) == s.raw_sha256(line), "bytes raw hashes as the same bytes")
check(s.raw_sha256("ü") == hashlib.sha256("ü".encode("utf-8")).hexdigest(), "non-ASCII text hashed as UTF-8")
body = {"b": 1, "a": [1, 2]}
check(s.raw_sha256(body) == hashlib.sha256(b'{"a":[1,2],"b":1}').hexdigest(), "structured raw = sha256 of canonical JSON")
check(s.raw_sha256({"a": [1, 2], "b": 1}) == s.raw_sha256(body), "key order does not change the hash")
check(raises(TypeError, s.raw_sha256, 42), "unsupported raw type rejected")
check(raises(ValueError, s.raw_sha256, {"x": float("nan")}), "NaN rejected, not encoded")

doc = {"siem": {"ingest_id": "i-1", "tenant": "t1"}, "time": 1750000000000, "message": "ü"}
check(s.doc_sha256(doc) == hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":"),
                                                      ensure_ascii=True).encode()).hexdigest(),
      "doc hash uses the evidence package's canonical JSON rule")
check(raises(TypeError, s.doc_sha256, [doc]), "doc must be a dict")

H = "ab" * 32
raw_in = s.raw_leaf_input("t1", "i-1", 1750000000, H)
doc_in = s.doc_leaf_input("t1", "event", "i-1", H)
check(json.loads(raw_in) == [s.RAW_LEAF_SCHEME, "t1", "i-1", 1750000000, H], "raw leaf input layout")
check(json.loads(doc_in) == [s.DOC_LEAF_SCHEME, "t1", "event", "i-1", H], "doc leaf input layout")
check(s.leaf_hash(raw_in) != s.leaf_hash(doc_in), "raw and doc leaves are domain-separated")
check(s.doc_leaf_input("t1", "event", "i-1", H) != s.doc_leaf_input("t2", "event", "i-1", H), "tenant is in the leaf")
check(s.doc_leaf_input("t1", "event", "i-1", H) != s.doc_leaf_input("t1", "alert", "i-1", H), "doc type is in the leaf")
# injectivity: moving a separator character between fields gives a different input
check(s.doc_leaf_input("a|b", "event", "c", H) != s.doc_leaf_input("a", "event", "b|c", H),
      "field boundaries are unambiguous")
check(s.raw_leaf_input('t"1', "i", 1, H) != s.raw_leaf_input("t", '"1i', 1, H), "quotes cannot shift a boundary")
BAD_RAW: list[tuple[Any, ...]] = [("", "i", 1, H), ("t", "", 1, H), ("t", "i", -1, H), ("t", "i", True, H),
            ("t", "i", 1.5, H), ("t", "i", 1, "AB" * 32), ("t", "i", 1, "ab" * 31), ("t", "i", 1, "zz" * 32),
            (None, "i", 1, H)]
for bad_raw in BAD_RAW:
    check(raises(ValueError, s.raw_leaf_input, *bad_raw), f"raw_leaf_input rejects {bad_raw[:3]}")
check(raises(ValueError, s.doc_leaf_input, "t", "incident", "x", H), "only event and alert documents get leaves")
check(raises(ValueError, s.doc_leaf_input, "t", "event", "", H), "empty doc id rejected")
# review 259-S1: bytes.fromhex skips whitespace, so a 64-character value with a space
# decodes to 31 bytes; such a "hash" must never reach a sealed leaf or a checkpoint
for bad_hex in ["0" * 60 + "  00", "00" * 31 + " 0", " " + "0" * 63, "0" * 63 + "\n", "0" * 64 + "\n",
                "\t" + "0" * 63, "0" * 32 + "٠" * 32]:
    check(raises(ValueError, s.raw_leaf_input, "t", "i", 1, bad_hex), f"hash with whitespace/non-ASCII rejected: {bad_hex!r}")
    check(raises(ValueError, s.doc_leaf_input, "t", "event", "e", bad_hex), f"doc hash rejected: {bad_hex!r}")
check(raises(ValueError, s.proof_from_hex, ["ab" * 31 + " a"]), "proof element with a space rejected")
check(raises(ValueError, s.checkpoint_body, tenant_id="t", kind="regular", store="local", tree_size=1,
             root_hash="ab" * 31 + "a ", time_ms=1, key_id="00" * 8), "checkpoint root with a space rejected")
check(raises(ValueError, s.checkpoint_body, tenant_id="t", kind="regular", store="local", tree_size=1,
             root_hash="ab" * 32, time_ms=1, key_id="00" * 7 + " 0"), "key id with a space rejected")
# review 259-N4: a lone surrogate is a ValueError with a clear message, not UnicodeEncodeError
check(raises(ValueError, s.raw_leaf_input, "\ud800", "i", 1, H), "tenant with a lone surrogate rejected")
check(raises(ValueError, s.doc_leaf_input, "t", "event", "a\udfffb", H), "doc id with a lone surrogate rejected")
check(raises(ValueError, s.raw_sha256, "x\ud800"), "raw text with a lone surrogate is a ValueError")
check(isinstance(s.raw_leaf_input("t\U0001F600", "i", 1, H), bytes), "astral characters (valid UTF-8) still accepted")

# --- 8. checkpoint body and key id ---------------------------------------------
pk = bytes(range(32))
kid = s.key_id(pk)
check(kid == hashlib.sha256(pk).hexdigest()[:16] and len(kid) == 16, "key_id = first 16 hex of sha256(public key)")
check(raises(ValueError, s.key_id, b"x" * 31), "key_id needs a 32-byte Ed25519 public key")
check(raises(ValueError, s.key_id, "00" * 32), "key_id needs bytes")

cp = dict(tenant_id="t1", kind="regular", store="local", tree_size=9, root_hash=log.root(9).hex(),
          time_ms=1750000000123, key_id=kid)
body_bytes = s.checkpoint_body(**cp)
check(json.loads(body_bytes) == {"scheme": s.CHECKPOINT_SCHEME, **cp}, "checkpoint body carries exactly its fields")
check(body_bytes == s.canonical_json(json.loads(body_bytes)), "checkpoint body is canonical")
check(s.checkpoint_body(**{**cp, "store": "object-lock"}) != body_bytes, "store is part of the signed bytes")
check(s.checkpoint_body(**{**cp, "kind": "backfill"}) != body_bytes, "kind is part of the signed bytes")
check(s.checkpoint_body(**{**cp, "tree_size": 0, "root_hash": s.EMPTY_ROOT.hex()}) != body_bytes,
      "an empty-log checkpoint is encodable")
for field, value in [("kind", "manual"), ("store", "s3"), ("tree_size", -1), ("tree_size", True),
                     ("root_hash", "ab"), ("time_ms", 1.0), ("key_id", "ab" * 32), ("key_id", "AB" * 8),
                     ("tenant_id", "")]:
    check(raises(ValueError, s.checkpoint_body, **{**cp, field: value}), f"checkpoint body rejects {field}={value!r}")
check(raises(TypeError, s.checkpoint_body, "t1", "regular", "local", 9, H, 1, kid), "checkpoint body is keyword-only")

check(s.LOCAL_STORE_WARNING == "local, not write-once: detects changes made through OpenSearch, not by the host admin",
      "owner's exact local-store warning (ADR-013 answer 3)")
check(s.BACKFILL_LABEL == "state at backfill time, not arrival", "owner's exact backfill label (ADR-013 answer 6)")
check(s.CHECKPOINT_KINDS == ("regular", "backfill") and s.CHECKPOINT_STORES == ("object-lock", "local"),
      "checkpoint kinds and stores")

# --- 9. purity: standard library only, no ws* import, no I/O ------------------
tree = ast.parse((HERE / "sealing.py").read_text(encoding="utf-8"))
imported: set[str] = set()
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        imported.update(a.name.split(".")[0] for a in node.names)
    elif isinstance(node, ast.ImportFrom):
        imported.add((node.module or "").split(".")[0])
check(imported <= {"__future__", "hashlib", "json", "re", "typing"}, f"stdlib-only imports (got {sorted(imported)})")
calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
check(not calls & {"open", "print", "input", "exec", "eval"}, f"no I/O or dynamic code ({sorted(calls & {'open', 'print'})})")

# --- 10. a bigger log stays cheap and consistent --------------------------------
big = s.MerkleLog()
for i in range(5000):
    big.append(b"%d" % i)
check(sum(len(level) for level in big._levels) < 2 * big.size, "stored hashes < 2n")
for m, n in itertools.product((1, 2, 1023, 1024, 1025, 4097), (4097, 5000)):
    if m <= n:
        check(s.verify_consistency(m, n, big.root(m), big.root(n), big.consistency_proof(m, n)),
              f"consistency ({m}, {n}) on a 5000-leaf log")
for m in (0, 1, 2047, 2048, 4999):
    pr = big.inclusion_proof(m)
    check(len(pr) <= 13 and s.verify_inclusion(m, 5000, big.leaf_hash_at(m), pr, big.root()),
          f"inclusion of {m} in 5000 leaves (O(log n) proof)")

# --- 11. the per-document map (ADR-013 Amendment 1) ------------------------------
import random  # noqa: E402

check(s.key_bit(b"\x80" + bytes(31), 0) == 1 and s.key_bit(b"\x80" + bytes(31), 1) == 0
      and s.key_bit(bytes(31) + b"\x01", 255) == 1, "key bits are read most significant first")
check(s.map_root({}) == s.MAP_EMPTY == bytes(32), "the empty map's root is 32 zero bytes")
k1 = s.map_key("t1", "event", "e-1")
check(k1 == hashlib.sha256(s.canonical_json([s.MAP_KEY_SCHEME, "t1", "event", "e-1"])).digest(),
      "map key = sha256(canonical [mapkey.v1, tenant, type, id])")
check(len({s.map_key("t1", "event", "e-1"), s.map_key("t2", "event", "e-1"), s.map_key("t1", "alert", "e-1"),
           s.map_key("t1", "event", "e-2")}) == 4, "the map key depends on tenant, type and id")
check(raises(ValueError, s.map_key, "t1", "raw", "x"), "map key: doc_type checked")
check(s.map_value(3, H) == hashlib.sha256(s.canonical_json([s.MAP_VALUE_SCHEME, 3, H])).digest(),
      "map value = sha256(canonical [mapval.v1, leaf_index, doc_sha256])")
check(raises(ValueError, s.map_value, -1, H) and raises(ValueError, s.map_value, True, H)
      and raises(ValueError, s.map_value, 1, "AB" * 32), "map value: leaf index and hash checked")
one = {k1: (7, H)}
check(s.map_root(one) == s.map_entry_hash(k1, 7, H), "a single entry is collapsed: the root is its entry hash")
check(s.map_entry_hash(k1, 7, H) != s.map_node_hash(k1, s.map_value(7, H)), "entry and node hashes are separated")

rng = random.Random(1216)
map_checks = 0
for n in list(range(0, 40)) + [100, 257]:
    keys = [hashlib.sha256(b"k%d-%d" % (n, i)).digest() for i in range(n)]
    entries = {k: (rng.randrange(10_000), hashlib.sha256(k).hexdigest()) for k in keys}
    root = s.map_root(entries)
    shuffled = dict(rng.sample(sorted(entries.items()), len(entries)))
    check(s.map_root(shuffled) == root, f"n={n}: root independent of insertion order")
    for ki, k in enumerate(keys):
        if n > 60 and ki % 16:
            continue
        pr = s.map_lookup(entries, k)
        ok = s.verify_map_lookup(k, pr["siblings"], pr["found"], pr["other"], root)
        check(ok and pr["found"] == entries[k], f"n={n}: member proof verifies")
        map_checks += 1
        li, sh = pr["found"]
        check(not s.verify_map_lookup(k, pr["siblings"], (li + 1, sh), None, root), f"n={n}: changed leaf fails")
        check(not s.verify_map_lookup(k, pr["siblings"], (li, H if sh != H else "cd" * 32), None, root),
              f"n={n}: changed hash fails")
        check(not s.verify_map_lookup(k, pr["siblings"], None, None, root), f"n={n}: member shown absent fails")
        if pr["siblings"]:
            bad = list(pr["siblings"])
            bad[-1] = bytes(32) if bad[-1] != bytes(32) else b"\x01" * 32
            check(not s.verify_map_lookup(k, bad, pr["found"], None, root), f"n={n}: changed sibling fails")
            check(not s.verify_map_lookup(k, pr["siblings"][:-1], pr["found"], None, root),
                  f"n={n}: dropped sibling fails")
        # forge "absent" for a present key: a proof from the map without it, against the real root
        if n > 1 and ki < 3:
            without = {kk: v for kk, v in entries.items() if kk != k}
            fp = s.map_lookup(without, k)
            check(not s.verify_map_lookup(k, fp["siblings"], fp["found"], fp["other"], root),
                  f"n={n}: an absence proof from another map fails")
    for i in range(5):
        absent = hashlib.sha256(b"absent%d-%d" % (n, i)).digest()
        pr = s.map_lookup(entries, absent)
        check(pr["found"] is None and s.verify_map_lookup(absent, pr["siblings"], None, pr["other"], root),
              f"n={n}: absence proof verifies")
        map_checks += 1
        if pr["other"] is not None:
            k2, li2, sh2 = pr["other"]
            check(not s.verify_map_lookup(absent, pr["siblings"], (li2, sh2), None, root),
                  f"n={n}: another key's entry is not a member proof")
            check(not s.verify_map_lookup(k2, pr["siblings"], None, pr["other"], root),
                  f"n={n}: other == key is refused")
            check(not s.verify_map_lookup(absent, pr["siblings"], None, None, root),
                  f"n={n}: 'empty' where the path ends in an entry fails")

# keys sharing a 255-bit prefix: the deepest path, 255 siblings
deep_a, deep_b = bytes(31) + b"\x00", bytes(31) + b"\x01"
deep = {deep_a: (1, H), deep_b: (2, H)}
pr = s.map_lookup(deep, deep_b)
check(len(pr["siblings"]) == 256 and s.verify_map_lookup(deep_b, pr["siblings"], (2, H), None, s.map_root(deep)),
      "two keys differing only in the last bit: a 256-sibling proof verifies")
check(not s.verify_map_lookup(deep_b, pr["siblings"] + [bytes(32)], (2, H), None, s.map_root(deep)),
      "more than 256 siblings fails")
# an 'other' entry whose key does not share the path's prefix is refused
pa = s.map_lookup({k1: (1, H), deep_a: (2, H)}, bytes([0xFF]) * 32)
if pa["other"] is not None and pa["siblings"]:
    wrong = (k1 if pa["other"][0] != k1 else deep_a, 1, H)
    check(not s.verify_map_lookup(bytes([0xFF]) * 32, pa["siblings"], None, wrong, s.map_root({k1: (1, H), deep_a: (2, H)})),
          "an 'other' entry off the key's path fails")
for junk in [None, "x", [b"x"], [bytes(31)]]:
    check(not s.verify_map_lookup(k1, junk, (7, H), None, s.map_root(one)), f"junk siblings {junk!r} fail, no raise")
check(not s.verify_map_lookup(k1, [], ("7", H), None, s.map_root(one)), "a text leaf index fails, no raise")
check(not s.verify_map_lookup(k1, [], (7, H), (k1, 7, H), s.map_root(one)), "found and other together fail")

# wire form round trip
big_map = {hashlib.sha256(b"w%d" % i).digest(): (i, hashlib.sha256(b"v%d" % i).hexdigest()) for i in range(50)}
for k in list(big_map)[:5] + [hashlib.sha256(b"nope").digest()]:
    pr = s.map_lookup(big_map, k)
    wire = json.loads(json.dumps(s.map_lookup_to_wire(pr)))
    back = s.map_lookup_from_wire(wire)
    check(back == {"siblings": pr["siblings"], "found": pr["found"], "other": pr["other"]}, "lookup wire round trip")
bad_wires: list[object] = [None, {}, {"siblings": [], "found": None}, {"siblings": ["zz"], "found": None, "other": None},
             {"siblings": [], "found": {"leaf_index": 1}, "other": None},
             {"siblings": [], "found": {"leaf_index": 1, "doc_sha256": H, "x": 1}, "other": None},
             {"siblings": [], "found": None, "other": {"key": "00", "leaf_index": 1, "doc_sha256": H}},
             {"siblings": [], "found": {"leaf_index": 1, "doc_sha256": H},
              "other": {"key": "00" * 32, "leaf_index": 1, "doc_sha256": H}}]
for bad_wire in bad_wires:
    check(raises(ValueError, s.map_lookup_from_wire, bad_wire), f"malformed lookup wire {bad_wire!r} refused")

# checkpoint body v2
cp2 = {**cp, "map_root": s.map_root(big_map).hex(), "map_size": 50, "map_from": 3}
b2 = s.checkpoint_body_v2(**cp2)
check(json.loads(b2) == {"scheme": s.CHECKPOINT_SCHEME_V2, **cp2} and b2 == s.canonical_json(json.loads(b2)),
      "checkpoint body v2 carries exactly its fields, canonical")
check(s.checkpoint_body_of(cp2) == b2 and s.checkpoint_body_of(cp) == body_bytes,
      "checkpoint_body_of picks v2 by map_root, v1 otherwise")
check(s.checkpoint_body_v2(**{**cp2, "map_from": 0}) != b2 and s.checkpoint_body_v2(**{**cp2, "map_size": 51}) != b2,
      "map_from and map_size are signed")
check(raises(ValueError, s.checkpoint_body_v2, **{**cp2, "map_from": cp2["tree_size"] + 1}),
      "map_from above tree_size refused")
for field, value in [("map_root", "ab"), ("map_size", -1), ("map_from", True), ("map_size", 1.0)]:
    check(raises(ValueError, s.checkpoint_body_v2, **{**cp2, field: value}), f"checkpoint v2 rejects {field}={value!r}")
check(raises(KeyError, s.checkpoint_body_of, {k: v for k, v in cp2.items() if k != "map_from"}),
      "a v2 checkpoint without map_from does not encode")
check(s.CHECKPOINT_SCHEMES == ("fengarde.seal.checkpoint.v1", "fengarde.seal.checkpoint.v2"), "checkpoint schemes")

if FAILS:
    print(f"[FAIL] sealing: {len(FAILS)} check(s) failed")
    sys.exit(1)
print(f"[OK] sealing: CT reference roots, naive-RFC parity up to 70 leaves, {ok_incl} inclusion and "
      f"{ok_cons} consistency proofs verified, {bad_incl + bad_cons} tampered proofs rejected, leaf encodings, "
      f"checkpoint body, {map_checks} map lookups (member and absent) and their tampering, stdlib-only")
