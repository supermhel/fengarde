"""WS-10 Ed25519 signer tests (ADR-013 WP-2a drop-in, needs the owner's OK
for the `cryptography` dependency).

Covers: RFC 8032 section 7.1 test vector 1 (the library computes the published
public key and signature); key_id from the raw public key; sign/verify round
trip; unknown key, wrong body, wrong or malformed signature all fail without
raising; PEM loading; and a Sealer that runs on the real signer WITHOUT the
test flag, whose stored checkpoints verify on reopen and are refused once a
byte changes or the key is not trusted.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from cryptography.hazmat.primitives import serialization  # noqa: E402

from shared import sealing  # noqa: E402

import ed25519_signer as ed  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402
from fault_disk import temp_store  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    return False


# --- RFC 8032 section 7.1, TEST 1 (empty message) ----------------------------
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
SIG = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
                    "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
v = ed.Ed25519Signer.from_seed(SEED)
check(v.public_key == PUB, "RFC 8032 test 1: public key")
check(v.sign(b"") == SIG, "RFC 8032 test 1: signature of the empty message")
check(v.key_id == sealing.key_id(PUB), "key_id = first 16 hex of sha256(raw public key)")
check(v.test_only is False, "the real signer is not marked test-only")

trust = ed.TrustedKeys([PUB])
check(v.key_id in trust and trust.verify(v.key_id, b"", SIG), "RFC vector verifies through TrustedKeys")
body = sealing.checkpoint_body(tenant_id="t1", kind="regular", store="local", tree_size=1,
                               root_hash="ab" * 32, time_ms=1, key_id=v.key_id)
sig = v.sign(body)
check(trust.verify(v.key_id, body, sig), "a checkpoint body round-trips")
check(not trust.verify(v.key_id, body + b" ", sig), "a changed body fails")
check(not trust.verify(v.key_id, body, bytes([sig[0] ^ 1]) + sig[1:]), "a changed signature fails")
check(not trust.verify(v.key_id, body, sig[:63]), "a short signature fails without raising")
check(not trust.verify("0" * 16, body, sig), "an unknown key id fails")
other = ed.Ed25519Signer.generate()
check(other.key_id != v.key_id and not trust.verify(v.key_id, body, other.sign(body)), "another key's signature fails")
check(raises(ValueError, ed.Ed25519Signer.from_seed, b"x" * 31), "a seed must be 32 bytes")
check(raises(TypeError, ed.Ed25519Signer, object()), "only an Ed25519 private key is accepted")
check(raises(ValueError, ed.TrustedKeys, [b"x" * 31]), "a trusted key must be 32 bytes")
pem = v._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())
check(ed.Ed25519Signer.from_pem(pem).public_key == PUB, "PKCS#8 PEM loads the same key")

# --- small-order public keys are refused (review ED-S1) -----------------------
P = 2**255 - 19
small = sorted(ed._SMALL_ORDER_Y)
check(len(small) == 7, "seven small-order y values in the blocklist")
le = lambda b: int.from_bytes(b, "little")  # noqa: E731
o8 = [le(bytes.fromhex(h)) for h in ("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
                                    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")]
check(o8[0] + o8[1] == P, "the two order-8 y values are negatives of each other mod p (table sanity)")
check({le(y) for y in small} == {0, 1, P - 1, P, P + 1, *o8}, "the table holds exactly y = 0, 1, p-1, p, p+1 and the order-8 pair")
encodings = [y for y in small] + [y[:31] + bytes([y[31] | 0x80]) for y in small]
for enc in encodings:
    check(ed.is_small_order_encoding(enc), f"{enc.hex()} is recognised as small order")
    check(raises(ValueError, ed.TrustedKeys, [enc]), f"TrustedKeys refuses the small-order key {enc.hex()}")
# Independent of the table: with the library itself, each accepted blocklisted key
# lets the all-identity signature (R = identity, S = 0) verify for some message,
# which is exactly why such a key cannot authenticate anything.
ident_sig = b"" + bytes(63)
lib_accepted = 0
for enc in encodings:
    try:
        raw_pub = ed.Ed25519PublicKey.from_public_bytes(enc)
    except ValueError:
        continue
    lib_accepted += 1
    hits = 0
    for i in range(64):
        try:
            raw_pub.verify(ident_sig, b"msg-%d" % i)
            hits += 1
        except ed.InvalidSignature:
            pass
    check(hits > 0, f"the library verifies (identity, 0) under {enc.hex()} for some message (it is small order)")
check(lib_accepted >= 2, f"the library itself accepts small-order keys ({lib_accepted}), so the check is needed")
check(not ed.is_small_order_encoding(PUB), "the RFC 8032 key is not small order")
for _ in range(20):
    g = ed.Ed25519Signer.generate()
    check(ed.TrustedKeys([g.public_key]).verify(g.key_id, b"x", g.sign(b"x")), "generated keys are accepted")
# review R2-N3: a non-canonical encoding (y >= p) of an ordinary point is refused,
# so one point cannot be trusted under two key ids. y = 3 is on the curve.
for y in (P + 3, 2**255 - 1):
    for sign in (0, 0x80):
        enc = y.to_bytes(32, "little")
        enc = enc[:31] + bytes([enc[31] | sign])
        try:
            ed.TrustedKeys([enc])
            msg = "accepted"
        except ValueError as exc:
            msg = str(exc)
        check("non-canonical" in msg, f"TrustedKeys refuses the non-canonical key {enc.hex()} ({msg})")
three = (3).to_bytes(32, "little")
check(len(ed.TrustedKeys([three])._keys) == 1, "the canonical encoding of the same point (y = 3) is accepted")
# review ED-N1, ED-N2, ED-N3
not_bytes: Any = "not bytes"
check(trust.verify(v.key_id, not_bytes, SIG) is False, "a non-bytes body is False, not an exception")
wrong_sigs: list[Any] = [bytearray(SIG), SIG.hex()]
check(all(trust.verify(v.key_id, b"", w) is False for w in wrong_sigs), "a non-bytes signature is False")
dup = ed.TrustedKeys([PUB])
check(dup.add(PUB) == v.key_id, "adding the same key twice is fine")
dup._raw[v.key_id] = b"" * 32                 # simulate a different key with a colliding 64-bit id
check(raises(ValueError, dup.add, PUB), "a different key under an existing key id is refused, not silently replaced")

# --- the sealer on the real signer, no test flag ------------------------------
with temp_store() as td:
    root = Path(td)
    keys = sl.KeyMap(v, trust.verify)
    s = sl.Sealer(root, keys)                     # no allow_test_signer: the guard lets a real signer through
    s.append("t1", [sealing.doc_leaf_input("t1", "event", "e1", "cd" * 32)], 1_000)
    cp = s.checkpoint("t1", 61_000)
    check(trust.verify(cp["key_id"], cp["_body"], cp["_sig"]), "the stored checkpoint carries a real Ed25519 signature")
    check(sl.Sealer(root, keys).tenant("t1").size == 1, "reopen verifies the Ed25519-signed checkpoint")
    check(raises(log_store.LogIntegrityError, sl.Sealer, root, sl.KeyMap(v, ed.TrustedKeys([]).verify)),
          "a log whose key is not trusted is refused at startup")
    d = log_store.tenant_dir(root, "t1")
    rec = json.loads((d / "checkpoints.jsonl").read_text())
    b = json.loads(rec["body"])
    b["time_ms"] += 1
    rec["body"] = sealing.canonical_json(b).decode()
    (d / "checkpoints.jsonl").write_text(json.dumps(rec) + "\n")
    check(raises(log_store.LogIntegrityError, sl.Sealer, root, keys),
          "a changed checkpoint field fails the Ed25519 check at startup")

if FAILS:
    print(f"[FAIL] ws10 Ed25519 signer: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] ws10 Ed25519 signer: RFC 8032 test vector, key_id, verify failures without exceptions, PEM, "
      "small-order keys refused, duplicate key ids refused, sealer on the real signer without the test flag, "
      "tampering refused at startup")
