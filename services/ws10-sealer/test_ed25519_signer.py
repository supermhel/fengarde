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
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from cryptography.hazmat.primitives import serialization  # noqa: E402

from shared import sealing  # noqa: E402

import ed25519_signer as ed  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402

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

# --- the sealer on the real signer, no test flag ------------------------------
with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    keys = sl.KeyMap(v, trust.verify)
    s = sl.Sealer(root, keys)                     # no allow_test_signer: the guard lets a real signer through
    s.append("t1", [sealing.doc_leaf_input("t1", "event", "e1", "cd" * 32)], 1_000)
    cp = s.checkpoint("t1", 61_000)
    check(trust.verify(cp["key_id"], cp["_body"], cp["_sig"]), "the stored checkpoint carries a real Ed25519 signature")
    check(sl.Sealer(root, keys).tenant("t1").size == 1, "reopen verifies the Ed25519-signed checkpoint")
    check(raises(log_store.LogIntegrityError, sl.Sealer(root, sl.KeyMap(v, ed.TrustedKeys([]).verify)).tenant, "t1"),
          "a log whose key is not trusted is refused at startup")
    d = log_store.tenant_dir(root, "t1")
    rec = json.loads((d / "checkpoints.jsonl").read_text())
    b = json.loads(rec["body"])
    b["time_ms"] += 1
    rec["body"] = sealing.canonical_json(b).decode()
    (d / "checkpoints.jsonl").write_text(json.dumps(rec) + "\n")
    check(raises(log_store.LogIntegrityError, sl.Sealer(root, keys).tenant, "t1"),
          "a changed checkpoint field fails the Ed25519 check at startup")

if FAILS:
    print(f"[FAIL] ws10 Ed25519 signer: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] ws10 Ed25519 signer: RFC 8032 test vector, key_id, verify failures without exceptions, PEM, "
      "sealer on the real signer without the test flag, tampering refused at startup")
