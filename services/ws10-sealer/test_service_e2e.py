"""WS-10 service end to end on the memory bus (ADR-013 WP-2b), zero infra.

A `seal.leaves` message goes in through the shared runner; a signed
`seal.checkpoints` message comes out. The test then checks the checkpoint the
way a verifier would, without the sealer's own objects: it rebuilds the signed
body from the message fields and checks the Ed25519 signature against the
public key, reads the leaf hashes from `leaves.bin` on disk, and verifies an
inclusion proof for a receipted document against the checkpoint's root, and a
consistency proof between two checkpoints.

Also covers: receipts (leaf index, tree size, chunking at RECEIPT_MAX_LEAVES),
dedupe of redelivered messages and of duplicates inside one batch, invalid
messages dead-lettered and acked, a leaf bound to its tenant, the 60 s policy
(no checkpoint before it is due), and the metrics.

The production path is used throughout: a real `Ed25519Signer`, the DN-7
allow-list (`main.check_production_keys`) and the store lock (`main.open_sealer`).

Run: python services/ws10-sealer/test_service_e2e.py
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path

os.environ["BUS_BACKEND"] = "memory"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import sealing  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared.runner import run_once  # noqa: E402

import log_store  # noqa: E402
import main as ws10  # noqa: E402
import service as svc  # noqa: E402
from ed25519_signer import Ed25519Signer, TrustedKeys  # noqa: E402
from sealer import KeyMap  # noqa: E402

FAILS: list[str] = []
T0 = 1_760_000_000_000


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def leaf_msg(tenant: str, doc_id: str, doc_type: str = "event", **over: object) -> dict:
    m = {"v": 1, "tenant_id": tenant, "doc_type": doc_type, "doc_id": doc_id,
         "doc_sha256": sha(f"{tenant}/{doc_type}/{doc_id}"), "recorded_at_ms": T0}
    m.update(over)
    return m


def payloads(bus, topic: str) -> list[dict]:
    """The messages on `topic` this test has not read yet (its own consumer group, acked)."""
    msgs = list(bus.consume(topic, group="test-reader"))
    for m in msgs:
        bus.ack(m, group="test-reader")
    return [m.payload for m in msgs]


def verify_checkpoint_signature(cp: dict, public_key: bytes) -> bool:
    """A verifier's check: rebuild the signed body from the message, verify with the public key."""
    body = sealing.checkpoint_body_of(cp)     # v2 (map_root, map_size, map_from) since ADR-013 Amendment 1
    return TrustedKeys([public_key]).verify(cp["key_id"], body, bytes.fromhex(cp["signature"]))


def disk_tree(store: Path, tenant: str) -> sealing.MerkleLog:
    raw = (log_store.tenant_dir(store, tenant) / log_store.LEAVES).read_bytes()
    return sealing.MerkleLog.from_leaf_hashes(raw[i:i + 32] for i in range(0, len(raw), 32))


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="ws10-e2e-"))
    store = tmp / "store"
    signer = Ed25519Signer.generate()
    trusted = ws10.load_trusted(signer)
    keys = KeyMap(signer, trusted.verify)
    ws10.check_production_keys(keys, trusted)                   # DN-7: the production allow-list passes
    lock, sealer = ws10.open_sealer(store, keys)
    now = [T0]
    bus = Bus()
    service = svc.SealerService(sealer, bus, clock=lambda: now[0])
    handlers = {svc.TOPIC_IN: (svc.GROUP, service)}

    # --- 1. events in through the runner: receipts, dedupe, dead letter ------
    for doc in ("e1", "e2", "e3"):
        bus.produce(svc.TOPIC_IN, key="acme", payload=leaf_msg("acme", doc))
    bus.produce(svc.TOPIC_IN, key="beta", payload=leaf_msg("beta", "a1", doc_type="alert"))
    bus.produce(svc.TOPIC_IN, key="acme", payload=leaf_msg("acme", "e1"))           # a redelivery
    bus.produce(svc.TOPIC_IN, key="acme", payload=leaf_msg("acme", "bad", v=2))     # invalid
    counts = run_once(bus, handlers)[svc.TOPIC_IN]
    check(counts == {"acked": 6, "failed": 0, "deadlettered": 0},
          f"every message is acked: 5 sealed or receipted, 1 invalid dead-lettered ({counts})")
    check(sealer.tenant("acme").size == 3 and sealer.tenant("beta").size == 1,
          "three acme leaves and one beta leaf; the redelivered e1 is not appended again")
    receipts = payloads(bus, svc.TOPIC_RECEIPTS)
    by_id = [(r["tenant_id"], leaf["id"], leaf["leaf_index"], r["tree_size"]) for r in receipts for leaf in r["leaves"]]
    check(by_id == [("acme", "e1", 0, 1), ("acme", "e2", 1, 2), ("acme", "e3", 2, 3), ("beta", "a1", 0, 1),
                    ("acme", "e1", 0, 3)],
          f"receipts name each document's leaf index and the log size after it; the redelivery gets e1's index ({by_id})")
    first = receipts[0]["leaves"][0]
    check(set(first) == {"leaf_kind", "doc_type", "id", "sha256", "leaf_index"} and first["leaf_kind"] == "doc"
          and first["sha256"] == sha("acme/event/e1") and receipts[0]["v"] == 1,
          f"a receipt entry carries leaf_kind, doc_type, id, sha256, leaf_index ({first})")
    dead = payloads(bus, svc.DEADLETTER)
    check(len(dead) == 1 and dead[0]["reason"] == "v must be 1" and dead[0]["payload"]["doc_id"] == "bad",
          f"the invalid message is dead-lettered with its reason ({dead})")

    # --- 2. no checkpoint before the policy says so; then a signed one out ---
    out = service.tick()
    check(out["written"] == 0 and out["published"] == 0 and not payloads(bus, svc.TOPIC_CHECKPOINTS),
          f"nothing is due at T0, so no checkpoint ({out})")
    now[0] = T0 + 60_000
    out = service.tick()
    check(out == {"written": 2, "published": 2, "errors": {}}, f"60 s later both tenants are checkpointed ({out})")
    cps = {c["tenant_id"]: c for c in payloads(bus, svc.TOPIC_CHECKPOINTS)}
    acme = cps.get("acme", {})
    check(set(acme) == {"v", "tenant_id", "kind", "tree_size", "root_hash", "time_ms", "key_id", "signature",
                        "prev_tree_size", "consistency_proof", "store", "map_root", "map_size", "map_from"},
          f"a checkpoint message has the ADR-013 fields, with Amendment 1's map ({sorted(acme)})")
    check(acme.get("map_from") == 0 and acme.get("map_size") == 3,
          f"a new tenant's map starts at leaf 0 and holds its 3 documents ({acme.get('map_from')}, {acme.get('map_size')})")
    check(acme.get("tree_size") == 3 and acme.get("kind") == "regular" and acme.get("store") == "local"
          and acme.get("prev_tree_size") == 0 and acme.get("consistency_proof") == []
          and acme.get("key_id") == signer.key_id,
          f"the first acme checkpoint covers 3 leaves, labelled local, signed by the deployment key ({acme})")
    check(all(verify_checkpoint_signature(c, signer.public_key) for c in cps.values()),
          "each checkpoint's Ed25519 signature verifies against the public key, from the message fields alone")
    forged = dict(acme, tree_size=2)
    check(not verify_checkpoint_signature(forged, signer.public_key), "a changed tree_size breaks the signature")
    check(not verify_checkpoint_signature(acme, Ed25519Signer.generate().public_key),
          "another key does not verify it")

    # --- 3. an inclusion proof from leaves.bin against the signed root ------
    tree = disk_tree(store, "acme")
    root = bytes.fromhex(acme["root_hash"])
    leaf = sealing.leaf_hash(sealing.doc_leaf_input("acme", "event", "e2", sha("acme/event/e2")))
    proof = tree.inclusion_proof(1, acme["tree_size"])
    check(sealing.verify_inclusion(1, acme["tree_size"], leaf, proof, root),
          "e2's inclusion proof, built from the hashes on disk, verifies against the signed root")
    wrong = sealing.leaf_hash(sealing.doc_leaf_input("acme", "event", "e2", sha("changed")))
    check(not sealing.verify_inclusion(1, acme["tree_size"], wrong, proof, root),
          "a changed document does not verify")
    other_tenant = sealing.leaf_hash(sealing.doc_leaf_input("beta", "event", "e2", sha("acme/event/e2")))
    check(not sealing.verify_inclusion(1, acme["tree_size"], other_tenant, proof, root),
          "the same document under another tenant is a different leaf")

    # --- 4. a second checkpoint carries a consistency proof ------------------
    for doc in ("e4", "e5"):
        bus.produce(svc.TOPIC_IN, key="acme", payload=leaf_msg("acme", doc))
    run_once(bus, handlers)
    payloads(bus, svc.TOPIC_RECEIPTS)
    now[0] = T0 + 120_000
    check(service.tick()["published"] == 1, "only acme has new leaves, so one new checkpoint")
    second = payloads(bus, svc.TOPIC_CHECKPOINTS)
    cp2 = second[0] if second else {}
    check(cp2.get("tree_size") == 5 and cp2.get("prev_tree_size") == 3 and verify_checkpoint_signature(cp2, signer.public_key),
          f"the second acme checkpoint covers 5 leaves and names the previous size ({cp2})")
    check(sealing.verify_consistency(3, 5, root, bytes.fromhex(cp2.get("root_hash", "00")),
                                     sealing.proof_from_hex(cp2.get("consistency_proof", []))),
          "its consistency proof shows the 5-leaf log extends the signed 3-leaf log")
    check(service.tick() == {"written": 0, "published": 0, "errors": {}}, "a quiet tick publishes nothing again")

    # --- 5. the batch path: duplicates inside a batch, invalid messages ------
    batch = [leaf_msg("gamma", "x1"), leaf_msg("gamma", "x1"), leaf_msg("gamma", "x2"), "not an object",
             leaf_msg("gamma", "x3", doc_type="bogus"), leaf_msg("gamma", "x4", recorded_at_ms=-1)]
    results = service.handle_batch(batch)
    check(results == [None] * 6, f"a batch with duplicates and invalid messages is acked as a whole ({results})")
    check(sealer.tenant("gamma").size == 2, "the duplicate inside the batch is appended once")
    gamma = [leaf for r in payloads(bus, svc.TOPIC_RECEIPTS) for leaf in r["leaves"]]
    check([(x["id"], x["leaf_index"]) for x in gamma] == [("x1", 0), ("x1", 0), ("x2", 1)],
          f"every valid message gets a receipt entry, the duplicate with the same index ({gamma})")
    reasons = sorted(d["reason"] for d in payloads(bus, svc.DEADLETTER))
    check(len(reasons) == 3 and "payload is not an object" in reasons
          and any("doc_type" in r for r in reasons) and any("recorded_at_ms" in r for r in reasons),
          f"the three invalid messages are dead-lettered with reasons that name the field ({reasons})")

    # --- 6. receipts are chunked -----------------------------------------------
    saved = svc.RECEIPT_MAX_LEAVES
    svc.RECEIPT_MAX_LEAVES = 2
    try:
        service.handle_batch([leaf_msg("delta", f"d{i}") for i in range(5)])
    finally:
        svc.RECEIPT_MAX_LEAVES = saved
    chunks = payloads(bus, svc.TOPIC_RECEIPTS)
    check([len(c["leaves"]) for c in chunks] == [2, 2, 1] and {c["tree_size"] for c in chunks} == {5},
          f"a batch's receipts are split at RECEIPT_MAX_LEAVES, each naming the same tree size ({[len(c['leaves']) for c in chunks]})")

    # --- 7. metrics -------------------------------------------------------------
    m = service.metrics()
    check(m["leaves_appended"] == 3 + 1 + 2 + 2 + 5 and m["duplicates_suppressed"] == 2
          and m["invalid_deadlettered"] == 4 and m["checkpoints_published"] == 3 and m["tenants"] == 4
          and m["fatal"] is False and m["store"] == "local" and m["warning"] == sealing.LOCAL_STORE_WARNING,
          f"metrics count appends, duplicates, dead letters, checkpoints, and carry the store warning ({m})")
    check(m["leaves_pending_checkpoint"] == 2 + 5, "gamma and delta are not yet covered by a checkpoint")
    check(service.health(5.0) is None, "a fresh tick: healthy")
    now[0] += 31_000
    check(service.health(5.0) is not None, "a tick that stopped running for over 30 s: unhealthy")
    lock.release()

    if FAILS:
        print(f"[FAIL] ws10 service e2e: {len(FAILS)} check(s) failed")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print("[OK] ws10 service e2e: seal.leaves in through the runner -> receipts after fsync -> signed "
          "seal.checkpoints out; signature verified from the message fields, inclusion proof from leaves.bin "
          "against the signed root, consistency proof between checkpoints; dedupe, dead letters, chunking, metrics")


if __name__ == "__main__":
    main()
