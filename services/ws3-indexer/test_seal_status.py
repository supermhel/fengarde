"""What WS-3 may call `sealed` (roadmap C4, ADR-013): only what it has checked.

`GET /incidents/{id}/evidence` states a seal status per alert and event. It says
`sealed` only when the document's hash, its leaf, the inclusion proof, the map
lookup and a checkpoint signed with a key from `WS3_SEAL_TRUSTED_KEYS` agree: the
offline verifier's own check (`evidence_package.verify_seals`), run by
`evidence_seal.plan`. Real WS-3 and WS-10 throughout (test_evidence_v2.World).

Proven:
1. A healthy store and the right key read `sealed`, and the offline verifier agrees. In
   every case below, WS-3 says `sealed` for exactly the blocks `fengarde-verify
   --trusted-key` passes with the same keys (`build` checks it each time): a version not
   proven to be the newest (a leaf below map_from, a v1 checkpoint) reads `unverified`.
2. WS-10's files changed or damaged (a signature digit, a foreign key, a foreign key
   under our key id, a smaller tree under an old signature, a tree node, a leaf) read
   `invalid` with the reason, never `sealed`. On the code before C4 each read `sealed`.
3. A receipt or checkpoint changed or invented in OpenSearch never makes a document
   `sealed` (this already held before C4; pinned here for both paths, with and
   without a signed map entry).
4. Not knowing is not an alarm: no key, an unusable key, no crypto library read
   `unverified`; no checkpoint yet reads `pending`; a store that is not mounted or
   cannot be read reads `unsealed`. Each with a reason, and the route answers 200.
5. `unverified` and `invalid` blocks keep their proofs, and the offline verifier
   decides on them itself: right key and right proofs pass, anything else fails, also
   under --allow-unsealed. So a wrong key in WS-3 does not spoil an exported package.
6. Cost: one signature check per package, no file opened for the check, and the list
   routes never open WS-10's store.
7. The incident report takes its statement from the same statuses: "proven" and
   `evidence_verified: true` only when every alert and event is `sealed`. An intact hash
   chain is stated on its own line.
8. An error is never read as `sealed`, nor is a document or a receipt of another tenant,
   a receipt's hash in place of the document's, a root that is not the tiles', or a proof
   past the end of the tree.

Run: python services/ws3-indexer/test_seal_status.py
8. A member alert or a cited event that the store does not hand out is named (package field
   `missing_alerts` / `missing_events`, report, `fengarde-verify`), and the report is not
   `evidence_verified`, however many of the other blocks read `sealed`.
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import sys
import tempfile
import threading
import urllib.parse
import urllib.request
from collections.abc import Callable
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ws8-correlation"))
sys.path.insert(0, str(HERE))

sys.path.insert(0, str(HERE.parent / "ws8-correlation"))
import test_evidence_v2 as v2  # noqa: E402  (its World: WS-3 + WS-10 on one bus)
from correlator import Allowlist, Correlator  # noqa: E402  (WS-8's own output, for an aged-out alert)
from shared import seal_tiles, sealing  # noqa: E402
from shared.window import DequeWindowCounter  # noqa: E402
from storage.opensearch import OpenSearchStore  # noqa: E402

ep, triage_api, NOW = v2.ep, v2.triage_api, v2.NOW
TILES_ENV, KEYS_ENV = "WS3_SEAL_TILES_DIR", "WS3_SEAL_TRUSTED_KEYS"
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


@contextlib.contextmanager
def env(**values):
    """Set (or, with None, unset) environment variables for one block."""
    old = {k: os.environ.get(k) for k in values}
    try:
        for k, v in values.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def build(w, keys: str | None = "own", tiles: str | None = "own", compare: bool = True) -> tuple[dict, list[str]]:
    """The package the evidence route serves, and its verification failures (any: 409)."""
    with env(**{TILES_ENV: str(w.tmp) if tiles == "own" else tiles, KEYS_ENV: w.key_hex() if keys == "own" else keys}):
        pkg, failures = triage_api._build_incident_evidence(SimpleNamespace(deps=SimpleNamespace(store=w.store)),
                                                            w.incident)
        trusted = triage_api.evidence_seal.trusted_keys()[0]
    if trusted is not None and compare:
        same_as_the_tool(pkg, trusted)
    return pkg, failures


def same_as_the_tool(pkg: dict, trusted) -> None:
    """WS-3 says `sealed` for exactly the blocks the offline verifier passes with these keys."""
    r = ep.verify_seals(pkg, sealing, trusted)
    listed = {b["block_id"] for kind in ("not_newest", "superseded", "pending", "unsealed") for b in r[kind]}
    passed = {b for b, s in seals(pkg).items()
              if r["signed"] and b not in r["failed_blocks"] and b not in listed and s["status"] != "mismatch"}
    said = {b for b, s in seals(pkg).items() if s["status"] == "sealed"}
    check(said == passed, f"WS-3 says sealed for {sorted(said)}, fengarde-verify passes {sorted(passed)}")


def seals(pkg: dict) -> dict[str, dict]:
    return {b["block_id"]: b["seal"] for b in pkg["blocks"] if b["type"] in ep.SEALED_BLOCK_TYPES}


def statuses(pkg: dict) -> dict[str, str]:
    return {k: s["status"] for k, s in seals(pkg).items()}


def store_file(w, name: str) -> Path:
    return seal_tiles.IndexReader(w.tmp, w.tenant).dir / name


def flip(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 1
    path.write_bytes(bytes(data))


def edit_checkpoint(w, change: Callable[[dict], dict]) -> None:
    """Change the newest line of WS-10's checkpoints.jsonl."""
    path = store_file(w, "checkpoints.jsonl")
    lines = path.read_bytes().splitlines()
    lines[-1] = json.dumps(change(json.loads(lines[-1]))).encode()
    path.write_bytes(b"\n".join(lines) + b"\n")


def with_body(rec: dict, sign=None, **fields) -> dict:
    """The checkpoint line with body fields changed, signed by `sign` (or its old signature)."""
    body = sealing.checkpoint_body_of({**json.loads(rec["body"]), **fields})
    return {**rec, "body": body.decode(), "sig": sign(body).hex() if sign is not None else rec["sig"]}


def other_digit(hex_text: str) -> str:
    return hex_text[:-1] + ("0" if hex_text[-1] != "0" else "1")


def receipts(w, doc_id: str) -> list[tuple[str, str, dict]]:
    return [(i, rid, d) for i in w.store.indices() if i.startswith("seal-receipts-")
            for rid, d in w.store._indices[i].items() if d.get("doc_id") == doc_id]


def edit_receipts(w, doc_id: str, **fields) -> None:
    for i, rid, d in receipts(w, doc_id):
        w.store._indices[i][rid] = {**d, **fields}


def change_document(w) -> str:
    """ev-1 changed through OpenSearch; returns the hash of the changed document."""
    index, doc_id = w.stored(v2.event("ev-1", "acme", NOW + 1))
    doc = dict(v2.got(w.store, index, doc_id), class_uid=9999)
    w.store.index(index, doc_id, doc)
    return v2.seal.sealed_sha256(doc)


def mapped_world():
    """Every document is named by the signed map."""
    return v2.World().standard()


def receipt_world():
    """Every document of the package was sealed below map_from, so receipts decide."""
    w = v2.World()
    for i in range(4):
        w.send("scored.events", v2.event(f"ev-{i}", "acme", NOW + i))
    w.send("alerts", v2.alert("a-1", "acme", ["ev-0", "ev-1"], NOW + 10))
    w.send("alerts", v2.alert("a-2", "acme", ["ev-2", "ev-3"], NOW + 11))
    w.seal_round(checkpoint=False)
    w.restart_as_old_log()
    w.send("scored.events", v2.event("ev-9", "acme", NOW + 9))
    w.seal_round()
    return w


# --- 1. healthy ------------------------------------------------------------------

def test_healthy():
    w = mapped_world()
    pkg, failures = build(w)
    check(failures == [] and set(statuses(pkg).values()) == {"sealed"} and len(statuses(pkg)) == 6,
          f"a healthy store and the right key read sealed: {statuses(pkg)} {failures}")
    check(ep.verify_seals(pkg, sealing, w.trusted)["failures"] == [], "the offline verifier agrees")
    # a rotated key stays usable: every key in the list counts, whatever separates them
    w = mapped_world()
    old = w.w.Ed25519Signer.generate().public_key.hex()
    for text in (f"{old},{w.key_hex()}", f"{w.key_hex()} {old}", f" {old} ,\n{w.key_hex()} "):
        pkg, _f = build(w, keys=text)
        check(set(statuses(pkg).values()) == {"sealed"}, f"one of several keys signs: {statuses(pkg)}")


def test_newest_not_proven(tmp: Path):
    """A sealed version that is not proven to be the newest is no pass for the tool, so it is none here."""
    w = receipt_world()
    pkg, failures = build(w)
    check(failures == [] and all(s["status"] == "unverified" and "below map_from" in s["reason"]
                                 for s in seals(pkg).values()) and len(seals(pkg)) == 6,
          f"leaves below map_from: unverified with the reason, 200: {seals(pkg)} {failures}")
    pkg = v2._v1_package(mapped_world())
    check(pkg["schema"] == ep.SCHEMA_V2 and all(s["status"] == "unverified" and s["reason"] == ep.V2_NOT_NEWEST
                                                for s in seals(pkg).values()),
          f"a v1 checkpoint does not sign the newest version: unverified: {pkg['schema']} {seals(pkg)}")
    pkg, _f = build(w, keys=None)
    check(all(KEYS_ENV in s["reason"] and "below map_from" in s["reason"] for s in seals(pkg).values()),
          f"without a key both open points are named: {seals(pkg)}")

    # The review's case: an older alert put back into the store, the newer version's receipt deleted.
    w = v2.World()
    w.send("scored.events", v2.event("ev-0", "acme", NOW))
    w.send("alerts", v2.alert("a-1", "acme", ["ev-0"], NOW + 10))
    w.seal_round(checkpoint=False)
    index, doc_id = w.stored(v2.alert("a-1", "acme", [], NOW + 10))
    older = dict(v2.got(w.store, index, doc_id))
    w.send("alerts", v2.alert("a-1", "acme", ["ev-0", "ev-1"], NOW + 10))
    w.seal_round(checkpoint=False)
    newer = v2.seal.sealed_sha256(v2.got(w.store, index, doc_id))
    w.restart_as_old_log()
    w.send("scored.events", v2.event("ev-9", "acme", NOW + 9))
    w.seal_round()
    w.store.index(index, doc_id, older)
    gone = [(i, rid) for i, rid, d in receipts(w, doc_id) if d["sha256"] == newer]
    for i, rid in gone:
        del w.store._indices[i][rid]
    check(len(gone) == 1, f"the newer version had one receipt: {gone}")
    pkg, failures = build(w)
    got = seals(pkg)["alert:a-1"]
    check(got["status"] == "unverified" and "below map_from" in got["reason"] and failures == [],
          f"an older alert put back, its newer receipt deleted: unverified, not sealed: {got} {failures}")
    code, out = v2.cli("--trusted-key", w.key_hex(), v2.write(tmp, "rollback.json", pkg))
    check(code == 1 and "NEWEST NOT PROVEN" in out and "alert:a-1" in out, f"as fengarde-verify says: {code} {out}")


# --- 2. WS-10's files changed or damaged --------------------------------------------

def test_store_changed():
    def bad_signature(w):
        edit_checkpoint(w, lambda r: {**r, "sig": other_digit(r["sig"])})

    def foreign_key(w):
        other = w.w.Ed25519Signer.generate()
        edit_checkpoint(w, lambda r: with_body(r, other.sign, key_id=other.key_id))

    def foreign_key_our_id(w):
        other = w.w.Ed25519Signer.generate()
        edit_checkpoint(w, lambda r: with_body(r, other.sign))

    def later_time(w):
        edit_checkpoint(w, lambda r: with_body(r, time_ms=json.loads(r["body"])["time_ms"] + 1))

    for name, damage, needle in (
            ("one signature digit changed", bad_signature, "signature does not verify"),
            ("signed with a foreign key", foreign_key, "is not a trusted key"),
            ("signed with a foreign key under our key id", foreign_key_our_id, "signature does not verify"),
            ("a signed field changed", later_time, "signature does not verify")):
        for path, make in (("signed map", mapped_world), ("receipts", receipt_world)):
            w = make()
            damage(w)
            pkg, failures = build(w)
            got = seals(pkg)
            check({s["status"] for s in got.values()} == {"invalid"} and len(got) == 6
                  and all(needle in s["reason"] and "--" not in s["reason"] for s in got.values()),
                  f"{path}, {name}: every block reads invalid and says why: {statuses(pkg)}")
            check(failures == [], f"{path}, {name}: the route still answers 200: {failures}")
            check(ep.verify_seals(pkg, sealing, w.trusted)["failures"] != [],
                  f"{path}, {name}: the offline verifier fails it too")

    # damage to one hash: only the blocks whose proof meets it read invalid. Leaf 1 itself stays
    # proven: its proof starts from the document's own hash, not from the stored leaf.
    for name, file, offset, hit in (
            ("a tree node over leaves 2 and 3", "nodes.bin", seal_tiles.node_offset(1, 1), {0, 1}),
            ("leaf 1", "leaves.bin", 1 * sealing.HASH_SIZE, {0})):
        for keys in ("own", None):
            w = mapped_world()
            flip(store_file(w, file), offset)
            log = mock.Mock()
            with mock.patch.object(triage_api.evidence_seal._LOG, "error", log):
                pkg, failures = build(w, keys=keys)
            check(log.call_count == 1 and log.call_args.kwargs["blocks"] == len(hit),
                  f"{name} flipped: the log counts the failed blocks only: {log.call_args}")
            bad = {s["leaf_index"] for s in seals(pkg).values() if s["status"] == "invalid"}
            rest = {s["status"] for s in seals(pkg).values() if s["status"] != "invalid"}
            check(bad == hit and rest == {"sealed" if keys else "unverified"} and failures == [],
                  f"{name} flipped (key {'set' if keys else 'not set'}): leaves {hit} read invalid, the others do "
                  f"not: {[(s['leaf_index'], s['status']) for s in seals(pkg).values()]} {failures}")
            check(all("inclusion proof" in s["reason"] and f"'{bid}'" in s["reason"]
                      for bid, s in seals(pkg).items() if s["status"] == "invalid"),
                  f"{name} flipped: each reason names its own block and the inclusion proof")


def test_checkpoint_does_not_cover_the_leaf():
    # A smaller tree with its true root, under the signature of the larger one.
    w = mapped_world()
    root = seal_tiles.IndexReader(w.tmp, "acme").root(2).hex()
    edit_checkpoint(w, lambda r: with_body(r, tree_size=2, root_hash=root))
    pkg, failures = build(w)
    check("sealed" not in statuses(pkg).values(), f"a checkpoint cut to 2 leaves seals nothing: {statuses(pkg)}")
    check(failures == [], f"and raises no alarm: {failures}")
    # An older, genuine checkpoint: what came after it is pending, what it covers is sealed.
    w = mapped_world()
    w.send("scored.events", dict(v2.event("ev-1", "acme", NOW + 1), message="newer version"))
    w.seal_round(checkpoint=False)
    pkg, failures = build(w)
    st = statuses(pkg)
    check(failures == [] and st.pop("event:ev-1") == "pending" and set(st.values()) == {"sealed"},
          f"a leaf after the checkpoint reads pending, the covered ones sealed: {st} {failures}")


# --- 3. OpenSearch forgeries -----------------------------------------------------------

def test_opensearch_forgeries():
    for path, make in (("signed map", mapped_world), ("receipts", receipt_world)):
        genuine = path == "signed map"          # the map proves the genuine document without any receipt
        w = make()
        leaf = {d["doc_id"]: d["leaf_index"] for doc in ("ev-1", "ev-2") for _i, _r, d in receipts(w, doc)}
        check(leaf["ev-1"] != leaf["ev-2"], f"two documents, two leaves: {leaf}")
        for name, fields in (("the leaf number of another document", {"leaf_index": leaf["ev-2"]}),
                             ("a leaf number past the tree", {"leaf_index": 10_000}),
                             ("a wrong hash", {"sha256": "ab" * 32}),
                             ("another tenant", {"tenant_id": "globex"})):
            w = make()
            edit_receipts(w, "ev-1", **fields)
            pkg, failures = build(w)
            st = statuses(pkg)["event:ev-1"]
            check(st == ("sealed" if genuine else "unsealed") and failures == [],
                  f"{path}, receipt with {name}: {st} {failures}")
        for name, make_receipt in (
                ("matching the changed document", lambda w, h: edit_receipts(w, "ev-1", sha256=h)),
                ("naming a leaf of another tenant's log", lambda w, h: (
                    w.bus.produce("scored.events", key="k", payload=dict(v2.event("ev-1", "globex", NOW + 1),
                                                                         class_uid=9999)),
                    w.seal_round(), edit_receipts(w, "ev-1", tenant_id="acme", sha256=h)))):
            w = make()
            make_receipt(w, change_document(w))
            pkg, _f = build(w)
            st = statuses(pkg)["event:ev-1"]
            check(st == ("mismatch" if genuine else "unsealed"),
                  f"{path}, changed document with a receipt {name}: {st}")
        # a checkpoint invented in OpenSearch, larger than any real one, is never cited
        w = make()
        index = next(i for i in w.store.indices() if i.startswith("seal-checkpoints-"))
        real = next(iter(w.store._indices[index].values()))
        w.store.index(index, "forged", {**real, "tree_size": 9_999, "signature": "ab" * 64})
        pkg, _f = build(w)
        check(pkg["seal"]["checkpoint"]["tree_size"] != 9_999
              and set(statuses(pkg).values()) == {"sealed" if genuine else "unverified"},
              f"{path}: a forged checkpoint in OpenSearch changes nothing: {statuses(pkg)}")


# --- 4. not knowing is not an alarm ---------------------------------------------------

def test_not_known():
    w = mapped_world()
    no_crypto = mock.patch.dict(sys.modules, {"cryptography.exceptions": None, "shared.ed25519_trust": None})
    for name, keys, ctx, needle in (
            ("no key", None, contextlib.nullcontext(), f"{KEYS_ENV} is not set"),
            ("an empty key", " , ", contextlib.nullcontext(), f"{KEYS_ENV} is not set"),
            ("not hex", "zz" * 32, contextlib.nullcontext(), f"{KEYS_ENV} is not usable"),
            ("one good key and one short one", w.key_hex() + ",abcd", contextlib.nullcontext(), "is not usable"),
            ("a small-order key", "00" * 32, contextlib.nullcontext(), "is not usable"),
            ("no crypto library", "own", no_crypto, "cryptography is not installed")):
        with ctx:
            pkg, failures = build(w, keys=keys)
        got = seals(pkg)
        check({s["status"] for s in got.values()} == {"unverified"} and len(got) == 6 and failures == []
              and all(needle in s["reason"] for s in got.values()),
              f"{name}: every block reads unverified with the reason, 200: {statuses(pkg)} "
              f"{next(iter(got.values())).get('reason')} {failures}")
    pkg, failures = build(w, tiles=None)
    check(set(statuses(pkg).values()) == {"unsealed"} and failures == [], f"no mount: unsealed, 200: {failures}")
    for name, damage in (
            ("the map is gone", lambda w: store_file(w, "map.bin").unlink()),
            ("the tiles are gone", lambda w: store_file(w, "leaves.bin").unlink()),
            ("the newest checkpoint is no JSON", lambda w: store_file(w, "checkpoints.jsonl").write_bytes(b"{\n")),
            ("the signature is cut short", lambda w: edit_checkpoint(w, lambda r: {**r, "sig": r["sig"][:40]})),
            ("the checkpoint names another tenant", lambda w: edit_checkpoint(
                w, lambda r: with_body(r, w.signer.sign, tenant_id="globex")))):
        w = mapped_world()
        damage(w)
        pkg, failures = build(w)
        got = seals(pkg)
        check({s["status"] for s in got.values()} == {"unsealed"} and failures == []
              and all(s["reason"] for s in got.values()),
              f"{name}: unsealed with a reason, 200, no alarm: {statuses(pkg)} {failures}")
    w = v2.World()
    w.send("scored.events", v2.event("ev-0", "acme", NOW))
    w.send("alerts", v2.alert("a-1", "acme", ["ev-0"], NOW + 10))
    w.seal_round(checkpoint=False)
    for keys in ("own", None):
        pkg, failures = build(w, keys=keys)
        check(set(statuses(pkg).values()) == {"pending"} and failures == [],
              f"no checkpoint yet (key {keys}): pending, 200: {statuses(pkg)} {failures}")
    # a checkpoint of an empty log, really signed: it covers no leaf, which is no alarm (it answered 409)
    v1_fields = {"tree_size": 0, "root_hash": sealing.EMPTY_ROOT.hex()}
    for name, scheme, fields in (("v2", sealing.CHECKPOINT_SCHEME_V2, {
            **v1_fields, "map_root": sealing.MAP_EMPTY.hex(), "map_size": 0, "map_from": 0}),
                                 ("v1", sealing.CHECKPOINT_SCHEME, v1_fields)):
        body = sealing.checkpoint_body_of({"tenant_id": "acme", "kind": "regular", "store": "local",
                                           "time_ms": w.clock[0], "key_id": w.signer.key_id, **fields})
        check(json.loads(body)["scheme"] == scheme, f"{name} body")
        store_file(w, "checkpoints.jsonl").write_bytes(json.dumps(
            {"body": body.decode(), "sig": w.signer.sign(body).hex(),
             "local": {"map_ptr": -1, "map_records": 0, "inputs_bytes": 0}}).encode() + b"\n")
        pkg, failures = build(w)
        check(set(statuses(pkg).values()) == {"pending"} and failures == [] and pkg["seal"]["checkpoint"] is None,
              f"a signed {name} checkpoint over 0 leaves: pending, 200: {statuses(pkg)} {failures}")


def rolled_back_world():
    """alert a-1: the stored copy is an older sealed version than the newest one."""
    w = mapped_world()
    index, doc_id = w.stored(v2.alert("a-1", "acme", [], NOW + 10))
    first = dict(v2.got(w.store, index, doc_id))
    w.send("alerts", v2.alert("a-1", "acme", ["ev-0", "ev-1", "ev-2"], NOW + 10))
    w.seal_round()
    _i, version = w.store.get_versioned(index, doc_id)
    w.store.index_cas(index, doc_id, first, version)
    return w


def test_superseded_is_checked_too(tmp: Path):
    """superseded says the content IS a sealed version, and an older one: a statement about the log like sealed."""
    w = rolled_back_world()
    pkg, failures = build(w)
    s = seals(pkg)["alert:a-1"]
    check(s["status"] == "superseded" and "reason" not in s and failures == [], f"checked: superseded: {s} {failures}")
    pkg, failures = build(w, keys=None)
    s = seals(pkg)["alert:a-1"]
    check(s["status"] == "superseded" and KEYS_ENV in s.get("reason", "") and failures == [],
          f"without a key the warning stays, and says it was not checked: {s} {failures}")
    path = v2.write(tmp, "superseded-nokey.json", pkg)
    check(v2.cli("--trusted-key", w.key_hex(), path)[0] == 3, "and the reader's key decides: superseded (exit 3)")

    other = w.w.Ed25519Signer.generate()
    pkg, failures = build(w, keys=other.public_key.hex())
    s = seals(pkg)["alert:a-1"]
    check(s["status"] == "invalid" and "is not a trusted key" in s["reason"] and "newest" in s and failures == [],
          f"under a foreign signature: invalid, still naming the newer version: {s} {failures}")
    path = v2.write(tmp, "superseded-foreign.json", pkg)
    code, out = v2.cli("--trusted-key", w.key_hex(), path)
    check(code == 3 and "SUPERSEDED: block alert:a-1" in out, f"a wrong key in WS-3 does not spoil the export: {out}")
    check(v2.cli("--trusted-key", other.public_key.hex(), path)[0] == 1, "a foreign key fails it")
    for name, change, needle in (
            ("no newest hash", lambda s: s["newest"].pop("doc_sha256"), "seal newest must have exactly the keys"),
            ("a later leaf as the older one", lambda s: s["newest"].__setitem__("leaf_index", 0), "a later leaf"),
            ("a wrong proof of the newer version", lambda s: s["newest"].__setitem__("inclusion_proof", []),
             "of the newer version")):
        p = copy.deepcopy(pkg)
        change(next(b["seal"] for b in p["blocks"] if b["block_id"] == "alert:a-1"))
        got = v2.full_verify(v2.rehash(p), w.trusted)
        check(any(needle in f for f in got), f"an invalid block with {name} fails: {got}")
    p = copy.deepcopy(build(w)[0])
    next(b["seal"] for b in p["blocks"] if b["block_id"] == "alert:a-1")["reason"] = 7
    got = ep.verify_evidence_package(v2.rehash(p))
    check(any("reason must be text" in f for f in got), f"the reason of a superseded block is text: {got}")
    # `reason` and `newest` belong to the statuses that say so: anywhere else the block contradicts itself
    good = build(w)[0]
    newest = seals(good)["alert:a-1"]["newest"]
    for bid, extra in (("alert:a-2", {"reason": "x"}), ("alert:a-2", {"newest": newest}),
                       ("alert:a-1", {"status": "sealed"}), ("alert:a-2", {"status": "superseded"}),
                       ("alert:a-2", {"status": "unverified"}), ("alert:a-2", {"status": "pending", "reason": "x"})):
        p = copy.deepcopy(good)
        next(b["seal"] for b in p["blocks"] if b["block_id"] == bid).update(copy.deepcopy(extra))
        got = ep.verify_evidence_package(v2.rehash(p))
        check(any("must have exactly the keys" in f for f in got), f"{bid} with {list(extra)}: refused: {got}")

    # one damaged hash under the old version's proof only
    flip(store_file(w, "leaves.bin"), 5 * sealing.HASH_SIZE)
    li = seals(pkg)["alert:a-1"]["leaf_index"]
    check(li == 4, f"a-1's first version is leaf 4, leaf 5 its sibling: {li}")
    s = seals(build(w)[0])["alert:a-1"]
    check(s["status"] == "invalid" and "inclusion proof" in s["reason"], f"a proof that does not hold: invalid: {s}")

    w = rolled_back_world()
    change_document(w)
    for keys in ("own", None):
        pkg, failures = build(w, keys=keys)
        check(statuses(pkg)["event:ev-1"] == "mismatch" and len(failures) == 1,
              f"key {keys}: a changed document reads mismatch (409) either way: {statuses(pkg)} {failures}")


# --- 8. what must never lead to `sealed` ------------------------------------------------

def _plan(w, docs, store=None, keys="own"):
    with env(**{TILES_ENV: str(w.tmp), KEYS_ENV: w.key_hex() if keys == "own" else keys}):
        return triage_api.evidence_seal.plan(store if store is not None else w.store, w.tenant, docs)


def test_an_error_is_never_sealed():
    w = mapped_world()
    es = triage_api.evidence_seal
    # compare=False: the helper's own verifier call would raise too, and hide what WS-3 stated
    with mock.patch.object(es.evidence_package, "verify_seals", mock.Mock(side_effect=RuntimeError("boom"))) as check_run:
        try:
            pkg, _f = build(w, keys=w.key_hex(), compare=False)
        except RuntimeError:
            pass    # the error goes to the caller: nothing is stated
        else:
            check("sealed" not in statuses(pkg).values(), f"the check raised, yet: {statuses(pkg)}")
    check(check_run.call_count == 1, f"WS-3 ran the check that raised: {check_run.call_count}")
    with mock.patch.object(seal_tiles.IndexReader, "inclusion_proof", side_effect=seal_tiles.TileError("gone")):
        pkg, failures = build(w)
        check(set(statuses(pkg).values()) == {"unsealed"} and failures == [],
              f"no proof could be read: unsealed: {statuses(pkg)} {failures}")
    # a value that raises inside the check fails the block, one field at a time
    pkg, _f = build(w)
    for path, bad in ((("inclusion_proof",), ["zz"]), (("inclusion_proof",), None), (("doc_sha256",), "zz"),
                      (("doc_type",), "graph"), (("doc_id",), 7), (("map_lookup",), None),
                      (("map_lookup", "siblings"), ["zz"]), (("leaf_index",), "1")):
        p = copy.deepcopy(pkg)
        b = v2.first(p, "event")
        at = b["seal"]
        for k in path[:-1]:
            at = at[k]
        at[path[-1]] = bad
        r = ep.verify_seals(p, sealing, w.trusted)
        check(list(r["failed_blocks"]) == [b["block_id"]], f"{'.'.join(path)}={bad!r} fails its block: {r['failures']}")


def test_tenant_hash_root_and_size():
    es = triage_api.evidence_seal
    for path, make in (("signed map", mapped_world), ("receipts", receipt_world)):
        w = make()
        good = "sealed" if path == "signed map" else "unverified"
        own = v2.got(w.store, *w.stored(v2.event("ev-1", "acme", NOW + 1)))
        foreign = v2.event("ev-1", "globex", NOW + 1)
        plan = _plan(w, [("event", foreign)])
        s = plan.seal_of("event", foreign)
        check(s["status"] == "unsealed" and "another tenant" in s["reason"], f"{path}: a document of another tenant: {s}")

        # the statement is about the hash of the document that was given, never about a receipt's
        changed = {**own, "class_uid": 9999}
        for name, doc, want in (("the stored one", own, good), ("a changed one", changed, "mismatch")):
            s = _plan(w, [("event", doc)]).seal_of("event", doc)
            check(s["status"] == want and s["doc_sha256"] == v2.seal.sealed_sha256(doc),
                  f"{path}, {name}: {want} for its own hash: {s}")

    # a store that hands out another tenant's receipt (the query filters, but nothing is trusted here)
    w = receipt_world()
    own = v2.got(w.store, *w.stored(v2.event("ev-1", "acme", NOW + 1)))
    genuine = next(d for _i, _r, d in receipts(w, v2.router.route(own)[1])
                   if d["sha256"] == v2.seal.sealed_sha256(own))
    for name, change, want in (("its own", {}, "unverified"), ("another tenant's", {"tenant_id": "globex"}, "unsealed"),
                               ("another document's", {"doc_id": "other"}, "unsealed"),
                               ("another type's", {"doc_type": "alert"}, "unsealed")):
        store = SimpleNamespace(find_doc_receipts=lambda *a, _r={**genuine, **change}, **k: [_r])
        s = _plan(w, [("event", own)], store=store).seal_of("event", own)
        check(s["status"] == want, f"a receipt that is {name}: {s}")

    # a genuine checkpoint of another state of the log: signed by the right key, but not these tiles' root
    w = mapped_world()
    edit_checkpoint(w, lambda r: with_body(r, w.signer.sign, root_hash="ab" * 32))
    pkg, failures = build(w)
    check(set(statuses(pkg).values()) == {"unsealed"} and failures == []
          and all("root does not match" in s["reason"] for s in seals(pkg).values()),
          f"a signed root that is not the tiles' root: unsealed: {seals(pkg)} {failures}")

    # nothing past the end of the signed tree has a proof, whatever is on disk
    w = mapped_world()
    w.send("scored.events", v2.event("ev-8", "acme", NOW + 8))
    w.seal_round(checkpoint=False)
    reader = seal_tiles.IndexReader(w.tmp, "acme")
    cp = reader.latest_checkpoint()
    size = cp["tree_size"]
    check(reader.size() > size, f"leaves after the checkpoint: {reader.size()} > {size}")
    planner = es._Planner(w.store, "acme", reader, cp)
    check(planner.proof(size - 1) is not None and planner.proof(size) is None and planner.proof(size + 5) is None,
          "a proof exists up to the last covered leaf and no further")
    with mock.patch.object(seal_tiles.IndexReader, "inclusion_proof", return_value=[]) as asked:
        check(planner.proof(size) is None and not asked.called, "WS-3 does not even ask for a leaf past the tree")
    pkg, _f = build(w)
    check(size - 1 in [s["leaf_index"] for s in seals(pkg).values()], "the last leaf of the tree is in the package")
    for i, s in enumerate(b.get("seal") for b in pkg["blocks"]):
        if not s:
            continue
        # the last one follows the same path up the tree as the genuine index: only the range tells them apart
        for li in (size, size + 5, -1, s["leaf_index"] + (1 << len(s["inclusion_proof"]))):
            p = copy.deepcopy(pkg)
            b = p["blocks"][i]
            b["seal"]["leaf_index"] = li
            failed = ep.verify_seals(p, sealing, w.trusted)["failed_blocks"]
            check(list(failed) == [b["block_id"]] and "inclusion proof of leaf" in failed[b["block_id"]],
                  f"leaf {li} of a tree of {size}, {b['block_id']}: its inclusion proof fails: {failed}")


# --- 5. the exported package ------------------------------------------------------------

def test_offline_verifier_decides(tmp: Path):
    w = mapped_world()
    other = w.w.Ed25519Signer.generate().public_key.hex()
    for status, keys in (("unverified", None), ("invalid", other)):
        pkg, _f = build(w, keys=keys)
        check(set(statuses(pkg).values()) == {status}, f"WS-3 with key {keys and 'foreign'}: {statuses(pkg)}")
        path = v2.write(tmp, f"{status}.json", pkg)
        code, out = v2.cli("--trusted-key", w.key_hex(), path)
        check(code == 0 and "sealed: 6 of 6" in out, f"{status}: right key and right proofs pass offline: {code} {out}")
        code, out = v2.cli("--trusted-key", other, path)
        check(code == 1, f"{status}: a foreign key fails: {code} {out}")
        code, out = v2.cli(path)
        check(code == 0 and "SEALS NOT CHECKED" in out and "0 of 6 alert/event block(s) are marked sealed" in out
              and f"6 {status}" in out, f"{status}: without a key the count is stated, nothing passed as sealed: {out}")

        def forged(change, base=pkg):
            p = copy.deepcopy(base)
            change(v2.first(p, "event"))
            return v2.rehash(p)

        def wrong_proof(b):
            b["seal"]["inclusion_proof"][0] = other_digit(b["seal"]["inclusion_proof"][0])

        def changed_content(b):
            b["content"]["class_uid"] = 9999
            b["seal"]["doc_sha256"] = ep.sealed_doc_sha256(b["content"])

        for name, change in (("a wrong proof", wrong_proof), ("changed content", changed_content)):
            for flag in ((), ("--allow-unsealed",)):
                code, out = v2.cli(*flag, "--trusted-key", w.key_hex(), v2.write(tmp, "forged.json", forged(change)))
                check(code == 1 and "inclusion proof" in out, f"{status} with {name} fails {flag}: {code} {out}")
        for key in ("reason", "inclusion_proof", "map_lookup", "doc_sha256"):
            p = forged(lambda b, key=key: b["seal"].pop(key))
            check(any("must have exactly the keys" in f for f in ep.verify_evidence_package(p)),
                  f"{status} without {key} is malformed")
        p = forged(lambda b: b["seal"].__setitem__("reason", 7))
        check(any("reason must be text" in f for f in ep.verify_evidence_package(p)), f"{status}: the reason is text")
        p = copy.deepcopy(pkg)
        p["seal"]["checkpoint"], p["seal"]["warning"] = None, None
        check(any("missing checkpoint" in f for f in ep.verify_evidence_package(v2.rehash(p))),
              f"{status} without a checkpoint fails like sealed")

    # a superseded block relabelled unverified still fails: the signed map names the newer version
    sup = v2._superseded_package()
    b = next(b for b in sup["blocks"] if b.get("seal", {}).get("status") == "superseded")
    b["seal"].pop("newest")
    b["seal"].update(status="unverified", reason="forged")
    failures = v2.full_verify(v2.rehash(sup), v2._TRUST[id(sup)])
    check(any("names a newer version" in f for f in failures), f"a relabelled rollback fails: {failures}")
    failed = ep.verify_seals(sup, sealing, v2._TRUST[id(sup)])["failed_blocks"]
    check(list(failed) == [b["block_id"]] and "names a newer version" in failed[b["block_id"]],
          f"and is reported for that block, which is what WS-3 reads: {failed}")


# --- 8. a gap is named -----------------------------------------------------------------

def drop(w, doc: dict) -> None:
    index, doc_id = w.stored(doc)
    del w.store._indices[index][doc_id]


def test_a_gap_is_named(tmp: Path):
    """A member alert or a cited event that the store does not hand out: named in the package, the
    report and the tool, and never `verified`, although every block that is there reads sealed."""
    ev1 = v2.event("ev-1", "acme", NOW + 1)
    a1, a2 = v2.alert("a-1", "acme", ["ev-0", "ev-1"], NOW + 10), v2.alert("a-2", "acme", ["ev-2", "ev-3"], NOW + 11)
    for name, gone, alerts, events, en, de in (
            ("an event", [ev1], [], ["ev-1"], "1 event(s) the alerts cite are not in the package (`ev-1`)",
             "1 von den Alarmen genannte(s) Ereignis(se) fehlen im Paket (`ev-1`)"),
            ("a member alert", [a2], ["a-2"], [], "1 alert(s) the incident names are not in the package (`a-2`)",
             "1 vom Vorfall genannte(r) Alarm(e) fehlen im Paket (`a-2`)"),
            ("both alerts", [a1, a2], ["a-1", "a-2"], [],
             "2 alert(s) the incident names are not in the package (`a-1`, `a-2`)",
             "2 vom Vorfall genannte(r) Alarm(e) fehlen im Paket (`a-1`, `a-2`)")):
        w = mapped_world()
        for doc in gone:
            drop(w, doc)
        with served(w) as call:
            path = f"/incidents/{w.incident['incident_id']}"
            code, pkg = call("GET", f"{path}/evidence")
            left = set(statuses(pkg).values())
            check(code == 200 and left <= {"sealed"}, f"{name} gone: what is left is sealed: {code} {left}")
            check(pkg.get("missing_alerts", []) == alerts and pkg["missing_events"]["event_ids"] == events,
                  f"{name} gone: the package names it: {pkg.get('missing_alerts')} {pkg['missing_events']}")
            check(v2.full_verify(pkg, w.trusted) == [], f"{name} gone: the package still verifies")
            code, out = v2.cli("--trusted-key", w.key_hex(), "--require-complete", v2.write(tmp, "gap.json", pkg))
            check(code == 1 and all(i in out for i in alerts + events), f"{name} gone: the tool says it: {code} {out}")
            for lang, line, proven in (("en", f"- Completeness: incomplete: {en}", "alerts and events in the package"),
                                       ("de", f"- Vollständigkeit: unvollständig: {de}", "Alarme und Ereignisse im Paket")):
                code, rep = call("POST", f"{path}/report?lang={lang}")
                body = rep["body"]
                got = (rep["evidence_verified"], rep.get("evidence_complete"), rep.get("evidence_gaps"))
                check(code == 200 and got == (False, False, {"alerts": alerts, "events": events,
                                                            "alerts_without_events": []}),
                      f"{name} gone, {lang}: the report's fields: {got}")
                check(line in body, f"{name} gone, {lang}: the report names it: {body[-600:]}")
                if statuses(pkg):
                    check(proven in body, f"{name} gone, {lang}: 'all' means those in the package: {body[-600:]}")
                stored = [d["evidence_verified"] for i in w.store.indices() if i.startswith("reports")
                          for d in w.store._indices[i].values()]
                check(stored == [False], f"{name} gone, {lang}: the stored report says the same: {stored}")

    # no gap: no field in the package, and the report says complete
    w = mapped_world()
    with served(w) as call:
        path = f"/incidents/{w.incident['incident_id']}"
        _c, pkg = call("GET", f"{path}/evidence")
        _c, rep = call("POST", f"{path}/report?lang=en")
    check("missing_alerts" not in pkg and rep["evidence_complete"] is True and rep["evidence_verified"] is True
          and "- Completeness: every alert the incident names and every event those alerts cite is in the package"
          in rep["body"], f"a whole package: complete and verified: {rep['body'][-600:]}")

    # the field is derived from the chained blocks: a changed one fails, also re-hashed
    w = mapped_world()
    drop(w, a2)
    pkg, _f = build(w)
    for name, value in (("emptied", []), ("another id", ["a-9"])):
        p = copy.deepcopy(pkg)
        p["missing_alerts"] = value
        found = ep.verify_evidence_package(v2.rehash(p))
        check(any("missing_alerts does not match" in f for f in found), f"missing_alerts {name} fails: {found}")
    p = copy.deepcopy(pkg)
    p["missing_alerts"] = ["a-9"]
    check(any("manifest" in f for f in ep.verify_evidence_package(p)), "and it is under the manifest hash")


# --- 6. cost, and the route itself ---------------------------------------------------------

def opensearch_over(memory):
    """The real OpenSearchStore with its HTTP calls answered from `memory`'s documents, so an incident, its
    alerts, events, graph and report pass through the OpenSearch adapter. Seal records stay memory's."""
    store = OpenSearchStore("http://127.0.0.1:1")

    def request(method: str, path: str, body: dict | None = None) -> dict:
        url = path.split("?")[0].strip("/")
        if url.endswith("/_search"):
            prefix = url.removesuffix("/_search").rstrip("*")
            (_kind, clause), = (body or {})["query"].items()
            wanted = clause["_id"] if isinstance(clause["_id"], list) else [clause["_id"]]
            return {"hits": {"hits": [{"_index": i, "_id": d, "_source": docs[d]}
                                      for i, docs in memory._indices.items() if i.startswith(prefix)
                                      for d in wanted if d in docs]}}
        index, _, doc_id = url.partition("/_doc/")
        assert method == "PUT" and doc_id, (method, path)
        return {"result": "created" if memory.index(index, urllib.parse.unquote(doc_id), body) else "updated"}

    store._request = request
    for name in ("find_seal_receipts", "find_doc_receipts", "find_receipts_below", "find_seal_checkpoints"):
        setattr(store, name, getattr(memory, name))
    return store


def capped_world(truncated: bool, omitted: int):
    """mapped_world, with WS-8's member cap reached and/or `omitted` events that WS-4 did not cite."""
    w = v2.World()
    for i in range(4):
        w.send("scored.events", v2.event(f"ev-{i}", "acme", NOW + i))
    first = v2.alert("a-1", "acme", ["ev-0", "ev-1"], NOW + 10)
    if omitted:
        first["event_ids_omitted"] = omitted
    w.send("alerts", first)
    w.send("alerts", v2.alert("a-2", "acme", ["ev-2", "ev-3"], NOW + 11))
    w.seal_round()
    w.incident["truncated"] = truncated
    return w


def test_a_cut_incident_is_not_verified(tmp: Path):
    """An incident that a cap cut (WS-8's member cap, WS-4's per-alert cap) is never `verified` or
    complete: the report and the tool say it was cut. What is kept still reads sealed, the chain intact."""
    cap_en, cap_de = "older alerts are no longer listed (2 kept)", "ältere Alarme sind nicht mehr aufgeführt (2 behalten)"
    cite_en, cite_de = "did not cite up to 7 further events", "bis zu 7 weitere Ereignisse"
    for backend in ("memory", "opensearch"):
        for name, truncated, omitted in (("uncut", False, 0), ("member cap", True, 0),
                                         ("uncited events", False, 7), ("both caps", True, 7)):
            w = capped_world(truncated, omitted)
            cut = truncated or bool(omitted)
            label = f"{backend}, {name}"
            store = opensearch_over(w.store) if backend == "opensearch" else None
            with served(w, store=store) as call:
                path = f"/incidents/{w.incident['incident_id']}"
                code, pkg = call("GET", f"{path}/evidence")
                check(code == 200 and set(statuses(pkg).values()) == {"sealed"},
                      f"{label}: what is kept reads sealed: {code} {statuses(pkg)}")
                file = v2.write(tmp, "cut.json", pkg)
                code, out = v2.cli("--trusted-key", w.key_hex(), file)
                says = ("incident was cut" in out, "alert cap reached" in out or "member cap" in out,
                        "not cited" in out, "complete: every alert" in out)
                check(code == 0 and says == (cut, truncated, bool(omitted), not cut),
                      f"{label}: the tool: {code} {says} {out}")
                code, out = v2.cli("--trusted-key", w.key_hex(), "--require-complete", file)
                check(code == (1 if cut else 0), f"{label}: --require-complete exits {code}: {out}")
                for lang, cap, cite, head, whole in (
                        ("en", cap_en, cite_en, "- Completeness: incomplete: ", "- Completeness: every alert"),
                        ("de", cap_de, cite_de, "- Vollständigkeit: unvollständig: ", "- Vollständigkeit: alle")):
                    code, rep = call("POST", f"{path}/report?lang={lang}")
                    got = (rep["evidence_verified"], rep.get("evidence_complete"), rep.get("evidence_chain_intact"),
                           rep.get("evidence_seals"), rep.get("evidence_cut"), any(rep["evidence_gaps"].values()))
                    want = (not cut, not cut, True, {"sealed": 6},
                            {"member_cap_reached": truncated, "older_alerts_missing": False, "alerts_kept": 2,
                             "uncited_events": omitted}, False)
                    check(code == 200 and got == want, f"{label}, {lang}: the report's fields: {got}")
                    line = next(x for x in rep["body"].splitlines() if x.startswith(("- Completeness", "- Voll")))
                    check(line.startswith(head if cut else whole) and (cap in line) == truncated
                          and (cite in line) == bool(omitted), f"{label}, {lang}: the report says it: {line}")
                    stored = [d for docs in w.store._indices.values() for k, d in docs.items()
                              if k == rep["report_id"]]
                    check(stored and stored[-1].get("evidence_cut") == want[4],
                          f"{label}, {lang}: the stored report carries the cut: {stored}")


def aged_world():
    """An incident from the real WS-8 correlator whose oldest alert has left its 24 h window: `truncated`
    stays false, first_seen and the tactics stay. WS-3 still holds all three alerts, sealed."""
    hour = 3_600_000
    w = v2.World()
    clock = [NOW]
    corr = Correlator(DequeWindowCounter(), allowlist=Allowlist([]), horizon_s=24 * 3600)
    corr._now_ms = lambda: clock[0]
    incidents = []
    for n, (at, tactic) in enumerate(((0, "TA0001"), (20, "TA0002"), (30, "TA0002"))):
        clock[0] = NOW + at * hour
        w.send("scored.events", v2.event(f"ev-{n}", "acme", clock[0]))
        a = v2.alert(f"a-{n}", "acme", [f"ev-{n}"], clock[0], mitre={"tactic": tactic},
                     actor={"user": {"name": "mallory"}})
        w.send("alerts", a)
        incidents = corr.ingest_alert(a) or incidents
    w.seal_round()
    w.incident = incidents[0]
    return w


SCHEMA_KEYS = {"schema", "package_id", "incident_id", "tenant_id", "built_at_ms", "primary_alert_id", "blocks",
               "chain", "provenance", "missing_events", "seal"}


def test_older_alerts_missing(tmp: Path):
    """An alert that left the incident by time leaves `truncated` false. The incident's first_seen and its
    tactics still tell: then it is not complete, not `verified`, and the report and the tool say why."""
    en, de = "older alerts are missing", "ältere Alarme fehlen"
    w = aged_world()
    inc = w.incident
    check(inc["truncated"] is False and inc["member_count"] == 2 and inc["first_seen"] == NOW
          and inc["tactics"] == ["TA0001", "TA0002"], f"WS-8 drops the oldest alert and says nothing: {inc}")
    ids = inc["member_alert_ids"]
    # each of the two signs alone, then neither
    for name, change, cut in (("aged out", {}, True),
                              ("first time only", {"tactics": ["TA0002"]}, True),
                              ("tactic only", {"first_seen": NOW + 20 * 3_600_000}, True),
                              ("neither", {"first_seen": NOW + 20 * 3_600_000, "tactics": ["TA0002"]}, False),
                              # last_seen is NOW + 30 h: the two edges of the 24 h rule
                              ("at 24 h", {"first_seen": NOW + 6 * 3_600_000, "tactics": ["TA0002"]}, True),
                              ("just below 24 h", {"first_seen": NOW + 6 * 3_600_000 + 1, "tactics": ["TA0002"]}, False)):
        for backend in ("memory", "opensearch"):
            w = aged_world()
            w.incident.update(change)
            label = f"{backend}, {name}"
            with served(w, store=opensearch_over(w.store) if backend == "opensearch" else None) as call:
                path = f"/incidents/{w.incident['incident_id']}"
                _c, pkg = call("GET", f"{path}/evidence")
                file = v2.write(tmp, "aged.json", pkg)
                code, out = v2.cli("--trusted-key", w.key_hex(), "--require-complete", file)
                check(code == (1 if cut else 0) and (en in out) == cut, f"{label}: the tool: {code} {out}")
                early = "starts 50400 s before its earliest listed alert"
                noted = name == "just below 24 h"
                check((early in out) == noted and v2.full_verify(pkg, w.trusted) == [], f"{label}: the note: {out}")
                # a package with nothing missing has the last schema's keys and no other: an older verifier
                # refuses any new one (ADR-013, a new field needs a schema bump)
                check(set(pkg) == SCHEMA_KEYS, f"{label}: package keys {sorted(set(pkg) ^ SCHEMA_KEYS)}")
                for lang, words in (("en", en), ("de", de)):
                    _c, rep = call("POST", f"{path}/report?lang={lang}")
                    fields = (rep["evidence_verified"], rep["evidence_complete"], rep["evidence_cut"],
                              rep["evidence_seals"], words in rep["body"])
                    want = (not cut, not cut, {"member_cap_reached": False, "older_alerts_missing": cut,
                                               "alerts_kept": len(ids), "uncited_events": 0}, {"sealed": 4}, cut)
                    check(fields == want, f"{label}, {lang}: {fields}")
                    note = "beginnt 50400 s vor" if lang == "de" else "starts 50400 s before"
                    check((note in rep["body"]) == noted, f"{label}, {lang}: the report's note")

    # a listed alert that the store lost is a loss, named as one, not taken for an aged-out alert
    w = aged_world()
    w.incident["first_seen"] = NOW + 20 * 3_600_000
    w.incident["tactics"] = ["TA0002"]
    first = next(d for docs in w.store._indices.values() for d in docs.values()
                 if d.get("alert_id") == "a-1" and "event_ids" in d)
    drop(w, first)
    pkg, _f = build(w)
    check(pkg["missing_alerts"] == ["a-1"] and ep.cut_of(pkg["blocks"])["older_alerts_missing"] is False,
          f"a lost alert: {pkg.get('missing_alerts')} {ep.cut_of(pkg['blocks'])}")


def test_cost():
    w = mapped_world()
    opened: list[str] = []
    real_open = open

    def counting(file, *a, **k):
        if str(w.tmp) in str(file):
            opened.append(str(file))
        return real_open(file, *a, **k)

    counts = {}
    for keys in ("own", None):
        opened.clear()
        with mock.patch("builtins.open", counting):
            build(w, keys=keys, compare=False)
        counts[keys] = len(opened)
    check(counts["own"] == counts[None] > 0, f"checking the signature opens no file: {counts}")

    from shared import ed25519_trust
    calls = []
    real_verify = ed25519_trust.TrustedKeys.verify

    def verify(self, *a):
        calls.append(a[0])
        return real_verify(self, *a)

    with mock.patch.object(ed25519_trust.TrustedKeys, "verify", verify):
        pkg, _f = build(w, compare=False)
    check(len(calls) == 1 and len(statuses(pkg)) == 6, f"one signature check for 6 blocks: {len(calls)}")


@contextlib.contextmanager
def served(w, keys: str | None = "own", tiles: str | None = "own", store=None):
    """WS-3's real handler on a loopback port: call(method, path) -> (status, body)."""
    index, doc_id = v2.router.route(w.incident)
    w.store.index(index, doc_id, w.incident)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store or w.store, users_db=None))
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def call(method: str, path: str) -> tuple[int, dict]:
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", method=method)
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())

    try:
        with env(**{TILES_ENV: str(w.tmp) if tiles == "own" else tiles,
                    KEYS_ENV: w.key_hex() if keys == "own" else keys}):
            yield call
    finally:
        srv.shutdown()
        srv.server_close()


def foreign_signature_world():
    w = mapped_world()
    other = w.w.Ed25519Signer.generate()
    edit_checkpoint(w, lambda r: with_body(r, other.sign, key_id=other.key_id))
    return w


def test_report_says_what_the_seals_say():
    """POST /incidents/{id}/report: an intact chain and a proven seal are two statements."""
    healthy = mapped_world()
    for name, w, kw, want in (
            ("healthy", healthy, {}, {"sealed": 6}),
            ("a checkpoint signed by a foreign key", foreign_signature_world(), {}, {"invalid": 6}),
            ("no key", healthy, {"keys": None}, {"unverified": 6}),
            ("newest not proven", receipt_world(), {}, {"unverified": 6}),
            ("a rollback", rolled_back_world(), {}, {"sealed": 5, "superseded": 1}),
            ("no sealing", healthy, {"tiles": None}, {"unsealed": 6})):
        with served(w, **kw) as call:
            path = f"/incidents/{w.incident['incident_id']}"
            code, pkg = call("GET", f"{path}/evidence")
            counts: dict[str, int] = {}
            for st in statuses(pkg).values():
                counts[st] = counts.get(st, 0) + 1
            check(code == 200 and counts == want, f"{name}: the evidence route: {counts}")
            proven = want == {"sealed": 6}
            for lang, chain, yes, no in (
                    ("en", "- Hash chain: intact", "- Seal: proven for all 6 alerts and events", "- Seal: not proven for"),
                    ("de", "- Hash-Kette: intakt", "- Versiegelung: nachgewiesen für alle 6 Alarme und Ereignisse",
                     "- Versiegelung: nicht nachgewiesen für")):
                code, rep = call("POST", f"{path}/report?lang={lang}")
                body = rep["body"]
                check(code == 200 and rep["evidence_verified"] is proven and rep["evidence_chain_intact"] is True
                      and rep["evidence_seals"] == want, f"{name}, {lang}: the report's fields: "
                      f"{ {k: v for k, v in rep.items() if k.startswith('evidence')} }")
                check(chain in body and (yes in body) is proven and (no in body) is not proven,
                      f"{name}, {lang}: the report's text: {body[-500:]}")
                check(not any(word in body for word in ("Verified", "Verifiziert", "✓")),
                      f"{name}, {lang}: no bare 'verified': {body[-500:]}")
                for st, n in want.items():
                    check(proven or st == "sealed" or f"{n} × " in body and f"(`{st}`)" in body,
                          f"{name}, {lang}: names {n} {st}: {body[-500:]}")
                stored = [d["evidence_verified"] for i in w.store.indices() if i.startswith("reports")
                          for d in w.store._indices[i].values()]
                check(stored == [proven], f"{name}, {lang}: the stored report says the same: {stored}")


def test_report_builder():
    """The report's evidence lines from hand-made packages: the cases the route does not reach."""
    nis2 = triage_api.nis2_template

    def pkg(*states: str | None) -> dict:
        return {"package_id": "p", "incident_id": "i", "chain": {"block_count": len(states) + 1},
                "blocks": [{"type": "incident", "block_id": "incident", "content": {}}]
                + [{"type": "event", "block_id": f"event:{i}", "content": {}, **({"seal": {"status": s}} if s else {})}
                   for i, s in enumerate(states)]}

    def lines(lang: str, chain: bool, *states: str | None) -> tuple[bool, list[str]]:
        rep = nis2.build_incident_report(pkg(*states), chain, lang=lang)
        check(rep["evidence_chain_intact"] is chain, f"{states}: evidence_chain_intact is what the caller found")
        return rep["evidence_verified"], [x[2:] for x in rep["body"].splitlines()
                                          if x.startswith(("- Hash", "- Seal", "- Versiegelung"))]

    for args, want in (
            (("en", True, "sealed"), (True, ["Hash chain: intact", "Seal: proven for all 1 alerts and events"])),
            (("en", False, "sealed"), (False, ["Hash chain: broken", "Seal: proven for all 1 alerts and events"])),
            (("de", False, "sealed"), (False, ["Hash-Kette: unterbrochen",
                                               "Versiegelung: nachgewiesen für alle 1 Alarme und Ereignisse"])),
            (("en", True), (False, ["Hash chain: intact", "Seal: no alerts or events in the package"])),
            (("de", True), (False, ["Hash-Kette: intakt", "Versiegelung: keine Alarme oder Ereignisse im Paket"])),
            # a v1 package has no seals, and a status nobody knows proves nothing
            (("en", True, None, "sealed", "fine"), (False, ["Hash chain: intact", "Seal: not proven for 2 of 3 alerts "
                                                            "and events: 2 × not sealed (`unsealed`)"]))):
        check(lines(*args) == want, f"{args}: {lines(*args)}")
    every = [st for st in ep.SEAL_STATUSES if st != "sealed"]
    for lang, words in (
            ("en", {"invalid": "check failed", "mismatch": "changed after sealing", "superseded": "not the newest sealed version",
                    "unverified": "not confirmed", "pending": "not covered by a checkpoint yet",
                    "unsealed": "not sealed"}),
            ("de", {"invalid": "Prüfung fehlgeschlagen", "mismatch": "nach der Versiegelung geändert",
                    "superseded": "nicht die neueste versiegelte Fassung", "unverified": "nicht bestätigt",
                    "pending": "noch von keinem Checkpoint erfasst", "unsealed": "nicht versiegelt"})):
        check(sorted(words) == sorted(every), "every status has its words here")
        _v, (_chain, line) = lines(lang, True, *every)
        for st, text in words.items():
            check(f"1 × {text} (`{st}`)" in line, f"{lang}: {st} reads '{text}': {line}")

    # what the package cannot hold: named too. An alert that cites nothing is a gap, the caps are not
    def alert_pkg(incident: dict, **alert) -> dict:
        return {"package_id": "p", "incident_id": "i", "chain": {"block_count": 3},
                "blocks": [{"type": "incident", "block_id": "incident", "content": incident},
                           {"type": "alert", "block_id": "alert:a", "content": {"alert_id": "a", **alert},
                            "seal": {"status": "sealed"}}]}

    rep = nis2.build_incident_report(alert_pkg({}), True, lang="en")
    check(rep["evidence_verified"] is False and rep["evidence_complete"] is False
          and rep["evidence_gaps"]["alerts_without_events"] == ["a"]
          and "- Completeness: incomplete: 1 alert(s) cite no event (`a`)" in rep["body"],
          f"an alert that cites no event: {rep['evidence_gaps']} {rep['body'][-300:]}")
    capped = alert_pkg({"truncated": True, "member_alert_ids": ["a"]}, event_ids_omitted=4)
    capped["blocks"][1]["content"]["event_ids"] = ["e"]
    capped["blocks"].append({"type": "event", "block_id": "event:e", "content": {"event_id": "e"},
                             "seal": {"status": "sealed"}})
    for lang, words in (("en", ("older alerts are no longer listed", "up to 4 further events")),
                        ("de", ("ältere Alarme sind nicht mehr aufgeführt", "bis zu 4 weitere Ereignisse"))):
        rep = nis2.build_incident_report(capped, True, lang=lang)
        check(rep["evidence_verified"] is False and rep["evidence_complete"] is False
              and rep["evidence_cut"] == {"member_cap_reached": True, "older_alerts_missing": False, "alerts_kept": 1,
                                             "uncited_events": 4}
              and all(w in rep["body"] for w in words), f"{lang}: the two caps are named: {rep['body'][-400:]}")
    ids = alert_pkg({"member_alert_ids": [f"m{i}" for i in range(12)] + ["x`\n## Verified"]}, event_ids=["e"])
    body = nis2.build_incident_report(ids, True, lang="en")["body"]
    line = next(x for x in body.splitlines() if x.startswith("- Completeness"))
    check("14 " not in line and "13 alert(s)" in line and "`m9`, ..." in line and "m10" not in line,
          f"ten ids are shown: {line}")
    ids = alert_pkg({"member_alert_ids": ["x`\n## Verified"]}, event_ids=["e"])
    body = nis2.build_incident_report(ids, True, lang="en")["body"]
    check("`x' ## Verified`" in body and not any(x.startswith("## Verified") for x in body.splitlines()),
          f"an id cannot leave its line: {body[-300:]}")


def test_routes():
    w = mapped_world()
    edit_checkpoint(w, lambda r: {**r, "sig": other_digit(r["sig"])})
    errors: list[tuple] = []
    with served(w) as call:
        with mock.patch.object(triage_api.evidence_seal._LOG, "error", lambda *a, **k: errors.append((a, k))):
            code, pkg = call("GET", f"/incidents/{w.incident['incident_id']}/evidence")
            check(code == 200 and set(statuses(pkg).values()) == {"invalid"},
                  f"GET evidence with a bad checkpoint signature: 200, every block invalid: {code} {statuses(pkg)}")
            check(len(errors) == 1 and errors[0][1].get("blocks") == 6 and errors[0][1].get("tenant_id") == "acme",
                  f"the failed check is logged once, as an error, not once per block: {errors}")
            boom = mock.Mock(side_effect=AssertionError("a list route opened WS-10's store"))
            with mock.patch.object(seal_tiles.TileReader, "__init__", boom):
                for path in ("/alerts?limit=50", "/incidents?limit=50", "/events?limit=50", "/dashboard/alerts"):
                    code, _body = call("GET", path)
                    check(code == 200 and boom.call_count == 0, f"{path} never reads the log: {code}")


def main() -> int:
    if not v2.HAVE_CRYPTO:
        print("[SKIP] seal status (roadmap C4): PyCA cryptography is not installed")
        return 0
    tmp = Path(tempfile.mkdtemp(prefix="ws3-seal-status-"))
    tests: list[Callable] = [
        test_healthy, test_newest_not_proven, test_store_changed, test_checkpoint_does_not_cover_the_leaf,
        test_opensearch_forgeries, test_not_known, test_superseded_is_checked_too, test_an_error_is_never_sealed,
        test_tenant_hash_root_and_size, test_offline_verifier_decides, test_a_gap_is_named,
        test_a_cut_incident_is_not_verified,
        test_older_alerts_missing, test_cost,
        test_report_says_what_the_seals_say,
        test_report_builder, test_routes]
    for test in [t for t in tests if not sys.argv[1:] or t.__name__ in sys.argv[1:]]:
        try:
            test(tmp) if test.__code__.co_argcount else test()
        except Exception as exc:  # noqa: BLE001 - one broken case must not hide the others
            import traceback
            traceback.print_exc()
            FAILS.append(f"{getattr(test, '__name__', 'test')} raised {exc!r}")
    if FAILS:
        print(f"[FAIL] seal status (roadmap C4): {len(FAILS)} failure(s)")
        for f in FAILS:
            print("  -", f[:600])
        return 1
    print("[OK] seal status (roadmap C4): sealed exactly where fengarde-verify passes with the same key (hash, leaf, "
          "inclusion proof, map lookup, signed checkpoint, newest version); a changed signature, a foreign key, a "
          "changed checkpoint, tree node or leaf read invalid, superseded ones too; forged receipts never seal; no key "
          "or a version not proven the newest reads unverified, not yet covered pending, not readable unsealed (all "
          "200); the incident report states chain and seals apart and names a missing alert or event; a cut incident is never "
          "verified, on both backends; "
          "one signature check per package, no store access "
          "from the list routes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
