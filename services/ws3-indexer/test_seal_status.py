"""What WS-3 may call `sealed` (roadmap C4, ADR-013): only what it has checked.

`GET /incidents/{id}/evidence` states a seal status per alert and event. It says
`sealed` only when the document's hash, its leaf, the inclusion proof, the map
lookup and a checkpoint signed with a key from `WS3_SEAL_TRUSTED_KEYS` agree: the
offline verifier's own check (`evidence_package.verify_seals`), run by
`evidence_seal.plan`. Real WS-3 and WS-10 throughout (test_evidence_v2.World).

Proven:
1. A healthy store and the right key read `sealed`, and the offline verifier agrees.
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

Run: python services/ws3-indexer/test_seal_status.py
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import sys
import tempfile
import threading
import urllib.request
from collections.abc import Callable
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import test_evidence_v2 as v2  # noqa: E402  (its World: WS-3 + WS-10 on one bus)
from shared import seal_tiles, sealing  # noqa: E402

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


def build(w, keys: str | None = "own", tiles: str | None = "own") -> tuple[dict, list[str]]:
    """The package the evidence route serves, and its verification failures (any: 409)."""
    with env(**{TILES_ENV: str(w.tmp) if tiles == "own" else tiles, KEYS_ENV: w.key_hex() if keys == "own" else keys}):
        return triage_api._build_incident_evidence(SimpleNamespace(deps=SimpleNamespace(store=w.store)), w.incident)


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
    for name, make in (("signed map", mapped_world), ("receipts", receipt_world)):
        w = make()
        pkg, failures = build(w)
        check(failures == [] and set(statuses(pkg).values()) == {"sealed"} and len(statuses(pkg)) == 6,
              f"{name}: a healthy store and the right key read sealed: {statuses(pkg)} {failures}")
        check(ep.verify_seals(pkg, sealing, w.trusted)["failures"] == [], f"{name}: the offline verifier agrees")
    # a log whose newest checkpoint is still v1 (package v2) is checked the same way
    pkg = v2._v1_package(mapped_world())
    check(pkg["schema"] == ep.SCHEMA_V2 and set(statuses(pkg).values()) == {"sealed"},
          f"a v1 checkpoint and the right key read sealed: {pkg['schema']} {seals(pkg)}")
    # a rotated key stays usable: every key in the list counts, whatever separates them
    w = mapped_world()
    old = w.w.Ed25519Signer.generate().public_key.hex()
    for text in (f"{old},{w.key_hex()}", f"{w.key_hex()} {old}", f" {old} ,\n{w.key_hex()} "):
        pkg, _f = build(w, keys=text)
        check(set(statuses(pkg).values()) == {"sealed"}, f"one of several keys signs: {statuses(pkg)}")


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
        check(pkg["seal"]["checkpoint"]["tree_size"] != 9_999 and set(statuses(pkg).values()) == {"sealed"},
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


def test_other_statuses_unchanged():
    """superseded and mismatch say a stored copy is NOT the newest sealed one: the key does not change them."""
    w = mapped_world()
    index, doc_id = w.stored(v2.alert("a-1", "acme", [], NOW + 10))
    first = dict(v2.got(w.store, index, doc_id))
    w.send("alerts", v2.alert("a-1", "acme", ["ev-0", "ev-1", "ev-2"], NOW + 10))
    w.seal_round()
    _i, version = w.store.get_versioned(index, doc_id)
    w.store.index_cas(index, doc_id, first, version)
    change_document(w)
    for keys in ("own", None):
        pkg, failures = build(w, keys=keys)
        st = statuses(pkg)
        check(st["alert:a-1"] == "superseded" and st["event:ev-1"] == "mismatch" and len(failures) == 1,
              f"key {keys}: a rollback reads superseded, a changed document mismatch (409): {st} {failures}")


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


# --- 6. cost, and the route itself ---------------------------------------------------------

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
            build(w, keys=keys)
        counts[keys] = len(opened)
    check(counts["own"] == counts[None] > 0, f"checking the signature opens no file: {counts}")

    from shared import ed25519_trust
    calls = []
    real_verify = ed25519_trust.TrustedKeys.verify

    def verify(self, *a):
        calls.append(a[0])
        return real_verify(self, *a)

    with mock.patch.object(ed25519_trust.TrustedKeys, "verify", verify):
        pkg, _f = build(w)
    check(len(calls) == 1 and len(statuses(pkg)) == 6, f"one signature check for 6 blocks: {len(calls)}")


def test_routes():
    w = mapped_world()
    index, doc_id = v2.router.route(w.incident)
    w.store.index(index, doc_id, w.incident)
    edit_checkpoint(w, lambda r: {**r, "sig": other_digit(r["sig"])})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(w.store, users_db=None))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def get(path: str) -> tuple[int, dict]:
        with urllib.request.urlopen(base + path, timeout=10) as r:
            return r.status, json.loads(r.read())

    errors: list[tuple] = []
    try:
        with env(**{TILES_ENV: str(w.tmp), KEYS_ENV: w.key_hex()}), \
                mock.patch.object(triage_api.evidence_seal._LOG, "error", lambda *a, **k: errors.append((a, k))):
            code, pkg = get(f"/incidents/{w.incident['incident_id']}/evidence")
            check(code == 200 and set(statuses(pkg).values()) == {"invalid"},
                  f"GET evidence with a bad checkpoint signature: 200, every block invalid: {code} {statuses(pkg)}")
            check(len(errors) == 1 and errors[0][1].get("blocks") == 6 and errors[0][1].get("tenant_id") == "acme",
                  f"the failed check is logged once, as an error, not once per block: {errors}")
            boom = mock.Mock(side_effect=AssertionError("a list route opened WS-10's store"))
            with mock.patch.object(seal_tiles.TileReader, "__init__", boom):
                for path in ("/alerts?limit=50", "/incidents?limit=50", "/events?limit=50", "/dashboard/alerts"):
                    code, _body = get(path)
                    check(code == 200 and boom.call_count == 0, f"{path} never reads the log: {code}")
    finally:
        srv.shutdown()
        srv.server_close()


def main() -> int:
    if not v2.HAVE_CRYPTO:
        print("[SKIP] seal status (roadmap C4): PyCA cryptography is not installed")
        return 0
    tmp = Path(tempfile.mkdtemp(prefix="ws3-seal-status-"))
    for test in (test_healthy, test_store_changed, test_checkpoint_does_not_cover_the_leaf, test_opensearch_forgeries,
                 test_not_known, test_other_statuses_unchanged, lambda: test_offline_verifier_decides(tmp), test_cost,
                 test_routes):
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - one broken case must not hide the others
            import traceback
            traceback.print_exc()
            FAILS.append(f"{getattr(test, '__name__', 'test')} raised {exc!r}")
    if FAILS:
        print(f"[FAIL] seal status (roadmap C4): {len(FAILS)} failure(s)")
        for f in FAILS:
            print("  -", f[:600])
        return 1
    print("[OK] seal status (roadmap C4): sealed only after hash, leaf, inclusion proof, map lookup and a checkpoint "
          "signed with a trusted key agree; a changed signature, a foreign key, a changed checkpoint, tree node or "
          "leaf read invalid; forged receipts never seal; no key reads unverified, not yet covered pending, not "
          "readable unsealed (all 200); the offline verifier decides on the exported proofs itself; one signature "
          "check per package, no store access from the list routes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
