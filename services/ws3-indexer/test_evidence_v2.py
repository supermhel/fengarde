"""Evidence package v2 and verifier v2 (ADR-013 WP-4), end to end, zero infra.

The production path throughout: WS-3 (`main.run`) stores events and alerts and
publishes `seal.leaves`; a real WS-10 (`SealerService`, `Ed25519Signer`) seals
them on disk and publishes signed checkpoints and receipts; WS-3 indexes those;
`triage_api._build_incident_evidence` (what `GET /incidents/{id}/evidence`
serves) builds the v2 package, reading proofs from WS-10's tile store through
`shared/seal_tiles.py`; and `fengarde-verify --trusted-key` checks it with the
public key only.

Proven:
1. A fresh package passes, every alert and event block sealed, the signature
   verified with the pinned key; the v1 sample still verifies as v1.
2. Each tamper case fails, and the forger is given every advantage: after the
   edit, the whole chain and the manifest are re-hashed end to end, so only the
   seal check stands in the way:
   - flipped leaf (a block's content changed, its seal hash updated to match);
   - wrong proof (one proof hash changed);
   - bad signature (one signature bit), and an unknown key;
   - missing checkpoint (removed from the package);
   - a document changed in the store after sealing (the rebuilt package
     says `mismatch`, the API answers 409 naming the block);
   - a rollback in the store to an earlier sealed version reads `superseded`
     (exit 3), naming the newer version's hash and leaf index.
3. Every field is covered: an edit to tenant_id, primary_alert_id, built_at_ms,
   provenance, missing_events, an extra top-level or block key fails (the v1
   KNOWN LIMIT, flipped for v2).
4. Each check is needed: for each tamper case a mutant of the code with that
   one check removed lets the case through (source mutants of
   evidence_package.py and evidence_seal.py, and fakes for the two library
   checks).
5. Pending (no checkpoint yet) and unsealed (no receipt) blocks are reported,
   not passed under --require-sealed; a forged receipt or checkpoint in the
   store is skipped; the shared tile reader gives WS-10's own proofs.
6. KNOWN LIMIT, pinned: a newer version whose receipt is removed from the
   store leaves the older one reading `sealed`.

Run: python services/ws3-indexer/test_evidence_v2.py
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
ROOT = SERVICES.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
sys.path.insert(0, str(ROOT / "tools"))
os.environ["BUS_BACKEND"] = "memory"

import evidence_package as ep  # noqa: E402
import evidence_seal  # noqa: E402
import main as ws3  # noqa: E402
import router  # noqa: E402
import seal  # noqa: E402
import triage_api  # noqa: E402
import verify_evidence  # noqa: E402
from shared import runner, seal_tiles, sealing  # noqa: E402
from shared.bus import Bus  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402

FAILS: list[str] = []
SKIPPED: list[str] = []
NOW = int(time.time() * 1000)
SAMPLE = ROOT / "fixtures" / "evidence" / "sample-evidence-package.json"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:            # CI's coverage job installs no service dependency
    HAVE_CRYPTO = False


def _ws10():
    d = str(SERVICES / "ws10-sealer")
    sys.path.insert(0, d)
    try:
        import log_store  # noqa: F401
        import service as svc
        import tile_store
        from ed25519_signer import Ed25519Signer, TrustedKeys
        from sealer import KeyMap, Sealer
    finally:
        sys.path.remove(d)
    return SimpleNamespace(svc=svc, tile_store=tile_store, Ed25519Signer=Ed25519Signer, TrustedKeys=TrustedKeys,
                           KeyMap=KeyMap, Sealer=Sealer)


def event(ingest_id: str, tenant: str | None, t: int) -> dict:
    siem = {"sector": "common", "ingest_id": ingest_id}
    if tenant:
        siem["tenant"] = tenant
    return {"time": t, "class_uid": 3002, "src_endpoint": {"ip": "203.0.113.7", "port": 40000 + t % 1000},
            "siem": siem}


def alert(alert_id: str, tenant: str | None, event_ids: list[str], t: int, **extra) -> dict:
    a = {"alert_id": alert_id, "time": t, "rule_id": "r-ssh", "level": "high", "score": 70,
         "event_ids": event_ids, **extra}
    if tenant:
        a["tenant_id"] = tenant
    return a


class World:
    """WS-3 + WS-10 on one memory bus, with a tile store on disk."""

    def __init__(self, tenant: str | None = "acme"):
        w = _ws10()
        self.w = w
        self.tenant = tenant
        self.tmp = Path(tempfile.mkdtemp(prefix="ws3-evidence-v2-"))
        self.signer = w.Ed25519Signer.generate()
        self.trusted = w.TrustedKeys([self.signer.public_key])
        self.sealer = w.Sealer(self.tmp, w.KeyMap(self.signer, self.trusted.verify))
        self.clock = [NOW]
        self.bus = Bus()
        self.sealer_svc = w.svc.SealerService(self.sealer, self.bus, clock=lambda: self.clock[0])
        self.store = MemoryStore()
        self.incident = {"incident_id": f"{tenant or 'default'}:ip:203.0.113.7:1", "first_seen": NOW,
                         "last_seen": NOW, "member_alert_ids": ["a-1", "a-2"], "entity_type": "ip",
                         "entity_value": "203.0.113.7"}
        if tenant:
            self.incident["tenant_id"] = tenant

    def send(self, topic: str, doc: dict) -> None:
        self.bus.produce(topic, key="k", payload=doc)

    def seal_round(self, checkpoint: bool = True) -> None:
        """WS-3 indexes + publishes leaves; WS-10 seals; optionally a checkpoint; WS-3 indexes it all."""
        ws3.run(self.bus, self.store)
        runner.run_once(self.bus, {self.w.svc.TOPIC_IN: (self.w.svc.GROUP, self.sealer_svc)})
        if checkpoint:
            self.clock[0] += 61_000
            self.sealer_svc.tick()
        ws3.run(self.bus, self.store)

    def standard(self) -> "World":
        t = self.tenant
        for i in range(4):
            self.send("scored.events", event(f"ev-{i}", t, NOW + i))
        self.send("alerts", alert("a-1", t, ["ev-0", "ev-1"], NOW + 10))
        self.send("alerts", alert("a-2", t, ["ev-2", "ev-3"], NOW + 11))
        self.seal_round()
        return self

    def build(self) -> tuple[dict, list[str]]:
        os.environ[evidence_seal.TILES_ENV] = str(self.tmp)
        try:
            return triage_api._build_incident_evidence(SimpleNamespace(deps=SimpleNamespace(store=self.store)),
                                                       self.incident)
        finally:
            os.environ.pop(evidence_seal.TILES_ENV, None)

    def key_hex(self) -> str:
        return self.signer.public_key.hex()

    def stored(self, doc: dict) -> tuple[str, str]:
        index, doc_id, _t = router.route_with_tenant(doc)
        return index, doc_id


def rehash(pkg: dict, mod=ep) -> dict:
    """What a forger does after an edit: re-hash every block, the manifest, the chain and
    the package_id end to end, so only the seal check can catch the edit."""
    blocks = pkg["blocks"]
    for b in blocks[:-1]:
        b["content_hash"] = mod._block_content_hash(b["content"])
    blocks[-1]["content"] = mod._manifest_content(pkg, blocks)
    blocks[-1]["content_hash"] = mod._block_content_hash(blocks[-1]["content"])
    prev = mod.ZERO_HASH
    for b in blocks:
        b["prev_hash"] = prev
        prev = mod._header_hash(b)
    pkg["chain"] = {"block_count": len(blocks), "head_hash": prev}
    prefix = pkg["package_id"].rsplit(":", 1)[0]
    pkg["package_id"] = f"{prefix}:{mod._package_digest(mod._evidence_blocks(blocks))}"
    return pkg


def full_verify(pkg: dict, trusted, mod=ep, sealing_mod=sealing) -> list[str]:
    failures = mod.verify_evidence_package(pkg)
    if failures:
        return failures
    return mod.verify_seals(pkg, sealing_mod, trusted)["failures"]


def got(store, index: str, doc_id: str) -> dict:
    doc = store.get(index, doc_id)
    assert isinstance(doc, dict), f"{index}/{doc_id} is stored"
    return doc


def cli(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            code = verify_evidence.main(list(args))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue()


def write(tmp: Path, name: str, pkg: dict) -> str:
    p = tmp / name
    p.write_text(json.dumps(pkg), encoding="utf-8")
    return str(p)


def first(pkg: dict, btype: str) -> dict:
    return next(b for b in pkg["blocks"] if b["type"] == btype)


def mutant(module, path: Path, old: str, new: str, name: str):
    """A copy of `module` with one check removed (`old` -> `new`, which must occur)."""
    src = path.read_text(encoding="utf-8")
    if old not in src:
        raise AssertionError(f"mutant {name}: the code under test changed, text not found: {old[:60]!r}")
    spec = importlib.util.spec_from_loader(f"mutant_{name}", loader=None)
    assert spec is not None
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src.replace(old, new, 1), str(path), "exec"), m.__dict__)
    return m


# --- 1. a fresh package --------------------------------------------------------

def test_fresh_package_passes(world: World, tmp: Path):
    pkg, failures = world.build()
    check(failures == [], f"a fresh v2 package verifies structurally: {failures}")
    check(pkg["schema"] == ep.SCHEMA_V2 and pkg["blocks"][-1]["type"] == "manifest",
          "the API serves schema v2 with a manifest block last")
    statuses = [b["seal"]["status"] for b in pkg["blocks"] if b["type"] in ("alert", "event")]
    check(statuses == ["sealed"] * 6, f"2 alerts + 4 events, all sealed: {statuses}")
    cp = pkg["seal"]["checkpoint"]
    check(cp is not None and cp["tenant_id"] == "acme" and cp["key_id"] == world.signer.key_id,
          f"the checkpoint is the tenant's, signed by the deployment key: {cp}")
    check(pkg["seal"]["warning"] == sealing.LOCAL_STORE_WARNING, "the local-store warning is stated in the package")
    report = ep.verify_seals(pkg, sealing, world.trusted)
    check(report["failures"] == [] and report["signed"] and report["counts"]["sealed"] == 6,
          f"signature and all six proofs verify: {report}")
    check(sealing.LOCAL_STORE_WARNING in report["labels"], "the verifier reports the storage warning")
    path = write(tmp, "fresh.json", pkg)
    code, out = cli("--trusted-key", world.key_hex(), path)
    check(code == 0 and out.startswith("PASS") and "(v2)" in out and "sealed: 6 of 6" in out
          and "(verified)" in out and sealing.LOCAL_STORE_WARNING in out, f"CLI PASS with the pinned key: {code} {out}")
    code, out = cli(path)
    check(code == 0 and "SEALS NOT CHECKED (no --trusted-key given)" in out and "sealed: 6 of 6" not in out,
          f"without a key the seals are NOT CHECKED, never passed: {out}")
    code, out = cli("--require-sealed", "--trusted-key", world.key_hex(), path)
    check(code == 0, f"--require-sealed passes a fully sealed package: {out}")
    keys_file = tmp / "keys.txt"
    keys_file.write_text(f"# retired keys first\n{'ab' * 32}\n{world.key_hex()}\n", encoding="utf-8")
    code, out = cli("--trusted-keys-file", str(keys_file), path)
    check(code == 0 and "(verified)" in out, f"keys from a file (ws10's SEAL_TRUSTED_KEYS_FILE format): {out}")
    code, out = cli(str(SAMPLE))
    check(code == 0 and out.startswith("PASS") and "(v2)" not in out and "no signature or external anchor" in out,
          f"a v1 package still verifies as v1, with its v1 limits stated: {out}")
    code, out = cli("--allow-unsealed", "--trusted-key", world.key_hex(), path)
    check(code == 0 and "sealed: 6 of 6" in out, f"--allow-unsealed passes a fully sealed package too: {out}")
    for args in (("--allow-unsealed", path), ("--allow-unsealed", "--require-sealed", "--trusted-key", world.key_hex(), path)):
        code, out = cli(*args)
        check(code == 2, f"usage error for {args[:-1]}: {code} {out}")
    return pkg


def test_review_fixes(pkg: dict, world: World, tmp: Path):
    """External review of #335: F1, F2 and F4 (each check fails on 265eeacb)."""
    key = world.key_hex()
    # F1: a v1 package carries no seals, so a pinned key or --require-sealed never passes it
    for args in (("--trusted-key", key), ("--require-sealed", "--trusted-key", key), ("--allow-unsealed", "--trusted-key", key)):
        code, out = cli(*args, str(SAMPLE))
        check(code == 1 and out.startswith("FAIL") and "carries no seals" in out,
              f"F1: a v1 package fails under {args[:-1]}: {code} {out}")

    # F2 A: a changed event relabelled unsealed fails by default with a pinned key
    p = copy.deepcopy(pkg)
    b = first(p, "event")
    b["content"]["src_endpoint"]["port"] += 1
    b["seal"] = {"status": "unsealed", "reason": "forged"}
    path = write(tmp, "f2a.json", rehash(p))
    code, out = cli("--trusted-key", key, path)
    check(code == 1 and "not proven sealed" in out and "UNSEALED: 1 block(s)" in out,
          f"F2: an unsealed block fails with a pinned key (default): {code} {out}")
    code, out = cli("--allow-unsealed", "--trusted-key", key, path)
    check(code == 0 and "UNSEALED: 1 block(s)" in out, f"F2: --allow-unsealed lists it and passes: {code} {out}")
    # F2 B: no checkpoint at all: fails by default, and never says "as of that checkpoint"
    p = copy.deepcopy(pkg)
    p["seal"]["checkpoint"], p["seal"]["warning"] = None, None
    for blk in p["blocks"]:
        if blk["type"] in ep.SEALED_BLOCK_TYPES:
            blk["seal"] = {"status": "unsealed", "reason": "forged"}
    path = write(tmp, "f2b.json", rehash(p))
    check(ep.verify_evidence_package(p) == [], "F2: the no-checkpoint package is well formed")
    code, out = cli("--trusted-key", key, path)
    check(code == 1 and "6 unsealed" in out, f"F2: no checkpoint fails with a pinned key: {code} {out}")
    code, out = cli("--allow-unsealed", "--trusted-key", key, path)
    check(code == 0 and "carries no checkpoint" in out and "as of that checkpoint" not in out,
          f"F2: without a checkpoint the report does not cite one: {out}")

    # F4: a status that is not text is a failure, not a TypeError; the next file is still checked
    p = copy.deepcopy(pkg)
    first(p, "alert")["seal"]["status"] = ["sealed"]
    rehash(p)
    try:
        failures = ep.verify_evidence_package(p)
        raised = None
    except TypeError as exc:
        failures, raised = [], exc
    check(raised is None and any("no valid status" in f for f in failures),
          f"F4: a list-valued status returns a failure: {raised!r} {failures}")
    try:
        ep.verify_seals(p, sealing, world.trusted)
        raised = None
    except TypeError as exc:
        raised = exc
    check(raised is None, f"F4: verify_seals does not raise on it either: {raised!r}")
    code, out = cli("--trusted-key", key, write(tmp, "f4.json", p), write(tmp, "f4ok.json", pkg))
    check(code == 1 and "no valid status" in out and "PASS" in out, f"F4: the CLI fails it and checks the next file: {out}")

    # help text: the manifest makes the envelope hashed, not signed
    doc = (verify_evidence.__doc__ or "") + verify_evidence.EPILOG
    check("COVERED  every field" not in doc and "not authentication" in doc and "only tenant_id is authenticated" in doc,
          "help: every field is hashed (consistency), not signed; only tenant_id is authenticated")


# --- 2. tamper cases, each with the forger re-hashing everything ----------------------

def case_flipped_leaf(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    b = first(p, "event")
    b["content"]["src_endpoint"]["port"] += 1
    b["seal"]["doc_sha256"] = ep.sealed_doc_sha256(b["content"])
    return rehash(p)


def case_flipped_content_only(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    first(p, "alert")["content"]["score"] = 1
    return rehash(p)


def case_wrong_proof(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    proof = first(p, "alert")["seal"]["inclusion_proof"]
    proof[0] = ("0" if proof[0][0] != "0" else "1") + proof[0][1:]
    return rehash(p)


def case_bad_signature(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    sig = p["seal"]["checkpoint"]["signature"]
    p["seal"]["checkpoint"]["signature"] = sig[:-1] + ("0" if sig[-1] != "0" else "1")
    return rehash(p)


def case_changed_root(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    r = p["seal"]["checkpoint"]["root_hash"]
    p["seal"]["checkpoint"]["root_hash"] = ("0" if r[0] != "0" else "1") + r[1:]
    return rehash(p)


def case_missing_checkpoint(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    p["seal"]["checkpoint"] = None
    p["seal"]["warning"] = None
    return rehash(p)


def test_tamper_cases(pkg: dict, world: World, tmp: Path):
    cases = {
        "flipped leaf": (case_flipped_leaf, "inclusion proof"),
        "flipped content, seal hash left": (case_flipped_content_only, "content changed"),
        "wrong proof": (case_wrong_proof, "inclusion proof"),
        "bad signature": (case_bad_signature, "signature does not verify"),
        "changed checkpoint root": (case_changed_root, "signature does not verify"),
        "missing checkpoint": (case_missing_checkpoint, "missing checkpoint"),
    }
    for name, (make, needle) in cases.items():
        p = make(pkg)
        failures = full_verify(p, world.trusted)
        check(failures and any(needle in f for f in failures), f"{name}: fails naming '{needle}': {failures}")
        code, out = cli("--trusted-key", world.key_hex(), write(tmp, "t.json", p))
        check(code == 1 and out.startswith("FAIL"), f"{name}: CLI exit 1: {code} {out}")
    other = world.w.Ed25519Signer.generate()
    failures = full_verify(pkg, world.w.TrustedKeys([other.public_key]))
    check(any("is not a trusted key" in f for f in failures), f"an unpinned signing key fails: {failures}")
    code, out = cli("--trusted-key", other.public_key.hex(), write(tmp, "k.json", pkg))
    check(code == 1 and "not a trusted key" in out, f"CLI: the wrong pinned key fails: {out}")


def test_store_tamper_and_rollback(tmp: Path):
    world = World().standard()
    # a change made through OpenSearch after sealing
    e = event("ev-1", "acme", NOW + 1)
    index, doc_id = world.stored(e)
    changed = dict(got(world.store, index, doc_id))
    changed["class_uid"] = 9999
    world.store.index(index, doc_id, changed)
    pkg, failures = world.build()
    blk = next(b for b in pkg["blocks"] if b["block_id"] == "event:ev-1")
    check(blk["seal"]["status"] == "mismatch" and len(blk["seal"]["sealed_versions"]) == 1,
          f"a stored event changed after sealing reads mismatch: {blk['seal']}")
    check(any("'event:ev-1'" in f and "matches none" in f for f in failures),
          f"the API's verify fails naming the block (route answers 409): {failures}")
    code, out = cli("--trusted-key", world.key_hex(), write(tmp, "store.json", pkg))
    check(code == 1 and "event:ev-1" in out, f"CLI fails the changed event: {out}")
    world.store.index(index, doc_id, got(world.store, index, doc_id) | {"class_uid": 3002})

    # superseded: a1 re-emitted with more evidence, then rolled back in the store
    a_index, a_id = world.stored(alert("a-1", "acme", [], NOW + 10))
    v1 = dict(got(world.store, a_index, a_id))
    world.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1", "ev-2"], NOW + 10))
    world.seal_round()
    pkg, failures = world.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "alert:a-1")["seal"]
    check(failures == [] and st["status"] == "sealed", f"the re-emitted alert is sealed as the newest: {st} {failures}")
    newest_leaf = st["leaf_index"]
    newest_path = write(tmp, "newest.json", pkg)
    _i, version = world.store.get_versioned(a_index, a_id)
    world.store.index_cas(a_index, a_id, v1, version)               # roll back to the earlier sealed version
    pkg, failures = world.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "alert:a-1")["seal"]
    check(failures == [] and st["status"] == "superseded" and st["newest"]["leaf_index"] == newest_leaf,
          f"a rollback to an earlier sealed version reads superseded, naming the newest leaf: {st} {failures}")
    report = ep.verify_seals(pkg, sealing, world.trusted)
    check(report["failures"] == [] and [s["block_id"] for s in report["superseded"]] == ["alert:a-1"],
          f"both proofs verify; the verifier reports it superseded: {report}")
    code, out = cli("--trusted-key", world.key_hex(), write(tmp, "sup.json", pkg))
    check(code == 3 and out.startswith("SUPERSEDED") and f"leaf {newest_leaf}" in out and "Not a pass, not tamper" in out,
          f"CLI: superseded is its own result, exit 3: {code} {out}")
    code, out = cli("--trusted-key", world.key_hex(), write(tmp, "sup.json", pkg), newest_path)
    check(code == 3 and "PASS" in out, f"with a passing file beside it, superseded still wins: {code} {out}")
    # KNOWN LIMIT (F3, docs/claims.yml): superseded is stated by the builder, not signed.
    # Whoever holds the file relabels it sealed (drop `newest`, re-hash) and it passes.
    p = copy.deepcopy(pkg)
    b = next(b for b in p["blocks"] if b["block_id"] == "alert:a-1")
    b["seal"]["status"] = "sealed"
    del b["seal"]["newest"]
    code, out = cli("--trusted-key", world.key_hex(), write(tmp, "relabel.json", rehash(p)))
    check(code == 0 and out.startswith("PASS"), f"KNOWN LIMIT: a superseded block relabelled sealed passes: {code} {out}")
    doc = (verify_evidence.__doc__ or "") + verify_evidence.EPILOG
    check(doc.count("relabelled sealed") == 2 and doc.count('not "the newest') == 2,
          "the relabel limit is in the CLI's NOT-detected list and its --help")
    # Relabelled without its proof: fails.
    p = copy.deepcopy(pkg)
    b = next(b for b in p["blocks"] if b["block_id"] == "alert:a-1")
    b["seal"]["newest"]["inclusion_proof"][0] = "0" * 64
    check(any("newer version" in f for f in full_verify(rehash(p), world.trusted)),
          "a superseded block whose newer-version proof is changed fails")
    return world, pkg, newest_leaf


def test_known_limit_receipt_removed(world: World, newest_leaf: int):
    # KNOWN LIMIT (docs/claims.yml): receipts live in OpenSearch. Removing the newer
    # version's receipt makes the rolled-back alert read `sealed`.
    removed = 0
    for index in [i for i in world.store.indices() if i.startswith("seal-receipts-")]:
        bucket = world.store._indices[index]
        for rid in [k for k, d in bucket.items() if d.get("doc_id") == "a-1" and d.get("leaf_index") == newest_leaf]:
            del bucket[rid]
            removed += 1
    pkg, failures = world.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "alert:a-1")["seal"]
    check(removed >= 1 and failures == [] and st["status"] == "sealed",
          f"KNOWN LIMIT: with the newer receipt removed, the rollback reads sealed: {st}")


def test_known_limit_all_receipts_removed(tmp: Path):
    # KNOWN LIMIT (docs/claims.yml): a document changed in the store together with ALL of
    # its receipts deleted reads `unsealed`. With a pinned key that fails by default;
    # --allow-unsealed lists it and passes.
    world = World().standard()
    index, doc_id = world.stored(world.store.find_events(["ev-1"])[0])
    world.store.index(index, doc_id, dict(got(world.store, index, doc_id), class_uid=9999))
    removed = 0
    for rindex in [i for i in world.store.indices() if i.startswith("seal-receipts-")]:
        bucket = world.store._indices[rindex]
        for rid in [k for k, d in bucket.items() if d.get("doc_id") == "ev-1"]:
            del bucket[rid]
            removed += 1
    pkg, failures = world.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "event:ev-1")["seal"]
    check(removed >= 1 and failures == [] and st["status"] == "unsealed",
          f"KNOWN LIMIT: edited and all receipts removed reads unsealed: {st} {failures}")
    path = write(tmp, "noreceipt.json", pkg)
    code, out = cli("--allow-unsealed", "--trusted-key", world.key_hex(), path)
    check(code == 0 and "UNSEALED: 1 block(s)" in out and "event:ev-1" in out,
          f"--allow-unsealed passes but lists the block as unsealed: {code} {out}")
    code, out = cli("--trusted-key", world.key_hex(), path)
    check(code == 1 and "event:ev-1" in out, f"a pinned key fails it by default: {code} {out}")
    code, out = cli("--require-sealed", "--trusted-key", world.key_hex(), path)
    check(code == 1, f"--require-sealed fails it: {code} {out}")


# --- 3. every field covered ---------------------------------------------------------

def test_every_field_covered(pkg: dict):
    edits = {
        "tenant_id": lambda p: p.__setitem__("tenant_id", "other"),
        "primary_alert_id": lambda p: p.__setitem__("primary_alert_id", "forged"),
        "built_at_ms": lambda p: p.__setitem__("built_at_ms", 1),
        "provenance": lambda p: p.__setitem__("provenance", []),
        "missing_events": lambda p: p["missing_events"].__setitem__("uncited_by_cap", 9),
        "seal.unsealed_fields": lambda p: p["seal"].__setitem__("unsealed_fields", ["triage", "score"]),
        "a block seal (unsealed instead of sealed)": lambda p: first(p, "event").__setitem__(
            "seal", {"status": "unsealed", "reason": "x"}),
        "extra top-level key": lambda p: p.__setitem__("note", "added after export"),
        "extra key inside a block": lambda p: p["blocks"][1].__setitem__("note", "added after export"),
        "seal on the incident block": lambda p: p["blocks"][0].__setitem__("seal", {"status": "unsealed",
                                                                                   "reason": "x"}),
    }
    for name, edit in edits.items():
        p = copy.deepcopy(pkg)
        edit(p)
        check(ep.verify_evidence_package(p), f"v2: an edit to {name} fails (the v1 KNOWN LIMIT is flipped)")


# --- 4. each check is needed (mutants) ------------------------------------------------

class _AllowAll:
    def __contains__(self, key_id):
        return True

    def verify(self, key_id, body, sig):
        return True


class _NoInclusionCheck:
    def __getattr__(self, name):
        return getattr(sealing, name)

    @staticmethod
    def verify_inclusion(*_a, **_k):
        return True


def test_mutants(pkg: dict, world: World):
    epath = HERE / "evidence_package.py"
    # the library checks: without the inclusion check / the signature check, the case passes
    for name, make in (("flipped leaf", case_flipped_leaf), ("wrong proof", case_wrong_proof)):
        check(full_verify(make(pkg), world.trusted, sealing_mod=_NoInclusionCheck()) == [],
              f"mutant (no inclusion proof check): {name} would pass, so the check is what catches it")
    check(full_verify(case_bad_signature(pkg), _AllowAll()) == [],
          "mutant (no signature check): bad signature would pass")
    m = mutant(ep, epath, 'elif not trusted.verify(cp["key_id"], body, sig):', "elif False:", "nosig")
    check(full_verify(rehash(case_bad_signature(pkg), m), world.trusted, mod=m) == [],
          "source mutant (signature check removed in verify_seals): bad signature would pass")
    m = mutant(ep, epath, "        if cp[\"key_id\"] not in trusted:", "        if False:", "nokey")
    other = world.w.Ed25519Signer.generate()
    check(full_verify(pkg, world.w.TrustedKeys([other.public_key]), mod=m) != [],
          "source mutant (trusted-key membership removed): the bad signature check still fails it")
    m = mutant(ep, epath, '''        if cp is None:
            failures.append(f"block {bid!r} is marked {status} but the package carries no checkpoint "
                            "(missing checkpoint)")
            continue''', '''        if cp is None:
            continue''', "nocp")
    src_mut = (epath.read_text(encoding="utf-8")
               .replace('''        if cp is None:
            failures.append(f"block {bid!r} is marked {status} but the package carries no checkpoint "
                            "(missing checkpoint)")
            continue''', '''        if cp is None:
            continue''', 1)
               .replace('''    elif counts["sealed"] or counts["superseded"]:''', '''    elif False:''', 1))
    spec = importlib.util.spec_from_loader("mutant_nocp_both", loader=None)
    assert spec is not None
    m2 = importlib.util.module_from_spec(spec)
    exec(compile(src_mut, str(epath), "exec"), m2.__dict__)
    check(full_verify(rehash(case_missing_checkpoint(pkg), m2), world.trusted, mod=m2) == [],
          "source mutant (both missing-checkpoint checks removed): a package without its checkpoint would pass")
    check(full_verify(rehash(case_missing_checkpoint(pkg), m), world.trusted, mod=m) != [],
          "with only the shape check removed, verify_seals still fails the missing checkpoint (two layers)")
    m = mutant(ep, epath, '''        if seal.get("doc_sha256") != actual:''', '''        if False:''', "nohash")
    check(full_verify(rehash(case_flipped_content_only(pkg), m), world.trusted, mod=m) == [],
          "source mutant (content-vs-seal hash check removed): changed content under an untouched seal would "
          "pass, since the proof is of the seal's hash: this check is what binds content to leaf")
    check(ep.verify_evidence_package(rehash(case_flipped_content_only(pkg))) != [],
          "with the hash check in place, the structural verify alone already fails it")
    # the builder's mismatch and superseded statuses
    spath = HERE / "evidence_seal.py"
    w2 = World().standard()
    e = event("ev-1", "acme", NOW + 1)
    index, doc_id = w2.stored(e)
    w2.store.index(index, doc_id, dict(got(w2.store, index, doc_id)) | {"class_uid": 9999})
    ms = mutant(evidence_seal, spath, '            seals[key] = {"status": "mismatch",',
                '            seals[key] = _unsealed("mutant")\n            continue\n            _x = {"status": "mismatch",',
                "nomismatch")
    orig = triage_api.evidence_seal
    try:
        triage_api.evidence_seal = ms
        _pkg, failures = w2.build()
    finally:
        triage_api.evidence_seal = orig
    check(not any("matches none" in f for f in failures),
          "source mutant (no mismatch status): a document changed in the store would not fail")
    ms = mutant(evidence_seal, spath, "        newer = [(li, sh) for li, sh in versions if li > mine and sh != h]",
                "        newer = []", "nosuper")
    w3 = World().standard()
    a_index, a_id = w3.stored(alert("a-1", "acme", [], NOW + 10))
    v1 = dict(got(w3.store, a_index, a_id))
    w3.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1", "ev-2"], NOW + 10))
    w3.seal_round()
    _i, version = w3.store.get_versioned(a_index, a_id)
    w3.store.index_cas(a_index, a_id, v1, version)
    try:
        triage_api.evidence_seal = ms
        p, _f = w3.build()
    finally:
        triage_api.evidence_seal = orig
    st = next(b for b in p["blocks"] if b["block_id"] == "alert:a-1")["seal"]["status"]
    check(st == "sealed", f"source mutant (no superseded status): the rollback would read sealed: {st}")


# --- 5. pending, unsealed, forged store entries, the tile reader ------------------------

def test_pending_and_unsealed(tmp: Path):
    world = World().standard()
    world.send("scored.events", event("ev-late", "acme", NOW + 20))
    world.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1", "ev-late"], NOW + 10))
    world.seal_round(checkpoint=False)                   # receipted, no checkpoint over it yet
    os.environ["WS3_SEAL_LEAVES"] = "0"
    try:
        world.send("scored.events", event("ev-old", "acme", NOW + 21))   # stored with sealing off
        ws3.run(world.bus, world.store)
    finally:
        os.environ.pop("WS3_SEAL_LEAVES", None)
    pkg, failures = world.build()
    seals = {b["block_id"]: b["seal"]["status"] for b in pkg["blocks"] if b["type"] in ("alert", "event")}
    check(failures == [] and seals.get("event:ev-late") == "pending" and seals.get("alert:a-1") == "pending",
          f"leaves after the last checkpoint read pending: {seals} {failures}")
    path = write(tmp, "pending.json", pkg)
    code, out = cli("--allow-unsealed", "--trusted-key", world.key_hex(), path)
    check(code == 0 and "PENDING: 2 block(s)" in out, f"pending blocks are listed, not passed as sealed: {out}")
    code, out = cli("--trusted-key", world.key_hex(), path)
    check(code == 1 and "not proven sealed" in out and "PENDING: 2 block(s)" in out,
          f"a pinned key fails pending blocks by default: {out}")
    code, out = cli("--require-sealed", "--trusted-key", world.key_hex(), path)
    check(code == 1 and "not proven sealed" in out, f"--require-sealed fails pending blocks: {out}")
    code, out = cli("--require-sealed", path)
    check(code == 2, f"--require-sealed without a key is a usage error: {code} {out}")
    world.clock[0] += 61_000
    world.sealer_svc.tick()
    ws3.run(world.bus, world.store)
    pkg, failures = world.build()
    seals = {b["block_id"]: b["seal"]["status"] for b in pkg["blocks"] if b["type"] in ("alert", "event")}
    check(failures == [] and set(seals.values()) == {"sealed"}, f"after the next checkpoint they are sealed: {seals}")
    report = ep.verify_seals(pkg, sealing, world.trusted)
    check(report["failures"] == [], f"and verify: {report['failures']}")

    # unsealed: an event stored with WS3_SEAL_LEAVES=0 has no receipt
    world.incident["member_alert_ids"] = ["a-3"]
    world.send("alerts", alert("a-3", "acme", ["ev-old"], NOW + 30))
    world.seal_round()
    pkg, failures = world.build()
    seals = {b["block_id"]: b["seal"] for b in pkg["blocks"] if b["type"] in ("alert", "event")}
    check(failures == [] and seals["event:ev-old"]["status"] == "unsealed" and seals["alert:a-3"]["status"] == "sealed",
          f"an event stored without sealing reads unsealed: {seals}")
    path = write(tmp, "unsealed.json", pkg)
    code, out = cli("--allow-unsealed", "--trusted-key", world.key_hex(), path)
    check(code == 0 and "UNSEALED: 1 block(s)" in out and "event:ev-old" in out, f"listed: {out}")
    code, out = cli("--trusted-key", world.key_hex(), path)
    check(code == 1 and "event:ev-old" in out, f"a pinned key fails an unsealed block by default: {out}")
    code, out = cli("--require-sealed", "--trusted-key", world.key_hex(), path)
    check(code == 1, f"--require-sealed fails an unsealed block: {out}")

    # no tile store mounted: receipted blocks are pending, never sealed without a proof
    plan = evidence_seal.plan(world.store, "acme", [("alert", a) for a in world.store.find_alerts(["a-3"])],
                              tiles_dir=None)
    st = plan.seal_of("alert", world.store.find_alerts(["a-3"])[0])
    check(st["status"] == "pending" and evidence_seal.TILES_ENV in st["reason"], f"no tiles -> pending: {st}")


def test_forged_store_entries():
    world = World().standard()
    ev = world.store.find_events(["ev-0"])[0]
    # a forged receipt (a hash no sealed version had, at a real leaf index) is not on disk
    rindex = next(i for i in world.store.indices() if i.startswith("seal-receipts-"))
    forged_doc = dict(ev, class_uid=4242)
    world.store.index(rindex, "forged-r", {"tenant_id": "acme", "leaf_kind": "doc", "doc_type": "event",
                                           "doc_id": "ev-0", "sha256": seal.sealed_sha256(forged_doc),
                                           "leaf_index": 0, "tree_size": 6})
    e_index, e_id = world.stored(ev)
    world.store.index(e_index, e_id, forged_doc)
    pkg, failures = world.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "event:ev-0")["seal"]
    check(st["status"] == "mismatch", f"a forged receipt in the store is not cited (tiles disagree): {st}")
    world.store.index(e_index, e_id, ev)
    # a forged checkpoint (bigger tree, wrong root) is skipped for the real one
    cindex = next(i for i in world.store.indices() if i.startswith("seal-checkpoints-"))
    real = world.store.find_seal_checkpoints("acme")[0]
    world.store.index(cindex, "forged-c", dict(real, tree_size=real["tree_size"], root_hash="ab" * 32,
                                               signature="cd" * 64))
    pkg, failures = world.build()
    check(failures == [] and pkg["seal"]["checkpoint"]["root_hash"] == real["root_hash"],
          "a forged checkpoint at the same size is skipped; the one the tiles reproduce is cited")
    check(ep.verify_seals(pkg, sealing, world.trusted)["failures"] == [], "and the package verifies")


def test_tile_reader_matches_ws10():
    w = _ws10()
    tmp = Path(tempfile.mkdtemp(prefix="ws3-tiles-"))
    tree = w.tile_store.DiskTree(tmp / "leaves.bin", tmp / "nodes.bin")
    ref = sealing.MerkleLog()
    hashes = [sealing.leaf_hash(f"leaf-{i}".encode()) for i in range(37)]
    with open(tmp / "leaves.bin", "ab") as f:
        f.write(b"".join(hashes))
    tree.append_hashes(hashes)
    for h in hashes:
        ref.append_hash(h)
    root = tmp / "store"
    d = root / seal_tiles.tenant_dir_name("acme")
    d.mkdir(parents=True)
    (d / "tenant").write_bytes(b"acme")
    for name in ("leaves.bin", "nodes.bin"):
        (d / name).write_bytes((tmp / name).read_bytes())
    r = seal_tiles.TileReader(root, "acme")
    ok = all(r.inclusion_proof(i, n) == ref.inclusion_proof(i, n) and r.root(n) == ref.root(n)
             for n in range(1, 38) for i in range(n))
    check(ok, "the shared tile reader gives the reference proofs and roots for every size and index")
    check(w.tile_store.node_offset is seal_tiles.node_offset, "WS-10 writes with the layout WS-3 reads")
    sys.path.insert(0, str(SERVICES / "ws10-sealer"))
    try:
        import log_store
    finally:
        sys.path.remove(str(SERVICES / "ws10-sealer"))
    check(log_store.tenant_dir(root, "acme") == d, "tenant directories are named alike")
    for bad, what in (("nobody", "no log"), ("acme\n", "tenant file")):
        try:
            seal_tiles.TileReader(root, bad)
            check(False, f"TileReader refuses {bad!r}")
        except seal_tiles.TileError:
            pass
    (root / seal_tiles.tenant_dir_name("evil")).mkdir()
    (root / seal_tiles.tenant_dir_name("evil") / "tenant").write_bytes(b"acme")
    try:
        seal_tiles.TileReader(root, "evil")
        check(False, "a tenant file naming another tenant is refused")
    except seal_tiles.TileError:
        pass
    try:
        r.inclusion_proof(0, 38)
        check(False, "a tree larger than the file is refused")
    except seal_tiles.TileError:
        pass


def test_constants():
    check(ep.SEAL_UNSEALED_FIELDS == seal.UNSEALED_FIELDS, "the verifier leaves out exactly WS-3's unsealed fields")
    check(ep.LOCAL_STORE_WARNING == sealing.LOCAL_STORE_WARNING and ep.BACKFILL_LABEL == sealing.BACKFILL_LABEL,
          "the owner's exact wording, one source")
    check(ep.DEFAULT_TENANT == router.DEFAULT_TENANT, "the default tenant is WS-3's")
    check(set(ep._CHECKPOINT_KEYS) == set(seal.checkpoint_doc({
        "v": 1, "tenant_id": "acme", "kind": "regular", "store": "local", "tree_size": 2, "prev_tree_size": 1,
        "time_ms": 1, "root_hash": "0" * 64, "key_id": "0" * 16, "signature": "0" * 128,
        "consistency_proof": []})[2]) - {"prev_tree_size", "consistency_proof"},
        "the package carries the fields of a seal-checkpoints document a verifier needs")
    if HAVE_CRYPTO:
        from shared import ed25519_trust
        pub = bytes(range(32))
        check(ed25519_trust.key_id(pub) == sealing.key_id(pub), "one key id, two modules")
    doc = {"alert_id": "x", "triage": {"status": "closed"}, "score": 3}
    check(ep.sealed_doc_sha256(doc) == seal.sealed_sha256(doc), "the verifier hashes a document as WS-3 seals it")
    check(ep.doc_id_of("event", event("e1", None, 1)) == "e1" and ep.doc_id_of("alert", {"alert_id": 7}) == "7",
          "document ids as the router derives them")
    nan = {"alert_id": "x", "score": float("nan")}
    try:
        ep.sealed_doc_sha256(nan)
        check(False, "NaN is not canonical JSON")
    except ValueError:
        pass


def test_default_tenant():
    world = World(tenant=None).standard()
    pkg, failures = world.build()
    check(failures == [] and pkg["tenant_id"] == "default" and pkg["seal"]["checkpoint"]["tenant_id"] == "default",
          f"an incident without tenant_id is packaged under 'default', where WS-3 sealed it: {failures}")
    check(ep.verify_seals(pkg, sealing, world.trusted)["failures"] == [], "and its seals verify")


def test_isolated_cli(world: World, tmp: Path, pkg: dict):
    """A fresh interpreter (-I) verifying a v2 package with a key loads only the
    verifier files by path and PyCA cryptography: no service, store, bus or config."""
    path = write(tmp, "iso.json", pkg)
    probe = (
        "import sys, runpy; sys.argv=['fengarde-verify', '--trusted-key', sys.argv[2], sys.argv[1]]; code = None\n"
        "try:\n    runpy.run_path(%r, run_name='__main__')\n"
        "except SystemExit as e: code = e.code\n"
        "mods = sorted({m.split('.')[0] for m in sys.modules if m.split('.')[0] not in sys.stdlib_module_names})\n"
        "print('CODE', code); print('MODS', mods)\n"
    ) % str(ROOT / "tools" / "verify_evidence.py")
    proc = subprocess.run([sys.executable, "-I", "-c", probe, path, world.key_hex()], capture_output=True, text=True,
                          cwd=tmp, timeout=60)
    mods_line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("MODS ")), "MODS ?")
    mods = set(json.loads(mods_line[5:].replace("'", '"'))) if mods_line != "MODS ?" else {"?"}
    # _openssl / _cffi_backend: cryptography's own native bindings, top-level on some Linux builds (seen on CI)
    allowed = {"__main__", "cryptography", "_cffi_backend", "_openssl", "cffi", "pycparser", "typing_extensions"}
    check(mods <= allowed, f"only cryptography (and its own deps) beside the stdlib: {sorted(mods)}")
    if "cryptography" in mods:
        check("CODE 0" in proc.stdout and "(verified)" in proc.stdout,
              f"isolated, with the library: the v2 package passes, signature verified: {proc.stdout} {proc.stderr}")
    else:   # -I drops user site-packages: the library is then missing, which must never read as a pass
        check("CODE 1" in proc.stdout and "SEALS NOT CHECKED (PyCA cryptography is not installed" in proc.stdout
              and "(verified)" not in proc.stdout,
              f"isolated, without the library: the seals are NOT CHECKED, never passed: {proc.stdout}")


def main() -> int:
    if not HAVE_CRYPTO:
        SKIPPED.append("every end-to-end case (PyCA cryptography not installed)")
        test_constants()
        print("[SKIP] evidence package v2: " + "; ".join(SKIPPED))
        return 0
    tmp = Path(tempfile.mkdtemp(prefix="ws3-evidence-v2-cli-"))
    steps = []
    try:
        world = World().standard()
        steps.append("fresh")
        pkg = test_fresh_package_passes(world, tmp)
        steps.append("tamper")
        test_tamper_cases(pkg, world, tmp)
        steps.append("review")
        test_review_fixes(pkg, world, tmp)
        steps.append("store")
        w2, _p, newest = test_store_tamper_and_rollback(tmp)
        steps.append("limit")
        test_known_limit_receipt_removed(w2, newest)
        steps.append("limit-unsealed")
        test_known_limit_all_receipts_removed(tmp)
        steps.append("fields")
        test_every_field_covered(pkg)
        steps.append("mutants")
        test_mutants(pkg, world)
        steps.append("pending")
        test_pending_and_unsealed(tmp)
        steps.append("forged")
        test_forged_store_entries()
        steps.append("tiles")
        test_tile_reader_matches_ws10()
        steps.append("constants")
        test_constants()
        steps.append("default")
        test_default_tenant()
        steps.append("isolated")
        test_isolated_cli(world, tmp, pkg)
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        FAILS.append(f"step {steps[-1] if steps else '?'} raised {exc!r}")
    if FAILS:
        print(f"[FAIL] evidence package v2 (ADR-013 WP-4): {len(FAILS)} failure(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("[OK] evidence package v2 (ADR-013 WP-4): fresh package sealed and signed; flipped leaf, wrong proof, bad "
          "signature, unknown key, missing checkpoint and a store edit fail; a rollback reads superseded (exit 3); "
          "every field covered; each check mutant-proven; pending/unsealed fail with a pinned key (--allow-unsealed "
          "lists them); a v1 package fails with a key; a non-text status fails without raising; "
          "forged receipts and checkpoints skipped; tile reader = WS-10's proofs; KNOWN LIMITS pinned (a removed "
          "newer receipt reads sealed; a superseded block relabelled sealed in the file passes; all receipts "
          "removed reads unsealed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
