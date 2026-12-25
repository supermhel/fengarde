"""Evidence package v2/v3 and verifier (ADR-013 WP-4 and Amendment 1), end to end, zero infra.

The production path throughout: WS-3 (`main.run`) stores events and alerts and
publishes `seal.leaves`; a real WS-10 (`SealerService`, `Ed25519Signer`) seals
them on disk and publishes signed checkpoints and receipts; WS-3 indexes those;
`triage_api._build_incident_evidence` (what `GET /incidents/{id}/evidence`
serves) builds the package (v3: WS-10's checkpoints sign the per-document map),
reading WS-10's store through `shared/seal_tiles.py`; and
`fengarde-verify --trusted-key` checks it with the public key only.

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
   store is skipped; the shared tile reader gives WS-10's own proofs; a changed map
   record, the root record included, is refused, never cited as sealed.
6. Amendment 1 (each fails on the WP-4 code): a superseded block relabelled
   sealed fails (F3, owner answer 3b), and so does a v3 package turned into a
   v2 one; a rollback still reads superseded with the newer receipt deleted
   (G1); a version WS-10 received reads pending without its receipt, and
   without the store mounted nothing reads pending (G5); 10,000 junk receipts
   do not push the real ones out (F5); a forged checkpoint in the store at a
   larger size is never cited (F6); an event of another tenant gets no block
   and is listed missing (F7/G6); a sealed block whose newest version is not
   proven (below map_from, or a v2 package) fails with a pinned key unless
   --allow-unsealed (owner answer 3a).
7. Amendment 4, step 3 (`seal_lost.py`): a store put back lists the documents
   sealed since, proven only when the rebuilt tree has the signed root; every
   doubt about a receipt reads "not proven"; exit 0, 3 or 2; it only reads.

Run: python services/ws3-indexer/test_evidence_v2.py
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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
import seal_catchup  # noqa: E402
import seal_lost  # noqa: E402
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
        import accept_unsigned
        import log_store  # noqa: F401
        import service as svc
        import tile_store
        from ed25519_signer import Ed25519Signer, TrustedKeys
        from sealer import KeyMap, Sealer
    finally:
        sys.path.remove(d)
    return SimpleNamespace(accept_unsigned=accept_unsigned, svc=svc, tile_store=tile_store,
                           Ed25519Signer=Ed25519Signer, TrustedKeys=TrustedKeys, KeyMap=KeyMap, Sealer=Sealer)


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
        self.leaves = seal.LeafPublisher(self.bus)               # WS-3's publisher, its counters kept
        self.incident = {"incident_id": f"{tenant or 'default'}:ip:203.0.113.7:1", "first_seen": NOW,
                         "last_seen": NOW, "member_alert_ids": ["a-1", "a-2"], "entity_type": "ip",
                         "entity_value": "203.0.113.7"}
        if tenant:
            self.incident["tenant_id"] = tenant

    def restart_as_old_log(self) -> None:
        """WS-10 starts again on a log from before the index and before the tail
        records, accepted with `main.py --accept-unsigned`: the index starts at the
        current size."""
        self.sealer.close()
        d = seal_tiles.IndexReader(self.tmp, self.tenant).dir
        for f in (d / "inputs.log", d / "tail.sig", self.tmp / ("0" * 32)):
            f.unlink()
        keys = self.w.KeyMap(self.signer, self.trusted.verify)
        with contextlib.redirect_stdout(io.StringIO()):
            assert self.w.accept_unsigned.run(self.tmp, keys, yes=True, tenant=None) == 0
        self.sealer = self.w.Sealer(self.tmp, keys)
        self.sealer_svc = self.w.svc.SealerService(self.sealer, self.bus, clock=lambda: self.clock[0])

    def send(self, topic: str, doc: dict) -> None:
        self.bus.produce(topic, key="k", payload=doc)

    def seal_round(self, checkpoint: bool = True) -> None:
        """WS-3 indexes + publishes leaves; WS-10 seals; optionally a checkpoint; WS-3 indexes it all."""
        ws3.run(self.bus, self.store, leaves=self.leaves)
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
        os.environ[evidence_seal.KEYS_ENV] = self.key_hex()
        try:
            return triage_api._build_incident_evidence(SimpleNamespace(deps=SimpleNamespace(store=self.store)),
                                                       self.incident)
        finally:
            os.environ.pop(evidence_seal.TILES_ENV, None)
            os.environ.pop(evidence_seal.KEYS_ENV, None)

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
    check(pkg["schema"] == ep.SCHEMA_V3 and pkg["blocks"][-1]["type"] == "manifest",
          "the API serves schema v3 with a manifest block last")
    statuses = [b["seal"]["status"] for b in pkg["blocks"] if b["type"] in ("alert", "event")]
    check(statuses == ["sealed"] * 6, f"2 alerts + 4 events, all sealed: {statuses}")
    cp = pkg["seal"]["checkpoint"]
    check(cp is not None and cp["tenant_id"] == "acme" and cp["key_id"] == world.signer.key_id
          and cp["map_from"] == 0 and cp["map_size"] == 6,
          f"the checkpoint is the tenant's, signed by the deployment key, with its map: {cp}")
    check(pkg["seal"]["warning"] == sealing.LOCAL_STORE_WARNING, "the local-store warning is stated in the package")
    report = ep.verify_seals(pkg, sealing, world.trusted)
    check(report["failures"] == [] and report["signed"] and report["counts"]["sealed"] == 6,
          f"signature and all six proofs verify: {report}")
    check(sealing.LOCAL_STORE_WARNING in report["labels"], "the verifier reports the storage warning")
    path = write(tmp, "fresh.json", pkg)
    code, out = cli("--trusted-key", world.key_hex(), path)
    check(code == 0 and out.startswith("PASS") and "(v3)" in out and "sealed: 6 of 6" in out
          and "(verified)" in out and sealing.LOCAL_STORE_WARNING in out and "newest: proven" in out
          and "NEWEST NOT PROVEN" not in out, f"CLI PASS with the pinned key: {code} {out}")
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
    p["schema"] = ep.SCHEMA_V2                    # what the builder makes without a checkpoint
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
    b["seal"]["map_lookup"]["found"]["doc_sha256"] = b["seal"]["doc_sha256"]   # the forger's best try
    return rehash(p)


def case_changed_map_lookup(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    sib = first(p, "alert")["seal"]["map_lookup"]["siblings"]
    sib[-1] = ("0" if sib[-1][0] != "0" else "1") + sib[-1][1:]
    return rehash(p)


def case_changed_map_root(pkg: dict) -> dict:
    p = copy.deepcopy(pkg)
    r = p["seal"]["checkpoint"]["map_root"]
    p["seal"]["checkpoint"]["map_root"] = ("0" if r[0] != "0" else "1") + r[1:]
    return rehash(p)


def case_downgrade_to_v2(pkg: dict) -> dict:
    """A v3 package turned into a v2 one (drop the map fields and lookups, re-hash):
    a v2 package does not prove the newest version, so a forger might prefer it."""
    p = copy.deepcopy(pkg)
    p["schema"] = ep.SCHEMA_V2
    for k in ("map_root", "map_size", "map_from"):
        del p["seal"]["checkpoint"][k]
    for b in p["blocks"]:
        if b["type"] in ep.SEALED_BLOCK_TYPES:
            b["seal"].pop("map_lookup", None)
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
        "changed map lookup": (case_changed_map_lookup, "map lookup proof does not match"),
        "changed map root": (case_changed_map_root, "signature does not verify"),
        "v3 turned into v2": (case_downgrade_to_v2, "signature does not verify"),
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
    # F3 (a KNOWN LIMIT on WP-4): a superseded block relabelled sealed (drop `newest`,
    # re-hash) fails: the signed map names the newer version (owner answer 3b, exit 1)
    p = copy.deepcopy(pkg)
    b = next(b for b in p["blocks"] if b["block_id"] == "alert:a-1")
    b["seal"]["status"] = "sealed"
    del b["seal"]["newest"]
    relabelled = rehash(p)
    code, out = cli("--trusted-key", world.key_hex(), write(tmp, "relabel.json", relabelled))
    check(code == 1 and out.startswith("FAIL") and "names a newer version" in out and f"leaf {newest_leaf}" in out,
          f"F3: a superseded block relabelled sealed fails, naming the newer leaf: {code} {out}")
    code, out = cli("--allow-unsealed", "--trusted-key", world.key_hex(), write(tmp, "relabel.json", relabelled))
    check(code == 1, f"F3: --allow-unsealed does not pass it either: {code} {out}")
    q = copy.deepcopy(relabelled)
    qb = next(b for b in q["blocks"] if b["block_id"] == "alert:a-1")
    qb["seal"]["map_lookup"]["found"] = {"leaf_index": qb["seal"]["leaf_index"], "doc_sha256": qb["seal"]["doc_sha256"]}
    check(any("map lookup proof does not match" in f for f in full_verify(rehash(q), world.trusted)),
          "F3: a relabel with a forged map lookup fails the lookup proof")
    check(any("signature does not verify" in f for f in full_verify(case_downgrade_to_v2(relabelled), world.trusted)),
          "F3: turned into a v2 package, the v2 checkpoint's signature no longer verifies")
    doc = (verify_evidence.__doc__ or "") + verify_evidence.EPILOG
    check("relabelled sealed" not in doc and "NEWEST NOT PROVEN" in doc and doc.count("map_from") >= 2,
          "the relabel limit is gone from the CLI's NOT-detected list and --help; NEWEST is explained")
    # Relabelled without its proof: fails.
    p = copy.deepcopy(pkg)
    b = next(b for b in p["blocks"] if b["block_id"] == "alert:a-1")
    b["seal"]["newest"]["inclusion_proof"][0] = "0" * 64
    check(any("newer version" in f for f in full_verify(rehash(p), world.trusted)),
          "a superseded block whose newer-version proof is changed fails")
    return world, pkg, newest_leaf


def test_g1_receipt_removed(world: World, newest_leaf: int):
    # G1 (a KNOWN LIMIT on WP-4): receipts live in OpenSearch. Removing the newer
    # version's receipt no longer makes the rolled-back alert read `sealed`: the newest
    # version comes from WS-10's signed map, not from a receipt.
    removed = 0
    for index in [i for i in world.store.indices() if i.startswith("seal-receipts-")]:
        bucket = world.store._indices[index]
        for rid in [k for k, d in bucket.items() if d.get("doc_id") == "a-1" and d.get("leaf_index") == newest_leaf]:
            del bucket[rid]
            removed += 1
    pkg, failures = world.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "alert:a-1")["seal"]
    check(removed >= 1 and failures == [] and st["status"] == "superseded"
          and st["newest"]["leaf_index"] == newest_leaf,
          f"G1: with the newer receipt removed, the rollback still reads superseded: {st}")
    check(ep.verify_seals(pkg, sealing, world.trusted)["failures"] == [], "G1: and its proofs verify")


def test_all_receipts_removed(tmp: Path):
    # A KNOWN LIMIT on WP-4 (read `unsealed`, passed with --allow-unsealed): a document
    # changed in the store together with ALL of its receipts deleted reads `mismatch`,
    # since WS-10's signed map names the sealed version (409; exit 1).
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
    check(removed >= 1 and failures != [] and st["status"] == "mismatch" and "no record" in st["reason"],
          f"edited and all receipts removed reads mismatch (WS-10 has no record of it): {st} {failures}")
    path = write(tmp, "noreceipt.json", pkg)
    code, out = cli("--allow-unsealed", "--trusted-key", world.key_hex(), path)
    check(code == 1 and "event:ev-1" in out, f"--allow-unsealed does not pass it: {code} {out}")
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


class _NoProofChecks(_NoInclusionCheck):
    @staticmethod
    def verify_map_lookup(*_a, **_k):
        return True


def test_mutants(pkg: dict, world: World):
    epath = HERE / "evidence_package.py"
    # the library checks: without the inclusion check / the signature check, the case passes
    check(full_verify(case_wrong_proof(pkg), world.trusted, sealing_mod=_NoInclusionCheck()) == [],
          "mutant (no inclusion proof check): wrong proof would pass, so the check is what catches it")
    check(full_verify(case_flipped_leaf(pkg), world.trusted, sealing_mod=_NoInclusionCheck()) != [],
          "v3: without the inclusion check a flipped leaf still fails on the signed map (two layers)")
    check(full_verify(case_flipped_leaf(pkg), world.trusted, sealing_mod=_NoProofChecks()) == [],
          "mutant (no inclusion and no map proof check): a flipped leaf would pass")
    check(full_verify(case_changed_map_lookup(pkg), world.trusted, sealing_mod=_NoProofChecks()) == [],
          "mutant (no map proof check): a changed map lookup would pass")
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
               .replace("""        if v3:
            failures.append("a v3 package cites a checkpoint""", """        if False:
            failures.append("a v3 package cites a checkpoint""", 1)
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
          "source mutant (the three missing-checkpoint checks removed): a package without its checkpoint "
          "would pass")
    check(full_verify(rehash(case_missing_checkpoint(pkg), m), world.trusted, mod=m) != [],
          "with only the block shape check removed, the others still fail the missing checkpoint")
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
    ms = mutant(evidence_seal, spath, "                    return _mismatch(doc_type, doc_id, h, [found],",
                '                    return _unsealed("mutant")\n                    _x = (doc_type, doc_id, h, [found],',
                "nomismatch")
    orig = triage_api.evidence_seal
    try:
        triage_api.evidence_seal = ms
        _pkg, failures = w2.build()
    finally:
        triage_api.evidence_seal = orig
    check(not any("matches none" in f for f in failures),
          "source mutant (no mismatch status): a document changed in the store would not fail")
    ms = mutant(evidence_seal, spath,
                '        self.v2 = cp is not None and cp.get("scheme") == sealing.CHECKPOINT_SCHEME_V2',
                "        self.v2 = False", "nomap")
    w3 = World().standard()
    a_index, a_id = w3.stored(alert("a-1", "acme", [], NOW + 10))
    v1 = dict(got(w3.store, a_index, a_id))
    w3.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1", "ev-2"], NOW + 10))
    w3.seal_round()
    _i, version = w3.store.get_versioned(a_index, a_id)
    w3.store.index_cas(a_index, a_id, v1, version)
    a1 = [d["leaf_index"] for i in w3.store.indices() if i.startswith("seal-receipts-")
          for d in w3.store._indices[i].values() if d.get("doc_id") == "a-1"]
    for rindex in [i for i in w3.store.indices() if i.startswith("seal-receipts-")]:   # the newer receipt removed
        bucket = w3.store._indices[rindex]
        for rid in [k for k, d in bucket.items() if d.get("doc_id") == "a-1" and d.get("leaf_index") == max(a1)]:
            del bucket[rid]
    p, _f = w3.build()
    st = next(b for b in p["blocks"] if b["block_id"] == "alert:a-1")["seal"]["status"]
    check(st == "superseded", f"G1, real code: superseded with the newer receipt removed: {st}")
    try:
        triage_api.evidence_seal = ms
        p, _f = w3.build()
    finally:
        triage_api.evidence_seal = orig
    st = next(b for b in p["blocks"] if b["block_id"] == "alert:a-1")["seal"]["status"]
    check(st == "invalid", f"source mutant (planner ignores the signed map): with the newer receipt removed the "
                           f"rollback is planned as sealed, the WP-4 limit, and WS-3's own check refuses it: {st}")


def _superseded_package(world: "World | None" = None) -> dict:
    w = World().standard()
    a_index, a_id = w.stored(alert("a-1", "acme", [], NOW + 10))
    v1 = dict(got(w.store, a_index, a_id))
    w.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1", "ev-2"], NOW + 10))
    w.seal_round()
    _i, version = w.store.get_versioned(a_index, a_id)
    w.store.index_cas(a_index, a_id, v1, version)
    pkg, failures = w.build()
    assert failures == [], failures
    _TRUST[id(pkg)] = w.trusted
    return pkg


_TRUST: dict[int, object] = {}


def _below_map_from_package() -> tuple[dict, object, str]:
    """A tenant whose log existed before the index (its inputs.log removed, so WS-10
    starts the index at the current size): its documents are sealed below map_from."""
    w = World()
    for i in range(4):
        w.send("scored.events", event(f"ev-{i}", "acme", NOW + i))
    w.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1"], NOW + 10))
    w.send("alerts", alert("a-2", "acme", ["ev-2", "ev-3"], NOW + 11))
    w.seal_round(checkpoint=False)
    w.restart_as_old_log()                                             # the index starts at 6
    w.send("scored.events", event("ev-9", "acme", NOW + 9))
    w.seal_round()
    pkg, failures = w.build()
    assert failures == [], failures
    return pkg, w.trusted, w.key_hex()


def test_newest_not_proven(tmp: Path):
    """Owner answer 3a: a sealed block whose newest version is not proven (its leaf
    below map_from) fails with a pinned key unless --allow-unsealed."""
    pkg, trusted, key = _below_map_from_package()
    cp = pkg["seal"]["checkpoint"]
    seals = {b["block_id"]: b["seal"] for b in pkg["blocks"] if b["type"] in ep.SEALED_BLOCK_TYPES}
    check(pkg["schema"] == ep.SCHEMA_V3 and cp["map_from"] == 6 and seals["alert:a-1"]["status"] == "unverified"
          and seals["alert:a-1"]["map_lookup"]["found"] is None,
          f"documents sealed before the index read unverified (roadmap C4), absent from the map, map_from 6: {cp} {seals}")
    report = ep.verify_seals(pkg, sealing, trusted)
    check(report["failures"] == [] and len(report["not_newest"]) == 6
          and all("below map_from 6" in n["reason"] for n in report["not_newest"]),
          f"each of the 6 is listed newest-not-proven: {report}")
    path = write(tmp, "below.json", pkg)
    code, out = cli("--trusted-key", key, path)
    check(code == 1 and "NEWEST NOT PROVEN: 6 block(s)" in out and "newest version is not proven" in out,
          f"3a: fails with a pinned key: {code} {out}")
    code, out = cli("--allow-unsealed", "--trusted-key", key, path)
    check(code == 0 and "NEWEST NOT PROVEN: 6 block(s)" in out, f"3a: --allow-unsealed lists them and passes: {out}")
    # a sealed block below map_from whose doc IS in the map at its own leaf is fine too; one
    # claimed at or above map_from but absent from the map fails
    p = copy.deepcopy(pkg)
    p["seal"]["checkpoint"]["map_from"] = 0
    check(any("signature does not verify" in f for f in full_verify(rehash(p), trusted)),
          "map_from is signed: lowering it breaks the signature")
    return pkg, trusted


def test_catchup_end_to_end(tmp: Path):
    """Owner answer 2, through WS-3: `seal_catchup` replays stored receipts below
    map_from onto seal.catchup and WS-10 takes them gap-free. With the newer receipt
    of a rolled-back alert deleted, the catch-up stops at that leaf: no map entry names
    the older version, and the rolled-back block reads unverified, its newest version
    not proven (a pinned key fails it). With the receipt back, the catch-up goes on,
    map_from reaches 0 and the block reads superseded."""
    w = World()
    for i in range(2):
        w.send("scored.events", event(f"ev-{i}", "acme", NOW + i))
    w.send("alerts", alert("a-1", "acme", ["ev-0"], NOW + 10))
    w.send("alerts", alert("a-2", "acme", ["ev-1"], NOW + 11))
    w.seal_round(checkpoint=False)                                     # leaves 0..3
    a_index, a_id = w.stored(alert("a-1", "acme", [], NOW + 10))
    v1 = dict(got(w.store, a_index, a_id))
    w.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1"], NOW + 10))  # leaf 4: a-1 v2
    w.seal_round(checkpoint=False)
    w.restart_as_old_log()                                             # a log from before the index
    w.seal_round()                                                     # first v2 checkpoint, map_from 5
    _i, version = w.store.get_versioned(a_index, a_id)
    w.store.index_cas(a_index, a_id, v1, version)                     # roll a-1 back to v1 (leaf 2 or 3)
    saved = {}
    for rindex in [i for i in w.store.indices() if i.startswith("seal-receipts-")]:
        bucket = w.store._indices[rindex]
        for rid in [k for k, doc in bucket.items() if doc.get("leaf_index") == 4]:
            saved[(rindex, rid)] = bucket.pop(rid)                     # the newer receipt deleted
    check(len(saved) >= 1, "the newer version's receipt is deleted from the store")

    def catch_up() -> tuple[int, int | None]:
        sent, stopped = seal_catchup.run(w.store, w.bus, "acme", seal_catchup.frontier_of(str(w.tmp), "acme"))
        runner.run_once(w.bus, {w.w.svc.TOPIC_CATCHUP: (w.w.svc.GROUP_CATCHUP, w.w.svc.CatchupHandler(w.sealer_svc))})
        w.clock[0] += 61_000
        w.sealer_svc.tick()
        ws3.run(w.bus, w.store)
        return sent, stopped

    sent, stopped = catch_up()
    cp = seal_tiles.IndexReader(w.tmp, "acme").latest_checkpoint()
    check(sent == 0 and stopped == 4 and cp is not None and cp["map_from"] == 5,
          f"the catch-up stops at the deleted receipt's leaf; map_from stays 5: {sent} {stopped} {cp and cp['map_from']}")
    w.incident["member_alert_ids"] = ["a-1"]
    pkg, failures = w.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "alert:a-1")["seal"]
    check(failures == [] and st["status"] == "unverified" and st["map_lookup"]["found"] is None,
          f"no map entry names the older version: {st}")
    report = ep.verify_seals(pkg, sealing, w.trusted)
    check(any(n["block_id"] == "alert:a-1" for n in report["not_newest"]),
          f"the rolled-back block's newest version is not proven: {report['not_newest']}")
    code, out = cli("--trusted-key", w.key_hex(), write(tmp, "catchup-gap.json", pkg))
    check(code == 1 and "NEWEST NOT PROVEN" in out, f"and a pinned key fails it: {code} {out}")
    code, said = seal_catchup.confirm(str(w.tmp), "acme", 5, 0, 4, wait_s=0)
    check(code == 0 and "leaf 5" in said, f"a stop at a missing receipt is reported as such, exit 0: {code} {said}")

    # Review of #340, L1 + L2: a forged receipt for leaf 4 (wrong hash) is refused by WS-10; the command
    # reports the real frontier and exits 3, and WS-10 warns once per stop, not once per replayed batch.
    (rindex, rid), real = next(iter(saved.items()))
    w.store._indices[rindex][rid + "-forged"] = {**real, "sha256": "f" * 64}
    warns: list[str] = []
    orig_warn = w.w.svc._log.warn
    def counting_warn(msg: str, **kw) -> None:
        warns.append(msg)
        orig_warn(msg, **kw)
    w.w.svc._log.warn = counting_warn
    try:
        for _ in range(2):
            sent, stopped = catch_up()
            code, said = seal_catchup.confirm(str(w.tmp), "acme", 5, sent, stopped, wait_s=0)
            check(sent == 5 and stopped is None and code == 3 and "leaf 5" in said and "refused" in said,
                  f"L1: a refused record is reported with the real frontier, exit 3: {sent} {stopped} {code} {said}")
    finally:
        w.w.svc._log.warn = orig_warn
    stops = [m for m in warns if m.startswith("catch-up stopped")]
    check(len(stops) == 1 and w.sealer_svc.counters["catchup_refused"] >= 2,
          f"L2: one warning for two replays stopping at the same leaf: {stops} {w.sealer_svc.counters}")
    cp = seal_tiles.IndexReader(w.tmp, "acme").latest_checkpoint()
    check(cp is not None and cp["map_from"] == 5, f"the forged receipt changes nothing: map_from {cp and cp['map_from']}")
    del w.store._indices[rindex][rid + "-forged"]

    for (rindex, rid), doc in saved.items():
        w.store._indices[rindex][rid] = doc                            # the receipt restored
    sent, stopped = catch_up()
    code, said = seal_catchup.confirm(str(w.tmp), "acme", 5, sent, stopped, wait_s=0)
    check(code == 0 and "bottom of the log" in said, f"L1: a full catch-up is confirmed, exit 0: {code} {said}")
    cp = seal_tiles.IndexReader(w.tmp, "acme").latest_checkpoint()
    check(sent == 5 and stopped is None and cp is not None and cp["map_from"] == 0,
          f"with the receipt back the catch-up reaches leaf 0: map_from 0: {sent} {stopped} {cp and cp['map_from']}")
    pkg, failures = w.build()
    st = next(b for b in pkg["blocks"] if b["block_id"] == "alert:a-1")["seal"]
    check(failures == [] and st["status"] == "superseded" and st["newest"]["leaf_index"] == 4,
          f"the rolled-back alert now reads superseded, newest leaf 4: {st}")
    check(ep.verify_seals(pkg, sealing, w.trusted)["failures"] == [], "and it verifies")


def test_long_doc_id_opens_no_gap(tmp: Path):
    """Review of #340, M1: one alert whose id is too long to seal (a stateful id that
    embeds a 700-character attacker-controlled group value, the format WS-4 used before
    it hashed long values) must not move map_from: older evidence still verifies with
    --trusted-key (exit 0). Through WS-3 the leaf is not published (counted); sent
    straight onto seal.leaves, WS-10 dead-letters it (counted). The long alert itself
    reads unsealed. On the code before this fix the leaf was stored as a gap, map_from
    rose above every older leaf and the same package failed (NEWEST NOT PROVEN, exit 1)."""
    w = World().standard()
    pkg, failures = w.build()
    code, out = cli("--trusted-key", w.key_hex(), write(tmp, "m1-before.json", pkg))
    check(failures == [] and code == 0, f"M1: the standard incident verifies first: {code} {out}")
    long_id = "r-ssh:acme:700:" + "\u00e9" * 700 + ":123"
    leaf = sealing.doc_leaf_input("acme", "alert", long_id, "0" * 64)
    check(len(leaf) > getattr(sealing, "MAX_DOC_LEAF_INPUT", 4000), f"M1: the crafted id is too long to seal ({len(leaf)} bytes)")
    w.send("alerts", alert(long_id, "acme", ["ev-0"], NOW + 20))
    w.seal_round()
    pub = w.leaves.stats
    check(pub.get("leaves_unsealable") == 1, f"M1: WS-3 does not publish the leaf, and counts it: {pub}")
    # a producer that skips WS-3's check: WS-10 dead-letters the leaf itself
    w.send("seal.leaves", {"v": 1, "tenant_id": "acme", "doc_type": "alert", "doc_id": "x" * 5000,
                           "doc_sha256": "0" * 64, "recorded_at_ms": NOW})
    w.seal_round()
    check(w.sealer_svc.counters.get("unsealable_deadlettered") == 1,
          f"M1: WS-10 dead-letters a 5 KB doc_id and counts it: {w.sealer_svc.counters}")
    cp = seal_tiles.IndexReader(w.tmp, "acme").latest_checkpoint()
    check(cp is not None and cp["map_from"] == 0, f"M1: map_from stays 0: {cp and cp['map_from']}")
    pkg, failures = w.build()
    code, out = cli("--trusted-key", w.key_hex(), write(tmp, "m1-after.json", pkg))
    check(failures == [] and code == 0 and "NEWEST NOT PROVEN" not in out,
          f"M1: the same incident rebuilt still verifies with --trusted-key, exit 0: {code} {out}")
    w.incident["member_alert_ids"] = ["a-1", long_id]
    pkg, failures = w.build()
    st_long = next(b for b in pkg["blocks"] if b["block_id"] == f"alert:{long_id}")["seal"]
    check(st_long["status"] == "unsealed", f"M1: the over-long alert itself reads unsealed: {st_long}")
    w.incident["member_alert_ids"] = ["a-1", "a-2"]


def test_v2_package_not_newest(world: World, tmp: Path):
    """3a for a v2 package: built while WS-10's newest checkpoint is v1, it carries no map;
    each sealed block is newest-not-proven and fails with a pinned key by default."""
    v2 = _v1_package(world)
    report = ep.verify_seals(v2, sealing, world.trusted)
    check(v2["schema"] == ep.SCHEMA_V2 and report["failures"] == []
          and len(report["not_newest"]) == report["counts"]["sealed"] > 0
          and all(n["reason"] == ep.V2_NOT_NEWEST for n in report["not_newest"]),
          f"a v2 package: every sealed block is newest-not-proven: {report}")
    path = write(tmp, "v2pkg.json", v2)
    code, out = cli("--trusted-key", world.key_hex(), path)
    check(code == 1 and "NEWEST NOT PROVEN" in out, f"3a: a v2 package fails with a pinned key: {code} {out}")
    code, out = cli("--allow-unsealed", "--trusted-key", world.key_hex(), path)
    check(code == 0 and "(v2)" in out, f"3a: --allow-unsealed passes it, listed: {code} {out}")


def _v1_package(world: World) -> dict:
    """The package WS-3 builds when WS-10's newest checkpoint is v1 (before its first v2
    one): sign a v1 checkpoint over the current tree and append it to WS-10's file."""
    tl = world.sealer.tenant("acme")
    body = sealing.checkpoint_body(tenant_id="acme", kind="regular", store=world.sealer.store_kind,
                                   tree_size=tl.size, root_hash=tl.log.root().hex(), time_ms=world.clock[0] + 1,
                                   key_id=world.signer.key_id)
    d = seal_tiles.IndexReader(world.tmp, "acme").dir
    line = json.dumps({"body": body.decode("ascii"), "sig": world.signer.sign(body).hex()},
                      separators=(",", ":"), sort_keys=True)
    saved = (d / "checkpoints.jsonl").read_bytes()
    try:
        with open(d / "checkpoints.jsonl", "ab") as f:
            f.write(line.encode() + b"\n")
        pkg, failures = world.build()
    finally:
        (d / "checkpoints.jsonl").write_bytes(saved)
    assert failures == [], failures
    return pkg


def test_g5_pending_from_ws10(tmp: Path):
    """G5: pending only when WS-10 has the version. A version WS-10 appended whose
    receipt WS-3 has not indexed reads pending (WP-4: mismatch / unsealed); without the
    store mounted nothing reads pending (WP-4: pending from a receipt alone)."""
    world = World().standard()
    world.send("scored.events", event("ev-g5", "acme", NOW + 40))
    world.send("alerts", alert("a-2", "acme", ["ev-2", "ev-3", "ev-g5"], NOW + 11))
    ws3.run(world.bus, world.store)                                   # stored, leaves published
    runner.run_once(world.bus, {world.w.svc.TOPIC_IN: (world.w.svc.GROUP, world.sealer_svc)})   # WS-10 appends
    receipts = [d for i in world.store.indices() if i.startswith("seal-receipts-")
                for d in world.store._indices[i].values() if d.get("doc_id") == "ev-g5"]
    pkg, failures = world.build()
    seals = {b["block_id"]: b["seal"] for b in pkg["blocks"] if b["type"] in ("alert", "event")}
    check(receipts == [] and failures == [] and seals["event:ev-g5"]["status"] == "pending"
          and seals["alert:a-2"]["status"] == "pending" and "WS-10 received" in seals["alert:a-2"]["reason"],
          f"G5: versions WS-10 holds, receipts not indexed yet, read pending: {seals} {failures}")
    plan = evidence_seal.plan(world.store, "acme", [("alert", a) for a in world.store.find_alerts(["a-1"])],
                              tiles_dir=None)
    st = plan.seal_of("alert", world.store.find_alerts(["a-1"])[0])
    check(st["status"] == "unsealed" and evidence_seal.TILES_ENV in st["reason"],
          f"G5: without WS-10's store mounted nothing reads pending or sealed: {st}")


def test_f5_receipt_flood():
    """F5: 10,000 junk receipts for a document of the package no longer push the real
    receipts of the others out (WP-4: one capped query for the whole package)."""
    world = World().standard()
    rindex = next(i for i in world.store.indices() if i.startswith("seal-receipts-"))
    bucket = world.store._indices[rindex]
    for i in range(10_000):
        bucket[f"junk-{i}"] = {"tenant_id": "acme", "leaf_kind": "doc", "doc_type": "event", "doc_id": "ev-3",
                               "sha256": f"{i:064x}", "leaf_index": 0, "tree_size": 6}
    pkg, failures = world.build()
    statuses = [b["seal"]["status"] for b in pkg["blocks"] if b["type"] in ("alert", "event")]
    check(failures == [] and statuses == ["sealed"] * 6, f"F5: every block still sealed: {statuses} {failures}")


def test_f6_forged_larger_checkpoint():
    """F6: a checkpoint document forged in OpenSearch at a larger tree size, with the
    tiles' own root (leaves WS-10 holds but has not checkpointed) and a junk signature,
    is never cited: the package cites WS-10's own newest checkpoint."""
    world = World().standard()
    world.send("scored.events", event("ev-f6", "acme", NOW + 50))
    world.seal_round(checkpoint=False)
    reader = seal_tiles.TileReader(world.tmp, "acme")
    size = reader.size()
    cindex = next(i for i in world.store.indices() if i.startswith("seal-checkpoints-"))
    real = world.store.find_seal_checkpoints("acme")[0]
    world.store.index(cindex, "forged-big", dict(real, tree_size=size, root_hash=reader.root(size).hex(),
                                                 signature="cd" * 64))
    pkg, failures = world.build()
    cp = pkg["seal"]["checkpoint"]
    check(failures == [] and cp["tree_size"] == real["tree_size"] < size and cp["signature"] == real["signature"],
          f"F6: WS-10's own checkpoint is cited, not the forged larger one: {cp} {failures}")
    check(ep.verify_seals(pkg, sealing, world.trusted)["failures"] == [], "F6: and the package verifies")


def test_f7_foreign_tenant():
    """F7/G6: an alert of the incident's tenant citing an event of another tenant: the
    event gets no block (WP-4: an unsealed block holding the other tenant's data) and is
    listed in missing_events."""
    world = World()
    for i in range(2):
        world.send("scored.events", event(f"ev-{i}", "acme", NOW + i))
    world.send("scored.events", event("ev-x", "beta", NOW + 5))
    world.send("alerts", alert("a-1", "acme", ["ev-0", "ev-1", "ev-x"], NOW + 10))
    world.send("alerts", alert("a-2", "beta", ["ev-x"], NOW + 11))
    world.seal_round()
    pkg, failures = world.build()
    ids = [b["block_id"] for b in pkg["blocks"]]
    check("event:ev-x" not in ids and "alert:a-2" not in ids and "event:ev-0" in ids,
          f"F7: no block of another tenant: {ids}")
    check("ev-x" in json.dumps(pkg["missing_events"]), f"F7: the foreign event is listed missing: {pkg['missing_events']}")
    check(failures == [] and "beta" not in json.dumps([b["content"] for b in pkg["blocks"]]),
          f"F7: no content of the other tenant in the package: {failures}")


def test_verifier_map_mutants(low_pkg: dict, low_trusted):
    """Each new verifier check is needed: 3b + the map_from check (a relabel), and the
    newest-not-proven listing (3a)."""
    epath = HERE / "evidence_package.py"
    sup = _superseded_package()
    trusted = _TRUST[id(sup)]
    relabel = copy.deepcopy(sup)
    rb = next(b for b in relabel["blocks"] if b["block_id"] == "alert:a-1")
    rb["seal"]["status"] = "sealed"
    del rb["seal"]["newest"]
    rehash(relabel)
    check(any("names a newer version" in f for f in full_verify(relabel, trusted)), "the relabel fails (3b)")
    only3b = mutant(ep, epath, "        elif found is not None and found[0] > leaf:", "        elif False:", "no3b")
    check(full_verify(relabel, trusted, mod=only3b) != [],
          "with only the 3b check removed, the map_from check still fails the relabel (two layers)")
    src = epath.read_text(encoding="utf-8")
    a, b = "        elif found is not None and found[0] > leaf:", "        elif leaf >= map_from:"
    assert a in src and b in src, "the 3b and map_from checks are in the verifier"
    src = src.replace(a, "        elif False:", 1).replace(b, "        elif False:", 1)
    spec = importlib.util.spec_from_loader("mutant_no3b_both", loader=None)
    assert spec is not None
    both = importlib.util.module_from_spec(spec)
    exec(compile(src, str(epath), "exec"), both.__dict__)
    check(full_verify(relabel, trusted, mod=both) == [],
          "source mutant (3b and map_from checks removed): a superseded block relabelled sealed would pass")
    low = low_pkg
    m4 = mutant(ep, epath, """            if unproven is not None:
                not_newest.append({"block_id": bid, "reason": unproven})""", """            if False:
                pass""", "no3a")
    check(ep.verify_seals(low, sealing, low_trusted)["not_newest"] != []
          and m4.verify_seals(low, sealing, low_trusted)["not_newest"] == [],
          "source mutant (no newest-not-proven listing): blocks below map_from would read proven")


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

    # no tile store mounted: unsealed (G5: WP-4 read pending from the receipt alone)
    plan = evidence_seal.plan(world.store, "acme", [("alert", a) for a in world.store.find_alerts(["a-3"])],
                              tiles_dir=None)
    st = plan.seal_of("alert", world.store.find_alerts(["a-3"])[0])
    check(st["status"] == "unsealed" and evidence_seal.TILES_ENV in st["reason"], f"no tiles -> unsealed: {st}")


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


def test_changed_map_record():
    """WS-3 checks every map record it reads up to the checkpoint's signed `map_root`, the
    root record and its unsigned position included: over a changed one no block is called
    sealed, and the reason names it."""
    w = World().standard()
    reader = seal_tiles.IndexReader(w.tmp, "acme")
    cp = reader.latest_checkpoint()
    assert cp is not None
    root_at = cp["_local"]["map_ptr"] * seal_tiles.MAP_REC
    path, lines = reader.dir / "map.bin", reader.dir / "checkpoints.jsonl"
    good, good_lines = path.read_bytes(), lines.read_bytes()

    def seals() -> list[tuple[str, str]]:
        return [(b["seal"]["status"], b["seal"].get("reason", "")) for b in w.build()[0]["blocks"]
                if b["type"] in ep.SEALED_BLOCK_TYPES]
    check([st for st, _ in seals()] == ["sealed"] * 6, "an unchanged map: all six blocks sealed")
    for side, at in (("left", 1), ("right", 33)):
        raw = bytearray(good)
        raw[root_at + at] ^= 1
        path.write_bytes(bytes(raw))
        out = seals()
        check(len(out) == 6 and all(st == "unsealed" and "root record" in why and "signed map root" in why
                                    for st, why in out),
              f"the {side} hash of the root record changed: no block is called sealed, the reason names it: {out}")
    path.write_bytes(good)
    rec = json.loads(good_lines.splitlines()[-1])
    rec["local"]["map_ptr"] = -1
    lines.write_bytes(b"\n".join(good_lines.splitlines()[:-1] + [json.dumps(rec).encode(), b""]))
    out = seals()
    check(len(out) == 6 and all(st == "unsealed" and "signed map root" in why for st, why in out),
          f"the unsigned map position changed to 'empty map': refused, not read as absent: {out}")
    lines.write_bytes(good_lines)
    check([st for st, _ in seals()] == ["sealed"] * 6, "with the files put back, all six are sealed again")

    # the position in inputs.log is not signed either; without it nobody can say which versions wait for a
    # checkpoint, so nothing is called sealed, and a version that waits is not called a mismatch
    v2 = event("ev-0", "acme", NOW)
    v2["src_endpoint"]["port"] += 7
    w.send("scored.events", v2)
    w.seal_round(checkpoint=False)
    check(sorted(st for st, _ in seals()) == ["pending"] + ["sealed"] * 5, "a new version waits for its checkpoint")
    for value in (10 ** 30, 2 ** 62, len((reader.dir / "inputs.log").read_bytes()) + 1, -1, None, "7", True):
        rec["local"] = {**cp["_local"], "inputs_bytes": value}
        lines.write_bytes(b"\n".join(good_lines.splitlines()[:-1] + [json.dumps(rec).encode(), b""]))
        out = seals()
        check(len(out) == 6 and all(st == "unsealed" and "inputs position" in why for st, why in out),
              f"the unsigned inputs position changed to {value!r}: every block unsealed, with the reason: {out}")
    lines.write_bytes(good_lines)

    # the file itself missing, or failing while it is read: no verdict on any block, so the route serves it (200)
    inputs = reader.dir / "inputs.log"
    raw_inputs = inputs.read_bytes()

    class Failing(io.BytesIO):
        def __init__(self, op: str) -> None:
            super().__init__(raw_inputs)
            self.op = op

        def seek(self, *a) -> int:
            if self.op == "seek":
                raise OSError(5, "Input/output error")
            return super().seek(*a)

        def readline(self, *a) -> bytes:
            raise OSError(5, "Input/output error")
    for case in ("missing", "seek", "readline"):
        if case == "missing":
            inputs.unlink()

        def opened(path, *a, case=case):
            return Failing(case) if Path(path) == inputs and case != "missing" else open(path, *a)
        with mock.patch.object(seal_tiles, "open", opened, create=True):
            out, failures = seals(), w.build()[1]
        check(len(out) == 6 and all(st == "unsealed" and "inputs.log unreadable" in why for st, why in out) and not failures,
              f"inputs.log {case}: every block unsealed, with the reason, and the package verifies: {out} {failures}")
        inputs.write_bytes(raw_inputs)
    check(sorted(st for st, _ in seals()) == ["pending"] + ["sealed"] * 5, "with the files put back, as before")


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
    check(set(ep._CHECKPOINT_KEYS_V3) == set(seal.checkpoint_doc({
        "v": 1, "tenant_id": "acme", "kind": "regular", "store": "local", "tree_size": 2, "prev_tree_size": 1,
        "time_ms": 1, "root_hash": "0" * 64, "key_id": "0" * 16, "signature": "0" * 128,
        "consistency_proof": [], "map_root": "1" * 64, "map_size": 2, "map_from": 0})[2])
        - {"prev_tree_size", "consistency_proof"}, "and of a v2 one, with its map fields")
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


# --- ADR-013 Amendment 4, step 3: the list of lost entries (seal_lost.py) -----

def _receipt_rows(store, leaf: int | None = None) -> list[tuple[str, str, dict]]:
    return [(i, k, d) for i in store.indices() if i.startswith("seal-receipts-")
            for k, d in list(store._indices[i].items()) if leaf is None or d.get("leaf_index") == leaf]


@contextlib.contextmanager
def _receipts_as_before(w: "World"):
    saved = {i: dict(w.store._indices[i]) for i in w.store.indices() if i.startswith("seal-receipts-")}
    try:
        yield
    finally:
        for i in [i for i in w.store.indices() if i.startswith("seal-receipts-")]:
            w.store._indices[i].clear()
            w.store._indices[i].update(saved.get(i, {}))


def _put_back(go_on: int = 0) -> tuple["World", int, str, list]:
    """A store put back: 6 leaves sealed, the store's copy taken, 3 more sealed,
    the copy put back. Returns (world, SIZE, ROOT, the entries sealed since)."""
    w = World().standard()
    d = seal_tiles.TileReader(w.tmp, "acme").dir
    early = Path(tempfile.mkdtemp(prefix="ws3-lost-early-")) / "store"
    w.sealer.close()
    shutil.copytree(w.tmp, early)

    def reopen():
        w.sealer = w.w.Sealer(w.tmp, w.w.KeyMap(w.signer, w.trusted.verify))
        w.sealer_svc = w.w.svc.SealerService(w.sealer, w.bus, clock=lambda: w.clock[0])

    reopen()
    for i in (10, 11, 12):
        w.send("scored.events", event(f"ev-{i}", "acme", NOW + i))
    w.seal_round()
    reader = seal_tiles.TileReader(w.tmp, "acme")
    size = reader.size()
    root = reader.root(size).hex()
    want = sorted((doc["leaf_index"], doc["doc_type"], doc["doc_id"], doc["sha256"])
                  for _i, _k, doc in _receipt_rows(w.store) if doc["leaf_index"] >= 6)
    w.sealer.close()
    shutil.rmtree(w.tmp)
    shutil.copytree(early, w.tmp)
    check(seal_tiles.TileReader(w.tmp, "acme").size() == 6 and d.is_dir() and size == 9 and len(want) == 3,
          f"lost setup: 6 leaves left of {size}: {want}")
    if go_on:
        reopen()
        for i in range(go_on):
            w.send("scored.events", event(f"new-{i}", "acme", NOW + 20 + i))
        w.seal_round()
        w.sealer.close()
    return w, size, root, want


def _lost(w: "World", upto=None, reader="disk"):
    if reader == "disk":
        reader = seal_tiles.TileReader(w.tmp, "acme")
    return seal_lost.lost(w.store, reader, "acme", upto)


def _cli_lost(store, tiles, *args: str) -> tuple[int, str]:
    out = io.StringIO()
    env = {evidence_seal.TILES_ENV: str(tiles)} if tiles is not None else {}
    with mock.patch.dict(os.environ, env), mock.patch.object(ws3, "make_store", lambda: store), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        if tiles is None:
            os.environ.pop(evidence_seal.TILES_ENV, None)
        try:
            code = seal_lost.main(list(args))
        except SystemExit as exc:
            code = int(str(exc.code))
    return code, out.getvalue()


def _files(root: Path) -> dict:
    return {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for p in root.rglob("*") if p.is_file()}


class _OnlyReads:
    """A store that offers the one read seal_lost may use."""

    def __init__(self, store):
        self.asked: list[tuple[int, int]] = []
        self._store = store

    def find_receipts_below(self, tenant_id, below, limit=500):
        self.asked.append((below, limit))
        return self._store.find_receipts_below(tenant_id, below, limit)

    def find_seal_checkpoints(self, tenant_id, limit=20):
        return self._store.find_seal_checkpoints(tenant_id, limit)


def _tuples(entries) -> list:
    return sorted(tuple(e) for e in entries)


def test_lost_put_back():
    w, size, root, want = _put_back()
    before = _files(w.tmp)
    r = _lost(w, (size, root))
    check(r.proven and r.why == "" and _tuples(r.below) == want and r.after == [] and r.code == 3 and r.unnamed == 0,
          f"lost: exactly the documents sealed since, proven: {r}")
    store = _OnlyReads(w.store)
    real_open = open

    def no_writing(file, mode="r", *a, **kw):
        if any(c in mode for c in "wax+"):
            raise AssertionError(f"seal_lost opened {file} with mode {mode}")
        return real_open(file, mode, *a, **kw)

    with mock.patch("builtins.open", no_writing):
        code, out = _cli_lost(store, w.tmp, "--tenant", "acme", "--upto", str(size), root)
    lines = out.splitlines()
    check(code == 3 and "PROVEN: the list below leaf 9 is complete and unchanged" in out and "NOT PROVEN" not in out,
          f"lost cli: proven, exit 3: {code} {out}")
    for li, dt, doc_id, sh in want:
        check(sum(1 for ln in lines if f"leaf {li} " in ln and doc_id in ln and sh in ln and dt in ln) == 1,
              f"lost cli: one line for {doc_id}: {out}")
    check("Next:" in out and "put it back" in out and "Only if WS-10 refuses" in out
          and "--accept-unsigned" not in out and out.index("put it back") < out.index("Only if"),
          f"lost cli: says what to do next: {out}")
    check("checkpoint that WS-3 stored covers 9 leaves" in out, f"lost cli: the stored checkpoint: {out}")
    check(store.asked and store.asked[0][1] == 1000, f"lost cli: asks for full pages: {store.asked}")
    check(_files(w.tmp) == before, "lost cli: nothing in the store changed")
    code, out2 = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", f"{size}:{root.upper()}")
    check(code == 3 and out2 == out, f"lost cli: SIZE:ROOT is the same: {code} {out2}")
    r = _lost(w)
    check(not r.proven and "--upto" in r.why and r.below == [] and _tuples(r.after) == want and r.code == 3,
          f"lost: without --upto nothing is proven: {r}")
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme")
    check(code == 3 and "NOT PROVEN" in out and all(x[2] in out for x in want), f"lost cli, no upto: {code} {out}")
    r = _lost(w, (7, seal_lost.root_over(None, 7, {li: sealing.leaf_hash(sealing.doc_leaf_input("acme", dt, i, sh))
                                                  for li, dt, i, sh in
                                                  [(d["leaf_index"], d["doc_type"], d["doc_id"], d["sha256"])
                                                   for _x, _y, d in _receipt_rows(w.store)]}).hex()))
    check(r.proven and _tuples(r.below) == want[:1] and _tuples(r.after) == want[1:] and r.code == 3,
          f"lost: receipts from SIZE on are listed apart: {r}")
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", "0", sealing.EMPTY_ROOT.hex())
    check("never proven" in out and code == 3, f"lost cli: the part from SIZE on says it is never proven: {out}")
    # the directory gone: an empty log
    shutil.rmtree(seal_tiles.TileReader(w.tmp, "acme").dir)
    r = seal_lost.lost(w.store, None, "acme", (size, root))
    check(r.proven and len(r.below) == 9 and r.code == 3, f"lost: the directory gone: {r}")
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", str(size), root)
    check(code == 3 and "no log directory" in out and len([x for x in out.splitlines() if " sha256 " in x]) == 9,
          f"lost cli: the directory gone: {code} {out}")


def test_lost_after_the_log_went_on():
    w, size, root, want = _put_back(go_on=2)
    r = _lost(w, (size, root))
    check(r.proven and _tuples(r.below) == want and r.after == [] and r.code == 3,
          f"lost: the log went on, two receipts for a number: {r}")
    with _receipts_as_before(w):                                # the lost receipt of a number the log holds
        for i, k, _d in [x for x in _receipt_rows(w.store, 6) if x[2]["doc_id"] == want[0][2]]:
            del w.store._indices[i][k]
        r = _lost(w, (size, root))
        check(not r.proven and "root" in r.why and r.code == 3 and len(r.below) == 2,
              f"lost: a removed receipt under the log's own leaf: {r}")
    w, size, root, want = _put_back(go_on=4)                    # the log went past SIZE
    r = _lost(w, (size, root))
    check(r.proven and _tuples(r.below) == want and r.after == [] and r.code == 3,
          f"lost: the log went past SIZE: {r}")


def test_lost_doubts():
    w, size, root, want = _put_back()
    for leaf in (6, 7, 8):                                      # removed: in the middle and at the end
        with _receipts_as_before(w):
            for i, k, _d in _receipt_rows(w.store, leaf):
                del w.store._indices[i][k]
            r = _lost(w, (size, root))
            check(not r.proven and "neither" in r.why and r.unnamed == 1 and len(r.below) == 2 and r.code == 3,
                  f"lost: the receipt of leaf {leaf} removed: {r}")
    with _receipts_as_before(w):
        i, k, d = _receipt_rows(w.store, 7)[0]
        w.store._indices[i][k] = {**d, "doc_id": "ev-other"}    # changed
        r = _lost(w, (size, root))
        check(not r.proven and "root" in r.why and r.code == 3, f"lost: a changed receipt: {r}")
        code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", str(size), root)
        check(code == 3 and "NOT PROVEN: " in out and "\nPROVEN" not in out, f"lost cli: not proven: {out}")
    with _receipts_as_before(w):
        i, k, d = _receipt_rows(w.store, 7)[0]
        w.store._indices[i]["added"] = {**d, "sha256": "f" * 64}  # two for one number
        r = _lost(w, (size, root))
        check(not r.proven and "different receipts" in r.why and len(r.below) == 4 and r.code == 3,
              f"lost: two receipts for one number: {r}")
    with _receipts_as_before(w):
        i, k, d = _receipt_rows(w.store, 2)[0]
        w.store._indices[i]["added"] = {**d, "sha256": "f" * 64}  # added under a leaf the log holds
        r = _lost(w, (size, root))
        check(not r.proven and "root" in r.why and len(r.below) == 4 and r.code == 3, f"lost: added: {r}")
    with _receipts_as_before(w):                                # one receipt stored on two days
        i, k, d = _receipt_rows(w.store, 7)[0]
        w.store._indices.setdefault("seal-receipts-acme-2001.01.01", {})[k] = {**d, "tree_size": 99}
        r = _lost(w, (size, root))
        check(r.proven and _tuples(r.below) == want and r.code == 3, f"lost: the same receipt on two days: {r}")
    for bad in ({"leaf_index": "7"}, {"leaf_index": -1}, {"leaf_index": True}, {"sha256": "zz"},
                {"sha256": None}, {"doc_type": "nope"}, {"leaf_kind": "raw"}, {"doc_id": ""},
                {"tenant_id": "other"}):
        with _receipts_as_before(w):
            i, k, d = _receipt_rows(w.store, 7)[0]
            doc = {**d, **bad}

            class _Extra(_OnlyReads):
                def find_receipts_below(self, tenant_id, below, limit=500, doc=doc):
                    page = super().find_receipts_below(tenant_id, below, limit)
                    return page + [doc] if below > 7 else page

            r = seal_lost.lost(_Extra(w.store), seal_tiles.TileReader(w.tmp, "acme"), "acme", (size, root))
            check(not r.proven and "cannot be used" in r.why and _tuples(r.below) == want and r.code == 3,
                  f"lost: an unusable receipt {bad}: {r}")
    with _receipts_as_before(w):                                # without --upto, a gap is still counted
        for i, k, _d in _receipt_rows(w.store, 7):
            del w.store._indices[i][k]
        r = _lost(w)
        check(r.unnamed == 1 and len(r.after) == 2 and r.code == 3, f"lost: a gap without SIZE: {r}")

    class _NoNumbers(_OnlyReads):                               # a full page with nothing to go on from
        def find_receipts_below(self, tenant_id, below, limit=500):
            return [{"tenant_id": tenant_id}] * limit

    code, out = _cli_lost(_NoNumbers(w.store), w.tmp, "--tenant", "acme")
    check(code == 2 and "without a leaf number" in out, f"lost cli: receipts that cannot be paged: {code} {out}")

    class _IgnoresBelow(_OnlyReads):                            # an entry it was not asked for counts once
        def find_receipts_below(self, tenant_id, below, limit=500):
            page = super().find_receipts_below(tenant_id, below, limit)
            return page + [d for _i, _k, d in _receipt_rows(w.store, 8) if below <= 8]

    with mock.patch.object(seal_lost, "PAGE", 2):
        r = seal_lost.lost(_IgnoresBelow(w.store), seal_tiles.TileReader(w.tmp, "acme"), "acme", (size, root))
    check(r.proven and _tuples(r.below) == want, f"lost: receipts above what was asked for: {r}")
    with _receipts_as_before(w):                                # no receipt at all, leaves known missing
        for i, k, _d in _receipt_rows(w.store):
            del w.store._indices[i][k]
        r = _lost(w, (size, root))
        check(not r.proven and "no receipt at all" in r.why and r.unnamed == 3 and r.code == 3,
              f"lost: no receipt, leaves missing: 3 wins: {r}")
        r = _lost(w)
        check(not r.proven and r.code == 2, f"lost: no receipt, no SIZE: {r}")
        r = _lost(w, (6, seal_tiles.TileReader(w.tmp, "acme").root(6).hex()))
        check(not r.proven and "no receipt at all" in r.why and r.code == 2,
              f"lost: no receipt, nothing known missing: {r}")
        r = _lost(w, (6, "0" * 64))
        check(not r.proven and r.code == 3, f"lost: the log has another root at SIZE: {r}")


def test_lost_nothing_missing():
    w = World().standard()
    reader = seal_tiles.TileReader(w.tmp, "acme")
    size, root = reader.size(), reader.root(reader.size()).hex()
    for upto in ((size, root), None):
        r = _lost(w, upto)
        check(r.proven == (upto is not None) and r.below == [] and r.after == [] and r.code == 0,
              f"lost: nothing missing: {upto} {r}")
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", str(size), root)
    check(code == 0 and f"Nothing is missing below leaf {size}. From {size} on, every receipt found is in the "
          "log; that proves nothing." in out and "Next:" not in out and "checkpoint" not in out,
          f"lost cli: exit 0: {code} {out}")
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme")
    check(code == 0 and "Every receipt found is in the log; that proves nothing." in out
          and "Nothing is missing" not in out, f"lost cli: no upto, no claim: {code} {out}")
    r = _lost(w, (size, "0" * 64))                              # a ROOT the log does not have
    check(not r.proven and r.code == 3, f"lost: wrong ROOT is never 0: {r}")
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", str(size), "0" * 64)
    check(code == 3 and "Nothing is missing" not in out and "does not hold" in out and "Next:" not in out,
          f"lost cli: wrong ROOT, nothing listed, no next step: {out}")
    with _receipts_as_before(w):                                # an unusable receipt, nothing missing: no 0
        i, k, d = _receipt_rows(w.store, 0)[0]
        w.store._indices[i]["bad"] = {**d, "sha256": "zz"}
        r = _lost(w, (size, root))
        check(not r.proven and r.code == 2, f"lost: unusable receipt, nothing missing: {r}")
    with _receipts_as_before(w):                                # a full page for one leaf: no 0
        i, k, d = _receipt_rows(w.store, 2)[0]
        for n in range(3):
            w.store._indices[i][f"copy-{n}"] = dict(d)
        with mock.patch.object(seal_lost, "PAGE", 3):
            r = _lost(w, (size, root))
            check(not r.proven and "more receipts than" in r.why and r.code == 2, f"lost: unreadable leaf: {r}")

    class _Broken:
        def find_receipts_below(self, *a, **kw):
            raise OSError("HTTP Error 503: Service Unavailable")

    code, out = _cli_lost(_Broken(), w.tmp, "--tenant", "acme", "--upto", str(size), root)
    check(code == 2 and "503" in out and "PROVEN" not in out, f"lost cli: an OpenSearch error: {code} {out}")
    for args in (("--tenant", "acme", "--upto", "x", root), ("--tenant", "acme", "--upto", "1", "abc"),
                 ("--tenant", "acme", "--upto", "-1", root), ("--tenant", "acme", "--upto", "5"), ()):
        code, out = _cli_lost(w.store, w.tmp, *args)
        check(code == 2, f"lost cli: bad arguments {args}: {code} {out}")
    for tiles in (None, w.tmp / "not-mounted"):
        code, out = _cli_lost(w.store, tiles, "--tenant", "acme")
        check(code == 2 and "WS3_SEAL_TILES_DIR" in out, f"lost cli: no store {tiles}: {code} {out}")
    w.sealer.close()
    (reader.dir / "leaves.bin").rename(reader.dir / "leaves.away")
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme")
    check(code == 2 and "leaves.bin" in out, f"lost cli: leaves.bin gone: {code} {out}")
    (reader.dir / "leaves.away").rename(reader.dir / "leaves.bin")
    (reader.dir / "tenant").unlink()
    code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme")
    check(code == 2 and "tenant" in out, f"lost cli: an unreadable log is not an empty one: {code} {out}")


def test_lost_says_no_more_than_it_knows():
    w, size, root, want = _put_back()
    reader = seal_tiles.TileReader(w.tmp, "acme")
    root6 = reader.root(6).hex()
    with _receipts_as_before(w):                                # the newer receipts gone or still on the bus
        for leaf in (6, 7, 8):
            for i, k, _d in _receipt_rows(w.store, leaf):
                del w.store._indices[i][k]
        for upto in ((6, root6), None, (0, sealing.EMPTY_ROOT.hex())):
            r = _lost(w, upto)                                  # the stored checkpoint still covers 9
            check(r.code == 2 and r.covered == 9, f"lost: a checkpoint larger than the log: {upto} {r}")
        code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", "6", root6)
        check(code == 2 and "covers 9 leaves, the log here has 6" in out and "Nothing is missing" not in out,
              f"lost cli: a larger checkpoint: {code} {out}")
        silent = _OnlyReads(w.store)
        silent.find_seal_checkpoints = lambda tenant_id, limit=20: []
        for n, said in ((6, "below leaf 6. From 6 on"), (0, "below leaf 0. From 0 on")):
            code, out = _cli_lost(silent, w.tmp, "--tenant", "acme", "--upto", str(n),
                                  root6 if n else sealing.EMPTY_ROOT.hex())
            check(code == 0 and f"Nothing is missing {said}, every receipt found is in the log; that proves nothing."
                  in out, f"lost cli: exit 0 is bounded by SIZE: {code} {out}")
        silent.find_seal_checkpoints = lambda tenant_id, limit=20: [{"tree_size": 1}]
        check(seal_lost.lost(silent, reader, "acme").code == 0, "lost: a smaller checkpoint changes nothing")

    with _receipts_as_before(w):                                # doubts above SIZE leave the proof below it
        root7 = seal_lost.root_over(reader, 7, {6: sealing.leaf_hash(
            sealing.doc_leaf_input("acme", want[0][1], want[0][2], want[0][3]))}).hex()
        i, k, d = _receipt_rows(w.store, 8)[0]
        w.store._indices[i]["bad"] = {**d, "sha256": "zz"}
        r = _lost(w, (7, root7))
        check(r.proven and r.code == 3, f"lost: an unusable receipt above SIZE: {r}")
        for n in range(3):
            w.store._indices[i][f"copy-{n}"] = dict(d)
        with mock.patch.object(seal_lost, "PAGE", 3):
            r = _lost(w, (7, root7))
        check(r.proven, f"lost: an unreadable leaf above SIZE: {r}")

    def fails(tenant_id, limit=20):
        raise OSError("HTTP Error 503: Service Unavailable")

    answers = [fails] + [lambda tenant_id, limit=20, a=a: a for a in (
        [{"tree_size": 10 ** 5000}], [{"tree_size": seal_lost.TOP + 1}], [{"tree_size": True}], [{"tree_size": -1}],
        [{"tree_size": "9"}], [{}], ["9"], None, {}, "", {"tree_size": 9})]
    clean = World().standard()
    clean_reader = seal_tiles.TileReader(clean.tmp, "acme")
    clean_upto = ("--upto", "6", clean_reader.root(6).hex())
    for n, answer in enumerate(answers):
        store = _OnlyReads(w.store)                             # entries lost: the list and the 3 stay
        store.find_seal_checkpoints = answer
        code, out = _cli_lost(store, w.tmp, "--tenant", "acme", "--upto", str(size), root)
        check(code == 3 and "PROVEN: the list below leaf 9" in out and all(x[2] in out for x in want)
              and "could not be read" in out and "covers" not in out, f"lost cli: checkpoint answer {n}: {code} {out}")
        store = _OnlyReads(clean.store)                         # nothing missing: no 0
        store.find_seal_checkpoints = answer
        code, out = _cli_lost(store, clean.tmp, "--tenant", "acme", *clean_upto)
        check(code == 2 and "could not be read" in out and "Nothing is missing" not in out,
              f"lost cli: checkpoint answer {n}, nothing missing: {code} {out}")
    store = _OnlyReads(clean.store)
    store.find_seal_checkpoints = lambda tenant_id, limit=20: []
    code, out = _cli_lost(store, clean.tmp, "--tenant", "acme", *clean_upto)
    check(code == 0 and "could not be read" not in out, f"lost cli: no stored checkpoint: {code} {out}")

    real_stat = os.stat                                         # only "not there" means gone

    def no_access(path, *a, **kw):
        if str(path) == str(reader.dir):
            raise PermissionError("denied")
        return real_stat(path, *a, **kw)

    with mock.patch.object(seal_lost.os, "stat", no_access):
        code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme", "--upto", str(size), root)
    check(code == 2 and "PROVEN" not in out and "no log directory" not in out, f"lost cli: stat fails: {code} {out}")

    leaves = reader.dir / "leaves.bin"
    whole = leaves.read_bytes()
    real_root = seal_lost.root_over

    def shrinks(rd, n, rebuilt):                                # the log shrinks before the rebuild
        if rebuilt:
            leaves.write_bytes(whole[:3 * 32])
        return real_root(rd, n, rebuilt)

    try:
        with mock.patch.object(seal_lost, "root_over", shrinks):
            r = _lost(w, (size, root))
        check(not r.proven and "root" in r.why, f"lost: a log that shrank is never proven: {r}")
        with mock.patch.object(reader, "size", lambda: 6):      # shrank after its size was read
            try:
                r = seal_lost.lost(w.store, reader, "acme", (size, root))
                check(False, f"lost: a short read is no answer: {r}")
            except seal_tiles.TileError as exc:
                check("shorter" in str(exc), f"lost: {exc}")
    finally:
        leaves.write_bytes(whole)


def test_lost_pages_and_pieces():
    w, size, root, want = _put_back()
    for page in (2, 3, 4):
        store = _OnlyReads(w.store)
        with mock.patch.object(seal_lost, "PAGE", page), mock.patch.object(seal_lost, "CHUNK", 2):
            r = seal_lost.lost(store, seal_tiles.TileReader(w.tmp, "acme"), "acme", (size, root))
        check(r.proven and _tuples(r.below) == want and len(store.asked) > 2, f"lost: pages of {page}: {r}")
    with _receipts_as_before(w), mock.patch.object(seal_lost, "PAGE", 3):
        i, k, d = _receipt_rows(w.store, 7)[0]
        for n in range(4):
            w.store._indices[i][f"copy-{n}"] = {**d, "sha256": f"{n}" * 64}
        r = _lost(w, (size, root))
        check(not r.proven and "more receipts than" in r.why and r.code == 3
              and {x.leaf_index for x in r.below} == {6, 7, 8}, f"lost: a full page for one leaf, read on: {r}")

    reader = seal_tiles.TileReader(w.tmp, "acme")
    ref = sealing.MerkleLog()
    hashes = [reader.leaf_hash_at(i) for i in range(6)] + [bytes([i]) * 32 for i in range(6, 14)]
    for h in hashes:
        ref.append_hash(h)
    other = {i: hashes[i] for i in range(6, 14)}
    with mock.patch.object(seal_lost, "CHUNK", 4):
        for n in range(15):
            check(seal_lost.root_over(reader, n, other) == ref.root(n), f"root_over at {n}")
        check(seal_lost.root_over(reader, 15, other) is None, "root_over: a number with neither")
        check(seal_lost.root_over(reader, 10, {6: hashes[6], 8: hashes[8], 9: hashes[9]}) is None, "root_over: gap")
        swapped = {2: b"x" * 32}
        ref2 = sealing.MerkleLog()
        for i, h in enumerate(hashes[:6]):
            ref2.append_hash(swapped.get(i, h))
        check(seal_lost.root_over(reader, 6, swapped) == ref2.root(6), "root_over: a lost entry over a held leaf")
    check(seal_lost.root_over(None, 0, {}) == sealing.EMPTY_ROOT, "root_over: empty")
    check(seal_lost.root_over(None, 10 ** 18, {}) is None, "root_over: a huge SIZE answers at once")

    with _receipts_as_before(w):                                # one line per document, whatever its id holds
        i, k, d = _receipt_rows(w.store, 8)[0]
        w.store._indices[i][k] = {**d, "doc_id": "x\nPROVEN: \x1b[2J \u00e9"}
        code, out = _cli_lost(w.store, w.tmp, "--tenant", "acme")
        check(len([x for x in out.splitlines() if " sha256 " in x]) == 3 and "\x1b" not in out and out.isascii()
              and not any(x.startswith("PROVEN") for x in out.splitlines()), f"lost cli: odd ids: {out!r}")

    with mock.patch.object(seal_lost, "CHUNK", 2):              # WS-10 appends while the list is made
        reader = seal_tiles.TileReader(w.tmp, "acme")
        real_size = reader.size
        reader.size = mock.Mock(side_effect=[3] + [6] * 50)
        r = seal_lost.lost(w.store, reader, "acme")
        reader.size = real_size
        check(_tuples(r.after) == want, f"lost: a log that grew while listing: {r}")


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
        steps.append("g1")
        test_g1_receipt_removed(w2, newest)
        steps.append("all-receipts")
        test_all_receipts_removed(tmp)
        steps.append("3a-v2")
        test_v2_package_not_newest(World().standard(), tmp)
        steps.append("3a-below")
        low = test_newest_not_proven(tmp)
        steps.append("map-mutants")
        test_verifier_map_mutants(*low)
        steps.append("catchup")
        test_catchup_end_to_end(tmp)
        steps.append("lost")
        test_lost_put_back()
        test_lost_after_the_log_went_on()
        test_lost_doubts()
        test_lost_nothing_missing()
        test_lost_says_no_more_than_it_knows()
        test_lost_pages_and_pieces()
        steps.append("m1")
        test_long_doc_id_opens_no_gap(tmp)
        steps.append("g5")
        test_g5_pending_from_ws10(tmp)
        steps.append("f5")
        test_f5_receipt_flood()
        steps.append("f6")
        test_f6_forged_larger_checkpoint()
        steps.append("f7")
        test_f7_foreign_tenant()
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
        steps.append("changed map record")
        test_changed_map_record()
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
        print(f"[FAIL] evidence package v2/v3 (ADR-013 WP-4 + Amendment 1): {len(FAILS)} failure(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("[OK] evidence package v2/v3 (ADR-013 WP-4 + Amendment 1): fresh v3 package sealed, signed, newest "
          "proven; flipped leaf, wrong proof, bad signature, unknown key, missing checkpoint, changed map lookup or "
          "map root, v3->v2 downgrade and a store edit fail; a rollback reads superseded (exit 3), also with its "
          "newer receipt removed (G1); a superseded block relabelled sealed fails (F3, 3b); newest not proven "
          "(below map_from, or a v2 package) fails with a pinned key unless --allow-unsealed (3a); pending only "
          "from WS-10 (G5); receipt flood (F5) and forged larger checkpoint (F6) harmless; a foreign-tenant event "
          "gets no block (F7); an alert id too long to seal opens no gap, older evidence still verifies (M1); "
          "catch-up reports a refused record, exit 3 (L1), one warning per stop (L2); every field covered; each "
          "check mutant-proven; tile reader = WS-10's proofs; seal_lost lists lost entries, proven only with "
          "SIZE and ROOT")
    return 0


if __name__ == "__main__":
    sys.exit(main())
