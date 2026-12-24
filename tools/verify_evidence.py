"""fengarde-verify: check an exported FENGARDE evidence package offline (roadmap R3).

    fengarde-verify package.json [more.json ...]     # after `pip install -e .`
    python tools/verify_evidence.py package.json     # same, without installing
    fengarde-verify --require-complete package.json  # also fail when referenced events are missing

Input is a package JSON file as served by `GET /incidents/{id}/evidence` or written by
`fengarde-demo --evidence-out FILE`. The check is WS-3's own
`verify_evidence_package()` (services/ws3-indexer/evidence_package.py), loaded by file
path: no stack, no network, no bus, no store, no service config. That module imports
only the Python standard library; tools/test_verify_evidence.py enforces both.

What a PASS means, and what it does not (read this before quoting a result):

  PASS  the hash chain is consistent: every block's content hash matches its content
        (the incident, alert, event and graph blocks), every block links to the
        previous one, the chain head and block count match, and the package_id names
        this incident and this chain. Editing a block's type, block_id, index,
        prev_hash, content_hash or content, or reordering, dropping or adding blocks
        after export, is detected, and the failure names the block.

  NOT COVERED  the rest of the file is not hashed by anything, so edits to it still
        PASS: the top-level tenant_id, primary_alert_id, built_at_ms and provenance
        (the alert -> event join list), any extra top-level key, and any extra key
        added inside a block next to the hashed fields. Read those fields as
        unverified. tools/test_verify_evidence.py pins this limit, so a fix (roadmap
        S1) has to flip that test.

  COMPLETENESS  every PASS also says whether the package holds every event its alerts
        reference. Missing events (aged out by retention, never stored, or not found) are
        listed as INCOMPLETE, never verified silently, and so is an alert that cites no
        event at all; `--require-complete` turns either into a failure. Events WS-4 did not
        cite because of its per-alert cap are reported but do not make a package
        incomplete. The list is recomputed from the chained alert and event blocks, so an
        edited `missing_events` field in the package fails verification (roadmap S11).

  NOT   proof that the stored alerts and events were unchanged since ingest. The
        package is rebuilt from the store on each request and is not signed or
        anchored anywhere outside it, so whoever can change the store, or re-hash
        the blocks and chain end to end, can produce a new package that also passes.
        There is no signature or external anchor yet (roadmap S1). Use a PASS to
        show that the blocks you received are consistent with their chain, not that
        the evidence in them is true or complete.

PACKAGE v2 (`fengarde.evidence-package.v2`, ADR-013 WP-4: what `GET /incidents/{id}/evidence`
serves since then). Everything above still holds, plus:

  HASHED   every field of the file. A manifest block in the chain holds the envelope
        (tenant_id, primary_alert_id, built_at_ms, provenance, missing_events) and the
        hash of every seal; an unknown top-level key or block key fails. That is
        consistency, not authentication: whoever re-hashes the chain end to end can change
        these fields too. The signature covers the checkpoint only; of the envelope, only
        tenant_id is authenticated (it must equal the signed checkpoint's tenant).

  SEALED   with `--trusted-key` (the deployment's Ed25519 public key, pinned by you, never
        taken from the package): the checkpoint's signature is checked, and every alert
        and event block marked sealed carries an RFC 9162 inclusion proof of its document
        leaf against that signed root. A PASS then says: these blocks equal what FENGARDE
        recorded, as of checkpoint T signed with key K. Changing such a block's content,
        its leaf, its proof or the checkpoint fails, and so does a sealed block without a
        checkpoint. With a pinned key every alert and event block must also be proven
        sealed or superseded, or the file fails (exit 1); `--allow-unsealed` lists pending
        and unsealed blocks instead of failing them. A v1 package carries no seals, so with
        a pinned key (or --require-sealed) it fails; verify it without one. Needs PyCA
        `cryptography` (`pip install -e ".[sealed]"`); without a trusted key the seals are
        reported NOT CHECKED, never passed, and with a key but without the library the
        file fails unless --allow-unsealed is given.

  SUPERSEDED  a block that is a sealed version, but not the newest sealed version of its
        document, gets its own result: not a pass and not tamper. It names the newer
        version's hash and leaf index (exit 3 when nothing fails).

  NEWEST   only a v3 package (`fengarde.evidence-package.v3`, ADR-013 Amendment 1) proves
        a sealed block is the newest version: its checkpoint signs a per-document map
        (map_root, map_size, map_from), and each sealed or superseded block carries a
        lookup proof against it. A block stated sealed while the signed map names a newer
        version fails (exit 1), and so does a superseded block whose stated newer version
        is not the one the map names. A sealed block whose newest version is not proven
        (its leaf is below map_from, or any sealed block of a v2 package) is listed as
        NEWEST NOT PROVEN and fails with a pinned key unless --allow-unsealed is given.

  NOT SEALED  pending blocks (sealed, but no checkpoint covers them yet) and unsealed
        blocks (no receipt: recorded before sealing, or the receipt is not in the store)
        are listed, and fail with a pinned key unless --allow-unsealed is given. The
        incident and graph blocks are never sealed (ADR-013 seals events and alerts).

  OUTSIDE  with `--outside DIR` (ADR-013 Amendment 4, step 4; needs a trusted key): compares
        the package's checkpoint with the copies that the courier (services/ws10-courier)
        put into a bucket with object lock, and that YOU downloaded, with access of your
        own: `DIR/objects/` holds the objects (all versions), `DIR/versions.json` the
        bucket's own list (`aws s3api list-object-versions`). How: services/ws10-courier/
        INTERFACE.md, "For the auditor".
        It FAILS (exit 1) if the copies contradict the package (the same size with another
        root) or each other (two histories, or no consistency between two sizes).
        "cannot be checked" (exit 3) if they cannot tell: none is there, the package is
        newer than the newest copy, its own checkpoint is not among them, or the download is
        not complete: versions.json is missing or not usable, a version in it is not in
        objects/ with the size it names, a signed copy is not in it, or an object's content
        does not have the SHA-256 in its name.
        Only if its checkpoint is there: "also found in the copy you downloaded".
        How old the newest copy is and how long the longest pause was comes from the
        arrival times in versions.json only, never from the times inside the checkpoints
        (the sealer's clock); without that list: "arrival time unknown", exit 3. It proves
        something against whoever runs the sealer only if they could not change that
        bucket, which no software can see.

  NOT   detected: a change made before the document's checkpoint was signed; a source that
        lied; whoever holds the signing key and can rewrite the checkpoint store (every
        package with a checkpoint says "local, not write-once"; --outside is the check
        against that, for what was in the bucket before the change); and, for a block
        listed NEWEST NOT PROVEN (accepted only with --allow-unsealed), a newer version
        sealed in a leaf WS-10 holds no input for. "Newest" means newest as of the cited
        checkpoint: a genuine older package still passes as of its own checkpoint time.

Exit codes: 0 every file passes, 1 at least one file fails verification (or is
incomplete under --require-complete, or not fully sealed with a pinned key and without
--allow-unsealed, or is a v1 package checked with a pinned key),
2 a file could not be read or is not JSON (or a trusted key or DIR is unusable), 3
nothing fails but a v2 package holds a superseded block, or --outside could not check it.
With several files the worst wins, in the order 2, 1, 3, 0.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path
from types import ModuleType
from typing import NamedTuple

_REL = Path("services") / "ws3-indexer" / "evidence_package.py"
_REL_SEALING = Path("services") / "shared" / "sealing.py"
_REL_TRUST = Path("services") / "shared" / "ed25519_trust.py"
_RANK = {0: 0, 3: 1, 1: 2, 2: 3}             # worst-wins order of the exit codes

OUTSIDE_OBJECTS = "objects"                  # DIR/objects/: what was in the bucket
OUTSIDE_LIST = "versions.json"               # DIR/versions.json: the bucket's own list, never an object from it
CANNOT = "cannot be checked"
ALSO_FOUND = "also found in the copy you downloaded"
UNSIGNED = (". The previous size and the proof are not signed: when the courier has sent everything, download and check again "
            "(services/ws10-courier/INTERFACE.md, What it cannot stop)")
MAX_OBJECT = 256 * 1024                      # a checkpoint message has a few kilobytes
_KEY_TAIL = re.compile(r"(?:^|/)([0-9a-f]{32})/([0-9]{20})-([0-9a-f]{64})\.json")

DESCRIPTION = ("Check an exported FENGARDE evidence package offline: hash-chain consistency, and for a v2 "
               "package with --trusted-key, the signed seal of its alert and event blocks. With --outside, "
               "also against the copies of the checkpoints that you downloaded from a bucket.")
EPILOG = """\
A PASS means the hash chain is consistent: the incident, alert, event and graph blocks'
content hashes, prev_hash links, chain head, block count and package_id all recompute.
NOT covered by any hash, so edits still pass: top-level tenant_id, primary_alert_id,
built_at_ms, provenance, extra top-level keys, and extra keys added inside a block.
It is NOT proof that the stored alerts and events were unchanged since ingest: the
package is rebuilt from the store on each request and is not signed or externally
anchored (roadmap S1), so a changed store, or blocks re-hashed end to end, yields a
package that also passes.
Every PASS states whether the package holds every event its alerts reference; missing
events, and alerts that cite no event, are listed as INCOMPLETE (--require-complete makes
that a failure; events left uncited by WS-4's per-alert cap do not).

A v2 package (ADR-013 WP-4) hashes every field into its chain (consistency, not a
signature: only tenant_id is authenticated, via the signed checkpoint), and with
--trusted-key (the deployment's public key, pinned by you) its alert and event blocks
marked sealed are proven equal to what FENGARDE recorded, as of a checkpoint the key
signed. Without a trusted key the seals are NOT CHECKED. With one, every alert and event
block must be sealed or superseded (--allow-unsealed lists pending and unsealed blocks
instead of failing them), and a v1 package fails: it carries no seals. A sealed version
that is not the newest one is SUPERSEDED (exit 3). A v3 package (ADR-013 Amendment 1)
also proves each sealed block is the newest version as of its checkpoint (a signed
per-document map); a block stated sealed while that map names a newer version fails.
A sealed block whose newest version is not proven (below map_from, or in a v2 package)
fails with a pinned key unless --allow-unsealed is given.
Not detected: a change before the checkpoint; with --allow-unsealed, a newer version in
a leaf WS-10 holds no input for. A "local, not write-once" store does not stop the
host admin.

--outside DIR compares the package's checkpoint with the copies that the opt-in courier put
into a bucket with object lock: DIR/objects/ holds what you downloaded with access of your
own, all versions, and DIR/versions.json the bucket's own list (aws s3api
list-object-versions). Copies that contradict the package or each other fail it. If they
cannot tell, it says "cannot be checked" and exits 3. It proves something against whoever
runs the sealer only if they could not change that bucket, which no software can see.

exit codes: 0 all pass, 1 a file fails verification (or is incomplete under
--require-complete, or not fully sealed with a pinned key and without --allow-unsealed,
or is a v1 package checked with a pinned key), 2 unreadable file,
invalid JSON, unusable trusted key or DIR, 3 nothing fails but a block is superseded or
--outside could not check the package
"""


def _find_module_file(rel: Path = _REL) -> Path:
    """A verifier module in the checkout this script lives in (the documented
    `pip install -e .` case). Only if that fails (a non-editable install) is the
    current directory tried, with a warning, because the code found there is what
    judges the file: never run that fallback inside a folder you do not trust."""
    own = Path(__file__).resolve().parents[1] / rel
    if own.is_file():
        return own
    cwd = Path.cwd() / rel
    if cwd.is_file():
        print(f"fengarde-verify: WARNING: not in a checkout; using the verifier code at {cwd} "
              "from the current directory. Only do this in a FENGARDE clone you trust.", file=sys.stderr)
        return cwd
    sys.exit(f"fengarde-verify: run it from a FENGARDE checkout ({rel.as_posix()} not found)")


def _load(rel: Path, name: str) -> ModuleType:
    """Load one file by path, without putting services/ on sys.path and without
    registering it in sys.modules, so nothing else from the services (bus, store,
    config) can be imported by accident."""
    path = _find_module_file(rel)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        sys.exit(f"fengarde-verify: cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    module.__fengarde_path__ = str(path)  # type: ignore[attr-defined]
    spec.loader.exec_module(module)
    return module


def load_verifier() -> ModuleType:
    """evidence_package.py: the chain, manifest and seal-shape checks (standard library only)."""
    return _load(_REL, "fengarde_evidence_package")


def load_sealing() -> ModuleType:
    """shared/sealing.py: leaf hashes, RFC 9162 proof checks, the checkpoint body (standard library only)."""
    return _load(_REL_SEALING, "fengarde_sealing")


def load_trusted_keys(hex_keys: list[str]):
    """shared/ed25519_trust.TrustedKeys over the pinned keys (needs PyCA `cryptography`).
    Raises ImportError without the library, ValueError for a key that is not usable."""
    trust = _load(_REL_TRUST, "fengarde_ed25519_trust")
    keys = trust.TrustedKeys()
    for h in hex_keys:
        h = h.strip().lower()
        if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
            raise ValueError(f"trusted key {h[:16]}... is not 64 hex characters (a raw Ed25519 public key)")
        keys.add(bytes.fromhex(h))
    return keys


def read_keys_file(path: Path) -> list[str]:
    """One 64-hex public key per line, `#` comments and blank lines skipped (the format of
    ws10's SEAL_TRUSTED_KEYS_FILE)."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def _completeness(pkg: dict, verifier: ModuleType) -> tuple[dict, list[str]]:
    """Missing events recomputed from the chained blocks (never read from the file's own field)."""
    missing = verifier.missing_events_of(pkg.get("blocks"))
    bare = missing.get("alerts_without_evidence") or []
    lines: list[str] = []
    if verifier.is_complete(missing):
        lines.append("      complete: every alert cites at least one event, and every event the alerts "
                     "reference is in the package")
    if missing["count"]:
        shown = ", ".join(missing["event_ids"][:10]) + (" ..." if missing["count"] > 10 else "")
        lines.append(f"      INCOMPLETE: {missing['count']} event(s) the alerts reference are not in the package "
                     "(aged out by retention, never stored, or not found): " + shown)
        lines += [f"        alert {m['alert_id']}: {len(m['event_ids'])} missing" for m in missing["by_alert"]]
    if bare:
        lines.append(f"      INCOMPLETE: {len(bare)} alert(s) cite no event at all")
        lines += [f"        alert {b['alert_id']}: {b['reason']}" for b in bare]
    if missing["uncited_by_cap"]:
        lines.append(f"      up to {missing['uncited_by_cap']} further contributing event(s) were not cited by the "
                     "alerts (WS-4's per-alert cap), so the package cannot name them; this does not make the "
                     "package incomplete")
    return missing, lines


class SealContext:
    """What the seal check needs, loaded once: `sealing` and `trusted` (None when no key
    was given), or `unavailable` saying why the seals cannot be checked."""

    def __init__(self, sealing=None, trusted=None, unavailable: str | None = None):
        self.sealing, self.trusted, self.unavailable = sealing, trusted, unavailable


def _seal_lines(pkg: dict, verifier: ModuleType, seals: SealContext | None,
                require_sealed: bool) -> tuple[int, list[str], list[str]]:
    """(exit code 0/1/3, failure lines, report lines) for a v2 package whose structure passed."""
    blocks = [b for b in pkg.get("blocks") or [] if isinstance(b, dict) and b.get("type") in verifier.SEALED_BLOCK_TYPES]
    counts: dict = {}
    for b in blocks:
        st = (b.get("seal") or {}).get("status")
        counts[st] = counts.get(st, 0) + 1
    total = len(blocks)
    cp = (pkg.get("seal") or {}).get("checkpoint")
    lines: list[str] = []
    if seals is None or seals.trusted is None or seals.unavailable:
        why = seals.unavailable if seals is not None and seals.unavailable else "no --trusted-key given"
        lines.append(f"      SEALS NOT CHECKED ({why}): {counts.get('sealed', 0)} of {total} alert/event "
                     f"block(s) are marked sealed, {counts.get('superseded', 0)} superseded, "
                     f"{counts.get('pending', 0)} pending, {counts.get('unsealed', 0)} unsealed. Nothing about "
                     "the stored data is proven without a pinned key.")
        if require_sealed:
            return 1, [f"seals not checked ({why}), but a trusted key requires them (--allow-unsealed to "
                       "list instead)"], lines
        return 0, [], lines
    report = verifier.verify_seals(pkg, seals.sealing, seals.trusted)
    if report["failures"]:
        return 1, report["failures"], []
    c = report["counts"]
    if cp is not None:
        lines.append(f"      checkpoint: tenant {cp.get('tenant_id')}, tree_size {cp.get('tree_size')}, time_ms "
                     f"{cp.get('time_ms')}, kind {cp.get('kind')}, store {cp.get('store')}, signed by trusted key "
                     f"{cp.get('key_id')} (verified)")
    if cp is not None:
        lines.append(f"      sealed: {c['sealed']} of {total} alert/event block(s) equal what FENGARDE recorded, as "
                     "of that checkpoint (inclusion proof against the signed root)")
        if "map_root" in cp:
            lines.append(f"      newest: proven for every sealed block not listed below, against the signed map "
                         f"(map_from {cp.get('map_from')}, {cp.get('map_size')} documents)")
    else:
        lines.append(f"      sealed: {c['sealed']} of {total} alert/event block(s): the package carries no "
                     "checkpoint, so no block is proven sealed")
    for label in report["labels"]:
        lines.append(f"      NOTE: {label}")
    for sb in report["superseded"]:
        lines.append(f"      SUPERSEDED: block {sb['block_id']} is sealed version leaf {sb['leaf_index']} "
                     f"({str(sb['doc_sha256'])[:16]}...), but a newer sealed version exists: leaf "
                     f"{sb['newest_leaf_index']} ({str(sb['newest_doc_sha256'])[:16]}...). Not a pass, not tamper.")
    for kind in ("pending", "unsealed", "not_newest"):
        items = report.get(kind) or []
        if items:
            what = "sealed, but the newest version is not proven" if kind == "not_newest" else "not proven sealed"
            label = "NEWEST NOT PROVEN" if kind == "not_newest" else kind.upper()
            lines.append(f"      {label}: {len(items)} block(s) {what}")
            lines += [f"        {i['block_id']}: {i['reason']}" for i in items[:20]]
            if len(items) > 20:
                lines.append(f"        ... {len(items) - 20} more")
    lines.append("      The incident and graph blocks are not sealed (ADR-013 seals events and alerts).")
    if require_sealed and (c["pending"] or c["unsealed"]):
        return 1, [f"{c['pending']} pending and {c['unsealed']} unsealed block(s) not proven sealed; a trusted "
                   "key requires every alert and event block sealed or superseded (--allow-unsealed lists them "
                   "instead)"], lines
    not_newest = report.get("not_newest") or []
    if require_sealed and not_newest:
        return 1, [f"{len(not_newest)} sealed block(s) whose newest version is not proven (a v2 package, or a "
                   "leaf below map_from); a trusted key requires it (--allow-unsealed lists them instead)"], lines
    return (3 if report["superseded"] else 0), [], lines


# --- --outside: the copies in a bucket (ADR-013 Amendment 4, step 4) -------------

class _Copy(NamedTuple):
    """One checkpoint of the package's tenant from DIR/objects, its signature verified.
    `prev_size` and `proof` are not signed. A proof counts if it holds. A wrong one can hide
    nothing: without a proof that holds, two sizes are a gap or a contradiction."""

    size: int
    root: bytes
    body: bytes                              # what was signed
    prev_size: int
    proof: list[bytes]
    arrived: datetime.datetime | None


class _Listed(NamedTuple):
    """The entries of versions.json for one tenant."""

    times: dict[str, dict[str, datetime.datetime]]      # name -> version id -> arrival
    sizes: dict[str, dict[str, int]]                    # name -> version id -> size in bytes
    delete_markers: int


def _read_list(directory: Path, tenant_dir: str) -> tuple[_Listed | None, str]:
    """(the list, "") or (None, why there is none). The format is that of `aws s3api
    list-object-versions`; other tools' lists are not read."""
    try:
        obj = json.loads((directory / OUTSIDE_LIST).read_bytes())
        if obj.get("IsTruncated") or obj.get("NextToken"):
            return None, f"{OUTSIDE_LIST} is only a part of the bucket's list"
        versions, markers = obj.get("Versions") or [], obj.get("DeleteMarkers") or []
        times: dict[str, dict[str, datetime.datetime]] = {}
        sizes: dict[str, dict[str, int]] = {}
        for v in versions:
            m = _KEY_TAIL.search(v["Key"])
            if m and m.end() == len(v["Key"]) and m.group(1) == tenant_dir:
                when = datetime.datetime.fromisoformat(v["LastModified"])
                if when.tzinfo is None:
                    raise ValueError("a time without a time zone")
                name, version, size = m.group(0).lstrip("/"), v["VersionId"], v["Size"]
                if not isinstance(version, str) or not version or version in times.get(name, {}):
                    raise ValueError("a version id that names no single version")
                if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                    raise ValueError("a size that is none")
                times.setdefault(name, {})[version] = when
                sizes.setdefault(name, {})[version] = size
        deleted = sum(1 for d in markers if f"{tenant_dir}/" in d["Key"])
    except FileNotFoundError:
        return None, f"there is no {OUTSIDE_LIST}"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        return None, f"{OUTSIDE_LIST} is not a list as `aws s3api list-object-versions` prints it ({type(exc).__name__})"
    return _Listed(times, sizes, deleted), ""


def _not_there(listed: _Listed, there: dict[str, dict[str, int]]) -> int:
    """How many listed versions are not among the files, by version id and size. A file without
    a version id in its path (a plain sync) stands for one version of its size."""
    missing = 0
    for name, sizes in listed.sizes.items():
        files = there.get(name, {})
        open_sizes = [size for version, size in sizes.items() if files.get(version) != size]
        missing += len(open_sizes) - (files.get("") in open_sizes)
    return missing


def _objects(root: Path):
    """Every file below `root`, links not followed: (relative name, content or None if it is
    too large, cannot be read or is no regular file, (size, SHA-256) or None if it is not a
    file that could be read)."""
    for where, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            path = Path(where) / name
            data = known = None
            try:
                st = os.lstat(path)
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_OBJECT:
                    data = path.read_bytes()
                    known = len(data), hashlib.sha256(data).hexdigest()
                elif stat.S_ISREG(st.st_mode):
                    digest = hashlib.sha256()
                    with open(path, "rb") as f:
                        while chunk := f.read(1 << 20):
                            digest.update(chunk)
                    known = st.st_size, digest.hexdigest()
            except OSError:
                pass
            yield path.relative_to(root).as_posix(), data, known


def _copies(root: Path, tenant: str, sealing: ModuleType, trusted,
            listed: _Listed | None) -> tuple[list[_Copy], dict[str, dict[str, int]], dict[str, int], list[str]]:
    """(the tenant's signed checkpoints, the names, versions and sizes that are there, what was
    left out and why, the files whose content does not fit their name)."""
    tenant_dir = hashlib.sha256(tenant.encode("utf-8")).hexdigest()[:32]
    out: list[_Copy] = []
    there: dict[str, dict[str, int]] = {}
    left_out = {"unsigned": 0, "unreadable": 0}
    damaged: list[str] = []
    for rel, data, known in _objects(root):
        m = _KEY_TAIL.search(rel)
        name = m.group(0).lstrip("/") if m else None
        version = rel[m.end():].lstrip("/") if m else ""
        mine = m is not None and m.group(1) == tenant_dir
        if mine and m is not None and name is not None and known is not None:
            there.setdefault(name, {})[version] = known[0]
            if known[1] != m.group(3):
                damaged.append(rel)             # whatever it was, it may have been the one that speaks against the package
                continue
        try:
            if data is None:
                raise ValueError("not read")
            cp = json.loads(data)
            if cp["tenant_id"] != tenant:
                left_out["unreadable"] += mine      # under this tenant's name, but something else
                continue
            body = sealing.checkpoint_body_of(cp)
            signature = bytes.fromhex(cp["signature"])
            prev, proof = cp["prev_tree_size"], sealing.proof_from_hex(cp["consistency_proof"])
            if not isinstance(prev, int) or isinstance(prev, bool) or prev < 0:
                raise ValueError("prev_tree_size")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            left_out["unreadable"] += mine
            continue
        if not trusted.verify(cp["key_id"], body, signature):
            left_out["unsigned"] += 1
            continue
        arrived = None
        if listed is not None and mine and m is not None and int(m.group(2)) == cp["tree_size"]:
            times = listed.times.get(name or "", {})
            # without a version id in the path it could be any of them: the latest claims the least
            arrived = times.get(version) if version else max(times.values(), default=None)
        out.append(_Copy(cp["tree_size"], bytes.fromhex(cp["root_hash"]), body, prev, proof, arrived))
    return out, there, left_out, damaged


def _history(copies: list[_Copy], sealing: ModuleType) -> tuple[list[str], list[tuple[int, int]]]:
    """(contradictions among the copies, gaps as pairs of sizes). In one history each
    checkpoint follows from the one before it, and the courier sends the proof of exactly
    that. So a size that names a predecessor from before a size that is there too belongs
    to a second history."""
    at: dict[int, list[_Copy]] = {}
    for c in copies:
        at.setdefault(c.size, []).append(c)
    failures, gaps = [], []
    for size, same in sorted(at.items()):
        roots = sorted({c.root.hex() for c in same})
        if len(roots) > 1:
            failures.append(f"two histories lie outside: the copies of size {size} have {len(roots)} different roots "
                            f"({', '.join(r[:16] + '...' for r in roots[:4])})")
    sizes = sorted(at)
    for a, b in zip(sizes, sizes[1:]):
        claims = [c for c in at[b] if c.prev_size < b]
        if any(c.prev_size == a and sealing.verify_consistency(a, b, first.root, c.root, c.proof)
               for c in claims for first in at[a]):
            continue
        if not claims or any(c.prev_size > a for c in claims):
            gaps.append((a, b))
        elif any(c.prev_size == a for c in claims):
            failures.append(f"no consistency outside: the copy of size {b} does not extend the one of size {a}{UNSIGNED}")
        else:
            failures.append(f"two histories lie outside: the copy of size {b} follows size "
                            f"{max(c.prev_size for c in claims)}, but there is one of size {a} too{UNSIGNED}")
    return failures, gaps


def _span(seconds: float) -> str:
    minutes = int(abs(seconds)) // 60
    days, hours = minutes // 1440, minutes // 60 % 24
    return f"{days} d {hours} h" if days else f"{hours} h {minutes % 60} min"


def _arrivals(copies: list[_Copy], listed: _Listed | None, no_list: str) -> list[str]:
    """How old the newest copy is and the longest pause, from the bucket's list only. A
    checkpoint counts from its first arrival: an old one that is sent once more must not
    make a pause look shorter."""
    first: dict[bytes, datetime.datetime | None] = {}
    for c in copies:
        known = [t for t in (first.get(c.body), c.arrived) if t is not None]
        first[c.body] = min(known, default=None)
    times = sorted(t for t in first.values() if t is not None)
    if listed is None or len(times) < len(first):
        why = no_list or f"{OUTSIDE_LIST} does not name {len(first) - len(times)} of them"
        return [f"arrival time unknown ({why}): no age and no pause can be given. The time inside a checkpoint is the "
                "sealer's own clock"]
    size = max(c.size for c in copies)
    newest = min(t for c in copies if c.size == size and (t := first[c.body]) is not None)
    age = datetime.datetime.now(datetime.timezone.utc).timestamp() - newest.timestamp()
    lines = [f"the newest copy (size {size}) arrived {newest.isoformat()}, "
             + (f"{_span(age)} ago by this machine's clock" if age >= 0 else "which is in the future for this machine's clock")]
    if len(times) > 1:
        pause, start, end = max(((b - a).total_seconds(), a, b) for a, b in zip(times, times[1:]))
        lines.append(f"longest pause between two arrivals: {_span(pause)}, from {start.isoformat()} to {end.isoformat()} "
                     "(a pause can also mean that the tenant had no new entries)")
    return lines


def check_outside(pkg: dict, directory: Path, trusted) -> tuple[list[str], list[str]]:
    """(failures, lines to print): the package's checkpoint against the copies in `directory`
    (see OUTSIDE in the module docstring). A line that holds "cannot be checked" means that
    this check did not pass, although nothing speaks against the package."""
    sealing = load_sealing()
    section = pkg.get("seal")
    cp = section.get("checkpoint") if isinstance(section, dict) else None
    if not isinstance(cp, dict):
        return [], [f"{CANNOT}: the package carries no checkpoint"]
    try:
        body, signature = sealing.checkpoint_body_of(cp), bytes.fromhex(cp["signature"])
    except (ValueError, KeyError, TypeError):
        return ["the package's checkpoint is malformed"], []
    if not trusted.verify(cp["key_id"], body, signature):
        return ["the package's checkpoint is not signed by a trusted key"], []
    tenant, size, root = cp["tenant_id"], cp["tree_size"], bytes.fromhex(cp["root_hash"])
    objects = Path(directory) / OUTSIDE_OBJECTS
    if objects.is_symlink() or not objects.is_dir():
        return [], [f"{CANNOT}: {directory} has no directory {OUTSIDE_OBJECTS}/ with what you downloaded"]
    listed, no_list = _read_list(Path(directory), hashlib.sha256(tenant.encode("utf-8")).hexdigest()[:32])
    copies, there, left_out, damaged = _copies(objects, tenant, sealing, trusted, listed)
    lines = []
    if left_out["unsigned"]:
        lines.append(f"{left_out['unsigned']} file(s) name this tenant, but no key you trust signed them: left out")
    if left_out["unreadable"]:
        lines.append(f"{left_out['unreadable']} file(s) lie under this tenant's name and are no checkpoint of it: left out")
    if damaged:
        lines.append(f"{CANNOT} completely: the content of {len(damaged)} file(s) does not have the SHA-256 in its "
                     "name: damaged, or not what the courier sent. Left out. What to do: services/ws10-courier/INTERFACE.md, "
                     "An object that does not fit its name")
        lines += [f"  does not fit its name: {ascii(rel)[1:-1]}" for rel in damaged[:20]]       # a version id is any text
        if len(damaged) > 20:
            lines.append(f"  ... and {len(damaged) - 20} more")
    if listed is not None:
        if listed.delete_markers:
            lines.append(f"{listed.delete_markers} delete marker(s) in the bucket's list: somebody deleted there. Locked "
                         "versions stay, download them by their version id")
        missing = _not_there(listed, there)
        if missing:
            lines.append(f"{CANNOT} completely: {missing} version(s) in the bucket's list are not in {OUTSIDE_OBJECTS}/ "
                         "with the size that the list names")
        unlisted = sum(1 for c in copies if c.arrived is None)
        if unlisted:
            lines.append(f"{CANNOT} completely: {unlisted} signed copy or copies are not in the bucket's list, so the list "
                         "and the files do not belong together")
    else:
        lines.append(f"{CANNOT} completely: {no_list}, so nothing shows that the download is complete")
    if not copies:
        return [], [*lines, f"{CANNOT}: no checkpoint of tenant {tenant} that a key you trust signed is in {objects}"]
    failures, gaps = _history(copies, sealing)
    same = [c for c in copies if c.size == size]
    if any(c.root != root for c in same):
        failures.insert(0, f"contradicts the package: a copy outside has the same size {size}, but another root")
    if failures:
        return failures, lines
    sizes = sorted({c.size for c in copies})
    lines.append(f"{len(copies)} signed checkpoint(s) of tenant {tenant}, sizes {sizes[0]} to {sizes[-1]}"
                 + ("" if min(c.prev_size for c in copies if c.size == sizes[0]) == 0 else
                    f"; those before size {sizes[0]} are not there"))
    lines += _arrivals(copies, listed, no_list)
    for a, b in gaps[:5]:
        lines.append(f"{CANNOT} between size {a} and {b}: checkpoints in between are not there (not sent yet, or removed), "
                     "so nothing shows that both belong to one history")
    if len(gaps) > 5:
        lines.append(f"... and {len(gaps) - 5} more gaps")
    if any(c.body == body for c in same):
        lines.append(f"the package's checkpoint (size {size}) is {ALSO_FOUND}")
    elif same:
        lines.append(f"the package's tree (size {size}, same root) is {ALSO_FOUND}, under another checkpoint of that size")
    elif size > sizes[-1]:
        lines.append(f"{CANNOT} yet: the package's checkpoint (size {size}) is newer than the newest copy outside "
                     f"(size {sizes[-1]})")
    else:
        lines.append(f"{CANNOT}: the package's checkpoint (size {size}) is not among the copies, although newer ones are "
                     "there. Nothing shows that they belong to the same history")
    lines.append("This counts against whoever runs the sealer only if they could not change that bucket. No software can "
                 "see that: ask who administers it")
    return [], lines


def verify_file(path: Path, verifier: ModuleType, require_complete: bool = False,
                seals: SealContext | None = None, require_sealed: bool = False,
                outside: Path | None = None) -> tuple[int, list[str]]:
    """(exit code, lines to print) for one file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return 2, [f"ERROR {path}: cannot read: {exc}"]
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError as exc:
        return 2, [f"ERROR {path}: not valid JSON: {exc}"]
    if not isinstance(pkg, dict):
        # evidence_package.verify_evidence_package() raises on a non-object top level
        # (its _verify_chain calls pkg.get); answer with a failure line instead.
        return 1, [f"FAIL  {path}: 1 failure(s)", f"  - package must be a JSON object, got {type(pkg).__name__}"]
    failures = verifier.verify_evidence_package(pkg)
    if failures:
        lines = [f"FAIL  {path}: {len(failures)} failure(s)"]
        lines += [f"  - {f}" for f in failures]
        return 1, lines
    if pkg.get("schema") in (getattr(verifier, "SCHEMA_V2", None), getattr(verifier, "SCHEMA_V3", None)):
        return _verify_v2_file(path, pkg, verifier, require_complete, seals, require_sealed, outside)
    if seals is not None and (seals.trusted is not None or seals.unavailable) or require_sealed:
        return 1, [f"FAIL  {path}: 1 failure(s)",
                   f"  - {pkg.get('schema')} package carries no seals, so a trusted key (or --require-sealed) "
                   "cannot pass it; verify it without one to check its chain only"]
    chain = pkg.get("chain") or {}
    missing, completeness = _completeness(pkg, verifier)
    incomplete = not verifier.is_complete(missing)
    n_bare = len(missing.get("alerts_without_evidence") or [])
    why = f"{missing['count']} referenced event(s) missing, {n_bare} alert(s) citing no event"
    if incomplete and require_complete:
        return 1, [f"FAIL  {path}: incomplete ({why}, --require-complete)", *completeness]
    tag = f" (INCOMPLETE: {why})" if incomplete else ""
    return 0, [
        f"PASS  {path}: package {pkg.get('package_id')}{tag}",
        f"      {chain.get('block_count')} blocks, chain head {str(chain.get('head_hash'))[:16]}..., "
        f"incident {pkg.get('incident_id')}",
        *completeness,
        "      the chained blocks and their chain recompute. NOT hashed, so unverified: tenant_id, "
        "primary_alert_id, built_at_ms, provenance, extra keys.",
        "      Not proof the stored data is unchanged since ingest: no signature or external anchor (see --help).",
        f"      verifier code: {getattr(verifier, '__fengarde_path__', '?')}",
    ]


def _verify_v2_file(path: Path, pkg: dict, verifier: ModuleType, require_complete: bool,
                    seals: SealContext | None, require_sealed: bool,
                    outside: Path | None = None) -> tuple[int, list[str]]:
    chain = pkg.get("chain") or {}
    missing, completeness = _completeness(pkg, verifier)
    code, seal_failures, seal_report = _seal_lines(pkg, verifier, seals, require_sealed)
    if seal_failures:
        return 1, [f"FAIL  {path}: {len(seal_failures)} failure(s)", *[f"  - {f}" for f in seal_failures],
                   *seal_report]
    incomplete = not verifier.is_complete(missing)
    n_bare = len(missing.get("alerts_without_evidence") or [])
    why = f"{missing['count']} referenced event(s) missing, {n_bare} alert(s) citing no event"
    if incomplete and require_complete:
        return 1, [f"FAIL  {path}: incomplete ({why}, --require-complete)", *completeness]
    tag = f" (INCOMPLETE: {why})" if incomplete else ""
    head = "SUPERSEDED" if code == 3 else "PASS "
    if outside is not None:
        if seals is None or seals.trusted is None:
            contradictions: list[str] = []
            found = [f"{CANNOT}: " + (seals.unavailable if seals and seals.unavailable else "no --trusted-key given")]
        else:
            contradictions, found = check_outside(pkg, outside, seals.trusted)
        seal_report += [f"      OUTSIDE: {line}" for line in found]
        if contradictions:
            return 1, [f"FAIL  {path}: {len(contradictions)} failure(s)", *[f"  - outside: {f}" for f in contradictions],
                       *seal_report]
        if any(CANNOT in line for line in found):
            head, code = "SUPERSEDED, NOT CHECKED OUTSIDE" if code == 3 else "NOT CHECKED OUTSIDE", 3
    version = "v3" if pkg.get("schema") == getattr(verifier, "SCHEMA_V3", None) else "v2"
    return code, [
        f"{head} {path}: package {pkg.get('package_id')} ({version}){tag}",
        f"      {chain.get('block_count')} blocks, chain head {str(chain.get('head_hash'))[:16]}..., "
        f"incident {pkg.get('incident_id')}, tenant {pkg.get('tenant_id')}",
        *completeness,
        *seal_report,
        "      the chain recomputes and covers every field (manifest block); unknown keys would fail.",
        f"      verifier code: {getattr(verifier, '__fengarde_path__', '?')}",
    ]


def _seal_context(args) -> SealContext | int:
    hex_keys = list(args.trusted_key or [])
    for f in args.trusted_keys_file or []:
        try:
            hex_keys += read_keys_file(f)
        except (OSError, UnicodeDecodeError) as exc:
            print(f"ERROR cannot read trusted keys file {f}: {exc}")
            return 2
    if not hex_keys:
        return SealContext()
    try:
        trusted = load_trusted_keys(hex_keys)
    except ImportError:
        return SealContext(unavailable="PyCA cryptography is not installed: pip install -e \".[sealed]\"")
    except ValueError as exc:
        print(f"ERROR unusable trusted key: {exc}")
        return 2
    return SealContext(sealing=load_sealing(), trusted=trusted)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fengarde-verify", description=DESCRIPTION, epilog=EPILOG,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("packages", nargs="+", type=Path, metavar="PACKAGE.json",
                        help="exported evidence package file(s)")
    parser.add_argument("--require-complete", action="store_true",
                        help="fail (exit 1) when an event the alerts reference is not in the package, or an "
                             "alert cites no event; events WS-4 did not cite because of its per-alert cap "
                             "(uncited_by_cap) do not fail it")
    parser.add_argument("--trusted-key", action="append", metavar="HEX",
                        help="a trusted Ed25519 public key (64 hex characters, the raw key keygen prints); "
                             "repeat for retired keys. Checks a v2 package's checkpoint signature and proofs")
    parser.add_argument("--trusted-keys-file", action="append", type=Path, metavar="FILE",
                        help="trusted public keys, one 64-hex key per line (# comments allowed)")
    parser.add_argument("--require-sealed", action="store_true",
                        help="fail (exit 1) unless every alert and event block is proven sealed or superseded "
                             "(needs a trusted key; the default once a key is given)")
    parser.add_argument("--allow-unsealed", action="store_true",
                        help="with a trusted key: list pending and unsealed blocks instead of failing them")
    parser.add_argument("--outside", type=Path, metavar="DIR",
                        help="with a trusted key: compare with the copies you downloaded from the courier's bucket, "
                             "DIR/objects/ (all versions) and DIR/versions.json (the bucket's own list)")
    args = parser.parse_args(argv)
    keyed = bool(args.trusted_key or args.trusted_keys_file)
    if args.require_sealed and not keyed:
        parser.error("--require-sealed needs --trusted-key or --trusted-keys-file")
    if args.allow_unsealed and not keyed:
        parser.error("--allow-unsealed only applies with --trusted-key or --trusted-keys-file")
    if args.allow_unsealed and args.require_sealed:
        parser.error("--allow-unsealed and --require-sealed contradict each other")
    if args.outside is not None and not keyed:
        parser.error("--outside needs --trusted-key or --trusted-keys-file")
    if args.outside is not None and not args.outside.is_dir():
        print(f"ERROR --outside {args.outside}: not a directory")
        return 2
    require_sealed = keyed and not args.allow_unsealed
    seals = _seal_context(args)
    if isinstance(seals, int):
        return seals
    verifier = load_verifier()
    worst = 0
    for path in args.packages:
        code, lines = verify_file(path, verifier, require_complete=args.require_complete,
                                  seals=seals, require_sealed=require_sealed, outside=args.outside)
        print(*lines, sep="\n")
        worst = max(worst, code, key=lambda c: _RANK.get(c, 3))
    return worst


if __name__ == "__main__":
    sys.exit(main())
