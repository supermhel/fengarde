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
        event at all. So is an incident that a cap cut: it reached WS-8's member cap (older
        alerts are no longer named), older alerts are missing although it does not say so (a tactic
        has no listed alert, or the incident spans 24 h or more and no listed alert has its first
        time), or WS-4's per-alert cap left events uncited. Below 24 h, a first time earlier than every
        listed alert is a note, not a verdict. This is a guess from what is left: WS-8 drops alerts by
        the time it processed them, after CORRELATION_HORIZON_SECONDS, which this tool does not know.
        `--require-complete` turns each of these into a failure. The list is recomputed from the chained alert and event blocks, so an
        edited `missing_events` field in the package fails verification (roadmap S11).
        Alerts the incident block names and the package does not hold are INCOMPLETE too
        (`missing_alerts`, a field only such a v2/v3 package has; an older verifier refuses
        it). The incident block is not sealed, so this goes only as far as that document.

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
        (tenant_id, primary_alert_id, built_at_ms, provenance, missing_events,
        missing_alerts) and the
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

  UNVERIFIED, INVALID  what WS-3 wrote when it built the package and could not check the
        checkpoint's signature or prove the version the newest (unverified), or checked and
        refused the proof or the signature (invalid). Both keep their proofs, and with a
        pinned key they are checked here as sealed blocks (as superseded ones when they
        name a newer version): your key decides, not WS-3's.

  NOT   detected: a change made before the document's checkpoint was signed; a source that
        lied; whoever holds the signing key and can rewrite the checkpoint store (the
        package says so when the store is "local, not write-once"); and, for a block
        listed NEWEST NOT PROVEN (accepted only with --allow-unsealed), a newer version
        sealed in a leaf WS-10 holds no input for. "Newest" means newest as of the cited
        checkpoint: a genuine older package still passes as of its own checkpoint time.

Exit codes: 0 every file passes, 1 at least one file fails verification (or is
incomplete under --require-complete, or not fully sealed with a pinned key and without
--allow-unsealed, or is a v1 package checked with a pinned key),
2 a file could not be read or is not JSON (or a trusted key is unusable), 3 nothing
fails but a v2 package holds a superseded block. With several files the worst wins,
in the order 2, 1, 3, 0.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

_REL = Path("services") / "ws3-indexer" / "evidence_package.py"
_REL_SEALING = Path("services") / "shared" / "sealing.py"
_REL_TRUST = Path("services") / "shared" / "ed25519_trust.py"
_RANK = {0: 0, 3: 1, 1: 2, 2: 3}             # worst-wins order of the exit codes

DESCRIPTION = ("Check an exported FENGARDE evidence package offline: hash-chain consistency, and for a v2 "
               "package with --trusted-key, the signed seal of its alert and event blocks.")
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
events, missing member alerts, alerts that cite no event, and an incident that was cut (WS-8's member cap or
24 h window, WS-4's per-alert cap) are listed as INCOMPLETE (--require-complete makes that a failure).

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

exit codes: 0 all pass, 1 a file fails verification (or is incomplete under
--require-complete, or not fully sealed with a pinned key and without --allow-unsealed,
or is a v1 package checked with a pinned key), 2 unreadable file,
invalid JSON or unusable trusted key, 3 nothing fails but a block is superseded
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


def _completeness(pkg: dict, verifier: ModuleType) -> tuple[bool, str, list[str]]:
    """(incomplete, why, report lines). Missing member alerts and events are recomputed from the
    chained blocks (never read from the file's own fields)."""
    missing = verifier.missing_events_of(pkg.get("blocks"))
    gone = verifier.missing_alerts_of(pkg.get("blocks"))
    bare = missing.get("alerts_without_evidence") or []
    cut = verifier.cut_of(pkg.get("blocks"))
    complete = verifier.is_complete(missing, gone) and not verifier.is_cut(cut)
    why = f"{missing['count']} referenced event(s) missing, {len(bare)} alert(s) citing no event"
    if gone:
        why += f", {len(gone)} member alert(s) missing"
    if cut["member_cap_reached"]:
        why += ", incident cut at its member cap"
    if cut["older_alerts_missing"]:
        why += ", older alerts missing"
    if cut["uncited_events"]:
        why += f", up to {cut['uncited_events']} event(s) not cited"
    lines: list[str] = []
    if complete:
        lines.append("      complete: every alert cites at least one event, and every event the alerts "
                     "reference is in the package")
    if gone:
        lines.append(f"      INCOMPLETE: {len(gone)} alert(s) the incident names are not in the package: "
                     + ", ".join(gone[:10]) + (" ..." if len(gone) > 10 else ""))
    if missing["count"]:
        shown = ", ".join(missing["event_ids"][:10]) + (" ..." if missing["count"] > 10 else "")
        lines.append(f"      INCOMPLETE: {missing['count']} event(s) the alerts reference are not in the package "
                     "(aged out by retention, never stored, or not found): " + shown)
        lines += [f"        alert {m['alert_id']}: {len(m['event_ids'])} missing" for m in missing["by_alert"]]
    if bare:
        lines.append(f"      INCOMPLETE: {len(bare)} alert(s) cite no event at all")
        lines += [f"        alert {b['alert_id']}: {b['reason']}" for b in bare]
    lines += [f"      note: {n}" for n in verifier.incident_notes(pkg.get("blocks"))]
    if cut["member_cap_reached"]:
        lines.append(f"      INCOMPLETE: the incident was cut at its member cap: {cut['alerts_kept']} alert(s) kept, "
                     "older ones are not named and not in the package")
    if cut["older_alerts_missing"]:
        lines.append("      INCOMPLETE: the incident was cut: older alerts are missing (no listed alert carries its first "
                     "time or each of its tactics)")
    if cut["uncited_events"]:
        lines.append(f"      INCOMPLETE: the incident was cut by WS-4's per-alert cap: up to {cut['uncited_events']} "
                     "further contributing event(s) were not cited, so the package cannot name them")
    return not complete, why, lines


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
                     f"{counts.get('pending', 0)} pending, {counts.get('unsealed', 0)} unsealed, "
                     f"{counts.get('unverified', 0)} unverified, {counts.get('invalid', 0)} invalid. Nothing about "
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


def verify_file(path: Path, verifier: ModuleType, require_complete: bool = False,
                seals: SealContext | None = None, require_sealed: bool = False) -> tuple[int, list[str]]:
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
        return _verify_v2_file(path, pkg, verifier, require_complete, seals, require_sealed)
    if seals is not None and (seals.trusted is not None or seals.unavailable) or require_sealed:
        return 1, [f"FAIL  {path}: 1 failure(s)",
                   f"  - {pkg.get('schema')} package carries no seals, so a trusted key (or --require-sealed) "
                   "cannot pass it; verify it without one to check its chain only"]
    chain = pkg.get("chain") or {}
    incomplete, why, completeness = _completeness(pkg, verifier)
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
                    seals: SealContext | None, require_sealed: bool) -> tuple[int, list[str]]:
    chain = pkg.get("chain") or {}
    incomplete, why, completeness = _completeness(pkg, verifier)
    code, seal_failures, seal_report = _seal_lines(pkg, verifier, seals, require_sealed)
    if seal_failures:
        return 1, [f"FAIL  {path}: {len(seal_failures)} failure(s)", *[f"  - {f}" for f in seal_failures],
                   *seal_report]
    if incomplete and require_complete:
        return 1, [f"FAIL  {path}: incomplete ({why}, --require-complete)", *completeness]
    tag = f" (INCOMPLETE: {why})" if incomplete else ""
    head = "SUPERSEDED" if code == 3 else "PASS "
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
                        help="fail (exit 1) when an event the alerts reference or an alert the incident "
                             "names is not in the package, an alert cites no event, or the incident was cut "
                             "(member cap, older alerts missing, or events WS-4 did not cite)")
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
    args = parser.parse_args(argv)
    keyed = bool(args.trusted_key or args.trusted_keys_file)
    if args.require_sealed and not keyed:
        parser.error("--require-sealed needs --trusted-key or --trusted-keys-file")
    if args.allow_unsealed and not keyed:
        parser.error("--allow-unsealed only applies with --trusted-key or --trusted-keys-file")
    if args.allow_unsealed and args.require_sealed:
        parser.error("--allow-unsealed and --require-sealed contradict each other")
    require_sealed = keyed and not args.allow_unsealed
    seals = _seal_context(args)
    if isinstance(seals, int):
        return seals
    verifier = load_verifier()
    worst = 0
    for path in args.packages:
        code, lines = verify_file(path, verifier, require_complete=args.require_complete,
                                  seals=seals, require_sealed=require_sealed)
        print(*lines, sep="\n")
        worst = max(worst, code, key=lambda c: _RANK.get(c, 3))
    return worst


if __name__ == "__main__":
    sys.exit(main())
