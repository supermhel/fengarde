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

Exit codes: 0 every file passes, 1 at least one file fails verification (or is
incomplete under --require-complete), 2 a file could not be read or is not JSON.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

_REL = Path("services") / "ws3-indexer" / "evidence_package.py"

DESCRIPTION = "Check an exported FENGARDE evidence package offline (hash-chain consistency only)."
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

exit codes: 0 all pass, 1 a file fails verification (or is incomplete under
--require-complete), 2 unreadable file or invalid JSON
"""


def _find_module_file() -> Path:
    """evidence_package.py in the checkout this script lives in (the documented
    `pip install -e .` case). Only if that fails (a non-editable install) is the
    current directory tried, with a warning, because the code found there is what
    judges the file: never run that fallback inside a folder you do not trust."""
    own = Path(__file__).resolve().parents[1] / _REL
    if own.is_file():
        return own
    cwd = Path.cwd() / _REL
    if cwd.is_file():
        print(f"fengarde-verify: WARNING: not in a checkout; using the verifier code at {cwd} "
              "from the current directory. Only do this in a FENGARDE clone you trust.", file=sys.stderr)
        return cwd
    sys.exit(f"fengarde-verify: run it from a FENGARDE checkout ({_REL.as_posix()} not found)")


def load_verifier() -> ModuleType:
    """Load evidence_package.py by path, without putting services/ on sys.path, so
    nothing else from the services (bus, store, config) can be imported by accident."""
    path = _find_module_file()
    spec = importlib.util.spec_from_file_location("fengarde_evidence_package", path)
    if spec is None or spec.loader is None:
        sys.exit(f"fengarde-verify: cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    module.__fengarde_path__ = str(path)  # type: ignore[attr-defined]
    spec.loader.exec_module(module)
    return module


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


def verify_file(path: Path, verifier: ModuleType, require_complete: bool = False) -> tuple[int, list[str]]:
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fengarde-verify", description=DESCRIPTION, epilog=EPILOG,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("packages", nargs="+", type=Path, metavar="PACKAGE.json",
                        help="exported evidence package file(s)")
    parser.add_argument("--require-complete", action="store_true",
                        help="fail (exit 1) when an event the alerts reference is not in the package, or an "
                             "alert cites no event; events WS-4 did not cite because of its per-alert cap "
                             "(uncited_by_cap) do not fail it")
    args = parser.parse_args(argv)
    verifier = load_verifier()
    worst = 0
    for path in args.packages:
        code, lines = verify_file(path, verifier, require_complete=args.require_complete)
        print(*lines, sep="\n")
        worst = max(worst, code)
    return worst


if __name__ == "__main__":
    sys.exit(main())
