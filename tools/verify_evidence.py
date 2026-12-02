"""fengarde-verify: check an exported FENGARDE evidence package offline (roadmap R3).

    fengarde-verify package.json [more.json ...]     # after `pip install -e .`
    python tools/verify_evidence.py package.json     # same, without installing

Input is a package JSON file as served by `GET /incidents/{id}/evidence` or written by
`fengarde-demo --evidence-out FILE`. The check is WS-3's own
`verify_evidence_package()` (services/ws3-indexer/evidence_package.py), loaded by file
path: no stack, no network, no bus, no store, no service config. That module imports
only the Python standard library; tools/test_verify_evidence.py enforces both.

What a PASS means, and what it does not (read this before quoting a result):

  PASS  the file is internally consistent: every block's content hash matches its
        content, every block links to the previous one, the chain head and block count
        match, and the package_id names this incident and this content. Changing any
        byte of a block, reordering, dropping or adding blocks, or editing a hash
        after export is detected, and the failure names the block.

  NOT   proof that the stored alerts and events were unchanged since ingest. The
        package is rebuilt from the store on each request and is not signed or
        anchored anywhere outside it, so whoever can change the store, or the file and
        all its hashes together, can produce a new package that also passes. There is
        no signature or external anchor yet (roadmap S1). Use a PASS to show that a
        file you received is the same file, consistent with itself, not that the
        evidence in it is true or complete.

Exit codes: 0 every file passes, 1 at least one file fails verification,
2 a file could not be read or is not JSON.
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
A PASS means the file is internally consistent: content hashes, prev_hash links, chain
head, block count and package_id all recompute. It is NOT proof that the stored alerts
and events were unchanged since ingest: the package is rebuilt from the store on each
request and is not signed or externally anchored (roadmap S1), so a changed store, or
a file re-hashed end to end, yields a package that also passes.

exit codes: 0 all pass, 1 a file fails verification, 2 unreadable file or invalid JSON
"""


def _find_module_file() -> Path:
    """evidence_package.py in the checkout this runs from (the script's own checkout,
    then the current directory), the same lookup fengarde-demo uses."""
    for root in (Path(__file__).resolve().parents[1], Path.cwd()):
        if (root / _REL).is_file():
            return root / _REL
    sys.exit(f"fengarde-verify: run it from a FENGARDE checkout ({_REL.as_posix()} not found)")


def load_verifier() -> ModuleType:
    """Load evidence_package.py by path, without putting services/ on sys.path, so
    nothing else from the services (bus, store, config) can be imported by accident."""
    path = _find_module_file()
    spec = importlib.util.spec_from_file_location("fengarde_evidence_package", path)
    if spec is None or spec.loader is None:
        sys.exit(f"fengarde-verify: cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_file(path: Path, verifier: ModuleType) -> tuple[int, list[str]]:
    """(exit code, lines to print) for one file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return 2, [f"ERROR {path}: cannot read: {exc}"]
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError as exc:
        return 2, [f"ERROR {path}: not valid JSON: {exc}"]
    failures = verifier.verify_evidence_package(pkg)
    if failures:
        lines = [f"FAIL  {path}: {len(failures)} failure(s)"]
        lines += [f"  - {f}" for f in failures]
        return 1, lines
    chain = pkg.get("chain") or {}
    return 0, [
        f"PASS  {path}: package {pkg.get('package_id')}",
        f"      {chain.get('block_count')} blocks, chain head {str(chain.get('head_hash'))[:16]}..., "
        f"incident {pkg.get('incident_id')}",
        "      internally consistent (hash chain). Not proof the stored data is unchanged since "
        "ingest: no signature or external anchor (see --help).",
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fengarde-verify", description=DESCRIPTION, epilog=EPILOG,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("packages", nargs="+", type=Path, metavar="PACKAGE.json",
                        help="exported evidence package file(s)")
    args = parser.parse_args(argv)
    verifier = load_verifier()
    worst = 0
    for path in args.packages:
        code, lines = verify_file(path, verifier)
        print(*lines, sep="\n")
        worst = max(worst, code)
    return worst


if __name__ == "__main__":
    sys.exit(main())
