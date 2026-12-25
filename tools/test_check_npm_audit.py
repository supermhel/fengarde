"""tools/check_npm_audit.py: a finding is red, and "npm learned nothing" is never read as "no weaknesses".

Zero infra: npm is replaced by a function, so neither npm nor the registry is needed. The answers are the shapes npm
10.9 gave on 2026-12-25, for a real finding, an unreachable registry, offline mode and an empty registry answer.

Run: python tools/test_check_npm_audit.py
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_npm_audit as cna  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ADVISORY = {"title": "Command Injection in lodash", "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}
failures: list[str] = []


def ok(cond: bool, what: str) -> None:
    print(("[OK] " if cond else "[FAIL] ") + what)
    if not cond:
        failures.append(what)


def report(names: tuple[str, ...], seen: int) -> tuple[int, str, str]:
    found = {n: {"severity": "high", "range": "<=4.17.20", "via": [ADVISORY, "other"]} for n in names}
    meta = {"vulnerabilities": {"total": len(found)}, "dependencies": {"total": seen}}
    return int(bool(found)), json.dumps({"auditReportVersion": 2, "vulnerabilities": found, "metadata": meta}), ""


def verdict(project, control=report(("lodash",), 1)) -> tuple[int, str]:
    """check() on one project with two locked packages; ``control`` answers for the known-weak lock file."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "package-lock.json").write_text(
            json.dumps({"packages": {"": {}, "node_modules/a": {}, "node_modules/b": {}}}), encoding="utf-8")
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = cna.check([folder], lambda where: project if where == folder else control)
        return code, said.getvalue()


CLEAN = report((), 2)
UNREACHABLE = (1, '{"message": "request to https://registry.npmjs.org/ failed", "error": {}}',
               "npm error audit endpoint returned an error")

code, said = verdict(CLEAN)
ok(code == 0 and "[OK]" in said, "a clean lock file with a working control passes")
code, said = verdict(report(("a",), 2))
ok(code == 1 and "GHSA-35jh-r3h4-6jhm" in said and "through other" in said, "a finding fails and names its advisory")

for what, project, control in (
    ("offline mode or an empty registry answer (the control is not reported)", CLEAN, report((), 1)),
    ("an unreachable registry, at the control", CLEAN, UNREACHABLE),
    ("an unreachable registry, after the control", UNREACHABLE, report(("lodash",), 1)),
    ("output that is not JSON", (0, "found 0 vulnerabilities", ""), report(("lodash",), 1)),
    ("an exit code that contradicts the report", (1, CLEAN[1], ""), report(("lodash",), 1)),
    ("packages left out of the audit", report((), 1), report(("lodash",), 1)),
):
    code, said = verdict(project, control)
    ok(code == 2 and "NOT 'no known weaknesses'" in said and "[OK]" not in said, f"could not be checked: {what}")

with contextlib.redirect_stdout(io.StringIO()):
    ok(cna.check([], lambda where: CLEAN) == 2, "no lock file at all is not a pass")
ok({p.relative_to(ROOT).as_posix() for p in cna.lock_folders()} >= {"services/ws7-dashboard/app", "tools/console_e2e"},
   "the console's lock file and the console test's lock file are both covered")

job = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"].get("npm-audit", {})
steps = [s for s in job.get("steps", []) if "check_npm_audit.py" in s.get("run", "")]
ok([s["run"].strip() for s in steps] == ["python tools/check_npm_audit.py"]
   and not any("continue-on-error" in x or "if" in x for x in (job, *steps)),
   "ci.yml runs the check in the job npm-audit, and nothing there swallows its exit code")

if failures:
    print(f"{len(failures)} check(s) failed")
    sys.exit(1)
print("ALL TESTS PASS")
