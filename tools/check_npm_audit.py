"""Known-weakness check of every npm lock file in the repository, the npm side of CI's ``pip-audit`` job.

``npm audit`` alone can say "found 0 vulnerabilities" and exit 0 without having learned anything: with npm in offline
mode, or when the registry answers with an empty body. So the run starts with a control, a lock file that names a
package version with published advisories. If npm does not report it, the result is "could not be checked", never "none".

Any known weakness fails, whatever its severity and in dev packages too: pip-audit draws no line either, the dev
packages build the console that ships, and on 2026-12-25 there were none to excuse.

Exit codes: 0 no known weakness, 1 known weaknesses found, 2 could not be checked. Needs npm and the npm registry, so
it is a CI job and not part of run_all_tests.sh; its logic is tested there by tools/test_check_npm_audit.py.

Run: python tools/check_npm_audit.py
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
CONTROL = ("lodash", "4.17.20")  # GHSA-35jh-r3h4-6jhm (high), fixed in 4.17.21
# Dev, optional and peer packages are named, so that NODE_ENV=production or an .npmrc cannot leave them out.
ARGS = ["audit", "--package-lock-only", "--json", "--audit-level=info",
        "--include=dev", "--include=optional", "--include=peer"]
Run = Callable[[Path], "tuple[int, str, str]"]


class CouldNotCheck(Exception):
    """npm gave no answer that says anything about the packages."""


def run_npm(folder: Path) -> tuple[int, str, str]:
    npm = shutil.which("npm")  # npm.cmd on Windows, which subprocess does not find by the bare name
    if npm is None:
        raise CouldNotCheck("npm is not installed")
    try:
        p = subprocess.run([npm, *ARGS], cwd=folder, capture_output=True, text=True, encoding="utf-8", timeout=300)
    except subprocess.TimeoutExpired:
        raise CouldNotCheck("npm audit gave no answer within 300 s") from None
    return p.returncode, p.stdout, p.stderr


def audit(folder: Path, run: Run) -> dict[str, Any]:
    """The weaknesses npm reports for ``folder``'s lock file, by package name."""
    code, out, err = run(folder)
    said = (err.strip() or out.strip())[-600:]
    try:
        report = json.loads(out)
        found, total = report["vulnerabilities"], report["metadata"]["vulnerabilities"]["total"]
        seen = report["metadata"]["dependencies"]["total"]
    except (ValueError, KeyError, TypeError):
        raise CouldNotCheck(f"npm audit gave no report (exit {code}): {said}") from None
    if not isinstance(found, dict) or total != len(found) or (code == 0) != (not found):
        raise CouldNotCheck(f"npm audit contradicts itself: exit {code}, total {total}, {found!r:.200}")
    lock = json.loads((folder / "package-lock.json").read_text(encoding="utf-8"))
    locked = sum(1 for path in lock["packages"] if path)  # the entry with the empty path is the project itself
    if not locked or seen != locked:
        raise CouldNotCheck(f"npm audit looked at {seen} packages, the lock file has {locked}")
    return found


def control(run: Run) -> None:
    """Raise unless npm reports the known-weak package, i.e. unless real advisory data is reaching it."""
    name, version = CONTROL
    root = {"name": "npm-audit-control", "version": "0.0.0", "dependencies": {name: version}}
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "package.json").write_text(json.dumps(root), encoding="utf-8")
        (Path(tmp) / "package-lock.json").write_text(json.dumps({
            "name": root["name"], "version": root["version"], "lockfileVersion": 3, "requires": True,
            "packages": {"": root, f"node_modules/{name}": {"version": version}}}), encoding="utf-8")
        if name not in audit(Path(tmp), run):
            raise CouldNotCheck(f"npm audit does not report {name} {version}, which has published advisories: "
                                "no advisory data is reaching it, so its 'none' means nothing")
    print(f"control: {name} {version} is reported, advisory data is reaching npm")


def lock_folders() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "*package-lock.json"], cwd=ROOT, check=True, capture_output=True, text=True)
    return [(ROOT / line).parent for line in out.stdout.splitlines()]


def lines(found: dict[str, Any]) -> list[str]:
    out = []
    for name, v in sorted(found.items()):
        # "via" holds the advisories, or the name of the package that brings the weakness in.
        why = [f"{a['title']} {a['url']}" if isinstance(a, dict) else f"through {a}" for a in v["via"]]
        out.append(f"  {name} {v['range']} [{v['severity']}] {'; '.join(why)}")
    return out


def check(folders: list[Path], run: Run) -> int:
    if not folders:
        print("[FAIL] could not be checked: no package-lock.json is tracked")
        return 2
    weak = 0
    try:
        control(run)
        for folder in folders:
            found = audit(folder, run)
            print(f"=== {folder.as_posix()}/package-lock.json: {len(found)} package(s) with a known weakness")
            print("\n".join(lines(found)), end="\n" if found else "")
            weak += len(found)
    except CouldNotCheck as exc:
        print(f"[FAIL] could not be checked, this is NOT 'no known weaknesses': {exc}")
        return 2
    if weak:
        print("[FAIL] known weaknesses in the npm packages. `npm audit fix --package-lock-only` in the folder raises the "
              "lock within the allowed ranges; exact pins in package.json are raised by hand.")
        return 1
    print(f"[OK] no known weakness in {len(folders)} npm lock file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(check(lock_folders(), run_npm))
