"""Known-weakness check of every npm lock file in the repository, the npm side of CI's ``pip-audit`` job.

``npm audit`` alone can say "found 0 vulnerabilities" and exit 0 without having learned anything: with npm in offline
mode, or when the registry answers with nothing or in a format npm does not know. So no lock file is asked about alone.
Each one is copied to a temporary folder, a package version with published advisories is added to the copy as a control,
and that same answer has to name the control. If it does not, the result is "could not be checked", never "none". The
copy is package.json and package-lock.json only: an .npmrc beside them (offline mode, another registry) has no say.

What one control cannot show: that the registry knows the advisories of every other package. An answer that names the
control and leaves out advisories for others passes here.

Only package-lock.json is read. A tracked lock file of another kind (UNREAD_LOCKS: npm-shrinkwrap, Yarn, pnpm, Bun, Deno)
therefore ends in 2, instead of being passed over.

Any known weakness fails, whatever its severity and in dev packages too: pip-audit draws no line either, the dev
packages build the console that ships, and on 2026-12-25 there were none to excuse.

Exit codes: 0 no known weakness, 1 known weaknesses found, 2 could not be checked, also after an error nobody foresaw
(Python's own exit code for that would be 1). Paths are printed with forward slashes on every system.

Needs npm and the npm registry, so it is a CI job and not part of run_all_tests.sh; its logic is tested there by
tools/test_check_npm_audit.py.

Run: python tools/check_npm_audit.py
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path, PurePath
from typing import Any, Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
CONTROL = ("lodash", "4.17.20")  # GHSA-35jh-r3h4-6jhm (high), fixed in 4.17.21
ALIAS = "npm-audit-control"
UNREAD_LOCKS = ("npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "deno.lock")
CONTROL_PATH = f"node_modules/{ALIAS}"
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


def read_object(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:  # missing, no permission, not UTF-8, not JSON
        why = exc.strerror if isinstance(exc, OSError) else exc  # str(OSError) repeats the path, with backslashes on Windows
        raise CouldNotCheck(f"{path.as_posix()} cannot be read: {why}") from None
    if not isinstance(data, dict):
        raise CouldNotCheck(f"{path.as_posix()} is not a JSON object")
    return data


def with_control(folder: Path, copy: Path) -> int:
    """Write ``folder``'s package files into ``copy`` with the control added; the number of packages npm must look at."""
    name, version = CONTROL
    manifest, lock = (read_object(folder / file) for file in ("package.json", "package-lock.json"))
    packages = lock.get("packages")
    if not isinstance(packages, dict) or not isinstance(packages.get(""), dict):
        raise CouldNotCheck(f"{folder.as_posix()}/package-lock.json has no 'packages' table with the project in it "
                            f"(lockfileVersion {lock.get('lockfileVersion')}); this check needs version 2 or 3")
    locked = sum(1 for path in packages if path)  # the entry with the empty path is the project itself
    if not locked or CONTROL_PATH in packages:
        raise CouldNotCheck(f"{folder.as_posix()}/package-lock.json lists no packages, or already has {CONTROL_PATH}")
    # an alias, so that the control stands beside a lodash of the project's own
    for file, root in (("package.json", manifest), ("package-lock.json", packages[""])):
        dependencies = root.setdefault("dependencies", {})
        if not isinstance(dependencies, dict):
            raise CouldNotCheck(f"{folder.as_posix()}/{file}: the project's 'dependencies' is not a table")
        dependencies[ALIAS] = f"npm:{name}@{version}"
    packages[CONTROL_PATH] = {"name": name, "version": version,
                              "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"}
    (copy / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (copy / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return locked + 1


def audit(folder: Path, run: Run) -> dict[str, Any]:
    """The weaknesses npm reports for ``folder``'s lock file, by package name, from an answer that names the control."""
    with tempfile.TemporaryDirectory() as tmp:
        expected = with_control(folder, Path(tmp))
        code, out, err = run(Path(tmp))
    said = (err.strip() or out.strip())[-600:]
    try:
        report = json.loads(out)
        found, total = report["vulnerabilities"], report["metadata"]["vulnerabilities"]["total"]
        seen = report["metadata"]["dependencies"]["total"]
        where = {name: set(v["nodes"]) for name, v in found.items()}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise CouldNotCheck(f"npm audit gave no report we can read (exit {code}): {said}") from None
    if CONTROL_PATH not in where.get(CONTROL[0], set()):
        raise CouldNotCheck(f"npm audit does not name {' '.join(CONTROL)}, which has published advisories and was added "
                            "to the lock file: no advisory data is reaching it, so its 'none' means nothing. If that advisory "
                            "was withdrawn, choose another CONTROL")
    if total != len(found) or code == 0:
        raise CouldNotCheck(f"npm audit contradicts itself: exit {code}, total {total}, {sorted(found)}")
    if seen != expected:
        raise CouldNotCheck(f"npm audit looked at {seen} packages, the lock file with the control has {expected}")
    return {name: v for name, v in found.items() if where[name] != {CONTROL_PATH}}


def tracked(*names: str) -> list[Path]:
    """Every tracked file with one of these names, in any folder."""
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True, encoding="utf-8")
    return [ROOT / line for line in out.stdout.split("\0") if line.rpartition("/")[2] in names]


def lock_folders() -> list[Path]:
    return [path.parent for path in tracked("package-lock.json")]


def lines(found: dict[str, Any]) -> list[str]:
    out = []
    try:
        for name, v in sorted(found.items()):
            # "via" holds the advisories, or the name of the package that brings the weakness in.
            why = [f"{a['title']} {a['url']}" if isinstance(a, dict) else f"through {a}" for a in v["via"]]
            out.append(f"  {name} {v['range']} [{v['severity']}] {'; '.join(why)}")
    except (KeyError, TypeError):
        raise CouldNotCheck(f"npm audit names {', '.join(sorted(found))}, in a format this check cannot read") from None
    return out


def check(folders: list[Path], run: Run, unread: Sequence[PurePath] = ()) -> int:
    if unread:
        print("[FAIL] could not be checked: this check reads package-lock.json only, not "
              + ", ".join(p.as_posix() for p in unread))
        return 2
    if not folders:
        print("[FAIL] could not be checked: no package-lock.json is tracked")
        return 2
    weak = 0
    try:
        for folder in folders:
            found = audit(folder, run)
            print(f"=== {folder.as_posix()}/package-lock.json: {len(found)} package(s) with a known weakness; "
                  f"the added {' '.join(CONTROL)} was reported")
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


def main() -> int:
    try:
        return check(lock_folders(), run_npm, tracked(*UNREAD_LOCKS))
    except Exception as exc:  # Python would exit with 1, which means "weaknesses found" here
        traceback.print_exc()
        print(f"[FAIL] could not be checked, this is NOT 'no known weaknesses': {type(exc).__name__}: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
