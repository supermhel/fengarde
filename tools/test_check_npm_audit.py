"""tools/check_npm_audit.py: a finding is red, and "npm learned nothing" is never read as "no weaknesses".

Zero infra: npm is replaced by a function, so neither npm nor the registry is needed. The answers are the shapes npm
10.9 gave on 2026-12-25, for a real finding, an unreachable registry, offline mode and an empty registry answer.

Run: python tools/test_check_npm_audit.py
"""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path, PureWindowsPath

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


LOCK: dict[str, dict[str, dict]] = {"packages": {"": {}, "node_modules/a": {}, "node_modules/b": {}}}
CONTROL = {"lodash": [cna.CONTROL_PATH]}


def report(found: dict[str, list[str]], seen: int = 3, code: int = 1, **change) -> tuple[int, str, str]:
    """npm's answer that names ``found`` (package: where it is installed) after looking at ``seen`` packages."""
    weak = {n: {"severity": "high", "range": "<=4.17.20", "via": [ADVISORY, "other"], "nodes": nodes, **change}
            for n, nodes in found.items()}
    meta = {"vulnerabilities": {"total": len(weak)}, "dependencies": {"total": seen}}
    return code, json.dumps({"auditReportVersion": 2, "vulnerabilities": weak, "metadata": meta}), ""


def verdict(answer: tuple[int, str, str], lock=LOCK) -> tuple[int, str, list[dict]]:
    """check() on one project with two locked packages and an .npmrc; also what npm was asked."""
    asked: list[dict] = []

    def npm(where: Path) -> tuple[int, str, str]:
        asked.append({p.name: json.loads(p.read_text(encoding="utf-8")) for p in where.iterdir()})
        return answer

    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "package.json").write_text('{"name": "x"}', encoding="utf-8")
        (folder / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        (folder / ".npmrc").write_text("offline=true\n", encoding="utf-8")
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = cna.check([folder], npm)
        unchanged = json.loads((folder / "package-lock.json").read_text(encoding="utf-8")) == lock
    if not unchanged:
        ok(False, "the project's own lock file is left alone")
    return code, said.getvalue(), asked


code, said, asked = verdict(report(CONTROL))
ok(code == 0 and "[OK]" in said, "a clean lock file passes when the same answer names the control")
ok(len(asked) == 1 and set(asked[0]) == {"package.json", "package-lock.json"}
   and set(asked[0]["package-lock.json"]["packages"]) == {*LOCK["packages"], cna.CONTROL_PATH},
   "one question holds the project's packages and the control, and the folder's .npmrc has no say in it")
code, said, _ = verdict(report({**CONTROL, "a": ["node_modules/a"]}))
ok(code == 1 and "GHSA-35jh-r3h4-6jhm" in said and "through other" in said and "  a <=" in said and "  lodash" not in said,
   "a finding fails and names its advisory, without the control")
code, said, _ = verdict(report({"lodash": ["node_modules/lodash", cna.CONTROL_PATH]}))
ok(code == 1 and "  lodash" in said, "a weak lodash of the project's own is a finding, not taken for the control")

NONE = json.loads(report({})[1])
for what, answer in (
    ("offline mode, or a registry that answers {}, null or [] (the control is not named)", report({}, code=0)),
    ("only the project's own lodash is named, not the control", report({"lodash": ["node_modules/lodash"]})),
    ("an unreachable registry", (1, '{"message": "request to https://registry.npmjs.org/ failed", "error": {}}',
                                 "npm error audit endpoint returned an error")),
    ("output that is not JSON", (0, "found 0 vulnerabilities", "")),
    ("null instead of a report", (0, "null", "")),
    ("a list of weaknesses instead of a table", (1, json.dumps({**NONE, "vulnerabilities": []}), "")),
    ("an exit code that contradicts the report", report(CONTROL, code=0)),
    ("packages left out of the audit", report(CONTROL, seen=2)),
    ("a finding without its places", report({**CONTROL, "a": ["node_modules/a"]}, nodes=None)),
    ("a finding whose advisory has a new format", report({**CONTROL, "a": ["node_modules/a"]}, via=[{"name": "x"}])),
    ("a finding whose advisories are missing", report({**CONTROL, "a": ["node_modules/a"]}, via=None)),
):
    code, said, _ = verdict(answer)
    ok(code == 2 and "NOT 'no known weaknesses'" in said and "[OK]" not in said, f"could not be checked: {what}")
    if "not named" in what:
        ok("choose another CONTROL" in said, "the message says what to do if the control's advisory was withdrawn")
for what, lock in (
    ("a lock file that lists no packages", {"packages": {"": {}}}),
    ("a lock file of version 1", {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}}}),
    ("a lock file without the project's own entry", {"packages": {"node_modules/a": {}}}),
    ("a lock file that is a list", []),
    ("a lock file whose project entry is a string", {"packages": {"": "x", "node_modules/a": {}}}),
    ("a lock file whose project has a list of dependencies", {"packages": {"": {"dependencies": []}, "node_modules/a": {}}}),
    ("a lock file whose project has null dependencies", {"packages": {"": {"dependencies": None}, "node_modules/a": {}}}),
):
    code, said, asked = verdict(report(CONTROL, seen=1), lock=lock)
    ok(code == 2 and not asked and "NOT 'no known weaknesses'" in said, f"could not be checked: {what}")
for what, files in (("a missing lock file", {"package.json": b"{}"}),
                    ("a missing package.json", {"package-lock.json": json.dumps(LOCK).encode()}),
                    ("a lock file that is not JSON", {"package.json": b"{}", "package-lock.json": b"<<<<<<< HEAD"}),
                    ("a lock file that is not text", {"package.json": b"{}", "package-lock.json": b"\xff\xfe\x00"})):
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
        for file, content in files.items():
            (Path(tmp) / file).write_bytes(content)
        code = cna.check([Path(tmp)], lambda where: report(CONTROL))
    ok(code == 2 and "cannot be read" in out.getvalue() and "\\" not in out.getvalue().split("cannot be read")[0],
       f"could not be checked: {what}")
for value in ("null", "[]", '"x"', "1"):
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
        (Path(tmp) / "package.json").write_text(f'{{"dependencies": {value}}}', encoding="utf-8")
        (Path(tmp) / "package-lock.json").write_text(json.dumps(LOCK), encoding="utf-8")
        code = cna.check([Path(tmp)], lambda where: report(CONTROL))
    ok(code == 2 and "/package.json: the project's 'dependencies' is not a table" in out.getvalue(),
       f"could not be checked: a package.json with \"dependencies\": {value}")

with contextlib.redirect_stdout(io.StringIO()):
    ok(cna.check([], lambda where: report(CONTROL)) == 2, "no lock file at all is not a pass")
ok({p.relative_to(ROOT).as_posix() for p in cna.lock_folders()} >= {"services/ws7-dashboard/app", "tools/console_e2e"},
   "the console's lock file and the console test's lock file are both covered")
with contextlib.redirect_stdout(io.StringIO()) as out:
    code = cna.check(cna.lock_folders(), lambda where: report(CONTROL), [PureWindowsPath(r"C:\r\x\yarn.lock")])
ok(code == 2 and "C:/r/x/yarn.lock" in out.getvalue(),
   "a lock file this check does not read is red, not passed over; its path has forward slashes, on Windows too")
real_root = cna.ROOT
with tempfile.TemporaryDirectory() as tmp:
    cna.ROOT = Path(tmp)
    subprocess.run(["git", "init", "-q", tmp], check=True)
    for file in ("npm-shrinkwrap.json", "a/yarn.lock", "a/b/pnpm-lock.yaml", "bun.lock", "a/bun.lockb", "b/deno.lock",
                 "a/package-lock.json", "a/not-yarn.lock"):
        (Path(tmp) / file).parent.mkdir(parents=True, exist_ok=True)
        (Path(tmp) / file).write_text("x", encoding="utf-8")
    subprocess.run(["git", "-C", tmp, "add", "."], check=True)
    ok({p.name for p in cna.tracked(*cna.UNREAD_LOCKS)} == set(cna.UNREAD_LOCKS) == {
        "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "deno.lock"}
       and cna.lock_folders() == [Path(tmp) / "a"], "lock files are found by exact name, at the root and in folders")
    cna.ROOT = Path(tmp) / "missing"
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
        code = cna.main()
    ok(code == 2 and "NOT 'no known weaknesses'" in out.getvalue(), "an error nobody foresaw ends in 2, not in Python's 1")
    cna.ROOT = real_root

workflow = yaml.safe_load((ROOT / ".github/workflows/npm-audit.yml").read_text(encoding="utf-8"))
job = workflow["jobs"]["npm-audit"]
steps = [s for s in job["steps"] if "check_npm_audit.py" in s.get("run", "")]
ok([s["run"].strip() for s in steps] == ["python tools/check_npm_audit.py"]
   and not any("continue-on-error" in x or "if" in x for x in (job, *steps)),
   "npm-audit.yml runs the check, and nothing there swallows its exit code")
ok({"pull_request", "push", "schedule"} <= set(workflow[True]), "it runs on pull requests, on main and on a schedule")

if failures:
    print(f"{len(failures)} check(s) failed")
    sys.exit(1)
print("ALL TESTS PASS")
