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
from unittest import mock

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


A = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}
LOCK: dict[str, dict[str, dict]] = {"packages": {"": {}, "node_modules/a": A, "node_modules/b": {"version": "2.0.0-rc.1"}}}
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
    ("a lock file whose project entry is a string", {"packages": {"": "x", "node_modules/a": A}}),
    ("a lock file whose project has a list of dependencies", {"packages": {"": {"dependencies": []}, "node_modules/a": A}}),
    ("a lock file whose project has null dependencies", {"packages": {"": {"dependencies": None}, "node_modules/a": A}}),
):
    code, said, asked = verdict(report(CONTROL, seen=1), lock=lock)
    ok(code == 2 and not asked and "NOT 'no known weaknesses'" in said, f"could not be checked: {what}")

# npm counts an entry it skips, so the totals cannot show these: each entry has to be one that npm asks about.
WEAK = {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}
SCOPED = {"version": "1.0.0+build.5", "resolved": "https://registry.npmjs.org/@s/n/-/n-1.0.0.tgz"}
for what, path, entry, says in (
    ("no version", "node_modules/lodash", {"resolved": WEAK["resolved"]}, "no exact version"),
    ("the version null", "node_modules/lodash", {**WEAK, "version": None}, "no exact version"),
    ("the version 'latest'", "node_modules/lodash", {**WEAK, "version": "latest"}, "no exact version"),
    ("a range", "node_modules/lodash", {**WEAK, "version": "^4.17.20"}, "no exact version"),
    ("a version with a line end", "node_modules/lodash", {**WEAK, "version": "4.17.20\n"}, "no exact version"),
    ("a version with a leading zero", "node_modules/lodash", {**WEAK, "version": "4.17.020"}, "no exact version"),
    ("no version, deep in the tree", "node_modules/a/node_modules/lodash", {}, "no exact version"),
    ("a string instead of a table", "node_modules/lodash", "4.17.20", "not a table"),
    ("a name that is no text", "node_modules/lodash", {**WEAK, "name": 1}, "no valid package name"),
    ("a false version", "node_modules/lodash", {**WEAK, "version": "4.17.21"}, "is downloaded from"),
    ("an alias without its real name", "node_modules/harmless", WEAK, "is downloaded from"),
    ("a scoped name on another package's archive", "node_modules/@x/lodash", WEAK, "is downloaded from"),
    ("an invalid name and the address to match", "node_modules/a2",
     {**WEAK, "name": "z/../lodash", "resolved": "https://registry.npmjs.org/z/../lodash/-/lodash-4.17.20.tgz"},
     "no valid package name"),
    ("an invalid name in its path", "node_modules/z/../lodash", {**WEAK, "name": "lodash"}, "no valid package name"),
    ("an encoded address, which npm reads as a local file", "node_modules/lodash",
     {**WEAK, "resolved": WEAK["resolved"].replace("https", "%68ttps")}, "is downloaded from"),
    ("an encoded letter in the name", "node_modules/lodash",
     {**WEAK, "resolved": WEAK["resolved"].replace("/lodash/", "/%6codash/")}, "is downloaded from"),
    ("a git address", "node_modules/a2", {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/a2.git#1"},
     "is downloaded from"),
    ("an address without TLS", "node_modules/lodash", {**WEAK, "resolved": WEAK["resolved"].replace("https", "http")},
     "is downloaded from"),
    ("another host", "node_modules/lodash", {**WEAK, "resolved": WEAK["resolved"].replace("registry.npmjs.org", "example.org")},
     "is downloaded from"),
    ("another host behind the registry's name", "node_modules/lodash",
     {**WEAK, "resolved": WEAK["resolved"].replace("npmjs.org", "npmjs.org@example.org")}, "is downloaded from"),
    ("another port", "node_modules/lodash", {**WEAK, "resolved": WEAK["resolved"].replace(".org/", ".org:8443/")},
     "is downloaded from"),
    ("more path before the name", "node_modules/lodash", {**WEAK, "resolved": WEAK["resolved"].replace(".org/", ".org/@x/")},
     "is downloaded from"),
    ("a local archive", "node_modules/a2", {"version": "1.0.0", "resolved": "file:a2-1.0.0.tgz"}, "is downloaded from"),
    ("an address that is no text", "node_modules/a2", {"version": "1.0.0", "resolved": True}, "is downloaded from"),
    ("a link to a folder outside", "node_modules/ext", {"link": True, "resolved": "../ext"}, "links to '../ext'"),
    ("a link to a folder the lock file does not know", "node_modules/ext", {"link": True, "resolved": "ext"}, "links to 'ext'"),
):
    code, said, asked = verdict(report(CONTROL, seen=4), lock={"packages": {**LOCK["packages"], path: entry, "../ext": {}}})
    ok(code == 2 and not asked and f"{path} " in said and says in said, f"could not be checked: a package with {what}")
for name in ("lodash", "JSONStream", "@s/n", "@s/_n", "-", "a.b_c-d~1", "x" * 214):
    ok(cna.NAME.fullmatch(name) is not None, f"a valid package name: {name[:20]}")
for name in ("", ".a", "_a", "..", "a/b", "@s", "@s/", "@/n", "@s/.n", "@s/../n", "@s/n/m", "a b", " a", "a\n", "%6codash", "é",
             "node_modules", "Favicon.ico"):
    ok(not cna.NAME.fullmatch(name), f"not a package name: {name!r}")
for what, more in (("an alias that states its name", {"node_modules/l": {**WEAK, "name": "lodash"}}),
                   ("a scoped package, build metadata", {"node_modules/@s/n": SCOPED}),
                   ("a scoped package, encoded address", {"node_modules/@s/n": {**SCOPED, "resolved": SCOPED["resolved"].replace(
                       "@s/n/", "@s%2fn/")}}),
                   ("a workspace", {"node_modules/w": {"link": True, "resolved": "packages/w"}, "packages/w": {}})):
    code, said, _ = verdict(report(CONTROL, seen=3 + len(more)), lock={"packages": {**LOCK["packages"], **more}})
    ok(code == 0, f"a lock file with {what} is checked ({said.strip()[-200:]})")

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

# Two projects: the first is weak, the second is not.
with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
    for file in ("1", "2"):
        (Path(tmp) / file).mkdir()
        (Path(tmp) / file / "package.json").write_text("{}", encoding="utf-8")
        (Path(tmp) / file / "package-lock.json").write_text(json.dumps(LOCK), encoding="utf-8")
    answers = [report({**CONTROL, "a": ["node_modules/a"]}), report(CONTROL)]
    code = cna.check([Path(tmp) / "1", Path(tmp) / "2"], lambda where: answers.pop(0))
ok(code == 1 and not answers, "a clean lock file after a weak one does not wipe out the finding")

# What npm is started with: NODE_ENV=production or an .npmrc would leave these groups out otherwise.
with (mock.patch.object(cna.shutil, "which", return_value="npm"), mock.patch.object(
        cna.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as start_npm):
    cna.run_npm(Path("."))
started = start_npm.call_args.args[0]
for group in ("dev", "optional", "peer"):
    ok(started[:2] == ["npm", "audit"] and f"--include={group}" in started, f"npm is asked about {group} packages too")


def program(files: dict[str, object]) -> tuple[int, str]:
    """The program itself, as CI starts it, in a repository of its own that tracks ``files``; npm is not to be found."""
    with tempfile.TemporaryDirectory() as tmp:
        for file, content in {**files, "tools/check_npm_audit.py": Path(cna.__file__).read_text(encoding="utf-8")}.items():
            (Path(tmp) / file).parent.mkdir(parents=True, exist_ok=True)
            (Path(tmp) / file).write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        subprocess.run(["git", "init", "-q", tmp], check=True)
        subprocess.run(["git", "-C", tmp, "add", "."], check=True)
        start = "import runpy, shutil, sys; shutil.which = lambda *a, **k: None; runpy.run_path(sys.argv[1], run_name='__main__')"
        p = subprocess.run([sys.executable, "-c", start, str(Path(tmp) / "tools/check_npm_audit.py")], capture_output=True,
                           text=True, encoding="utf-8")
        return p.returncode, p.stdout


NEEDS = {"dependencies": {"a": "1.0.0"}}
code, said = program({"p/package.json": NEEDS, "p/package-lock.json": LOCK})
ok(code == 2 and "npm is not installed" in said, "the program's own exit code is the verdict")
code, said = program({"p/package.json": NEEDS, "p/package-lock.json": LOCK, "q/yarn.lock": "x"})
ok(code == 2 and "q/yarn.lock" in said, "the program looks for the lock files it cannot read")
for key in cna.DEPENDENCIES:
    code, said = program({"p/package.json": NEEDS, "p/package-lock.json": LOCK, "q/package.json": {key: {"a": "1.0.0"}}})
    ok(code == 2 and "q/package.json brings in" in said, f"a package.json with {key} and no lock file is red")
WORKSPACE = {"packages": {**LOCK["packages"], "packages/w": {}, "node_modules/w": {"link": True, "resolved": "packages/w"}}}
code, said = program({"p/package.json": NEEDS, "p/package-lock.json": WORKSPACE, "p/packages/w/package.json": NEEDS,
                      "q/package.json": {"type": "module"}})
ok(code == 2 and "npm is not installed" in said, "a workspace is covered by the lock file above it, and no packages need none")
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
