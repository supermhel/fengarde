#!/usr/bin/env python3
"""tools/check_console_build.py: the demo console builds, a broken build is red, and the site is complete.

Runs the real build (Node and npm are needed, as for the console's type check in the same gate tier), then plants
defects in copies of it. Also checks that pages.yml publishes only the newest commit of main
and builds on every pull request.
"""
from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_console_build as ccb  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def main_with(build) -> tuple[int, str]:
    """main() with another build step; its exit code and output."""
    real, said = ccb.build, io.StringIO()
    ccb.build = build
    try:
        with contextlib.redirect_stdout(said):
            return ccb.main([]), said.getvalue()
    finally:
        ccb.build = real


with tempfile.TemporaryDirectory() as td:
    tmp = Path(td)

    # --- the real site -----------------------------------------------------------------------------------------
    site = tmp / "site"
    check(ccb.main(["--site", str(site)]) == 0, "the repository's site builds and passes")
    good = site / "console"
    built = {p.relative_to(site).as_posix() for p in site.rglob("*") if p.is_file()}
    pages = {p.removeprefix("docs/") for p in ccb.tracked("docs")}
    check(pages <= built, f"every tracked file under docs/ is in the site (missing: {sorted(pages - built)[:5]})")
    check(all(p.startswith("console/") for p in built - pages - {"console.build-stamp"}),
          "nothing else is in the site but the console and its stamp")
    check((site / "index.html").read_bytes() == (ccb.ROOT / "docs/index.html").read_bytes(), "pages are copied unchanged")
    lines = (site / "console.build-stamp").read_text(encoding="utf-8").splitlines()
    check(any(x.startswith("input ") and x.endswith("/package-lock.json") for x in lines)
          and sum(x.startswith("output ") for x in lines) == sum(p.startswith("console/") for p in built),
          "the stamp lists the lock file as an input and every built file")
    check(ccb.main(["--site", str(site)]) == 1, "a folder that is not empty is refused, old files cannot be published")

    # --- defects in a build ------------------------------------------------------------------------------------
    def planted(change) -> tuple[int, str]:
        def fake(out: Path) -> None:
            shutil.copytree(good, out)
            change(out)
        return main_with(fake)

    def edit(path: Path, old: str, new: str) -> None:
        text = path.read_text(encoding="utf-8")
        assert old in text, (path.name, old)
        path.write_text(text.replace(old, new), encoding="utf-8")

    def one(out: Path, pattern: str) -> Path:
        return next(iter(sorted((out / "assets").glob(pattern))))

    check(planted(lambda out: None)[0] == 0, "control: an untouched copy of the build passes")
    for what, change, want in (
        ("no page", lambda out: (out / "index.html").unlink(), "no index.html"),
        ("a missing script", lambda out: one(out, "index-*.js").unlink(), "was not built"),
        ("a missing chunk that only the script names", lambda out: one(out, "adapter-*.js").unlink(), "was not built"),
        ("a missing font", lambda out: one(out, "*.woff2").unlink(), "was not built"),
        ("paths from the server root", lambda out: edit(out / "index.html", "./assets/", "/assets/"), "not a path inside"),
        ("a dropped German label",
         lambda out: edit(one(out, "DemoBar-*.js"), "aufgezeichnete Labordaten", "Labordaten"), "labelled as recorded"),
    ):
        code, said = planted(change)
        check(code == 1 and want in said, f"{what} fails ({said.strip()[:200]})")

    def broken(out: Path) -> None:
        raise subprocess.CalledProcessError(2, ["npx", "tsc", "--noEmit"])
    code, said = main_with(broken)
    check(code == 1 and "does not build" in said, "a failing type check or build fails")

    # --- build output in git -----------------------------------------------------------------------------------
    check(ccb.committed() == [], "no build output is tracked")
    repo = tmp / "repo"
    (repo / ccb.OUT / "assets").mkdir(parents=True)
    (repo / ccb.OUT / "assets" / "index-x.js").write_text("x", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    check(ccb.committed(repo) == ["docs/console/assets/index-x.js"], "tracked build output is found")
    check(subprocess.run(["git", "check-ignore", "-q", f"{ccb.OUT}/index.html"], cwd=ccb.ROOT).returncode == 0,
          "a local build in docs/console is git-ignored")

# --- the workflow ----------------------------------------------------------------------------------------------
wf = yaml.safe_load((ccb.ROOT / ".github/workflows/pages.yml").read_text(encoding="utf-8"))
build_job, deploy_job = wf["jobs"]["build"], wf["jobs"]["deploy"]
check("pull_request" in wf[True] and wf[True]["push"] == {"branches": ["main"]}, "it runs on pull requests and on main")
check("if" not in build_job and any("check_console_build.py --site" in s.get("run", "") for s in build_job["steps"]),
      "the build job always builds the site")
check(deploy_job["needs"] == "build"
      and deploy_job["if"] == "github.ref == 'refs/heads/main' && needs.build.outputs.newest == 'yes'",
      "only main publishes (a pull request's ref is refs/pull/N/merge), and only its newest commit")
newest = build_job["steps"][-1]
check(newest.get("id") == "newest" and newest.get("if") == "github.ref == 'refs/heads/main'"
      and build_job["outputs"] == {"newest": "${{ steps.newest.outputs.newest }}"},
      "the build job ends by asking whether its commit is still the head of main")
again, publish = deploy_job["steps"]
check(again.get("id") == "newest" and "if" not in again and again["run"] == newest["run"]
      and publish["uses"].startswith("actions/deploy-pages@") and publish.get("if") == "steps.newest.outputs.newest == 'yes'"
      and not any("continue-on-error" in x for x in (build_job, deploy_job, newest, again, publish)),
      "the deploy job asks the same again before it publishes: a re-run takes the build job's old answer")


def bash_for(found: str | None, git_core: Path) -> str | None:
    """A bash that runs the step's script. On Windows the first one is often System32's (or WindowsApps'), which starts
    WSL and knows neither these paths nor these variables; then it is the one that comes with Git for Windows."""
    if found and not re.search(r"\\(system32|sysnative|windowsapps)\\", found, re.I):
        return found
    own = git_core.parents[2] / "bin/bash.exe" if len(git_core.parents) > 2 else git_core  # <git>/mingw64/libexec/git-core
    return str(own) if own.is_file() else None


bash = bash_for(shutil.which("bash"), Path(subprocess.run(["git", "--exec-path"], check=True, capture_output=True, text=True)
                                           .stdout.strip()))
if bash is None:
    sys.exit("[FAIL] console build check: no bash found, so the last step of pages.yml's build job cannot be tried. On "
             "Windows it comes with Git for Windows; WSL's bash does not work here")
with tempfile.TemporaryDirectory() as td:
    wsl = r"C:\Windows\System32\bash.exe"
    core = Path(td) / "Git/mingw64/libexec/git-core"
    core.mkdir(parents=True)
    check(bash_for(wsl, core) is None and bash_for("/usr/bin/bash", core) == "/usr/bin/bash", "WSL's bash is not taken")
    (Path(td) / "Git/bin").mkdir()
    (Path(td) / "Git/bin/bash.exe").write_text("", encoding="utf-8")
    check(bash_for(wsl, core) == bash_for(None, core) == str(Path(td) / "Git/bin/bash.exe"), "Git's own bash is taken instead")
with tempfile.TemporaryDirectory() as td:
    server, runner = Path(td), str(bash)
    repo = server / "o/r"
    repo.mkdir(parents=True)

    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                               *args], check=True, capture_output=True, text=True).stdout.strip()

    def ask(sha: str, name: str = "o/r") -> tuple[int, str, str]:
        """The step's own script, run as GitHub runs it (bash -e), with a local folder as the server."""
        out = server / "out"
        out.write_text("", encoding="utf-8")
        env = {**os.environ, "GITHUB_SERVER_URL": server.as_uri(), "GITHUB_REPOSITORY": name, "GITHUB_SHA": sha,
               "GITHUB_OUTPUT": out.as_posix()}
        ran = subprocess.run([runner, "-e", "-c", newest["run"]], env=env, capture_output=True, text=True, encoding="utf-8",
                             errors="replace")
        said = re.search(r"::(error|notice)::(could not read the head|not published)", ran.stdout)
        return ran.returncode, out.read_text(encoding="utf-8").strip(), said[2] if said else ran.stdout + ran.stderr

    git("init", "-q", "-b", "main")
    git("commit", "-q", "--allow-empty", "-m", "older")
    older = git("rev-parse", "HEAD")
    check(ask(older)[:2] == (0, "newest=yes"), "the head of main is published")
    git("commit", "-q", "--allow-empty", "-m", "newer")
    check(ask(older) == (0, "", "not published"), "a commit that main has left behind is not published, without a red run")
    check(ask(git("rev-parse", "HEAD"))[:2] == (0, "newest=yes"), "the newer commit is published")
    # by its own message: a script that did not run at all is red as well
    code, wrote, why = ask(older, "o/missing")
    check(code != 0 and wrote == "" and why == "could not read the head",
          f"a head that cannot be read is red, not silently unpublished ({code}, {why})")
check(wf["permissions"] == {"contents": "read"} and "permissions" not in build_job
      and deploy_job["permissions"] == {"pages": "write", "id-token": "write"}, "only the deploy job may write, and only Pages")

if FAILS:
    print(f"[FAIL] console build check: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] console build check: the site builds with every tracked page; a missing file, a path from the server root, a "
      "dropped label, a failing build and committed build output all fail; only the newest commit of main publishes")
