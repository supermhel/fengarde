#!/usr/bin/env python3
"""The demo console of the project site is built from source, never committed.

GitHub builds the site on every push to main (.github/workflows/pages.yml): the tracked files under docs/ as they are,
plus services/ws7-dashboard/app built in demo mode as console/. This is the one script that does it, so a pull request
that breaks the build turns red in the gate, in CI job `console` and in the `pages` workflow's build job.

  python tools/check_console_build.py              # build the demo into a scratch folder and check it (gate, fast tier)
  python tools/check_console_build.py --site DIR   # put the whole site together in DIR (new or empty) and check it

Needs Node 22 and npm. Fails when the type check or the build fails, when the built page names a file that is not
there or one outside its own folder, when the demo no longer says that its data is recorded, or when build output is
tracked by git again.

--site also writes console.build-stamp: the git blob id of every build input and of every built file, so a published
console can be compared with a rebuild from the same commit.

What it does not show: that the console works in a browser. tools/console_e2e/demo.mjs and pages.mjs do that, by hand.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = "services/ws7-dashboard/app"
OUT = "docs/console"                       # where `npm run build:demo` puts a local build (git-ignored)
STAMP = "docs/console.build-stamp"
HEAD = ("# console/ was built from these inputs: <input|output> <git blob id> <path>.\n"
        "# Written by `python tools/check_console_build.py --site DIR` when GitHub builds the site.\n")
# claim cap-static-demo: the demo bar says in both languages that the data is recorded
LABELS = ("recorded lab data", "Recorded from a local lab run", "aufgezeichnete Labordaten",
          "Aufzeichnung eines lokalen Laborlaufs")
PAGE_REF = re.compile(r"""\b(?:src|href)=["']([^"']+)["']""")
# files a built script or stylesheet loads: import("./adapter-x.js"), url(./font.woff2)
ASSET_REF = re.compile(r"""\./([\w.-]+\.(?:js|css|woff2))\b""")


def _git(args: list[str], root: Path = ROOT, stdin: str | None = None) -> str:
    return subprocess.run(["git", *args], cwd=root, input=stdin, capture_output=True, text=True, encoding="utf-8",
                          check=True).stdout


def tracked(path: str, root: Path = ROOT) -> list[str]:
    return [p for p in _git(["ls-files", "-z", "--", path], root).split("\0") if p]


def committed(root: Path = ROOT) -> list[str]:
    """Build output that git tracks. There must be none."""
    return tracked(OUT, root) + tracked(STAMP, root)


def build(out: Path) -> None:
    """Type-check the console and build its demo mode into ``out``; CalledProcessError when either fails."""
    app = ROOT / APP

    def run(tool: str, *args: str) -> None:
        exe = shutil.which(tool)           # npm.cmd / npx.cmd on Windows, which subprocess does not find by bare name
        if exe is None:
            raise FileNotFoundError(f"{tool} not found: Node 22 with npm is needed")
        subprocess.run([exe, *args], cwd=app, check=True)

    if not (app / "node_modules").is_dir():
        run("npm", "ci", "--no-audit", "--no-fund")
    run("npx", "tsc", "--noEmit")
    run("npx", "vite", "build", "--mode", "demo", "--outDir", str(out.resolve()), "--emptyOutDir", "--logLevel", "warn")


def problems(out: Path) -> list[str]:
    """What is wrong with the built demo in ``out``; empty when it can be published."""
    page = out / "index.html"
    if not page.is_file():
        return ["the build has no index.html"]
    found = []
    refs = [r for r in PAGE_REF.findall(page.read_text(encoding="utf-8")) if not r.startswith("data:")]
    if not any(r.endswith(".js") for r in refs):
        found.append("index.html loads no script")
    # the site lives under /fengarde/console/, so an absolute path or another host would not load
    found += [f"index.html names {r}, which is not a path inside the console folder" for r in refs
              if not r.startswith("./")]
    found += [f"index.html names {r}, which was not built" for r in refs if r.startswith("./") and not (out / r).is_file()]
    code = {p: p.read_text(encoding="utf-8") for p in sorted((out / "assets").glob("*")) if p.suffix in (".js", ".css")}
    found += [f"{p.name} loads {name}, which was not built" for p, text in code.items()
              for name in sorted(set(ASSET_REF.findall(text))) if not (out / "assets" / name).is_file()]
    bundle = "".join(text for p, text in code.items() if p.suffix == ".js")
    found += [f"the demo no longer says {label!r}: its data must be labelled as recorded" for label in LABELS
              if label not in bundle]
    return found


def stamp(out: Path) -> str:
    """The build inputs and the files in ``out`` with their git blob ids."""
    inputs = [p for p in tracked(APP) if (ROOT / p).is_file()]
    built = sorted(p for p in out.rglob("*") if p.is_file())
    lines = []
    for kind, paths, names in (("input", inputs, inputs),
                               ("output", [str(p.resolve()) for p in built],
                                [f"{OUT}/{p.relative_to(out).as_posix()}" for p in built])):
        ids = _git(["hash-object", "--stdin-paths"], stdin="\n".join(paths) + "\n").split()
        lines += [f"{kind} {blob} {name}\n" for name, blob in sorted(zip(names, ids, strict=True))]
    return HEAD + "".join(lines)


def assemble(site: Path) -> None:
    """The published site in ``site``: every tracked file under docs/, the demo console and its stamp."""
    if site.exists() and any(site.iterdir()):
        raise FileExistsError(f"{site} is not empty")
    for name in tracked("docs"):
        target = site / Path(name).relative_to("docs")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    build(site / "console")
    (site / Path(STAMP).name).write_bytes(stamp(site / "console").encode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--site", type=Path, metavar="DIR", help="put the whole site together in DIR (new or empty)")
    args = ap.parse_args(argv)
    found = [f"{p} is build output and must not be committed: `git rm --cached` it" for p in committed()]
    with tempfile.TemporaryDirectory() as tmp:
        console = args.site / "console" if args.site else Path(tmp) / "console"
        try:
            if args.site:
                assemble(args.site)
            else:
                build(console)
            found += problems(console)
        except (subprocess.CalledProcessError, OSError) as exc:
            found.append(f"the demo console does not build: {exc}")
        files = sum(1 for p in console.rglob("*") if p.is_file())
    for p in found:
        print(f"[FAIL] console build: {p}")
    if found:
        return 1
    print(f"[OK] console build: the demo builds from source ({files} files), loads only its own files and says that its "
          "data is recorded" + (f"; the site is in {args.site}" if args.site else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
