#!/usr/bin/env python3
"""docs/console, the GitHub Pages demo, is a committed build of services/ws7-dashboard/app.

This check fails when the console source or docs/console changed after the last recorded build, so the published
demo cannot fall behind its source without anyone noticing (as happened after #266 changed a demo fixture).

  python tools/check_console_build.py           # offline check (gate, fast tier)
  python tools/check_console_build.py --write   # after a rebuild, see below

Rebuild, then record it:

  npm --prefix services/ws7-dashboard/app ci
  npm --prefix services/ws7-dashboard/app run build:demo
  python tools/check_console_build.py --write

The stamp, docs/console.build-stamp, lists the git blob id of every tracked file under services/ws7-dashboard/app
(the build inputs) and of every file in docs/console (the build output). The ids come from `git hash-object`, which
applies the repository's line-ending rules, so the stamp is the same on Windows and Linux.

What it does not prove: that docs/console is what those inputs build to. Only a rebuild with Node shows that (the
owner reproduces the bundle byte for byte before a merge). This check shows that neither side changed without the
other being rebuilt and the stamp rewritten.

It also fails when a source map is anywhere under docs/, the published site. Readable code is a developer's build
(`make console-readable`), never a published one.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = "services/ws7-dashboard/app"
OUT = "docs/console"
STAMP = "docs/console.build-stamp"
KINDS = ("input", "output")
HEAD = ("# docs/console was built from these inputs: <input|output> <git blob id> <path>.\n"
        "# Written by `python tools/check_console_build.py --write` after `npm run build:demo`; do not edit by hand.\n")
REBUILD = (f"rebuild with `npm --prefix {APP} ci && npm --prefix {APP} run build:demo`, "
           "then run `python tools/check_console_build.py --write`")

Listing = dict[str, dict[str, str]]          # kind -> path -> blob id


def _git(args: list[str], stdin: str | None = None, root: Path = ROOT) -> str:
    return subprocess.run(["git", *args], cwd=root, input=stdin, capture_output=True, text=True, check=True).stdout


def current(root: Path = ROOT) -> Listing:
    """Blob ids of the build inputs (tracked files under APP that exist) and of every file under OUT."""
    inputs = [p for p in _git(["ls-files", "-z", "--", APP], root=root).split("\0") if p and (root / p).is_file()]
    outputs = sorted(p.relative_to(root).as_posix() for p in (root / OUT).rglob("*") if p.is_file())
    listing: Listing = {"input": {}, "output": {}}
    for kind, paths in (("input", inputs), ("output", outputs)):
        if paths:
            ids = _git(["hash-object", "--stdin-paths"], "\n".join(paths) + "\n", root=root).split()
            listing[kind] = dict(zip(paths, ids))
    return listing


def render(listing: Listing) -> str:
    return HEAD + "".join(f"{kind} {blob} {path}\n" for kind in KINDS for path, blob in sorted(listing[kind].items()))


def parse(text: str) -> Listing:
    listing: Listing = {"input": {}, "output": {}}
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        parts = line.split(" ", 2)
        if len(parts) != 3 or parts[0] not in KINDS:
            raise ValueError(f"{STAMP} line {n} is not `<input|output> <blob id> <path>`: {line!r}")
        listing[parts[0]][parts[2]] = parts[1]
    return listing


def _changed(old: dict[str, str], new: dict[str, str]) -> list[str]:
    return sorted(p for p in old.keys() | new.keys() if old.get(p) != new.get(p))


def compare(recorded: Listing, actual: Listing) -> list[str]:
    """Problems, empty when docs/console and its source both match the recorded build."""
    src, out = _changed(recorded["input"], actual["input"]), _changed(recorded["output"], actual["output"])
    problems = []
    if src:
        problems.append(f"the console source changed after docs/console was last built ({', '.join(src)}): {REBUILD}")
    if out and not src:
        problems.append(f"docs/console differs from its recorded build ({', '.join(out)}) although the source did "
                        f"not change: {REBUILD}")
    return problems


def source_maps(folder: Path) -> list[str]:
    """What only a developer's build has: source map files, and scripts, styles or pages that name or carry one."""
    found = []
    for p in sorted(p for p in folder.rglob("*") if p.is_file()):
        name = p.relative_to(folder).as_posix()
        if p.suffix == ".map":
            found.append(f"{name} is a source map, which only `make console-readable` makes: publish the normal build")
        elif p.suffix in (".js", ".mjs", ".css", ".html") and b"sourceMappingURL=" in p.read_bytes():
            found.append(f"{name} names or carries a source map: publish the normal build")
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="record the current inputs and docs/console in the stamp")
    args = ap.parse_args(argv)
    actual = current()
    if args.write:
        (ROOT / STAMP).write_bytes(render(actual).encode("utf-8"))
        print(f"[OK] wrote {STAMP}: {len(actual['input'])} inputs, {len(actual['output'])} output files")
        return 0
    stamp = ROOT / STAMP
    if not stamp.exists():
        print(f"[FAIL] console build: {STAMP} is missing; {REBUILD}")
        return 1
    problems = compare(parse(stamp.read_text(encoding="utf-8")), actual) + source_maps(ROOT / "docs")
    for p in problems:
        print(f"[FAIL] console build: {p}")
    if problems:
        return 1
    print(f"[OK] console build: docs/console matches its recorded build ({len(actual['input'])} inputs, "
          f"{len(actual['output'])} output files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
