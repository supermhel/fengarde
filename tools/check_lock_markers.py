#!/usr/bin/env python3
"""The uv locks in .github/ci-requirements/ keep the environment markers uv writes.

Dependabot relocks these files with its own resolver and has dropped markers: `; python_full_version >= '3.13'` on
pyyaml-ft broke the quality job (#275), `; platform_python_implementation != 'PyPy'` on librt went through (#277), and
a whole `typing-extensions ; python_full_version < '3.13'` pin vanished from cyclonedx.txt (#155). A pin alone does not
say which marker it needs, and asking uv needs the package index, so the expected markers are recorded in uv-markers.lst.

  python tools/check_lock_markers.py            # offline: locks against uv-markers.lst (gate, CI)
  python tools/check_lock_markers.py --relock   # needs uv and the network: relock every file, rewrite uv-markers.lst

uv-markers.lst holds file, package and marker, no versions, so a plain version bump does not touch it. The offline check
cannot see a marker or dependency that a new version needs for the first time; --relock can.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK_DIR = ROOT / ".github" / "ci-requirements"
MANIFEST = "uv-markers.lst"
UV_OPTIONS = ["--universal", "--python-version", "3.12", "--generate-hashes", "--no-annotate"]
MANIFEST_HEAD = ("# Environment markers in the uv locks next to this file: <lock> <package> <marker>.\n"
                 "# Written by `python tools/check_lock_markers.py --relock`; do not edit by hand.\n")
FIX = "relock with `python tools/check_lock_markers.py --relock` (see CONTRIBUTING.md, \"Dependabot relocks\")"

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==[^\s;\\]+\s*(?:;\s*([^\\]*?))?\s*\\?$")


def uv_command(stem: str) -> list[str]:
    return ["uv", "pip", "compile", f"{stem}.in", *UV_OPTIONS, "-o", f"{stem}.txt"]


def read_lock(path: Path) -> tuple[list[str], list[str]]:
    """(manifest lines for the marked pins, problems) of one lock."""
    lines = path.read_text(encoding="utf-8").splitlines()
    marked: list[str] = []
    problems: list[str] = []
    header = "#    " + " ".join(uv_command(path.stem))
    if len(lines) < 2 or lines[1] != header:
        problems.append(f"{path.name}: line 2 must record the command `{header[5:]}`")
    pins = 0
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.startswith(("#", " ")):
            continue
        match = _PIN.match(line)
        if match is None:
            problems.append(f"{path.name}:{number}: not a `name==version` pin: {line[:80]}")
            continue
        pins += 1
        name, extras, marker = match.groups()
        if extras:
            problems.append(f"{path.name}:{number}: {name}{extras} names extras; the recorded uv command never writes "
                            f"them, so another resolver rewrote this lock")
        if marker:
            marked.append(f"{path.name} {name.lower()} {marker}")
    if not pins:
        problems.append(f"{path.name}: no pins found")
    return marked, problems


def read_locks(lock_dir: Path) -> tuple[list[str], list[str]]:
    """(manifest lines, problems) over every lock; a .in without its .txt, or the reverse, is a problem."""
    sources = {p.stem for p in lock_dir.glob("*.in")}
    locks = {p.stem for p in lock_dir.glob("*.txt")}
    if not sources:
        return [], [f"no *.in files in {lock_dir}: nothing was checked"]
    problems = [f"{s}.in has no lock {s}.txt" for s in sorted(sources - locks)]
    problems += [f"{s}.txt has no source {s}.in" for s in sorted(locks - sources)]
    marked: list[str] = []
    for stem in sorted(sources & locks):
        found, bad = read_lock(lock_dir / f"{stem}.txt")
        marked += found
        problems += bad
    return sorted(marked), problems


def check(lock_dir: Path = LOCK_DIR) -> list[str]:
    marked, problems = read_locks(lock_dir)
    manifest = lock_dir / MANIFEST
    if not manifest.is_file():
        return [*problems, f"{MANIFEST} is missing"]
    expected = Counter(line.strip() for line in manifest.read_text(encoding="utf-8").splitlines()
                       if line.strip() and not line.startswith("#"))
    actual = Counter(marked)
    for line in sorted((expected - actual).elements()):
        lock, name, marker = line.split(" ", 2)
        problems.append(f"{lock}: {name} lacks the marker `{marker}` (dropped marker or dropped pin)")
    for line in sorted((actual - expected).elements()):
        lock, name, marker = line.split(" ", 2)
        problems.append(f"{lock}: {name} has the marker `{marker}`, which {MANIFEST} does not list")
    return problems


def _run_uv(command: list[str], cwd: Path) -> int:
    return subprocess.run([*command, "--quiet"], cwd=cwd, check=False).returncode


def relock(lock_dir: Path = LOCK_DIR, run: Callable[[list[str], Path], int] = _run_uv) -> list[str]:
    """Run each lock's uv command (existing pins are kept where they still resolve), then record the markers. The
    manifest is only written when every uv run succeeded and the results parse cleanly."""
    sources = sorted(p.stem for p in lock_dir.glob("*.in"))
    for stem in sources:
        try:
            code = run(uv_command(stem), lock_dir)
        except FileNotFoundError:
            return ["uv is not installed (https://docs.astral.sh/uv/)"]
        if code != 0:
            return [f"uv failed on {stem}.in (exit {code}); {MANIFEST} left unchanged"]
    marked, problems = read_locks(lock_dir)
    if problems:
        return problems
    (lock_dir / MANIFEST).write_bytes((MANIFEST_HEAD + "".join(f"{line}\n" for line in marked)).encode("utf-8"))
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--relock", action="store_true", help="relock with uv (network) and rewrite the manifest")
    parser.add_argument("--dir", type=Path, default=LOCK_DIR, help="lock directory")
    args = parser.parse_args(argv)
    problems = relock(args.dir) if args.relock else check(args.dir)
    for problem in problems:
        print(f"[FAIL] lock markers: {problem}")
    if problems:
        print(f"[FAIL] lock markers: {FIX}")
        return 1
    print(f"[OK] lock markers: {len(list(args.dir.glob('*.in')))} locks match {MANIFEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
