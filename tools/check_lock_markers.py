#!/usr/bin/env python3
"""The uv locks in .github/ci-requirements/ keep the environment markers uv writes, and do not grow old unnoticed.

Dependabot relocks these files with its own resolver and has dropped markers: `; python_full_version >= '3.13'` on
pyyaml-ft broke the quality job (#275), `; platform_python_implementation != 'PyPy'` on librt went through (#277), and
a whole `typing-extensions ; python_full_version < '3.13'` pin vanished from cyclonedx.txt (#155). A pin alone does not
say which marker it needs, and asking uv needs the package index, so the expected markers are recorded in uv-markers.lst.

  python tools/check_lock_markers.py            # offline: locks against uv-markers.lst (gate, CI)
  python tools/check_lock_markers.py --relock   # needs uv and the network: relock every file, rewrite uv-markers.lst
  python tools/check_lock_markers.py --upgrade  # the same with newer versions, and record today as the upgrade date
  python tools/check_lock_markers.py --age      # offline: red when that date is over MAX_AGE_DAYS old (monthly CI job)

uv-markers.lst holds file, package and marker, no versions, so a plain version bump does not touch it. The offline check
cannot see a marker or dependency that a new version needs for the first time; --relock can.

--upgrade takes no release younger than MIN_RELEASE_AGE_DAYS and never moves a pin back: one that is already younger
stays. The age is read from the date --upgrade writes into uv-markers.lst, not from git (a CI checkout has no history).
A lock bumped on its own does not move that date, and nothing can tell that someone edited the line by hand.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK_DIR = ROOT / ".github" / "ci-requirements"
MANIFEST = "uv-markers.lst"
UV_OPTIONS = ["--universal", "--python-version", "3.12", "--generate-hashes", "--no-annotate"]
MANIFEST_HEAD = ("# Environment markers in the uv locks next to this file: <lock> <package> <marker>.\n"
                 "# Written by `python tools/check_lock_markers.py --relock`; do not edit by hand.\n")
MAX_AGE_DAYS = 30
MIN_RELEASE_AGE_DAYS = 14
DATE_LINE = "# Last upgrade of all locks (written by --upgrade): "
FIX = "relock with `python tools/check_lock_markers.py --relock` (see CONTRIBUTING.md, \"Dependabot relocks\")"
FIX_AGE = ("what to do: on a new branch run `python tools/check_lock_markers.py --upgrade`, then ruff, mypy and the fast gate, "
           "and open a pull request (see CONTRIBUTING.md, \"Monthly upgrade of the CI tools\")")

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==([^\s;\\]+)\s*(?:;\s*([^\\]*?))?\s*\\?$")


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
        name, extras, _, marker = match.groups()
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


def upgrade_date(lock_dir: Path) -> date | None:
    """The date --upgrade recorded; None when the manifest has no such line, two of them, or no valid date."""
    manifest = lock_dir / MANIFEST
    lines = manifest.read_text(encoding="utf-8").splitlines() if manifest.is_file() else []
    found = [line[len(DATE_LINE):].strip() for line in lines if line.startswith(DATE_LINE)]
    try:
        return date.fromisoformat(found[0]) if len(found) == 1 else None
    except ValueError:
        return None


def check_age(today: date, lock_dir: Path = LOCK_DIR) -> list[str]:
    upgraded = upgrade_date(lock_dir)
    if upgraded is None:
        return [f"{MANIFEST} has no valid line `{DATE_LINE}YYYY-MM-DD`: the age of the locks is unknown"]
    age = (today - upgraded).days
    if age < 0:
        return [f"{MANIFEST} says the locks were upgraded on {upgraded}, which is after today ({today})"]
    if age > MAX_AGE_DAYS:
        return [f"the CI tool locks were last upgraded on {upgraded}, {age} days ago (limit {MAX_AGE_DAYS})"]
    return []


def check(lock_dir: Path = LOCK_DIR) -> list[str]:
    marked, problems = read_locks(lock_dir)
    manifest = lock_dir / MANIFEST
    if not manifest.is_file():
        return [*problems, f"{MANIFEST} is missing"]
    if upgrade_date(lock_dir) is None:
        problems.append(f"{MANIFEST} has no valid line `{DATE_LINE}YYYY-MM-DD`")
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
    # uv copies its command line into the lock's header; name the plain command there, whatever --upgrade adds to it.
    recorded = " ".join(uv_command(Path(command[3]).stem))
    env = {**os.environ, "UV_CUSTOM_COMPILE_COMMAND": recorded}
    return subprocess.run([*command, "--quiet"], cwd=cwd, env=env, check=False).returncode


def pins(path: Path) -> dict[tuple[str, str], str]:
    """(package, marker) -> version."""
    found = (_PIN.match(line) for line in path.read_text(encoding="utf-8").splitlines())
    return {(m[1].lower(), m[4] or ""): m[3] for m in found if m}


def _release(version: str) -> list[int]:
    return [int(part) for part in re.findall(r"\d+", version)]


def relock(lock_dir: Path = LOCK_DIR, run: Callable[[list[str], Path], int] = _run_uv,
           upgraded: date | None = None) -> list[str]:
    """Run each lock's uv command (existing pins are kept where they still resolve), then record the markers. The
    manifest is only written when every uv run succeeded and the results parse cleanly. The upgrade date stays as it
    is unless the caller passes a new one."""
    upgraded = upgraded or upgrade_date(lock_dir)
    if upgraded is None:
        return [f"{MANIFEST} has no valid upgrade date to keep; run --upgrade, or restore the file from git"]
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
    text = f"{MANIFEST_HEAD}{DATE_LINE}{upgraded}\n" + "".join(f"{line}\n" for line in marked)
    (lock_dir / MANIFEST).write_bytes(text.encode("utf-8"))
    return []


def upgrade(now: datetime, lock_dir: Path = LOCK_DIR, run: Callable[[list[str], Path], int] = _run_uv) -> list[str]:
    """Take the newest releases that are at least MIN_RELEASE_AGE_DAYS old, then relock and record the date."""
    def stamp(moment: datetime) -> str:
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    newest = ["--upgrade", "--exclude-newer", stamp(now - timedelta(days=MIN_RELEASE_AGE_DAYS))]
    for stem in sorted(p.stem for p in lock_dir.glob("*.in")):
        lock = lock_dir / f"{stem}.txt"
        before = pins(lock) if lock.is_file() else {}
        keep: dict[tuple[str, str], str] = {}
        while True:
            with tempfile.TemporaryDirectory() as tmp:
                extra: list[str] = []
                if keep:
                    held = Path(tmp) / "keep.txt"
                    held.write_text("".join(f"{name}=={version}{marker and ' ; ' + marker}\n"
                                            for (name, marker), version in keep.items()), encoding="utf-8")
                    extra = ["--constraint", str(held)]
                    for name in sorted({name for name, _ in keep}):
                        extra += ["--exclude-newer-package", f"{name}={stamp(now)}"]
                try:
                    code = run([*uv_command(stem), *newest, *extra], lock_dir)
                except FileNotFoundError:
                    return ["uv is not installed (https://docs.astral.sh/uv/)"]
            if code != 0:
                return [f"uv failed on {stem}.in (exit {code}); undo the half-done upgrade with git"]
            after = pins(lock)
            back = {key: before[key] for key in before.keys() & after.keys() if _release(after[key]) < _release(before[key])}
            if not back:
                break
            if back.keys() <= keep.keys():
                return [f"{stem}.txt: uv moves {', '.join(sorted(name for name, _ in back))} back to an older version"]
            keep |= back
        for key in sorted(before.keys() | after.keys()):
            if before.get(key) != after.get(key):
                print(f"{stem}.txt: {key[0]}{key[1] and ' (' + key[1] + ')'} {before.get(key, 'new')} -> {after.get(key, 'gone')}")
        for name, _ in sorted(keep):
            print(f"{stem}.txt: {name} stays: its version is younger than {MIN_RELEASE_AGE_DAYS} days")
    return relock(lock_dir, run, now.date())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--relock", action="store_true", help="relock with uv (network) and rewrite the manifest")
    mode.add_argument("--upgrade", action="store_true", help="relock with newer versions (network) and record the date")
    mode.add_argument("--age", action="store_true", help=f"fail when the last upgrade is over {MAX_AGE_DAYS} days old")
    parser.add_argument("--dir", type=Path, default=LOCK_DIR, help="lock directory")
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    if args.age:
        for problem in (problems := check_age(now.date(), args.dir)):
            print(f"[FAIL] lock age: {problem}")
        print(f"[FAIL] lock age: {FIX_AGE}" if problems else
              f"[OK] lock age: last upgrade {upgrade_date(args.dir)}, limit {MAX_AGE_DAYS} days")
        return 1 if problems else 0
    problems = upgrade(now, args.dir) if args.upgrade else relock(args.dir) if args.relock else check(args.dir)
    for problem in problems:
        print(f"[FAIL] lock markers: {problem}")
    if problems:
        print(f"[FAIL] lock markers: {FIX}")
        return 1
    print(f"[OK] lock markers: {len(list(args.dir.glob('*.in')))} locks match {MANIFEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
