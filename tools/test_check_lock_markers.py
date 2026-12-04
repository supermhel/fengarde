#!/usr/bin/env python3
"""tools/check_lock_markers.py: the committed locks pass, and the damage Dependabot has done to them fails. Offline."""
from __future__ import annotations

import shutil
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_lock_markers as C  # noqa: E402

PYPY = " ; platform_python_implementation != 'PyPy'"
FT = " ; python_full_version >= '3.13'"


def copy(tmp: Path) -> Path:
    target = tmp / "ci-requirements"
    shutil.copytree(C.LOCK_DIR, target)
    return target


def edit(lock_dir: Path, name: str, old: str, new: str) -> None:
    data = (lock_dir / name).read_bytes().decode()
    assert data.count(old) == 1, (name, old, data.count(old))
    (lock_dir / name).write_bytes(data.replace(old, new).encode())


def failing(lock_dir: Path, *words: str) -> list[str]:
    problems = C.check(lock_dir)
    assert any(all(w in p for w in words) for p in problems), (words, problems)
    return problems


def test_repository_locks(tmp: Path):
    assert C.check() == [], C.check()
    marked, _ = C.read_locks(C.LOCK_DIR)
    assert f"quality.txt librt{PYPY.replace(' ;', '')}" in marked, marked
    assert f"mutmut.txt pyyaml-ft{FT.replace(' ;', '')}" in marked, marked


def test_dropped_markers(tmp: Path):
    """#277 (librt) and #275 (pyyaml-ft)."""
    for number, (name, package, marker) in enumerate((("quality.txt", "librt==0.16.0", PYPY),
                                                      ("mutmut.txt", "pyyaml-ft==8.0.0", FT))):
        lock_dir = copy(tmp / str(number))
        edit(lock_dir, name, package + marker, package)
        problems = failing(lock_dir, name, package.split("==")[0], "lacks the marker")
        assert len(problems) == 1, problems


def test_dropped_marked_pin(tmp: Path):
    """#155: the whole marked pin is gone from cyclonedx.txt."""
    lock_dir = copy(tmp)
    lines = (lock_dir / "cyclonedx.txt").read_bytes().decode().split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith("typing-extensions=="))
    end = next(i for i in range(start + 1, len(lines)) if not lines[i].startswith(" "))
    (lock_dir / "cyclonedx.txt").write_bytes("\n".join(lines[:start] + lines[end:]).encode())
    failing(lock_dir, "cyclonedx.txt", "typing-extensions", "lacks the marker")


def test_changed_and_new_marker(tmp: Path):
    lock_dir = copy(tmp)
    edit(lock_dir, "quality.txt", "librt==0.16.0" + PYPY, "librt==0.16.0 ; sys_platform == 'linux'")
    failing(lock_dir, "librt", "lacks the marker", "PyPy")
    failing(lock_dir, "librt", "does not list", "linux")


def test_version_bump_passes(tmp: Path):
    lock_dir = copy(tmp)
    edit(lock_dir, "quality.txt", "librt==0.16.0", "librt==99.0.0")
    assert C.check(lock_dir) == [], C.check(lock_dir)


def test_foreign_resolver_and_header(tmp: Path):
    lock_dir = copy(tmp / "a")
    edit(lock_dir, "mutmut.txt", "markdown-it-py==", "markdown-it-py[linkify]==")
    failing(lock_dir, "markdown-it-py[linkify]", "extras")
    lock_dir = copy(tmp / "b")
    edit(lock_dir, "yaml.txt", "--universal ", "")
    failing(lock_dir, "yaml.txt", "line 2")
    lock_dir = copy(tmp / "c")
    edit(lock_dir, "yaml.txt", "pyyaml==6.0.2", "pyyaml>=6.0.2")
    failing(lock_dir, "yaml.txt", "not a `name==version` pin")


def test_nothing_to_check_is_a_failure(tmp: Path):
    empty = tmp / "empty"
    empty.mkdir()
    assert C.check(empty), "an empty directory must not pass"
    lock_dir = copy(tmp / "a")
    (lock_dir / C.MANIFEST).unlink()
    failing(lock_dir, C.MANIFEST, "missing")
    lock_dir = copy(tmp / "b")
    (lock_dir / "yaml.txt").unlink()
    failing(lock_dir, "yaml.in has no lock")
    lock_dir = copy(tmp / "c")
    (lock_dir / "yaml.in").unlink()
    failing(lock_dir, "yaml.txt has no source")


def test_relock(tmp: Path):
    """--relock runs each recorded command and records what uv wrote; a failed run leaves the manifest alone."""
    lock_dir = copy(tmp)
    good = (lock_dir / "quality.txt").read_bytes()
    manifest = (lock_dir / C.MANIFEST).read_bytes()
    edit(lock_dir, "quality.txt", "librt==0.16.0" + PYPY, "librt==0.16.0")
    seen: list[list[str]] = []

    def uv(command: list[str], cwd: Path) -> int:
        assert cwd == lock_dir
        seen.append(command)
        if command[3] == "quality.in":
            (lock_dir / "quality.txt").write_bytes(good)
        return 0

    (lock_dir / C.MANIFEST).write_bytes(b"")
    assert C.relock(lock_dir, uv) == []
    assert (lock_dir / C.MANIFEST).read_bytes() == manifest, "the committed manifest is what --relock writes"
    assert sorted(c[3] for c in seen) == sorted(p.name for p in lock_dir.glob("*.in")), seen
    for command in seen:
        header = (lock_dir / command[-1]).read_text(encoding="utf-8").splitlines()[1]
        assert header == "#    " + " ".join(command), header

    (lock_dir / C.MANIFEST).write_bytes(b"untouched\n")
    problems = C.relock(lock_dir, lambda command, cwd: 2)
    assert problems and "uv failed" in problems[0], problems
    assert (lock_dir / C.MANIFEST).read_bytes() == b"untouched\n"

    def absent(command: list[str], cwd: Path) -> int:
        raise FileNotFoundError("uv")

    assert "not installed" in C.relock(lock_dir, absent)[0]


def test_gate_runs_the_check(tmp: Path):
    gate = (C.ROOT / "run_all_tests.sh").read_text(encoding="utf-8").split("\n")
    for script in ("tools/check_lock_markers.py", "tools/test_check_lock_markers.py"):
        assert any(line.startswith(f"$PY {script} ||") for line in gate), script


def main() -> int:
    tests: list[Callable[[Path], None]] = [value for name, value in globals().items() if name.startswith("test_")]
    failed = 0
    for test in tests:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                test(Path(tmp))
                print(f"[OK] {test.__name__}")
            except AssertionError as error:
                failed += 1
                print(f"[FAIL] {test.__name__}: {error}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
