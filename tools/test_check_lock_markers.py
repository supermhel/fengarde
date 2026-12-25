#!/usr/bin/env python3
"""tools/check_lock_markers.py: the committed locks pass, and the damage Dependabot has done to them fails.

So does an upgrade date older than the limit. Offline, and with fixed dates, never today's."""
from __future__ import annotations

import contextlib
import io
import shutil
import sys
import tempfile
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_lock_markers as C  # noqa: E402

PYPY = " ; platform_python_implementation != 'PyPy'"
FT = " ; python_full_version >= '3.13'"


def copy(tmp: Path) -> Path:
    target = tmp / "ci-requirements"
    shutil.copytree(C.LOCK_DIR, target)
    return target


def pin(name: str, package: str) -> str:
    """`package==version` as the committed lock has it: an upgrade must not break these tests."""
    versions = {v for (p, _), v in C.pins(C.LOCK_DIR / name).items() if p == package}
    assert len(versions) == 1, (name, package, versions)
    return f"{package}=={versions.pop()}"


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
    for number, (name, package, marker) in enumerate((("quality.txt", pin("quality.txt", "librt"), PYPY),
                                                      ("mutmut.txt", pin("mutmut.txt", "pyyaml-ft"), FT))):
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
    librt = pin("quality.txt", "librt")
    edit(lock_dir, "quality.txt", librt + PYPY, librt + " ; sys_platform == 'linux'")
    failing(lock_dir, "librt", "lacks the marker", "PyPy")
    failing(lock_dir, "librt", "does not list", "linux")


def test_version_bump_passes(tmp: Path):
    lock_dir = copy(tmp)
    edit(lock_dir, "quality.txt", pin("quality.txt", "librt"), "librt==99.0.0")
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
    edit(lock_dir, "quality.txt", pin("quality.txt", "librt") + PYPY, pin("quality.txt", "librt"))
    seen: list[list[str]] = []

    def uv(command: list[str], cwd: Path) -> int:
        assert cwd == lock_dir
        seen.append(command)
        if command[3] == "quality.in":
            (lock_dir / "quality.txt").write_bytes(good)
        return 0

    dated(lock_dir, str(C.upgrade_date(C.LOCK_DIR)))
    assert C.relock(lock_dir, uv) == []
    assert (lock_dir / C.MANIFEST).read_bytes() == manifest, "the committed manifest is what --relock writes"
    assert sorted(c[3] for c in seen) == sorted(p.name for p in lock_dir.glob("*.in")), seen
    for command in seen:
        header = (lock_dir / command[-1]).read_text(encoding="utf-8").splitlines()[1]
        assert header == "#    " + " ".join(command), header

    dated(lock_dir, "2026-01-01")
    untouched = (lock_dir / C.MANIFEST).read_bytes()
    problems = C.relock(lock_dir, lambda command, cwd: 2)
    assert problems and "uv failed" in problems[0], problems
    assert (lock_dir / C.MANIFEST).read_bytes() == untouched

    def absent(command: list[str], cwd: Path) -> int:
        raise FileNotFoundError("uv")

    assert "not installed" in C.relock(lock_dir, absent)[0]
    (lock_dir / C.MANIFEST).write_bytes(b"")
    assert "no valid upgrade date" in C.relock(lock_dir, uv)[0], "--relock must not make up a date"


def dated(lock_dir: Path, *days: str) -> None:
    (lock_dir / C.MANIFEST).write_text("".join(f"{C.DATE_LINE}{day}\n" for day in days), encoding="utf-8")


def test_age_limit(tmp: Path):
    """Fixed dates on both sides: this test says the same on every day it runs."""
    assert C.MAX_AGE_DAYS == 30
    dated(tmp, "2026-01-02")
    assert C.check_age(date(2026, 1, 2), tmp) == []
    assert C.check_age(date(2026, 2, 1), tmp) == [], "30 days is still allowed"
    problems = C.check_age(date(2026, 2, 2), tmp)
    assert len(problems) == 1 and "2026-01-02, 31 days ago (limit 30)" in problems[0], problems
    assert "after today" in C.check_age(date(2026, 1, 1), tmp)[0], "a date in the future must not count as fresh"
    for days in ((), ("2026-13-01",), ("",), ("2026-01-02", "2026-01-03")):
        dated(tmp, *days)
        assert "age of the locks is unknown" in C.check_age(date(2026, 1, 2), tmp)[0], days
    (tmp / C.MANIFEST).unlink()
    assert C.check_age(date(2026, 1, 2), tmp), "no manifest, no known age"


def test_missing_date_fails_the_gate(tmp: Path):
    lock_dir = copy(tmp)
    edit(lock_dir, C.MANIFEST, C.DATE_LINE, "# ")
    failing(lock_dir, C.MANIFEST, "no valid line")


def test_age_command(tmp: Path):
    """The command the monthly job runs: exit code and the sentence that says what to do."""
    lock_dir = copy(tmp)
    dated(lock_dir, "2020-01-01")
    limit = C.MAX_AGE_DAYS
    try:
        for days, code in ((limit, 1), (1_000_000, 0)):
            C.MAX_AGE_DAYS = days
            with contextlib.redirect_stdout(io.StringIO()) as out:
                assert C.main(["--age", "--dir", str(lock_dir)]) == code, out.getvalue()
            assert ("check_lock_markers.py --upgrade" in out.getvalue()) == bool(code), out.getvalue()
    finally:
        C.MAX_AGE_DAYS = limit


def test_upgrade(tmp: Path):
    """14 days between release and lock, no pin moved back, the date recorded only on success."""
    now = datetime(2026, 3, 20, 12, tzinfo=timezone.utc)
    lock_dir = tmp / "locks"
    lock_dir.mkdir()
    (lock_dir / "a.in").write_text("young\nold\n", encoding="utf-8")
    header = "# uv\n#    " + " ".join(C.uv_command("a")) + "\n"
    start = header + "old==1.9.0 \\\nyoung==2.0.0 ; sys_platform == 'win32' \\\n"
    (lock_dir / "a.txt").write_text(start, encoding="utf-8")
    dated(lock_dir, "2026-01-02")
    held: list[str] = []

    def uv(command: list[str], cwd: Path) -> int:
        """young 2.0.0 is too new for the cutoff, so uv falls back to 1.9.0 unless it is held."""
        if "--upgrade" in command:
            assert command[command.index("--exclude-newer") + 1] == "2026-03-06T12:00:00Z", command
            version = "1.9.0"
            if "--constraint" in command:
                held.append(Path(command[command.index("--constraint") + 1]).read_text(encoding="utf-8"))
                assert "young=2026-03-20T12:00:00Z" in command, command
                version = "2.0.0"
            (cwd / "a.txt").write_text(start.replace("old==1.9.0", "old==1.10.0").replace("young==2.0.0", f"young=={version}"),
                                       encoding="utf-8")
        return 0

    with contextlib.redirect_stdout(io.StringIO()) as out:
        assert C.upgrade(now, lock_dir, uv) == []
    assert held == ["young==2.0.0 ; sys_platform == 'win32'\n"], held
    assert C.pins(lock_dir / "a.txt") == {("old", ""): "1.10.0", ("young", "sys_platform == 'win32'"): "2.0.0"}
    assert "old 1.9.0 -> 1.10.0" in out.getvalue() and "young stays" in out.getvalue(), out.getvalue()
    assert C.upgrade_date(lock_dir) == now.date()

    dated(lock_dir, "2026-01-02")
    assert "uv failed" in C.upgrade(now, lock_dir, lambda command, cwd: 2)[0]
    assert C.upgrade_date(lock_dir) == date(2026, 1, 2), "a failed upgrade must not look like a fresh one"
    assert now - timedelta(days=C.MIN_RELEASE_AGE_DAYS) == datetime(2026, 3, 6, 12, tzinfo=timezone.utc)


def test_monthly_job(tmp: Path):
    """The reminder runs once a month, only reads, and runs the age check."""
    text = (C.ROOT / ".github" / "workflows" / "tool-lock-age.yml").read_text(encoding="utf-8")
    job = yaml.safe_load(text)
    triggers = job[True]  # YAML 1.1 reads the key `on` as true
    assert set(triggers) == {"schedule", "workflow_dispatch"}, triggers
    (entry,) = triggers["schedule"]
    minute, hour, day, month, weekday = entry["cron"].split()
    assert minute.isdigit() and hour.isdigit() and day.isdigit() and int(day) <= 28 and (month, weekday) == ("*", "*"), entry
    assert job["permissions"] == {"contents": "read"}, job["permissions"]
    (only,) = job["jobs"].values()
    assert "permissions" not in only and "continue-on-error" not in text and "secrets." not in text
    assert [s["run"] for s in only["steps"] if "run" in s] == ["python tools/check_lock_markers.py --age"], only["steps"]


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
