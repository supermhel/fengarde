"""Tests for tools/changelog.py: fragment validation, the release fold, the CI guard and its wiring.

Run: python tools/test_changelog.py
"""
from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import changelog as C  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LOG = ("# Changelog\n\nintro\n\n## [Unreleased]\n\n### Added (legacy)\n\n- old style entry\n\n## [0.1.0] - 2026-01-01\n\n- first\n"
       "\n[Unreleased]: https://example.invalid/r/compare/v0.1.0...HEAD\n")
NEW_PR = C.LAST_PRE_FRAGMENT_PR + 1


def make(root: Path, **frags: str) -> Path:
    (root / "changelog.d").mkdir(parents=True, exist_ok=True)
    (root / "changelog.d" / "README.md").write_bytes(b"# how\n")
    (root / "CHANGELOG.md").write_bytes(LOG.encode())
    for name, body in frags.items():
        (root / "changelog.d" / (name.replace("__", ".") + ".md")).write_bytes(body.encode())
    return root


def run(root: Path, *argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = C.main(list(argv), root)
    return code, out.getvalue()


def test_repository_is_clean():
    assert C.check(ROOT) == [], C.check(ROOT)


def test_check(tmp: Path):
    ok = make(tmp / "ok", **{"12__added": "- a\n  more\n\n- b\n", "wp-x_y__security": "- s\n"})
    assert run(ok, "--check")[0] == 0, run(ok, "--check")
    for label, name, body, needle in [
        ("unknown type", "12.feature.md", "- a\n", "name must be"),
        ("no type", "12.md", "- a\n", "name must be"),
        ("slash-free slug", "wp.x.added.md", "- a\n", "name must be"),
        ("not markdown", "12.added.txt", "- a\n", "name must be"),
        ("empty", "12.added.md", "\n\n", "empty fragment"),
        ("heading", "12.added.md", "### Added\n- a\n", "must start with a bullet"),
        ("loose line", "12.added.md", "- a\nloose\n", "every line is a bullet"),
        ("conflict", "12.added.md", "- a\n=======\n", "every line is a bullet"),
    ]:
        r = make(tmp / label.replace(" ", "_"))
        (r / "changelog.d" / name).write_bytes(body.encode())
        code, out = run(r, "--check")
        assert code == 1 and needle in out, (label, out)
    r = make(tmp / "sub")
    (r / "changelog.d" / "nested.added.md").mkdir()
    assert run(r, "--check")[0] == 1
    r = make(tmp / "latin")
    (r / "changelog.d" / "1.added.md").write_bytes(b"- caf\xe9\n")
    assert "not UTF-8" in run(r, "--check")[1]
    r = make(tmp / "markers")
    (r / "CHANGELOG.md").write_bytes((LOG + "<<<<<<< HEAD\n").encode())
    assert "conflict markers" in run(r, "--check")[1]
    r = make(tmp / "nounrel")
    (r / "CHANGELOG.md").write_bytes(b"# Changelog\n")
    assert "exactly one" in run(r, "--check")[1]
    r = make(tmp / "noreadme")
    (r / "changelog.d" / "README.md").unlink()
    assert "README.md is missing" in run(r, "--check")[1]


def test_build(tmp: Path):
    r = make(tmp / "b", **{"10__fixed": "- fix ten\n", "9__fixed": "- fix nine\n  detail\n", "3__added": "- new thing\n",
                           "4__docs": "- words\n"})
    code, out = run(r, "--build", "0.2.0", "--date", "2026-02-02")
    assert code == 0, out
    got = (r / "CHANGELOG.md").read_bytes().decode()
    want = ("# Changelog\n\nintro\n\n## [Unreleased]\n\n## [0.2.0] - 2026-02-02\n\n"
            "### Added\n\n- new thing\n\n### Fixed\n\n- fix nine\n  detail\n- fix ten\n\n### Docs\n\n- words\n\n"
            "### Added (legacy)\n\n- old style entry\n\n## [0.1.0] - 2026-01-01\n\n- first\n"
            "\n[Unreleased]: https://example.invalid/r/compare/v0.2.0...HEAD\n"
            "[0.2.0]: https://example.invalid/r/compare/v0.1.0...v0.2.0\n")
    assert got == want, got
    assert [p.name for p in (r / "changelog.d").iterdir()] == ["README.md"]
    assert run(r, "--check")[0] == 0
    assert "nothing to release" in run(r, "--build", "0.3.0")[1]
    for argv, needle in [(("--build", "0.1.0"), "already has a heading"), (("--build", "v2"), "version must look"),
                         (("--build", "0.4.0", "--date", "soon"), "Invalid isoformat")]:
        d = make(tmp / f"e{abs(hash(argv))}", **{"1__added": "- a\n"})
        code, out = run(d, *argv)
        assert code == 1 and needle in out, (argv, out)
        assert (d / "CHANGELOG.md").read_bytes() == LOG.encode() and (d / "changelog.d" / "1.added.md").exists()
    d = make(tmp / "bad", **{"1__added": "- a\n", "2__added": "no bullet\n"})
    assert run(d, "--build", "0.2.0")[0] == 1 and (d / "CHANGELOG.md").read_bytes() == LOG.encode()
    d = make(tmp / "crlf", **{"1__added": "- a\n"})
    (d / "CHANGELOG.md").write_bytes(LOG.replace("\n", "\r\n").encode())
    assert run(d, "--build", "0.2.0")[0] == 0
    body = (d / "CHANGELOG.md").read_bytes()
    assert body.count(b"\r\n") == body.count(b"\n"), "line endings must be preserved"


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false",
                           "-c", "commit.gpgsign=false", *args], cwd=root, check=True, capture_output=True,
                          encoding="utf-8").stdout.strip()


def commit(root: Path, msg: str) -> str:
    git(root, "add", "-A")
    git(root, "commit", "-qm", msg)
    return git(root, "rev-parse", "HEAD")


def test_guard(tmp: Path):
    r = make(tmp / "g", **{"1__added": "- a\n"})
    git(r, "init", "-q", "-b", "main")
    base = commit(r, "base")

    def branch(name: str, start: str = "main") -> None:
        git(r, "checkout", "-q", "-B", name, start)

    def guard(head: str, pr: int = NEW_PR, against: str = base) -> tuple[int, str]:
        return run(r, "--guard", "--base", against, "--head", head, "--pr", str(pr))

    branch("fragment")
    (r / "changelog.d" / "2.fixed.md").write_bytes(b"- f\n")
    assert guard(commit(r, "fragment only"))[0] == 0

    branch("edit", base)
    (r / "CHANGELOG.md").write_bytes(LOG.replace("- old style entry", "- old style entry\n- sneaked").encode())
    edit = commit(r, "edit changelog")
    code, out = guard(edit)
    assert code == 1 and "changelog.d/" in out and "--build" in out, out
    code, out = guard(edit, pr=C.LAST_PRE_FRAGMENT_PR)
    assert code == 0 and out.startswith("::warning::"), out
    # the boundary, in literal numbers: moving the cutoff has to be a deliberate edit of this test too
    code, out = guard(edit, pr=272)
    assert code == 0 and out.startswith("::warning::"), out
    code, out = guard(edit, pr=273)
    assert code == 1 and "PRs opened after #257 merges use changelog.d/" in out, out
    assert run(r, "--guard", "--base", base, "--head", edit)[0] == 1, "no PR number means no grandfathering"

    branch("release", base)
    assert run(r, "--build", "0.2.0")[0] == 0
    code, out = guard(commit(r, "release"))
    assert code == 0 and "release PR" in out, out

    branch("heading-only", base)
    (r / "CHANGELOG.md").write_bytes(LOG.replace("## [0.1.0]", "## [0.2.0] - 2026-02-02\n\n## [0.1.0]").encode())
    assert guard(commit(r, "heading without consuming fragments"))[0] == 1

    branch("delete-only", base)
    (r / "changelog.d" / "1.added.md").unlink()
    (r / "CHANGELOG.md").write_bytes((LOG + "- x\n").encode())
    assert guard(commit(r, "consume without heading"))[0] == 1

    branch("removed", base)
    (r / "CHANGELOG.md").unlink()
    (r / "changelog.d" / "1.added.md").unlink()
    assert guard(commit(r, "delete changelog"))[0] == 1

    # a branch that only merged main (where CHANGELOG.md moved) did not edit it itself
    git(r, "checkout", "-q", "main")
    (r / "CHANGELOG.md").write_bytes(LOG.replace("intro", "intro, changed on main").encode())
    moved = commit(r, "main moves")
    git(r, "checkout", "-q", "fragment")
    git(r, "merge", "-q", "--no-edit", "main")
    code, out = guard(git(r, "rev-parse", "HEAD"), against=moved)
    assert code == 0 and "untouched" in out, out

    for bad in (("--guard", "--base", "0" * 40, "--head", edit), ("--guard", "--base", base), ("--guard",)):
        assert run(r, *bad)[0] == 1, f"must fail closed: {bad}"


def test_wiring():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = wf["jobs"]["changelog-guard"]
    runs = " ".join(s.get("run", "") for s in job["steps"])
    assert "tools/changelog.py --guard" in runs and "--pr" in runs
    assert any(s.get("with", {}).get("fetch-depth") == 0 for s in job["steps"]), "the guard needs history"
    agg = wf["jobs"]["contract-tests"]
    assert "changelog-guard" in agg["needs"], "the required check must wait for the guard"
    assert "check changelog-guard" in agg["steps"][0]["run"]
    assert "tools/changelog.py --check" in (ROOT / "run_all_tests.sh").read_text(encoding="utf-8")
    for doc in ("CONTRIBUTING.md", ".github/PULL_REQUEST_TEMPLATE.md"):
        assert "changelog.d/" in (ROOT / doc).read_text(encoding="utf-8"), doc


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        test_repository_is_clean()
        test_check(tmp / "check")
        test_build(tmp / "build")
        test_guard(tmp / "guard")
        test_wiring()
    print("[OK] changelog: fragment check, release fold, CI guard (release exception, transition, fail-closed) and wiring")
    return 0


if __name__ == "__main__":
    sys.exit(main())
