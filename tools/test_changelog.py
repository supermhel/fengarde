"""Tests for tools/changelog.py: fragment validation, the release fold, the CI guard and its wiring.

Run: python tools/test_changelog.py
"""
from __future__ import annotations

import contextlib
import copy
import io
import re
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


def test_order_ties(tmp: Path):
    r = make(tmp / "tie", **{"1__added": "- one\n", "01__added": "- zero one\n"})
    listing, original = list((r / "changelog.d").iterdir()), Path.iterdir
    try:  # the filesystem's listing order must not decide between names that sort alike
        for order in (listing, listing[::-1]):
            def fake_listing(self, order=order):
                return iter(order)

            Path.iterdir = fake_listing  # type: ignore[assignment,method-assign]
            assert [p.name for p in C.fragments(r)] == ["01.added.md", "1.added.md"]
    finally:
        Path.iterdir = original  # type: ignore[method-assign]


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

    # main moved CHANGELOG.md after the branch point: the branch did not edit it, merged or not
    git(r, "checkout", "-q", "main")
    (r / "CHANGELOG.md").write_bytes(LOG.replace("intro", "intro, changed on main").encode())
    moved = commit(r, "main moves")
    code, out = guard(git(r, "rev-parse", "fragment"), against=moved)
    assert code == 0 and "untouched" in out, "diff from the merge base, not from base: " + out
    git(r, "checkout", "-q", "fragment")
    git(r, "merge", "-q", "--no-edit", "main")
    code, out = guard(git(r, "rev-parse", "HEAD"), against=moved)
    assert code == 0 and "untouched" in out, out

    for bad in (("--guard", "--base", "0" * 40, "--head", edit), ("--guard", "--base", base), ("--guard",)):
        assert run(r, *bad)[0] == 1, f"must fail closed: {bad}"


def release_probes(tmp: Path) -> dict[str, tuple[int, str]]:
    """A release PR as --build makes it, and ways of faking or damaging one. name -> (exit code, output)."""
    frags = {"280__fixed": "- fix from 280\n  with detail\n", "281__added": "- thing from 281\n",
             "282__added": "- same words\n", "283__added": "- same words\n"}
    r = make(tmp, **frags)
    git(r, "init", "-q", "-b", "main")
    base = commit(r, "base")
    results: dict[str, tuple[int, str]] = {}

    def probe(name: str, edit=None, build: bool = True) -> None:
        branch = name.replace(" ", "-")
        git(r, "checkout", "-q", "-B", branch, base)
        if build:
            assert run(r, "--build", "0.2.0", "--date", "2026-02-02")[0] == 0
        if edit:
            old = (r / "CHANGELOG.md").read_bytes().decode()
            new = edit(old)
            assert new != old, f"probe {name} changed nothing"
            (r / "CHANGELOG.md").write_bytes(new.encode())
        results[name] = run(r, "--guard", "--base", base, "--head", commit(r, name), "--pr", str(NEW_PR))

    def swap(old: str, new: str):
        return lambda text: text.replace(old, new, 1)

    def fake(text: str) -> str:  # no fold at all: a heading, a rewritten released entry, and below a deletion
        (r / "changelog.d" / "280.fixed.md").unlink()
        return text.replace("## [0.1.0]", "## [9.9.9] - 2026-02-02\n\n## [0.1.0]").replace("- first", "- REWRITTEN")

    probe("built")
    probe("built with an introduction", swap("2026-02-02\n\n", "2026-02-02\n\nA release introduction.\n\n"))
    probe("not a release", fake, build=False)
    probe("entry deleted by hand", swap("- fix from 280\n  with detail\n", ""))
    probe("entry shortened", swap("  with detail\n", ""))
    probe("one of two equal entries deleted", swap("- same words\n", ""))
    probe("legacy text dropped", swap("- old style entry", "- something else"))
    probe("released entry rewritten", swap("- first", "- REWRITTEN"))
    probe("introduction of the file rewritten", swap("intro\n", "other intro\n"))
    probe("entry added to Unreleased", swap("## [Unreleased]\n", "## [Unreleased]\n\n- sneaked\n"))
    probe("heading further down", lambda t: t.replace("## [0.2.0]", "## [not a version]\n\n## [0.2.0]"))
    probe("second new heading", swap("## [0.1.0]", "## [0.1.5] - 2026-01-15\n\n- invented\n\n## [0.1.0]"))
    return results


GOOD_PROBES = {"built", "built with an introduction"}


def test_release_guard(tmp: Path):
    for name, (code, out) in release_probes(tmp / "real").items():
        want = 0 if name in GOOD_PROBES else 1
        assert code == want and (want == 0) == ("[OK] changelog guard: release PR" in out), (name, out)
    # mutants: each half of the content check is what rejects its probes
    entries, outside = C._missing_entries, C._outside_changes
    try:
        C._missing_entries = lambda *a: []
        passed = {n for n, (code, _) in release_probes(tmp / "no-entries").items() if code == 0}
        assert {"entry deleted by hand", "entry shortened", "one of two equal entries deleted"} <= passed, passed
        C._missing_entries, C._outside_changes = entries, lambda *a: []
        passed = {n for n, (code, _) in release_probes(tmp / "no-outside").items() if code == 0}
        assert {"released entry rewritten", "introduction of the file rewritten", "entry added to Unreleased"} <= passed
        C._missing_entries = lambda *a: []
        assert release_probes(tmp / "neither")["not a release"][0] == 0, "the old shape-only rule passes the fake"
    finally:
        C._missing_entries, C._outside_changes = entries, outside


def test_release_needs_a_fragment(tmp: Path):
    """G3: a faultless fold of the legacy text alone is no release; at least one fragment has to be consumed."""
    r = make(tmp, **{"1__added": "- a\n"})
    git(r, "init", "-q", "-b", "main")
    base = commit(r, "base")
    new = LOG.replace("## [Unreleased]\n\n", "## [Unreleased]\n\n## [0.2.0] - 2026-02-02\n\n").replace(
        "compare/v0.1.0...HEAD\n",
        "compare/v0.2.0...HEAD\n[0.2.0]: https://example.invalid/r/compare/v0.1.0...v0.2.0\n")
    assert C.release_problem(LOG, new, {"0.2.0"}, []) == "", "only the missing fragment may block this one"
    (r / "CHANGELOG.md").write_bytes(new.encode())
    code, out = run(r, "--guard", "--base", base, "--head", commit(r, "legacy only"), "--pr", str(NEW_PR))
    assert code == 1 and "release PR:" not in out, out


def test_release_keeps_older_links(tmp: Path):
    """S7: only the [Unreleased] and new-version compare links may change; an older one may not."""
    older = "[0.1.0]: https://example.invalid/r/compare/v0.0.9...v0.1.0\n"
    r = make(tmp, **{"1__added": "- a\n"})
    (r / "CHANGELOG.md").write_bytes((LOG + older).encode())
    git(r, "init", "-q", "-b", "main")
    base = commit(r, "base")

    def release(name: str, change) -> tuple[int, str]:
        git(r, "checkout", "-q", "-B", name, base)
        assert run(r, "--build", "0.2.0", "--date", "2026-02-02")[0] == 0
        text = (r / "CHANGELOG.md").read_bytes().decode()
        assert older in text
        (r / "CHANGELOG.md").write_bytes(change(text).encode())
        return run(r, "--guard", "--base", base, "--head", commit(r, name), "--pr", str(NEW_PR))

    code, out = release("untouched", lambda text: text)
    assert code == 0 and "release PR:" in out, out
    for name, change in (("link-rewritten", lambda text: text.replace("v0.0.9...v0.1.0", "v0.0.1...v0.1.0")),
                         ("link-removed", lambda text: text.replace(older, ""))):
        code, out = release(name, change)
        assert code == 1 and "text after the new section changed" in out, (name, out)


def test_release_of_this_repository(tmp: Path):
    """The guard accepts what --build makes of the real CHANGELOG.md."""
    r = make(tmp)
    (r / "CHANGELOG.md").write_bytes((ROOT / "CHANGELOG.md").read_bytes())
    for p in C.fragments(ROOT):
        (r / "changelog.d" / p.name).write_bytes(p.read_bytes())
    (r / "changelog.d" / "999.added.md").write_bytes(b"- probe entry\n")
    git(r, "init", "-q", "-b", "main")
    base = commit(r, "base")
    assert run(r, "--build", "999.0.0", "--date", "2026-02-02")[0] == 0
    code, out = run(r, "--guard", "--base", base, "--head", commit(r, "release"), "--pr", str(NEW_PR))
    assert code == 0 and "release PR" in out, out


def wiring_problems(wf: dict) -> list[str]:
    job, agg = wf["jobs"]["changelog-guard"], wf["jobs"]["contract-tests"]
    step = next(s for s in job["steps"] if "tools/changelog.py --guard" in s.get("run", ""))
    verdict = agg["steps"][0]
    env, run_ = step.get("env", {}), verdict["run"]
    mapping = re.search(r'if \[ "\$EVENT" = "pull_request" \]; then [^\n]*\bguard_want=(\w+); '
                        r'else [^\n]*\bguard_want=(\w+); fi', run_)
    checks = {
        "the guard runs on pull_request": job.get("if") == "${{ github.event_name == 'pull_request' }}" and "if" not in step,
        "the PR number comes from the event": env.get("PR_NUMBER") == "${{ github.event.pull_request.number }}"
                                              and '--pr "$PR_NUMBER"' in step["run"],
        "the guard needs history": any(s.get("with", {}).get("fetch-depth") == 0 for s in job["steps"]),
        "the required check waits for the guard": "changelog-guard" in agg["needs"],
        "the verdict reads the event and the result": verdict["env"].get("EVENT") == "${{ github.event_name }}"
            and verdict["env"].get("R_CHANGELOG") == "${{ needs.changelog-guard.result }}",
        "success on a PR, skipped otherwise": mapping is not None and mapping.groups() == ("success", "skipped")
            and len(re.findall(r"\bguard_want=", run_)) == 2
            and 'check changelog-guard "$R_CHANGELOG" "$guard_want"' in run_,
    }
    return [name for name, ok in checks.items() if not ok]


def test_wiring():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    assert wiring_problems(wf) == [], wiring_problems(wf)

    def mutant(change) -> list[str]:
        broken = copy.deepcopy(wf)
        change(broken["jobs"])
        assert broken != wf, "the mutant changed nothing"
        return wiring_problems(broken)

    def want_skipped(jobs):
        step = jobs["contract-tests"]["steps"][0]
        step["run"] = step["run"].replace("guard_want=success", "guard_want=skipped")

    def push_only(jobs):
        jobs["changelog-guard"]["if"] = "${{ github.event_name == 'push' }}"

    def no_number(jobs):
        jobs["changelog-guard"]["steps"][-1]["env"]["PR_NUMBER"] = "${{ github.run_number }}"

    assert mutant(want_skipped) == ["success on a PR, skipped otherwise"]
    assert mutant(push_only) == ["the guard runs on pull_request"]
    assert mutant(no_number) == ["the PR number comes from the event"]
    assert "tools/changelog.py --check" in (ROOT / "run_all_tests.sh").read_text(encoding="utf-8")
    for doc in ("CONTRIBUTING.md", ".github/PULL_REQUEST_TEMPLATE.md"):
        assert "changelog.d/" in (ROOT / doc).read_text(encoding="utf-8"), doc


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        test_repository_is_clean()
        test_check(tmp / "check")
        test_order_ties(tmp / "order")
        test_build(tmp / "build")
        test_guard(tmp / "guard")
        test_release_guard(tmp / "release")
        test_release_needs_a_fragment(tmp / "nofragment")
        test_release_keeps_older_links(tmp / "links")
        test_release_of_this_repository(tmp / "repo")
        test_wiring()
    print("[OK] changelog: fragment check, release fold, CI guard (release exception, transition, fail-closed) and wiring")
    return 0


if __name__ == "__main__":
    sys.exit(main())
