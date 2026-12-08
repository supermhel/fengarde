"""Tests for shared/allowlist.py (moved here 2026-08-18 from
ws4-detection/engine.py so WS-8 correlation can reuse it -- see that
module's docstring). Behavior is unchanged from before the move; WS-4's own
`not_in` operator tests (test_v03_rule_grammar.py etc.) exercise it
end-to-end through the rule engine, this file tests the loader/matcher
directly and in isolation.

Run: python services/shared/test_allowlist.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shared.allowlist import Allowlist, invalidate_dir, load_allowlist  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def test_exact_match():
    al = Allowlist(["svc_backup", "10.0.0.5"])
    check(al.matches("svc_backup"), "exact string entry must match")
    check(not al.matches("svc_other"), "a non-listed string must not match")
    check(not al.matches(None), "None must never match")


def test_cidr_match():
    al = Allowlist(["10.0.0.0/8", "192.168.1.1"])
    check(al.matches("10.1.2.3"), "an address inside the CIDR range must match")
    check(al.matches("192.168.1.1"), "a plain-IP entry (no /prefix) must still match itself")
    check(not al.matches("172.16.0.1"), "an address outside every range must not match")


def test_non_cidr_entry_is_exact_only():
    al = Allowlist(["not-an-ip-or-cidr"])
    check(al.matches("not-an-ip-or-cidr"), "a non-CIDR string is still an exact-match entry")
    check(not al.matches("192.168.1.1"), "a real IP must not accidentally match a bad-CIDR entry")


def test_ipv6_vs_ipv4_mismatch_does_not_raise():
    al = Allowlist(["10.0.0.0/8"])
    check(not al.matches("::1"), "an IPv6 address against an IPv4-only allowlist must not match or raise")


def test_ok_false_never_matches():
    al = Allowlist(["10.0.0.0/8"], ok=False)
    check(not al.matches("10.1.2.3"), "ok=False must fail closed regardless of entries")


def test_load_allowlist_missing_file_fails_closed_and_cached():
    with tempfile.TemporaryDirectory() as d:
        al = load_allowlist(Path(d), "does_not_exist")
        check(not al.ok, "a missing allowlist file must load with ok=False")
        check(not al.matches("anything"), "a failed-to-load allowlist must never match")
        # cached: a second load of the SAME (dir, name) must return the cached object
        al2 = load_allowlist(Path(d), "does_not_exist")
        check(al is al2, "load_allowlist must cache by (resolved dir, name)")


def test_load_allowlist_valid_file():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "corp.yml"
        p.write_text("entries:\n  - \"10.0.0.0/8\"\n", encoding="utf-8")
        al = load_allowlist(Path(d), "corp")
        check(al.ok, "a well-formed allowlist file must load with ok=True")
        check(al.matches("10.1.1.1"), "a loaded CIDR entry must actually match")


def test_load_allowlist_malformed_shape_fails_closed():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "bad.yml"
        p.write_text("not_a_dict_with_entries: true\n", encoding="utf-8")
        al = load_allowlist(Path(d), "bad")
        check(not al.ok, "a file missing the 'entries:' list must fail closed, not raise")


def test_invalidate_dir_clears_cache_for_that_dir_only():
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        p1 = Path(d1) / "x.yml"
        p1.write_text("entries:\n  - \"a\"\n", encoding="utf-8")
        p2 = Path(d2) / "x.yml"
        p2.write_text("entries:\n  - \"b\"\n", encoding="utf-8")
        al1_before = load_allowlist(Path(d1), "x")
        al2_before = load_allowlist(Path(d2), "x")
        invalidate_dir(Path(d1))
        al1_after = load_allowlist(Path(d1), "x")
        al2_after = load_allowlist(Path(d2), "x")
        check(al1_before is not al1_after,
              "invalidate_dir must drop the cache entry for its own directory")
        check(al2_before is al2_after,
              "invalidate_dir must NOT touch a different directory's cached allowlist")


def _count_resolve(fn):
    calls: list[str] = []
    orig = Path.resolve

    def counting(self, *a, **k):
        calls.append(str(self))
        return orig(self, *a, **k)
    Path.resolve = counting  # type: ignore[method-assign]
    try:
        fn()
    finally:
        Path.resolve = orig  # type: ignore[method-assign]
    return calls


def test_cache_hit_on_absolute_dir_does_not_touch_the_filesystem():
    """Perf 2026-12-08: load_allowlist runs on every `not_in` evaluation; a
    cache hit must not call Path.resolve() (a filesystem syscall) each time.
    Pre-fix: one resolve() per call."""
    with tempfile.TemporaryDirectory() as d:
        dabs = Path(d).resolve()
        (dabs / "x.yml").write_text("entries:\n  - \"a\"\n", encoding="utf-8")
        first = load_allowlist(dabs, "x")
        calls = _count_resolve(lambda: [load_allowlist(dabs, "x") for _ in range(100)])
        check(not calls, f"100 cache hits on an absolute dir called resolve() {len(calls)} times")
        check(load_allowlist(dabs, "x") is first, "cache hit must return the cached object")
        # invalidation still works with the memoised directory key
        invalidate_dir(dabs)
        check(load_allowlist(dabs, "x") is not first, "invalidate_dir must still drop the entry")


def test_relative_dir_is_still_resolved_per_call():
    """A relative directory's meaning depends on the working directory, so it
    is NOT memoised: each call resolves it again."""
    calls = _count_resolve(lambda: [load_allowlist(Path("no_such_rel_dir_xyz"), "x") for _ in range(3)])
    check(len(calls) >= 3, f"a relative dir must be resolved on every call, got {len(calls)}")


def _make_dir_link(link: Path, target: Path) -> bool:
    """Directory symlink, else a Windows junction. False when neither can be
    created here (unprivileged Windows without junction support)."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except (OSError, NotImplementedError, AttributeError):
        pass
    try:
        import _winapi  # Windows only
        _winapi.CreateJunction(str(target), str(link))  # type: ignore[attr-defined]
        return True
    except (ImportError, AttributeError, OSError):
        return False


def _remove_dir_link(link: Path) -> None:
    try:
        os.unlink(link)
    except OSError:
        os.rmdir(link)  # a junction is removed as a directory


def test_invalidate_dir_follows_a_repointed_link():
    """Review of #302: link -> t1 is loaded, re-pointed to t2, then
    invalidate_dir(link). The next load through the link must see t2, and a
    direct load of t1 must still see t1 (pre-fix: invalidate_dir reused the
    memoised t1 resolution, so t2's content got cached under t1's key)."""
    with tempfile.TemporaryDirectory() as base:
        root = Path(base).resolve()
        t1, t2, link = root / "t1", root / "t2", root / "link"
        t1.mkdir()
        t2.mkdir()
        (t1 / "x.yml").write_text("entries:\n  - \"from_t1\"\n", encoding="utf-8")
        (t2 / "x.yml").write_text("entries:\n  - \"from_t2\"\n", encoding="utf-8")
        if not _make_dir_link(link, t1):
            print("  [SKIP] repointed-link case: neither a symlink nor a junction can be created here")
            return
        try:
            check(load_allowlist(link, "x").matches("from_t1"), "link -> t1 must load t1's entries")
            _remove_dir_link(link)
            if not _make_dir_link(link, t2):
                print("  [SKIP] repointed-link case: could not re-point the link")
                return
            invalidate_dir(link)
            via_link = load_allowlist(link, "x")
            check(via_link.matches("from_t2") and not via_link.matches("from_t1"),
                  "after re-point + invalidate_dir, the link must load t2's entries")
            direct_t1 = load_allowlist(t1, "x")
            check(direct_t1.matches("from_t1") and not direct_t1.matches("from_t2"),
                  "a direct load of t1 must return t1's entries, not t2's cached under t1's key")
        finally:
            if link.exists() or link.is_symlink():
                _remove_dir_link(link)


def test_invalidate_dir_survives_concurrent_inserts():
    """invalidate_dir must not iterate the live cache dict: the hot-reload
    thread runs it while consumer threads insert. BEST EFFORT, not a
    deterministic guard: the race depends on thread scheduling and did not
    show against the pre-fix code in a local run; it catches a regression
    only when the interleaving happens. The fix (list() snapshot) is by
    construction."""
    import threading
    with tempfile.TemporaryDirectory() as d:
        dabs = Path(d).resolve()
        for i in range(50):
            (dabs / f"a{i}.yml").write_text("entries: []\n", encoding="utf-8")
        errors: list[BaseException] = []
        stop = threading.Event()

        def inserter():
            i = 0
            while not stop.is_set():
                load_allowlist(dabs, f"a{i % 50}")
                i += 1

        th = threading.Thread(target=inserter)
        th.start()
        try:
            for _ in range(300):
                try:
                    invalidate_dir(dabs)
                except RuntimeError as exc:
                    errors.append(exc)
                    break
        finally:
            stop.set()
            th.join()
        check(not errors, f"invalidate_dir raced with inserts: {errors[:1]}")


def run_all():
    test_invalidate_dir_follows_a_repointed_link()
    test_invalidate_dir_survives_concurrent_inserts()
    test_cache_hit_on_absolute_dir_does_not_touch_the_filesystem()
    test_relative_dir_is_still_resolved_per_call()
    test_exact_match()
    test_cidr_match()
    test_non_cidr_entry_is_exact_only()
    test_ipv6_vs_ipv4_mismatch_does_not_raise()
    test_ok_false_never_matches()
    test_load_allowlist_missing_file_fails_closed_and_cached()
    test_load_allowlist_valid_file()
    test_load_allowlist_malformed_shape_fails_closed()
    test_invalidate_dir_clears_cache_for_that_dir_only()


if __name__ == "__main__":
    run_all()
    if FAILS:
        print(f"[FAIL] shared allowlist: {len(FAILS)} problem(s)")
        for f in FAILS:
            print(f"  - {f}")
        sys.exit(1)
    print("[OK] shared allowlist: exact/CIDR match, fail-closed on missing/malformed file, "
          "per-directory cache + invalidation")
