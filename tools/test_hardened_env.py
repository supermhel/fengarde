"""Contract test: tools/hardened_env.py writes infra/hardened.env owner-only (roadmap S3b item f).

What must hold, on every platform:
- the file is owner-only from the moment it exists and is checked on the open handle BEFORE any
  secret is written (POSIX: mode 600 and our uid; Windows: a protected DACL with one entry, the
  current user's SID, full access);
- the secrets go through that same handle, and `path` must still name that file afterwards: a
  file swapped in meanwhile is reported, left alone, and our copy is wiped;
- an existing file is refused (a pre-planted file is never adopted);
- any failure (a refused access list, an API error, a write error) keeps nothing and exits 1,
  never a traceback.

On Windows the real Win32 path runs too (also in CI, job env-file-acl-windows): the file's access
list is read back, another handle cannot open it while it is written, it cannot be renamed while
open, and a folder name with non-ASCII characters works. Elsewhere a fake Win32 API drives the
same logic.

Run: python tools/test_hardened_env.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hardened_env as he  # noqa: E402

FAILS: list[str] = []
SID = "S-1-5-21-1000-2000-3000-1001"
OWNER_ONLY = f"O:{SID}D:P(A;;FA;;;{SID})"


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


class FakeWinApi:
    """Stands in for WinApi: creates a plain file and reports the security descriptor it is told to."""

    def __init__(self, sddl: str = OWNER_ONLY, fail_on: str = "", alias: str = SID) -> None:
        self.sddl, self.fail_on, self.alias_name = sddl, fail_on, alias
        self.calls: list[str] = []
        self.created_with = ""

    def current_sid(self) -> str:
        self.calls.append("sid")
        return SID

    def create_new(self, path: Path, sddl: str) -> tuple[int, int]:
        self.calls.append("create")
        self.created_with = sddl
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        return fd, fd

    def sddl_of(self, handle: int | None, path: Path | None = None) -> str:
        self.calls.append("sddl")
        if self.fail_on == "sddl":
            raise UnicodeDecodeError("cp1252", b"\x81", 0, 1, "undefined")
        return self.sddl

    def alias(self, sid: str) -> str:
        return self.alias_name


class WriteSpy:
    """Replaces he._write_all to record what was true when the first secret byte was written."""

    def __init__(self, api: FakeWinApi | None = None, before=None) -> None:
        self.api, self.before = api, before
        self.state: dict[str, object] = {}
        self.real = he._write_all

    def __enter__(self) -> WriteSpy:
        def spy(fd: int, data: bytes) -> None:
            if not self.state:
                self.state["order"] = list(self.api.calls) if self.api else []
                if os.name == "posix" and not self.api:
                    self.state["mode"] = os.fstat(fd).st_mode & 0o777
                if self.before:
                    self.before(fd, self.state)
            self.real(fd, data)
        he._write_all = spy  # type: ignore[assignment]
        return self

    def __exit__(self, *exc: object) -> None:
        he._write_all = self.real  # type: ignore[assignment]


def test_no_value_looks_like_an_option() -> None:
    """A value starting with '-' stops OpenSearch Dashboards ("must have a value"): the image's entrypoint passes
    OPENSEARCH_PASSWORD as --opensearch.password=<value> and its CLI splits that in two. The old generator did
    this for about 1 value in 64; 2000 rendered files hold 20000 values, so it could not pass this loop."""
    rounds, firsts, seen = 2000, set(), set()
    for _ in range(rounds):
        values = dict(line.split("=", 1) for line in he.render().splitlines() if line and not line.startswith("#"))
        # S3b h: a fresh file lists no sender (empty FENGARDE_INGEST_SENDER_TOKENS); sender tokens are checked below.
        check(values.pop(he.SENDERS_VAR, None) == "", f"render writes an empty {he.SENDERS_VAR} line")
        check(set(values) == set(he.SECRETS), f"render writes every SECRETS key once, got {sorted(values)}")
        for name, value in values.items():
            length, classes, _c = he.SECRETS[name]
            if value[:1] not in he.FIRST:
                check(False, f"{name} starts with {value[:1]!r}: the first character must be a letter or digit")
                return
            check(len(value) == length, f"{name}: length {len(value)}, want {length}")
            check(set(value) <= set(he.ALPHABET), f"{name}: a character outside the alphabet")
            if classes:
                check(any(c.isupper() for c in value) and any(c.islower() for c in value)
                      and any(c.isdigit() for c in value) and any(c in "-_" for c in value),
                      f"{name}: missing a character class")
            firsts.add(value[0])
            seen.update(value)
    check(set(he.FIRST) == set(he.ALPHABET) - {"-", "_"}, "FIRST is the alphabet without '-' and '_'")
    check(seen == set(he.ALPHABET), "'-' and '_' still appear after the first character (alphabet unchanged)")
    check(any(c.isdigit() for c in firsts) and any(c.isupper() for c in firsts) and any(c.islower() for c in firsts),
          "the first character still ranges over letters of both cases and digits")
    # Per-sender tokens (S3b h) come from the same generator: 4000 of them, then 300 issued through --add-sender
    # (a generator that bypasses make_secret there is caught with probability 1 - (63/64)^300 > 99%).
    for _ in range(4000):
        token = he.make_secret(he.SENDER_TOKEN_LENGTH, False)
        if token[:1] not in he.FIRST or not he.SENDER_TOKEN.fullmatch(token):
            check(False, f"a sender token starts with {token[:1]!r} or breaks the token rule")
            return
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        check(he.main(["--write", str(path)]) == 0, "env file for --add-sender written")
        for i in range(300):
            check(he.main(["--add-sender", f"fw-{i:03d}", "--env-file", str(path)]) == 0, f"--add-sender fw-{i:03d}")
        line = next((ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.startswith(he.SENDERS_VAR + "=")), "")
        issued = he.parse_senders(line.split("=", 1)[1]) if line else {}
        check(len(issued) == 300 and all(t[:1] in he.FIRST for t in issued.values()),
              f"every token --add-sender issued starts with a letter or digit ({len(issued)} issued)")


def test_sddl_problem() -> None:
    ok = [OWNER_ONLY, f"O:{SID}D:PAI(A;;FA;;;{SID})", f"O:{SID}D:P(A;;0x1f01ff;;;{SID})",
          f"O:{SID}G:S-1-5-21-1D:P(A;;FA;;;{SID})"]
    for s in ok:
        check(he.sddl_problem(s, SID) is None, f"owner-only accepted: {s}")
    bad = {
        "inherits from the folder": f"O:{SID}D:AI(A;;FA;;;{SID})",
        "a second entry": f"O:{SID}D:P(A;;FA;;;{SID})(A;;0x1200a9;;;BU)",
        "an inherited entry": f"O:{SID}D:P(A;;FA;;;{SID})(A;ID;FA;;;SY)",
        "another user's entry": f"O:{SID}D:P(A;;FA;;;S-1-5-21-9)",
        "read-only": f"O:{SID}D:P(A;;FR;;;{SID})",
        "another owner": f"O:S-1-5-21-9D:P(A;;FA;;;{SID})",
        "the Administrators group as owner": f"O:BAD:P(A;;FA;;;{SID})",
        "no DACL": f"O:{SID}",
    }
    for label, s in bad.items():
        check(he.sddl_problem(s, SID) is not None, f"refused: {label}")
    # Windows writes well-known accounts as aliases: the built-in local Administrator (GitHub's
    # Windows runners) reads back as LA, for owner and entry alike.
    check(he.sddl_problem("O:LAD:P(A;;FA;;;LA)", SID, "LA") is None, "the current user's SDDL alias is accepted")
    check(he.sddl_problem("O:LAD:P(A;;FA;;;LA)", SID) is not None, "an alias is not accepted for another SID")
    check(he.sddl_problem("O:LAD:P(A;;FA;;;LA)(A;;FA;;;BU)", SID, "LA") is not None, "alias: a second entry refused")
    check(he.owner_only_sddl(SID) == OWNER_ONLY, "created with owner = current user, protected DACL, one entry")


def test_written_through_the_checked_handle() -> None:
    """M7: no secret is written before the file is owner-only and checked."""
    with tempfile.TemporaryDirectory() as tmp:
        api = FakeWinApi()
        path = Path(tmp) / "hardened.env"
        with WriteSpy(api) as spy:
            check(he.write_owner_only(path, "SECRET=x\n", windows=True, api=api) is None, "fake Windows: written")
        check(api.created_with == OWNER_ONLY, f"created with the owner-only descriptor, got {api.created_with!r}")
        check(spy.state.get("order") == ["sid", "create", "sddl"],
              f"the access list is read back before the first write: {spy.state.get('order')}")
        check(path.read_text(encoding="utf-8") == "SECRET=x\n", "the content arrives")
    if os.name == "posix":
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hardened.env"
            old = os.umask(0)
            try:
                with WriteSpy() as spy:
                    check(he.main(["--write", str(path)]) == 0, "POSIX: written")
            finally:
                os.umask(old)
            check(spy.state.get("mode") == 0o600, f"POSIX: mode 600 before the first write, got {spy.state.get('mode')}")
            check(path.stat().st_mode & 0o777 == 0o600, "POSIX: mode 600 after")


def test_refused_access_list_keeps_nothing() -> None:
    for label, sddl in (("inherited", f"O:{SID}D:AI(A;;FA;;;{SID})(A;ID;0x1200a9;;;BU)"),
                        ("another owner", f"O:S-1-5-21-9D:P(A;;FA;;;{SID})")):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeWinApi(sddl)
            path = Path(tmp) / "hardened.env"
            with WriteSpy(api) as spy:
                problem = he.write_owner_only(path, "SECRET=x\n", windows=True, api=api)
            check(problem is not None and not spy.state and not path.exists(),
                  f"{label}: refused before any write, file removed ({problem})")


def test_swapped_file_is_caught() -> None:
    """SF1: `path` must still name the written file; a swapped-in file is left alone and ours wiped."""
    with tempfile.TemporaryDirectory() as tmp:
        path, moved = Path(tmp) / "hardened.env", Path(tmp) / "moved-away"

        def swap(fd: int, state: dict) -> None:
            try:
                os.replace(path, moved)
            except PermissionError:
                state["blocked"] = True
                return
            path.write_text("", encoding="utf-8")  # the other party's file, inherited permissions

        api = FakeWinApi()
        with WriteSpy(api, before=swap) as spy:
            problem = he.write_owner_only(path, "SECRET=x\n", windows=os.name == "nt", api=api if os.name == "nt" else None)
        if spy.state.get("blocked"):  # Windows with os.open: an open file cannot be renamed at all
            check(problem is None, f"Windows: rename blocked while open, write completes ({problem})")
            return
        check(problem is not None and "replaced" in problem, f"a swapped file is reported: {problem}")
        check(path.exists() and path.read_text(encoding="utf-8") == "", "the swapped-in file is left alone and gets no secret")
        check(moved.exists() and moved.stat().st_size == 0, "our copy, now elsewhere, is wiped")
        check(he.main(["--write", str(Path(tmp) / "other.env")]) == 0, "a normal run still works")


def test_discard_spares_a_swapped_file() -> None:
    """W8: on a refusal only our own file is removed; a file swapped in at `path` meanwhile stays."""
    with tempfile.TemporaryDirectory() as tmp:
        path, moved = Path(tmp) / "hardened.env", Path(tmp) / "moved-away"

        class SwapThenRefuse(FakeWinApi):
            def sddl_of(self, handle: int | None, path_: Path | None = None) -> str:
                try:
                    os.replace(path, moved)
                except PermissionError:  # Windows: an open file cannot be renamed
                    self.blocked = True
                    return super().sddl_of(handle, path_)
                path.write_text("theirs", encoding="utf-8")
                return super().sddl_of(handle, path_)

        api = SwapThenRefuse(f"O:S-1-5-21-9D:P(A;;FA;;;{SID})")
        api.blocked = False
        problem = he.write_owner_only(path, "SECRET=x\n", windows=True, api=api)
        check(problem is not None, f"another owner is refused ({problem})")
        if api.blocked:
            check(not path.exists(), "Windows: rename blocked, our refused file removed")
            return
        check(path.exists() and path.read_text(encoding="utf-8") == "theirs",
              "the file swapped in at the path is not deleted")
        check(moved.exists() and moved.stat().st_size == 0, "our refused file, now elsewhere, holds nothing")


def test_failures_keep_nothing() -> None:
    """SF2: any error (a decode error, an OS error while writing) exits 1, keeps nothing, no traceback."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        api = FakeWinApi(fail_on="sddl")
        try:
            he.write_owner_only(path, "SECRET=x\n", windows=True, api=api)
            check(False, "an API error must propagate out of write_owner_only")
        except UnicodeDecodeError:
            pass
        check(not path.exists(), "an API error removes the file")

        def broken(fd: int, data: bytes) -> None:
            raise OSError(28, "No space left on device")
        real = he._write_all
        he._write_all = broken  # type: ignore[assignment]
        try:
            rc = he.main(["--write", str(path)])
        finally:
            he._write_all = real  # type: ignore[assignment]
        check(rc == 1 and not path.exists(), "a write error: exit 1, nothing kept")
        path.write_text("pre-planted", encoding="utf-8")
        check(he.main(["--write", str(path)]) == 1 and path.read_text(encoding="utf-8") == "pre-planted",
              "an existing (pre-planted) file is refused and left as it was")


def test_redis_users() -> None:
    """--redis-users: one password per Redis user in any env file, nothing else touched, nothing printed."""
    import contextlib
    import io

    names = [name for _user, name in he.redis_rights.USERS]

    def run(path: Path) -> tuple[int, str, dict[str, str]]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = he.main(["--redis-users", str(path)])
        pairs = [p for p in map(he._env_value, path.read_text(encoding="utf-8").splitlines()) if p]
        check(len(pairs) == len(dict(pairs)), "a name twice in the file")
        values = dict(pairs)
        check(not any(v and len(v) > 8 and v in out.getvalue() for v in values.values()), "a value was printed")
        return rc, out.getvalue(), values

    was = os.environ.pop("REDIS_PASSWORD", None)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            rc, _msg, new = run(path)                                               # no file yet
            check(rc == 0 and set(new) == set(names) and len(set(new.values())) == len(names), "a new file with all users")
            check(all(len(v) == 32 for v in new.values()), "length")
            if os.name == "posix":
                check(path.stat().st_mode & 0o777 == 0o600, "owner-only")
            before = path.read_bytes()
            rc, msg, _new = run(path)
            check(rc == 0 and "nothing changed" in msg and path.read_bytes() == before, "a second run changes nothing")

            path.write_text("# mine\nFOO='a b'\nREDIS_PASSWORD=the-old-shared-one-123\nBAR=2\n", encoding="utf-8")
            rc, msg, new = run(path)                                                # an installation from before
            text = path.read_text(encoding="utf-8")
            check(rc == 0 and new["REDIS_PASSWORD"] != "the-old-shared-one-123" and set(names) <= set(new),
                  "the shared password must not stay the operator's")
            check(text.startswith("# mine\nFOO='a b'\nREDIS_PASSWORD=") and "\nBAR=2\n" in text, "other lines stay")

            # Fixed dummy values, not the generated ones: two users share one, one has none, the rest are good.
            given = {n: "" if n == "REDIS_WS8_PASSWORD" else "x" * 32 if n in ("REDIS_WS4_PASSWORD", "REDIS_WS5_PASSWORD")
                     else f"{i:032d}" for i, n in enumerate(names)}
            path.write_text("".join(f"{n}={v}\n" for n, v in given.items()), encoding="utf-8")
            rc, msg, again = run(path)                                              # one shared, one empty
            check(rc == 0 and len(set(again.values())) == len(names) and all(again.values()), "shared and empty ones are replaced")
            check(again["REDIS_PASSWORD"] == given["REDIS_PASSWORD"] and again["REDIS_WS1_PASSWORD"] == given["REDIS_WS1_PASSWORD"],
                  "good ones stay")

            path.write_text("REDIS_PASSWORD=a\nREDIS_PASSWORD=b\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                check(he.main(["--redis-users", str(path)]) == 1 and "more than once" in err.getvalue(), "an unclear file is refused")
            check(path.read_text(encoding="utf-8") == "REDIS_PASSWORD=a\nREDIS_PASSWORD=b\n", "and not changed")

            os.environ["REDIS_PASSWORD"] = "from-the-shell-0123"
            path.unlink()
            _rc, msg, _new = run(path)
            check("Your shell sets REDIS_PASSWORD" in msg and "from-the-shell" not in msg, "a shell variable wins: say so")
    finally:
        os.environ.pop("REDIS_PASSWORD", None)
        if was is not None:
            os.environ["REDIS_PASSWORD"] = was


def test_real_windows() -> None:
    if os.name != "nt":
        print("  (skip: the real Win32 path runs on Windows only; CI job env-file-acl-windows)")
        return
    api = he.WinApi()
    sid = api.current_sid()
    check(sid.startswith("S-1-"), "the current user's SID is read from the process token")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "grüße ü"
        folder.mkdir()
        path = folder / "hardened.env"

        def other_handle(fd: int, state: dict) -> None:
            try:
                with open(path, "rb"):
                    state["opened"] = True
            except PermissionError:
                state["opened"] = False
            try:
                os.replace(path, folder / "x")
                state["renamed"] = True
            except PermissionError:
                state["renamed"] = False

        with WriteSpy(before=other_handle) as spy:
            if he.main(["--write", str(path)]) != 0:
                check(False, "Windows: written (folder name with non-ASCII characters)")
                return
        check(spy.state.get("opened") is False, "no other handle can open the file while it is written")
        check(spy.state.get("renamed") is False, "the file cannot be renamed while it is written")
        sddl = api.sddl_of(None, path)
        problem = he.sddl_problem(sddl, sid, api.alias(sid))
        check(problem is None, f"the real access list is owner-only: {problem}")
        check(path.stat().st_size > 1000, "the secrets were written")
        check(he.main(["--write", str(path)]) == 1, "a second run refuses the existing file")


if __name__ == "__main__":
    for fn in (test_no_value_looks_like_an_option, test_sddl_problem, test_written_through_the_checked_handle,
               test_refused_access_list_keeps_nothing, test_swapped_file_is_caught, test_discard_spares_a_swapped_file,
               test_failures_keep_nothing, test_redis_users, test_real_windows):
        fn()
    if FAILS:
        print("[FAIL] hardened_env:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] hardened_env: no generated value starts with '-' (2000 files, every key); owner-only from creation "
          "and checked on the handle before any secret is written; written through that handle; a swapped file is "
          "caught; existing files refused; every failure keeps "
          f"nothing (exit 1); real Win32 path {'checked' if os.name == 'nt' else 'skipped (not Windows)'}")
