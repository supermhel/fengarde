"""WS-10, the commands for the second copy (ADR-013 Amendment 4, A4):
`main.py --copy set-up`, `--copy stop`, and `--accept-unsigned` with a copy.

  1. `set-up`: the list changes nothing and asks what only the operator knows;
     `--yes` makes a copy that the next start opens with; for a new store, a store
     with logs, a copy that is lost, one that was set up before. What it refuses.
  2. `stop`: only the store's mark goes; what it says without a readable copy.
  3. `--accept-unsigned --tenant ID --copy-size N`: the only way past a verdict,
     for one tenant, and only with the right N. Without `--tenant` it refuses if
     the copy holds a record.
  4. Each command stopped, or failed, at every call, in both places, with kill and
     power cut, also with one drive ahead of the other: a start after it opens
     nothing that lacks what the copy has, and the same command again ends well.
     The gate tries one way at each call, `--every` (nightly-sealer.yml) all of them.
  5. The options, exit codes, messages and `/health` of `main.py`.

Run: python services/ws10-sealer/test_copy_command.py [--only NAME] [--every]
"""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import runner, tail_record  # noqa: E402
from shared import seal_tiles as st  # noqa: E402
from shared.log import Logger  # noqa: E402

import accept_unsigned  # noqa: E402
import copy_command  # noqa: E402
import insecure_test_signer as its  # noqa: E402
import keygen  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import sealer as sl  # noqa: E402
import tail_copy  # noqa: E402
import tail_file  # noqa: E402
import test_tail_start as starts  # noqa: E402
from fault_disk import FaultDisk, Stop, close_logs, make_link, snapshot, temp_store  # noqa: E402
from store_lock import StoreLock  # noqa: E402
from test_copy_run import CUTS, new_pair, of, open_again, open_service, raw_of  # noqa: E402
from test_tail_crash import FAILS, KEYS, check  # noqa: E402

TAIL = tail_file.TAIL
MARK = tail_copy.MARK
SET_UP, STOP = copy_command.set_up, copy_command.stop
K2 = its.InsecureTestSigner(b"another-key")


def tdir(place: Path, tenant: str = "t1") -> Path:
    return log_store.tenant_dir(place, tenant)


def run(command: Callable[..., int], root: Path, copy: Path, yes: bool = True, keys: Any = KEYS) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = command(root, copy, keys, yes=yes)
    return code, out.getvalue()


def accept(root: Path, copy: Path | None, tenant: str | None = "t1", size: int | None = None, yes: bool = True,
           keys: Any = KEYS) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = accept_unsigned.run(root, keys, yes=yes, tenant=tenant, copy=copy, copy_size=size)
    return code, out.getvalue()


def both(root: Path, copy: Path) -> tuple[Any, Any]:
    return snapshot(root), snapshot(copy) if copy.is_dir() else None


def unchanged(who: str, root: Path, copy: Path, do: Callable[[], tuple[int, str]], code: int, *words: str) -> str:
    before = both(root, copy)
    got, said = do()
    check(got == code, f"{who}: exit {got} ({said})")
    for w in words:
        check(w in said, f"{who}: says {w!r} ({said})")
    check(both(root, copy) == before, f"{who}: nothing changed")
    return said


def opens(root: Path, copy: Path | None, who: str, sizes: dict[str, int]) -> None:
    try:
        service, _, _ = open_service(root, copy)
    except Exception as exc:  # noqa: BLE001 -- a failure of the test
        check(False, f"{who}: a start opens ({exc!r})")
        return
    s = service.sealer
    got = {t: s.tenant(t).size for t in s.tenants()}
    check(got == sizes, f"{who}: what it holds ({got}, not {sizes})")
    if copy is not None:
        check(s.copy_info()["copy"] == "ok", f"{who}: {s.copy_info()}")
        for t in sizes:
            check(raw_of(root, t) == raw_of(copy, t) is not None, f"{who}: both places hold the same record of {t}")
    s.close()


def without_copy(root: Path, copy: Path) -> None:
    """The store as it was before there was a copy."""
    (root / MARK).unlink()
    shutil.rmtree(copy)
    copy.mkdir()


def put_back(root: Path, copy: Path, *docs: str) -> int:
    """t1 grows by `docs`, and then its directory in the store is put back. Returns
    how many leaves the copy's record names."""
    earlier = snapshot(tdir(root))
    service, _, _ = open_service(root, copy)
    check(service.handle_batch(of("t1", *docs)) == [None] * len(docs), "a batch")
    size = service.sealer.tenant("t1").size
    service.sealer.close()
    for p, d in earlier.items():
        Path(p).write_bytes(d)
    return size


# --- 1. set-up ---------------------------------------------------------------------------------------

def test_set_up(tmp: Path) -> None:
    root, copy = new_pair(tmp, "set-up", "t1", "t2")
    without_copy(root, copy)
    said = unchanged("set-up, the list", root, copy, lambda: run(SET_UP, root, copy, yes=False), 0,
                     "2 log(s)", "'t1': 2 leaves, 1 checkpoints", f"{tdir(copy).name}/{TAIL}", "another drive", "Who can write there",
                     "backup job", "Did this store have a copy before", "Nothing was changed", "one file system")
    check("says so" not in said, f"set-up, the list: no mark, so none is mentioned ({said})")
    code, done = run(SET_UP, root, copy)
    check(code == 0 and all(done.count(f"'{t}': done") == 1 for t in ("t1", "t2")), f"set-up: {done}")
    check(done.index(f"{MARK} in the copy") < done.index(f"{MARK} in the store"), f"set-up: the copy's mark first ({done})")
    check("Did this store" not in done, "set-up, done: asks nothing any more")
    opens(root, copy, "after set-up", {"t1": 2, "t2": 2})
    said = unchanged("set-up again, the list", root, copy, lambda: run(SET_UP, root, copy, yes=False), 0, "Who can write there")
    check("Did this store" not in said, f"set-up again: the directory has its mark, so that is no question ({said})")
    before = both(root, copy)
    check(run(SET_UP, root, copy)[0] == 0 and both(root, copy) == before, "set-up again: the same bytes")
    # the copy is lost for good: a new directory takes its place
    fresh = tmp / "fresh"
    fresh.mkdir()
    for yes in (False, True):                    # the store says that it has one: `stop` has to give it up first
        for junk in (False, True):
            if junk:
                (fresh / MARK).write_bytes(b"no mark of ours")
            said = unchanged(f"set-up for a lost copy, --yes {yes}", root, fresh, lambda y=yes: run(SET_UP, root, fresh, y),  # type: ignore[misc]
                             2, f"{MARK} says that this store has a second copy", "only not mounted, mount it", "hides it for good")
            check("--copy stop" not in said, "set-up for a lost copy: the way past it is in INTERFACE.md, not in the message")
        (fresh / MARK).unlink()
    unchanged("stop for a lost copy, the list", root, fresh, lambda: run(STOP, root, fresh, yes=False), 0, "Nothing was compared")
    check(run(STOP, root, fresh)[0] == 0, "stop for a lost copy")
    unchanged("set-up after it, the list", root, fresh, lambda: run(SET_UP, root, fresh, yes=False), 0, "Did this store have a copy")
    check(run(SET_UP, root, fresh)[0] == 0, "set-up after it")
    opens(root, fresh, "after set-up for a lost copy", {"t1": 2, "t2": 2})
    # a new store, which has no log yet
    root, copy = tmp / "new-store", tmp / "new-copy"
    root.mkdir()
    copy.mkdir()
    check(isinstance(open_again(root, copy, ""), tail_copy.CopyNotAvailable), "a new store: a start never sets a copy up")
    unchanged("set-up for a new store, the list", root, copy, lambda: run(SET_UP, root, copy, yes=False), 0, "0 log(s)")
    check(run(SET_UP, root, copy)[0] == 0, "set-up for a new store")
    opens(root, copy, "after set-up for a new store", {})
    # WS-10 ran without the copy for a while: brought up to date
    root, copy = new_pair(tmp, "while", "t1")
    check(run(STOP, root, copy)[0] == 0, "stop")
    service, _, _ = open_service(root, None)
    service.handle_batch(of("t1", "c", "d", "e"))
    service.sealer.close()
    unchanged("set-up on an older copy, the list", root, copy, lambda: run(SET_UP, root, copy, yes=False), 0, "behind by 3 leaves")
    check(run(SET_UP, root, copy)[0] == 0 and raw_of(root) == raw_of(copy), "set-up on an older copy: up to date")
    # the store's record is damaged, the copy's counts
    root, copy = new_pair(tmp, "damaged", "t1")
    (tdir(root) / TAIL).write_bytes(bytes(tail_record.FILE_SIZE))
    unchanged("set-up, the store's record damaged", root, copy, lambda: run(SET_UP, root, copy, yes=False), 0,
              "the store held no whole record")
    check(run(SET_UP, root, copy)[0] == 0, "set-up, the store's record damaged")
    opens(root, copy, "after set-up, the store's record damaged", {"t1": 2})


def test_set_up_refuses(tmp: Path) -> None:
    root, copy = new_pair(tmp, "refuse", "t1", "t2")
    for yes in (False, True):
        for name, place, words in (("the store itself", root, "is the store itself"), ("inside the store", root / "in", "inside"),
                                   ("around the store", root.parent, "contains the store"),
                                   ("a missing directory", tmp / "none", "is not there")):
            if name == "inside the store":
                place.mkdir(exist_ok=True)
            unchanged(f"set-up in {name}", root, place, lambda p=place: run(SET_UP, root, p, yes), 2,     # type: ignore[misc]
                      "copy not available", words)
        (root / "in").rmdir()
        with StoreLock(root):
            unchanged("set-up while the service runs", root, copy, lambda: run(SET_UP, root, copy, yes), 2, "stopped")
        unchanged("set-up without a store", tmp / "nothing", copy, lambda: run(SET_UP, tmp / "nothing", copy, yes), 2, "no store")
    # a log that a start refuses, also in a directory whose mark is not written yet
    size = put_back(root, copy, "c", "d")
    for marks in ("kept", "gone"):
        if marks == "gone":                      # in both places: with the store's alone it refuses before it compares
            (copy / MARK).unlink()
            (root / MARK).unlink()
        unchanged(f"set-up, a log lacks entries, marks {marks}", root, copy, lambda: run(SET_UP, root, copy), 2,
                  "'t1'", f"2 of the {size} leaves", "a start would refuse 1 log(s)")
    # the copy of another store
    _, other = new_pair(tmp, "other", "t3")
    unchanged("set-up, only the copy knows a tenant", root, other, lambda: run(SET_UP, root, other), 2, "'t3'", "2 of the 2 leaves")
    # a store from before the records
    root, copy = new_pair(tmp, "no-records", "t1")
    without_copy(root, copy)
    for f in (tdir(root) / TAIL, root / tail_file.MARKER):
        f.unlink()
    unchanged("set-up, logs without a record", root, copy, lambda: run(SET_UP, root, copy), 2, "--accept-unsigned first")
    tail_file.write_marker(root, tail_file.ACCEPTING)
    unchanged("set-up, the other command did not finish", root, copy, lambda: run(SET_UP, root, copy), 2, "did not finish")


# --- 2. stop -----------------------------------------------------------------------------------------

def test_stop(tmp: Path) -> None:
    root, copy = new_pair(tmp, "stop", "t1", "t2")
    unchanged("stop, the list", root, copy, lambda: run(STOP, root, copy, yes=False), 0, "2 log(s), and a start opens each",
              "the copy stays as it is", "Nothing was changed")
    before = both(root, copy)
    check(run(STOP, root, copy)[0] == 0, "stop")
    check(both(root, copy) == ({p: d for p, d in before[0].items() if Path(p).name != MARK}, before[1]),
          "stop: only the store's mark is gone")
    unchanged("stop again", root, copy, lambda: run(STOP, root, copy), 0, "no second copy to stop")
    opens(root, None, "after stop, without the setting", {"t1": 2, "t2": 2})
    opens(root, copy, "after stop, with the setting: the copy is still one", {"t1": 2, "t2": 2})
    check((root / MARK).exists(), "and the mark is back")
    put_back(root, copy, "c")
    unchanged("stop, a log lacks entries", root, copy, lambda: run(STOP, root, copy), 2, "1 of the 3 leaves")
    shutil.rmtree(copy)
    unchanged("stop without a readable copy, the list", root, copy, lambda: run(STOP, root, copy, yes=False), 0,
              "Nothing was compared", "mount it first")
    check(run(STOP, root, copy)[0] == 0, "stop without a readable copy: a decision of the operator")
    opens(root, None, "a known limit: after it the earlier state opens", {"t1": 2, "t2": 2})


# --- 3. accept ---------------------------------------------------------------------------------------

def test_accept(tmp: Path) -> None:
    root, copy = new_pair(tmp, "accept", "t1", "t2")
    size = put_back(root, copy, "c", "d", "e")
    check(size == 5, f"the copy's record names {size}")
    unchanged("accept, the list", root, copy, lambda: accept(root, copy, yes=False), 0, "3 of the 5 leaves", "--copy-size 5",
              f"with --yes: {TAIL} in the copy", "Nothing was changed", "List the lost entries first")
    for wrong in (None, 0, 2, 4, 6, -5):
        unchanged(f"accept with --copy-size {wrong}", root, copy, lambda n=wrong: accept(root, copy, size=n), 2,      # type: ignore[misc]
                  "--copy-size must be", "Run the command without --yes")
    unchanged("accept without a tenant", root, copy, lambda: accept(root, copy, tenant=None), 2, "accepted")
    unchanged("accept another tenant", root, copy, lambda: accept(root, copy, tenant="t2", size=2), 2, "nothing to accept")
    unchanged("accept an unknown tenant", root, copy, lambda: accept(root, copy, tenant="t9", size=0), 2, "no log of tenant")
    unchanged("accept, the setting is missing", root, copy, lambda: accept(root, None, size=None), 2, "SEAL_COPY_DIR is not set")
    unchanged("accept, --copy-size without the setting", root, copy, lambda: accept(root, None, size=5), 2, "needs SEAL_COPY_DIR")
    (copy / MARK).rename(copy / "away")
    unchanged("accept, the copy is not mounted", root, copy, lambda: accept(root, copy, size=5), 2, "copy not available")
    (copy / "away").rename(copy / MARK)
    old = (tdir(copy) / TAIL).read_bytes()
    t2 = raw_of(copy, "t2")
    code, said = accept(root, copy, size=5)
    check(code == 0 and "Accepted" in said and "in the copy: kept as" in said, f"accept: {said}")
    kept = list(tdir(copy).glob(f"{TAIL}.refused-*"))
    check([k.read_bytes() for k in kept] == [old] and not (tdir(copy) / TAIL).exists(), "accept: the copy's file is kept aside")
    check(raw_of(copy, "t2") == t2, "accept: the other tenant is not touched")
    opens(root, copy, "after accept", {"t1": 2, "t2": 2})
    unchanged("accept again", root, copy, lambda: accept(root, copy, size=0), 2, "nothing to accept")


def test_accept_cases(tmp: Path) -> None:
    # the log's directory was moved out of the store: only the file in the copy goes
    root, copy = new_pair(tmp, "moved", "t1", "t2")
    shutil.move(tdir(root), tmp / "moved-away")
    unchanged("accept, the log was moved away, the list", root, copy, lambda: accept(root, copy, yes=False), 0,
              "holds no files of this log", "--copy-size 2")
    check(accept(root, copy, size=2)[0] == 0 and not (tdir(copy) / TAIL).exists() and not tdir(root).exists(),
          "accept, the log was moved away")
    opens(root, copy, "after it", {"t2": 2})
    # nothing of the store is left, each tenant is accepted
    root, copy = new_pair(tmp, "all", "t1", "t2")
    shutil.rmtree(root)
    root.mkdir()
    for t in ("t1", "t2"):
        check(isinstance(open_again(root, copy, ""), log_store.CopyMismatch), f"an empty store: refused before {t}")
        check(accept(root, copy, tenant=t, size=2)[0] == 0, f"an empty store: accept {t}")
    opens(root, copy, "an empty store, after both", {})
    # a record that fails a check counts as 0, a damaged file too; an unknown key takes no number
    root, copy = new_pair(tmp, "bad", "t1")
    rec = starts.record_of(tdir(copy))
    starts.put_record(tdir(copy))
    opens(root, copy, "the helper makes a valid record", {"t1": 2})
    bad_signature = tail_record.encode_slot(rec, K2.sign(tail_record.signed_bytes(rec)))
    for name, content, words in (("a wrong signature", bad_signature.ljust(tail_record.FILE_SIZE, b"\0"), "'t1'"),
                                 ("a short file", b"x", "not a regular file")):
        (tdir(copy) / TAIL).write_bytes(content)
        unchanged(f"accept, {name} in the copy, the list", root, copy, lambda: accept(root, copy, yes=False), 0, words,
                  "--copy-size 0")
        unchanged(f"accept, {name} in the copy", root, copy, lambda: accept(root, copy, size=2), 2, "--copy-size must be")
        check(accept(root, copy, size=0)[0] == 0, f"accept, {name} in the copy, with 0")
        opens(root, copy, f"after accept, {name} in the copy", {"t1": 2})
    starts.put_record(tdir(copy), signer=K2)
    for n in (None, 0, 2):
        unchanged(f"accept, an unknown key in the copy, {n}", root, copy, lambda n=n: accept(root, copy, size=n), 2,       # type: ignore[misc]
                  "not configured", "--copy stop --yes, then --copy set-up --yes in a new directory", "another store is mounted",
                  "SEAL_TRUSTED_KEYS_FILE")
    # an upgrade from before the records: the copy is mounted, but not set up
    for in_copy in (False, True):
        root, copy = new_pair(tmp, f"upgrade-{in_copy}", "t1")
        raw_copy = (tdir(copy) / TAIL).read_bytes()
        without_copy(root, copy)
        for f in (tdir(root) / TAIL, root / tail_file.MARKER):
            f.unlink()
        lines = (tdir(root) / st.CHECKPOINTS)
        lines.unlink()                           # it names a WS-10 with records; without it the store looks like one from before
        if in_copy:
            tdir(copy).mkdir()
            (tdir(copy) / TAIL).write_bytes(raw_copy)
            unchanged("the upgrade, but the copy holds a record", root, copy, lambda: accept(root, copy, tenant=None), 2,
                      "already had tail records")
            (copy / MARK).write_bytes(tail_copy.MARK_LINE)
            unchanged("the same, with a mark", root, copy, lambda: accept(root, copy, tenant=None), 2, "already had tail records")
        else:
            code, said = accept(root, copy, tenant=None)
            check(code == 0 and "not set up as a copy" in said, f"the upgrade, the copy is not set up yet: {said}")
            check(run(SET_UP, root, copy)[0] == 0, "then set-up")
            opens(root, copy, "after the upgrade", {"t1": 2})


# --- 4. crashes ---------------------------------------------------------------------------------------

def crash_everywhere(tmp: Path, name: str, build: Callable[[Path], tuple[Path, Path]],
                     command: Callable[[Path, Path], tuple[int, str]], after: Callable[[Path, Path, str], None],
                     may_open: Callable[[Path, Path], bool], every: bool) -> int:
    """`command` stopped or failed at every call, once. Then a start opens only if
    `may_open`; then the same command ends well, and `after` holds."""
    origin = build(tmp / name)
    close_logs()

    def case(n: int) -> tuple[Path, Path]:
        d = tmp / f"{name}-{n}"
        return Path(shutil.copytree(origin[0], d / "store")), Path(shutil.copytree(origin[1], d / "copy"))
    with FaultDisk() as disk:
        root, copy = case(0)
        disk.seen, disk.entries, disk.new_dirs = {}, {}, set()
        disk.arm()
        code, said = command(root, copy)
        check(code == 0, f"{name}: {said}")
        calls = list(zip(disk.calls, disk.paths))
        disk.power_cut()
        after(root, copy, f"{name}, a power cut after it")
    n = 0
    for at, (call, path) in enumerate(calls, 1):
        in_copy = str(copy) in path
        cuts = [(c, half) for c in CUTS for half in ((False, True) if call.startswith("write") else (False,))]
        if not every:                            # the gate: a power cut at every second call, something else at the others
            cuts = [("power cut", call.startswith("write"))] if at % 2 else [(list(CUTS)[at // 2 % len(CUTS)], False)]
        for how, half in [*cuts, *([("an error", False)] if every or at % 2 == 0 else [])]:
            n += 1
            root, copy = case(at * 100 + n)
            who = f"{name}, {how} at call {at} ({call}, the {'copy' if in_copy else 'store'})"
            with FaultDisk() as disk:
                disk.arm(stop_at=at if how != "an error" else None, half=half, fail_at={at} if how == "an error" else ())
                try:
                    code, said = command(root, copy)
                    check(how == "an error" and code == 2 and "OSError" in said, f"{who}: exit 2 and why ({code}, {said})")
                    disk.kill()
                except Stop:
                    two = CUTS[how]
                    disk.kill() if two is None else disk.power_cut(*two[0], other=(copy, *two[1]))
                check(not (root / MARK).exists() or (copy / MARK).exists(), f"{who}: the store never names a copy without a mark")
                allowed = may_open(root, copy)   # looked at before the start, which writes to the copy
                got = open_again(root, copy, who)
                opened = not isinstance(got, Exception)
                check(opened or isinstance(got, (tail_copy.CopyNotAvailable, log_store.CopyMismatch)), f"{who}: a start: {got!r}")
                check(not opened or allowed, f"{who}: a start opens it too early")
                code, said = command(root, copy)
                check(code == 0 or "nothing to accept" in said, f"{who}: the same command again ({said})")
                disk.power_cut()
                after(root, copy, f"{who}, and the command again")
            shutil.rmtree(root.parent)
    return n


def test_crashes(tmp: Path, every: bool) -> None:
    n = {}

    def fresh(at: Path) -> tuple[Path, Path]:
        root, copy = new_pair(at.parent, at.name, "t1", "t2")
        without_copy(root, copy)
        return root, copy

    def lost(at: Path) -> tuple[Path, Path]:
        root, copy = new_pair(at.parent, at.name, "t1", "t2")
        put_back(root, copy, "c", "d", "e")
        return root, copy

    def gone(at: Path) -> tuple[Path, Path]:
        root, copy = lost(at)
        shutil.rmtree(tdir(root))
        return root, copy

    def stopped(root: Path, copy: Path, who: str) -> None:
        check(not (root / MARK).exists() and (copy / MARK).exists(), f"{who}: only the store's mark is gone")
        opens(root, None, who, {"t1": 2, "t2": 2})

    def set_aside(root: Path, copy: Path) -> bool:
        return bool(list(tdir(copy).glob(f"{TAIL}.refused-*")))
    two = {"t1": 2, "t2": 2}
    n["set-up"] = crash_everywhere(tmp, "set-up", fresh, lambda r, c: run(SET_UP, r, c), lambda r, c, w: opens(r, c, w, two),
                                   lambda r, c: (c / MARK).exists() and all((tdir(c, t) / TAIL).exists() for t in two), every)
    n["stop"] = crash_everywhere(tmp, "stop", lambda at: new_pair(at.parent, at.name, "t1", "t2"),
                                 lambda r, c: run(STOP, r, c), stopped, lambda r, c: True, every)
    n["accept"] = crash_everywhere(tmp, "accept", lost, lambda r, c: accept(r, c, size=5), lambda r, c, w: opens(r, c, w, two),
                                   set_aside, every)
    n["accept, no files"] = crash_everywhere(tmp, "accept-no-files", gone, lambda r, c: accept(r, c, size=5),
                                             lambda r, c, w: opens(r, c, w, {"t2": 2}), set_aside, every)
    print(f"  crashes: {n}")


# --- 5. main.py ---------------------------------------------------------------------------------------

def test_main(tmp: Path) -> None:
    root, copy, key = tmp / "main", tmp / "main-copy", tmp / "seal.key"
    signer, _ = keygen.ensure_key(key)
    keys = sl.KeyMap(signer, ws10.load_trusted(signer, None).verify)
    copy.mkdir()
    root.mkdir()
    env = {"SEAL_STORE_DIR": str(root), "SEAL_KEY_FILE": str(key), "SEAL_TRUSTED_KEYS_FILE": "", "SEAL_COPY_DIR": str(copy),
           "FENGARDE_TENANTS": "t1", "BUS_BACKEND": "memory", "FENGARDE_PROFILE": ""}
    said = io.StringIO()
    served: list[dict] = []

    def serve(*a: Any, **kw: Any) -> None:
        kw["info"], kw["measured"] = kw["health_info"](), kw["metrics_provider"]()
        served.append(kw)

    def call(*argv: str, **more: str) -> int:
        said.seek(0)
        said.truncate()
        with mock.patch.dict(os.environ, {**env, **more}), contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), \
                mock.patch.object(runner, "serve", serve):
            try:
                return ws10.main(list(argv))
            except SystemExit as exc:
                return int(exc.code or 0)
    for argv in (("--copy",), ("--copy", "other"), ("--copy", "stop", "--accept-unsigned"), ("--copy", "stop", "--tenant", "t1"),
                 ("--copy-size", "3"), ("--accept-unsigned", "--copy-size", "3"), ("--yes",),
                 ("--accept-unsigned", "--tenant", "t1", "--copy-size", "x")):
        check(call(*argv) == 2 and "usage" in said.getvalue(), f"{argv}: exit 2 and the usage")
    check(call("--copy", "set-up", SEAL_COPY_DIR="") == 2 and "SEAL_COPY_DIR is not set" in said.getvalue(), "--copy without a place")
    check(call() == 2, "a start before set-up: exit 2")
    text = said.getvalue()
    check("refusing to start: copy not available" in text and "says nothing about the logs" in text and "--" not in text,
          f"a start before set-up: the message, without a command ({text})")
    before = both(root, copy)
    check(call("--copy", "set-up") == 0 and both(root, copy) == before, "--copy set-up: the list")
    check(call("--copy", "set-up", "--yes") == 0 and (root / MARK).exists(), "--copy set-up --yes")
    check(call() == 0 and served and served[-1]["info"].get("copy") == "ok", f"a start with the copy ({said.getvalue()}, {served})")
    check(served[-1]["measured"].get("copy_same_device") == 1 and served[-1]["measured"].get("copy_behind_tenants") == 0,
          f"/metrics ({served[-1]['measured']})")
    # what helps is said last, and "mount it" only where that helps
    mount, changed, name = "Mount the copy", "find out what changed the copy", "a" * 32
    away, listdir = tmp / "away", os.listdir

    def closed(d: Any = ".") -> list[str]:
        if Path(d) == copy:
            raise PermissionError(13, "Permission denied", str(copy))
        return listdir(d)

    def directory_for_a_mark() -> None:
        (copy / MARK).unlink()
        (copy / MARK).mkdir()
    hints: list[tuple[str, Callable[[], Any], str, str]] = [
        ("the directory is missing", lambda: shutil.rmtree(copy), mount, "is not there"),
        ("it has no mark", lambda: (copy / MARK).unlink(), mount, "has no valid copy.mark"),
        ("its mark is a directory", directory_for_a_mark, changed, "not a regular file"),
        ("a tenant's directory is a file", lambda: (copy / name).write_bytes(b"x"), changed, "is not a directory"),
        ("a tenant's directory is a link", lambda: make_link(copy / name, tmp), changed, "is a link"),
        ("a tenant's directory in upper case", lambda: (copy / name.upper()).mkdir(), changed, "not lower-case hex"),
        ("the wrong owner", lambda: None, "owner and mode", str(copy))]
    shutil.copytree(copy, away)
    for what, change, do, why in hints:
        change()
        with mock.patch.object(os, "listdir", closed if what == "the wrong owner" else listdir):
            code, text = call(), said.getvalue()
        last = text.partition("says nothing about the logs.")[2]
        check(code == 2 and why in text and do in last and (mount in last) == (do == mount), f"{what}: what helps ({text})")
        if (copy / name).is_symlink() or os.name == "nt" and (copy / name).exists() and what.endswith("link"):
            os.unlink(copy / name)               # not what it leads to
        shutil.rmtree(copy, ignore_errors=True)
        shutil.copytree(away, copy)
    check(call(SEAL_COPY_DIR="") == 2 and "Put the setting back" in said.getvalue() and mount not in said.getvalue(),
          f"the setting is gone: what helps ({said.getvalue()})")
    check(call(SEAL_COPY_DIR=str(root)) == 2 and "directory of its own" in said.getvalue() and mount not in said.getvalue(),
          f"the copy is the store: what helps ({said.getvalue()})")
    check(call() == 0, f"a start with the copy as it was ({said.getvalue()})")
    lock, sealer = ws10.open_sealer(root, keys, copy=copy)
    log = sealer.tenant("t1")
    sealer.append("t1", [b"x"], 1)
    log.sync()
    sealer.copy_wait(["t1"])
    earlier = snapshot(root)
    sealer.append("t1", [b"y"], 1)
    log.sync()
    sealer.copy_wait(["t1"])
    sealer.close()
    lock.release()
    for p, d in earlier.items():
        Path(p).write_bytes(d)
    check(call() == 2, "a start on an earlier state: exit 2")
    text = said.getvalue()
    check(f"refusing to start: {log_store.COPY_VERDICT}" in text and "1 of the 2 leaves" in text and "SIZE 2 ROOT" in text,
          f"a start on an earlier state: the message ({text})")
    check(call(SEAL_COPY_DIR="") == 2 and "copy not available" in said.getvalue(), "a start, the setting is gone: exit 2")
    check(call("--copy", "set-up", "--yes") == 2, "--copy set-up on an earlier state: exit 2")
    check(call("--accept-unsigned", "--tenant", "t1", "--yes") == 2, "accept without N: exit 2")
    check(call("--accept-unsigned", "--tenant", "t1", "--yes", "--copy-size", "2") == 0, f"accept: exit 0 ({said.getvalue()})")
    check(call() == 0 and served[-1]["info"]["copy"] == "ok", "a start after it")
    with mock.patch.object(tail_file, "open_file_limit", lambda: tail_file.SPARE_FILES + 1):
        check(call() == 2 and "with a second copy need up to 66" in said.getvalue(), f"open files count twice ({said.getvalue()})")
    check(call("--copy", "stop", "--yes") == 0 and call(SEAL_COPY_DIR="") == 0, "--copy stop --yes, and a start without the setting")
    check(served[-1]["info"].get("copy") == "off" and not [k for k in served[-1]["measured"] if k.startswith("copy")],
          f"/health says off, /metrics nothing ({served[-1]['info']})")


def main() -> int:
    Logger.error = Logger.warn = Logger.info = lambda *a, **kw: None     # type: ignore[method-assign,assignment]
    every = "--every" in sys.argv
    tests: list[tuple[str, Callable[[Path], None]]] = [
        ("set-up", test_set_up), ("set-up refuses", test_set_up_refuses), ("stop", test_stop), ("accept", test_accept),
        ("accept, cases", test_accept_cases), ("crashes", lambda p: test_crashes(p, every)), ("main", test_main)]
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""
    with temp_store() as tmp:
        for i, (name, test) in enumerate(tests):
            if only and only != name:
                continue
            t = time.perf_counter()
            (Path(tmp) / str(i)).mkdir()
            test(Path(tmp) / str(i))
            close_logs()
            print(f"  {name}: {time.perf_counter() - t:.1f} s")
    if FAILS:
        print(f"[FAIL] ws10 second copy, commands: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] ws10 second copy, commands: set-up, stop and accept list first, change only with --yes, refuse without a change, "
          "and end well after a crash at any call")
    return 0


if __name__ == "__main__":
    sys.exit(main())
