"""WS-10, a start with a second copy of the newest tail record (ADR-013
Amendment 4, A3).

  1. The limit pinned in `test_sealer_core.py`: an earlier state put back
     together with its record. Without the setting it still opens, with a copy
     it is refused.
  2. Rows 1 to 8: the setting, the marks, the directory, the marker.
  3. Rows 9 to 14 and the cases below the table, in the fast and the full open.
     After each refusal every file of both places is byte for byte as before.
     After each start both places hold the same newest record.
  4. Every combination of a record in the store, one in the copy and the files,
     from one history and a fork of it, against a second formulation of the
     table: each fits one row.
  5. The store changed while WS-10 was stopped, one tenant and all: always a
     verdict, never "not available". A damaged `nodes.bin` refuses no honest
     log, and a forged one helps nobody. A wrong hash of the last checkpoint
     line, and roots that do not fit, are refused.
  6. Several logs: one that is refused leaves the others unchanged too, and the
     message names each tenant that lacks entries.
  7. Known limits, pinned: both places put back opens.

Run: python services/ws10-sealer/test_copy_start.py [--every]
"""
from __future__ import annotations

import contextlib
import hashlib
import itertools
import os
import shutil
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_state, tail_record  # noqa: E402
from shared import seal_tiles as st  # noqa: E402
from shared.log import Logger  # noqa: E402

import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import sealer as sl  # noqa: E402
import tail_copy  # noqa: E402
import tail_file  # noqa: E402
import test_tail_start as starts  # noqa: E402
from fault_disk import close_logs, every_log, make_link, snapshot, temp_store  # noqa: E402
from test_tail_start import K1, K2, KEYS, T0, TAIL, doc, put_record, record_of, slot_of, tdir  # noqa: E402

FAILS: list[str] = []
MARK = tail_copy.MARK
EMPTY_LOG = log_store.EMPTY_LOG


def check(cond: Any, msg: str) -> bool:
    if not cond:
        FAILS.append(msg)
        if len(FAILS) <= 40:
            print(f"  [FAIL] {msg}")
    return bool(cond)


def start(root: Path, copy: Path | None, fast: bool = True, keys: Any = KEYS) -> sl.Sealer:
    return every_log(sl.Sealer(root, keys, allow_test_signer=True, defer_verify=fast, copy=copy, copy_threaded=False))


def mirror(root: Path, copy: Path) -> None:
    """Set the copy up as it is after a clean stop: the same bytes, both marks."""
    copy.mkdir()
    for f in root.glob(f"*/{TAIL}"):
        (copy / f.parent.name).mkdir()
        shutil.copyfile(f, copy / f.parent.name / TAIL)
    for d in (root, copy):
        (d / MARK).write_bytes(tail_copy.MARK_LINE)


def newest_raw(directory: Path) -> bytes | None:
    slots = seal_state.read_slots(directory)
    found = seal_state.newest(slots, record_of(directory).tenant_id, "local", KEYS.verify) if slots else None
    return found.raw if found else None


class Pairs:
    """A store and its copy for each case, from one that was built once."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.n = 0
        self.built = tmp / "built"
        self.built.mkdir()

    def add(self, name: str, build: Callable[[Path], Any], copy: bool = True) -> None:
        (self.built / name).mkdir()
        root = self.built / name / "store"
        build(root)
        close_logs()
        if copy:
            mirror(root, self.built / name / "copy")

    def pair(self, name: str) -> tuple[Path, Path]:
        self.n += 1
        d = Path(shutil.copytree(self.built / name, self.tmp / f"case-{self.n}"))
        return d / "store", d / "copy"


# --- what a start does ------------------------------------------------------------------------------

def opens(root: Path, copy: Path | None, who: str, *, fast: bool = True, size: int | None = None, note: str = "",
          mode: str | None = None) -> None:
    who = f"{who} ({'fast' if fast else 'full'} open)"
    try:
        s = start(root, copy, fast)
    except Exception as exc:  # noqa: BLE001 -- a failure of the test
        check(False, f"{who}: opens ({exc!r})")
        return
    for t in s.tenants():
        log = s.tenant(t)
        check(size is None or log.size == size, f"{who}: {log.size} leaves")
        check(mode is None or log.open_mode == mode, f"{who}: a {log.open_mode} open ({log.fast_fallback})")
        check(record_of(tdir(root, t)).held == log.held, f"{who}: the record says what the log holds")
        check(log.verify_files(log.verify_job()).ok, f"{who}: the full verify passes")
        if copy is not None:
            check(newest_raw(tdir(copy, t)) == newest_raw(tdir(root, t)), f"{who}: both places hold the same record")
    if copy is not None:
        check((root / MARK).read_bytes() == (copy / MARK).read_bytes() == tail_copy.MARK_LINE, f"{who}: both marks")
        check(tail_file.read_marker(root) == tail_file.READY, f"{who}: the marker says ready")
        check(MARK not in s.skipped_entries, f"{who}: the mark is no unknown entry")
        check(s.copy_info().get("copy") == "ok", f"{who}: {s.copy_info()}")
    check(note in "; ".join(f"{t}: {n}" for t, n in s.copy_notes), f"{who}: the note ({s.copy_notes})")
    check(bool(note) or not s.copy_notes, f"{who}: nothing to note ({s.copy_notes})")
    s.close()


def refused(root: Path, copy: Path | None, who: str, words: str, *more: str, fast: bool = True,
            error: type[Exception] = log_store.CopyMismatch, keys: Any = KEYS) -> str:
    who = f"{who} ({'fast' if fast else 'full'} open)"
    before = [snapshot(d) if d is not None and d.is_dir() else None for d in (root, copy)]
    said, only = "", [""]
    try:
        s = start(root, copy, fast, keys)
    except error as exc:
        said = str(exc)
        only = getattr(exc, "stopped_dirs", only)        # the other logs were opened, and their files written
        begins = log_store.COPY_VERDICT if error is log_store.CopyMismatch else ""
        check(said.startswith(begins), f"{who}: how it begins ({said})")
        for w in (words, *more):
            check(w in said, f"{who}: the message says why: {w!r} ({said})")
    except Exception as exc:  # noqa: BLE001 -- a failure of the test
        check(False, f"{who}: refused, but with {exc!r}")
    else:
        check(False, f"{who}: refused (opened with {[(t, s.tenant(t).size) for t in s.tenants()]})")
        s.close()
    after = [snapshot(d) if d is not None and d.is_dir() else None for d in (root, copy)]
    same = [[{p: b for p, b in files.items() if any(name in p for name in only)} if files is not None else None for files in x]
            for x in (before, after)]
    check(same[0] == same[1], f"{who}: every file of both places is as before")
    return said


def not_available(root: Path, copy: Path | None, who: str, words: str) -> None:
    said = refused(root, copy, who, words, error=tail_copy.CopyNotAvailable)
    check("main.py" not in said and "--" not in said, f"{who}: the message prints no command ({said})")


# --- the stores -------------------------------------------------------------------------------------

BASE = "checkpoints and a gap"


@contextlib.contextmanager
def without_copy(root: Path) -> Iterator[sl.Sealer]:
    """WS-10 runs on the store without the copy, which stays as it is."""
    (root / MARK).unlink(missing_ok=True)
    s = start(root, None, False)
    yield s
    s.close()
    (root / MARK).write_bytes(tail_copy.MARK_LINE)


def later(root: Path) -> None:
    """Three batches and a checkpoint more, none of them in the copy."""
    with without_copy(root) as s:
        more(s)


def more(s: sl.Sealer) -> None:
    for i in range(3):
        s.append("t1", [doc(f"l{i}a"), doc(f"l{i}b")], T0)
        s.tenant("t1").sync()
        if i == 1:
            s.checkpoint("t1", T0 + 50)


def build(pairs: Pairs) -> None:
    for name, make in starts.STORES.items():
        pairs.add(name, make)

    def three(root: Path) -> None:
        s = start(root, None, False)
        for t in ("t1", "t2", "t3"):
            s.append(t, [doc(f"{t}{i}", tenant=t) for i in range(4)], T0)
            s.checkpoint(t, T0)
            s.append(t, [doc(f"{t}x", tenant=t)], T0)
            s.tenant(t).sync()
        s.close()
    pairs.add("three", three)
    pairs.add("new", lambda root: start(root, None).close())


SIZES = {name: size for name, (size, _) in starts.SIZES.items()}


def test_pinned_limit(pairs: Pairs) -> None:
    for copied in (False, True):
        root, copy = pairs.pair(BASE)
        if not copied:
            (root / MARK).unlink()
        earlier = snapshot(root)
        s = start(root, copy if copied else None)
        s.append("t1", [doc("lost1"), doc("lost2")], T0)
        s.tenant("t1").sync()
        s.copy_wait(["t1"])
        s.close()
        for path, data in earlier.items():
            Path(path).write_bytes(data)
        if copied:
            for fast in (True, False):
                refused(root, copy, "an earlier state put back with its record", "'t1'", "2 of the 11 leaves", fast=fast)
        else:
            opens(root, None, "an earlier state put back with its record, no copy", size=9)


def emptied(d: Path) -> None:
    shutil.rmtree(d)
    d.mkdir()


def file_instead(d: Path) -> None:
    shutil.rmtree(d)
    d.write_bytes(b"")


def directory_for_a_mark(d: Path) -> None:
    (d / MARK).unlink()
    (d / MARK).mkdir()


def test_before_the_logs(pairs: Pairs) -> None:
    """Rows 1 to 8, and where the copy may be."""
    root, copy = pairs.pair(BASE)
    (root / MARK).unlink()
    opens(root, None, "row 1", size=9)
    check(not (root / MARK).exists(), "row 1: no mark appears")
    root, copy = pairs.pair(BASE)
    not_available(root, None, "row 2", "SEAL_COPY_DIR")
    (root / MARK).write_bytes(b"anything")
    not_available(root, None, "row 2, another content", "SEAL_COPY_DIR")
    changes: list[tuple[str, Callable[[Path], Any]]] = [
        ("missing", shutil.rmtree), ("a file", file_instead), ("empty", emptied),
        ("without its mark", lambda d: (d / MARK).unlink()),
        ("with another mark", lambda d: (d / MARK).write_bytes(b"fengarde.seal.copy.v2\n")),
        ("with a longer mark", lambda d: (d / MARK).write_bytes(tail_copy.MARK_LINE + b"x")),
        ("with a directory for a mark", directory_for_a_mark)]
    for what, change in changes:
        for store_mark in (True, False):
            root, copy = pairs.pair(BASE)
            change(copy)
            if not store_mark:
                (root / MARK).unlink()
            not_available(root, copy, f"rows 3 and 4: the copy is {what}, mark in the store: {store_mark}", str(copy))
    root, copy = pairs.pair(BASE)
    (copy / tdir(copy).name).rename(copy / tdir(copy).name.upper())
    not_available(root, copy, "a directory in upper case", "lower-case")
    # an I/O error on any file, or the mark gone once the records are read
    real, read = seal_state.read_slots, tail_copy._read_mark
    for what in ("the mark", "a record", "the mark goes while the records are read"):
        root, copy = pairs.pair("three")
        n = [0]

        def slots(d: Path, copy: Path = copy, what: str = what) -> Any:
            if what == "a record" and d == tdir(copy, "t2"):
                raise OSError(5, "Input/output error")
            return real(d)

        def mark(d: Path, what: str = what, n: list[int] = n, copy: Path = copy) -> Any:
            if d == copy:
                n[0] += 1
                if what == "the mark":
                    raise OSError(5, "Input/output error")
                if what.startswith("the mark goes") and n[0] > 1:
                    return None
            return read(d)
        with mock.patch.object(seal_state, "read_slots", slots), mock.patch.object(tail_copy, "_read_mark", mark):
            not_available(root, copy, f"row 3, {what}", "" if what.startswith("the mark goes") else "Input/output error")
        if what == "a record":
            opens(root, copy, "the same copy, read again")
    # no answer
    root, copy = pairs.pair("three")
    released = threading.Event()
    with mock.patch.object(tail_copy, "ANSWER_S", 0.2), mock.patch.object(
            seal_state, "read_slots", lambda d: released.wait(20) and None if d == tdir(copy, "t2") else real(d)):
        t = time.monotonic()
        not_available(root, copy, "row 3, a call that hangs", "no answer")
        check(time.monotonic() - t < 5, "a call that hangs ends the start after its time")
        released.set()
    # slow, but alive: the time is for one answer, not for all of them. And the log says that it waits
    for i in range(20):
        (copy / hashlib.sha256(b"%d" % i).hexdigest()[:32]).mkdir()          # no record in there: 0.1 s more
    limit = 1.5
    said: list[tuple[str, dict]] = []
    for _ in range(5):                           # again if this machine stood still for as long as the limit
        at: list[float] = []
        said.clear()

        def slow(d: Path, at: list[float] = at) -> Any:
            if d.parent == copy:
                at.append(time.monotonic())
                time.sleep(0.1)
                at.append(time.monotonic())
            return real(d)
        with mock.patch.object(tail_copy, "ANSWER_S", limit), mock.patch.object(tail_copy, "SAY_S", 0.5), mock.patch.object(
                seal_state, "read_slots", slow), mock.patch.object(Logger, "warn", lambda self, m, **kw: said.append((m, kw))):
            try:
                start(root, copy).close()
                got = ""
            except tail_copy.CopyNotAvailable as exc:
                got = str(exc)
        if not got or max(b - a for a, b in zip(at, at[1:])) < limit / 2:
            break
    check(not got and at[-1] - at[0] > limit, f"a slow copy that answers opens, although all of it takes over {limit} s ({got})")
    waits = [kw for m, kw in said if "still reading the second copy" in m]
    check(2 <= len(waits) <= 2 + (at[-1] - at[0]) / 0.5 and all(kw["gives_up_after_s"] == limit for kw in waits),
          f"a slow copy: the log says that the start still waits ({waits})")
    # a tenant's directory that is a link, into the store or anywhere else
    for target in ("the store, which is current", "the store, put back to an earlier state", "another directory"):
        root, copy = pairs.pair(BASE)
        if "put back" in target:
            earlier = snapshot(tdir(root))
            later(root)
            shutil.copyfile(tdir(root) / TAIL, tdir(copy) / TAIL)
            for path, data in earlier.items():
                Path(path).write_bytes(data)
        away = copy.parent / f"{copy.name}-away"
        tdir(copy).rename(away)
        make_link(tdir(copy), away if target == "another directory" else tdir(root))
        not_available(root, copy, f"a tenant's directory in the copy is a link to {target}", "is a link")
        os.unlink(tdir(copy))
    # where the copy may be
    root, copy = pairs.pair(BASE)
    inside, around = root / "copy", root.parent
    for d in (inside, around, root):
        if not d.exists():
            d.mkdir()
        if not (d / MARK).exists():
            (d / MARK).write_bytes(tail_copy.MARK_LINE)
        not_available(root, d, f"a copy at {d.name}", "SEAL_COPY_DIR")
        check(tail_copy.place_problem(root, d) is not None, f"{d.name}: a place that is refused")
    check(tail_copy.place_problem(root, copy) is None and tail_copy.place_problem(root, copy / "missing") is None,
          "a directory beside the store is a place for a copy")
    # rows 6 to 8: the marker
    for fast in (True, False):
        root, copy = pairs.pair(BASE)
        starts.add_leaves(tdir(root), 3)
        opens(root, copy, "row 6: ready, and half a batch in the files", size=9, fast=fast)
        root, copy = pairs.pair(BASE)
        (root / tail_file.MARKER).unlink()
        opens(root, copy, "row 7: no marker, and exactly what the records say", size=9, fast=fast)
        root, copy = pairs.pair(BASE)
        (root / tail_file.MARKER).unlink()
        starts.add_leaves(tdir(root), 3)
        refused(root, copy, "row 7: no marker, and half a batch in the files", "is missing although", fast=fast,
                error=log_store.LogIntegrityError)
        for state in (tail_file._marker_line(tail_file.ACCEPTING), b"other"):
            root, copy = pairs.pair(BASE)
            (root / tail_file.MARKER).write_bytes(state)
            refused(root, copy, f"row 8: {state!r}", "", fast=fast, error=log_store.LogIntegrityError)
    root, copy = pairs.pair("new")
    (root / tail_file.MARKER).unlink()
    (root / MARK).unlink()
    opens(root, copy, "row 7: a new store")
    root, copy = pairs.pair(BASE)                # upgraded, but not accepted yet, and an empty copy
    for p in (root / tail_file.MARKER, tdir(root) / TAIL, tdir(copy) / TAIL):
        p.unlink()
    refused(root, copy, "row 7: logs without records", "without a signed tail record", error=log_store.LogIntegrityError)


def bad_records() -> list[tuple[str, Callable[[Path], Any], str]]:
    """Row 9: what makes a file with a whole record refused."""
    def slots(d: Path, *raw: bytes) -> None:
        (d / TAIL).write_bytes(b"".join(raw).ljust(8192, b"\0"))

    def older_bad(d: Path) -> None:
        rec = record_of(d)
        bad = rec._replace(seq=rec.seq - 1)
        slots(d, slot_of(rec), tail_record.encode_slot(bad._replace(key_id=K1.key_id), bytes(32)))
    return [("a signature that does not verify", lambda d: slots(d, tail_record.encode_slot(record_of(d), bytes(32))), ""),
            ("an unknown key", lambda d: put_record(d, K2), K2.key_id),
            ("another tenant", lambda d: put_record(d, tenant_id="t9"), "'t9'"),
            ("another store", lambda d: put_record(d, store="object-lock"), "object-lock"),
            ("two records with one seq", lambda d: put_record(d, both=True), "same seq"),
            ("an older record that fails", older_bad, ""),
            ("a file of another size", lambda d: (d / TAIL).write_bytes(b"short"), "regular file"),
            ("a directory", lambda d: ((d / TAIL).unlink(), (d / TAIL).mkdir()), "regular file")]


def torn(d: Path) -> None:
    (d / TAIL).write_bytes(b"torn".ljust(8192, b"\0"))


def test_rows_9_to_14(pairs: Pairs) -> None:
    for fast in (True, False):
        for what, change, words in bad_records():
            root, copy = pairs.pair(BASE)
            change(tdir(copy))
            said = refused(root, copy, f"row 9, the copy: {what}", words, "'t1'", fast=fast)
            if what == "an unknown key":
                check("another store" in said and "SEAL_TRUSTED_KEYS_FILE" in said, f"the two causes are named ({said})")
            root, copy = pairs.pair(BASE)
            change(tdir(root))
            refused(root, copy, f"row 9, the store: {what}", words, fast=fast, error=log_store.LogIntegrityError)
        # row 10
        root, copy = pairs.pair(BASE)
        (tdir(copy) / TAIL).unlink()
        (tdir(root) / TAIL).unlink()
        refused(root, copy, "row 10: entries, and no record anywhere", "has no tail.sig", fast=fast,
                error=log_store.LogIntegrityError)
        root, copy = pairs.pair(BASE)
        torn(tdir(copy))
        torn(tdir(root))
        refused(root, copy, "row 10: no whole record in either file", "no whole record", fast=fast,
                error=log_store.LogIntegrityError)
        root, copy = pairs.pair(BASE)
        (copy / tdir(copy, "t7").name).mkdir()
        opens(root, copy, "row 10: only a directory in the copy", size=9, fast=fast)
        for bad in (torn, lambda d: (d / TAIL).write_bytes(b"short")):
            root, copy = pairs.pair(BASE)
            (copy / tdir(copy, "t7").name).mkdir()
            bad(tdir(copy, "t7"))
            refused(root, copy, "row 10: only in the copy, without a whole record", tdir(copy, "t7").name, fast=fast)
        root, copy = pairs.pair(BASE)            # a creation that stopped after the tenant file
        d = root / tdir(root, "t2").name
        d.mkdir()
        (d / "tenant").write_bytes(b"t2")
        opens(root, copy, "row 10: a creation that did not finish", fast=fast)
        # row 11
        for what, change in (("no directory", lambda d: shutil.rmtree(d)), ("no file", lambda d: (d / TAIL).unlink()),
                             ("no whole record", torn), ("zeros", lambda d: (d / TAIL).write_bytes(bytes(8192)))):
            root, copy = pairs.pair(BASE)
            change(tdir(copy))
            opens(root, copy, f"row 11, the copy has {what}", size=9, fast=fast, note="no record")
        # row 12, and S counts: Amendment 3's table decides
        for name in starts.STORES:
            root, copy = pairs.pair(name)
            opens(root, copy, f"row 12: the same record twice, {name}", size=SIZES[name], fast=fast,
                  mode="fast" if fast else "full")
            root, copy = pairs.pair(name)
            later(root)
            opens(root, copy, f"row 12: the copy was behind, {name}", size=SIZES[name] + 6, fast=fast, note="6 leaves",
                  mode="fast" if fast else "full")
            root, copy = pairs.pair(name)
            with without_copy(root) as s:
                s.checkpoint("t1", T0 + 60)
            opens(root, copy, f"row 12: only a checkpoint behind, {name}", size=SIZES[name], fast=fast, note="0 leaves")
        root, copy = pairs.pair(BASE)
        (root / MARK).unlink()
        starts.uncounted_line(root)
        (root / MARK).write_bytes(tail_copy.MARK_LINE)
        opens(root, copy, "row 12: an uncounted checkpoint line", size=9, fast=fast)
        root, copy = pairs.pair(BASE)
        b = (tdir(root) / st.LEAVES).read_bytes()
        (tdir(root) / st.LEAVES).write_bytes(b[:-32])
        refused(root, copy, "row 12: the files lack what both records say", "before the record says", fast=fast,
                error=log_store.LogIntegrityError)
        root, copy = pairs.pair(BASE)            # the empty record is an earlier state of every log
        put_record(tdir(copy), held=EMPTY_LOG._asdict(), seq=1)
        opens(root, copy, "row 12: the copy says an empty log", size=9, fast=fast, note="9 leaves")
        # row 13
        for what, change in (("no file", lambda d: (d / TAIL).unlink()), ("no whole record", torn),
                             ("an earlier record", lambda d: put_record(d, held=starts.record_before_last(d))),
                             ("the record of an empty log", lambda d: put_record(d, held=EMPTY_LOG._asdict()))):
            for name in starts.STORES:
                root, copy = pairs.pair(name)
                if what == "an earlier record" and name == "catch-up":
                    continue                     # its last leaf is under no checkpoint: covered by the others
                change(tdir(root))
                want = newest_raw(tdir(copy))
                opens(root, copy, f"row 13, the store has {what}, {name}", size=SIZES[name], fast=fast, note="copy's record",
                      mode="fast" if fast else "full")
                check(newest_raw(tdir(root)) == want, f"row 13, {what}, {name}: the copy's record is in the store")
                root, copy = pairs.pair(name)
                change(tdir(root))
                starts.add_leaves(tdir(root), 1)
                refused(root, copy, f"row 13, the store has {what}, and a leaf more, {name}", "past the record", fast=fast)
                root, copy = pairs.pair(name)
                change(tdir(root))
                b = (tdir(root) / st.LEAVES).read_bytes()
                (tdir(root) / st.LEAVES).write_bytes(b[:-32])
                refused(root, copy, f"row 13, the store has {what}, and a leaf less, {name}",
                        f"1 of the {SIZES[name]} leaves", record_of(tdir(copy)).held.root_hash, fast=fast)
        # row 14
        held = record_of(tdir(pairs.built / BASE / "copy")).held
        for more in ("inputs_bytes", "catchup_bytes", "last_gap"):
            root, copy = pairs.pair(BASE)
            put_record(tdir(copy), held={**starts.record_before_last(tdir(root)), more: getattr(held, more) + 5})
            refused(root, copy, f"row 14: more {more}, one leaf less", "each", more, fast=fast)
        # only in the copy
        root, copy = pairs.pair("three")
        shutil.rmtree(tdir(root, "t2"))
        refused(root, copy, "a tenant that is only in the copy", "'t2'", "5 of the 5 leaves", fast=fast)
        root, copy = pairs.pair("three")
        shutil.rmtree(tdir(root, "t2"))
        os.rename(tdir(copy, "t2"), tdir(copy, "t8"))
        refused(root, copy, "a directory with another tenant's record", tdir(copy, "t8").name, fast=fast)
        root, copy = pairs.pair(BASE)
        new = tdir(copy, "t5")
        new.mkdir()
        rec = tail_record.TailRecord("t5", "local", K1.key_id, 1, EMPTY_LOG)
        (new / TAIL).write_bytes(slot_of(rec).ljust(8192, b"\0"))
        for files in ((), ("tenant",)):
            if files:
                tdir(root, "t5").mkdir()
                (tdir(root, "t5") / "tenant").write_bytes(b"t5")
            s = start(root, copy, fast)
            log = s.tenant("t5")
            check(log.held == EMPTY_LOG and newest_raw(tdir(root, "t5")) == newest_raw(new),
                  f"an empty log that is only in the copy is created with its record ({files}, {log.held})")
            s.append("t5", [doc("a", tenant="t5")], T0)
            log.sync()
            s.copy_wait(["t5"])
            check(record_of(tdir(root, "t5")).seq == record_of(new).seq == 2, "and it goes on from there")
            s.close()
            shutil.rmtree(tdir(root, "t5"))
            (new / TAIL).write_bytes(slot_of(rec).ljust(8192, b"\0"))
    # an unmounted store
    root, copy = pairs.pair(BASE)
    shutil.rmtree(root)
    root.mkdir()
    refused(root, copy, "an empty store", "9 of the 9 leaves")


def test_earlier_state(pairs: Pairs) -> None:
    """The other record must be an earlier state of the log, whichever counts."""
    CP = BASE
    for fast in (True, False):
        # S counts, and C has fewer leaves, but not this log's
        for what, held in (("another root", {"root_hash": "ab" * 32}), ("a later root", None)):
            root, copy = pairs.pair(CP)
            d = tdir(copy)
            small = starts.record_before_last(tdir(root))
            put_record(d, held={**small, **(held or {"root_hash": record_of(d).held.root_hash})})
            refused(root, copy, f"the copy names 8 leaves with {what}", "first 8 leaves", fast=fast)
        root, copy = pairs.pair(CP)
        small = starts.record_before_last(tdir(root))
        put_record(tdir(copy), held={**small, "last_checkpoint": "cd" * 32})
        refused(root, copy, "the copy names another last checkpoint", "checkpoint line 2", fast=fast)
        root, copy = pairs.pair(CP)
        lines = starts.lines_of(tdir(root) / st.CHECKPOINTS)
        first = hashlib.sha256(lines[0].rstrip(b"\n")).hexdigest()
        put_record(tdir(copy), held={**small, "checkpoints": 1, "last_checkpoint": first})
        opens(root, copy, "the copy counts one checkpoint less", size=9, fast=fast, note="1 leaves",
              mode="fast" if fast else "full")
        # C counts, and S is not an earlier state
        root, copy = pairs.pair(CP)
        put_record(tdir(root), held={**starts.record_before_last(tdir(root)), "root_hash": "ab" * 32})
        refused(root, copy, "the store's record names other leaves", "first 8 leaves", fast=fast)
        root, copy = pairs.pair(CP)
        put_record(tdir(root), held={**starts.record_before_last(tdir(root)), "last_checkpoint": "cd" * 32})
        refused(root, copy, "the store's record names another checkpoint", "checkpoint line 2", fast=fast)
        # the same numbers, but another history
        root, copy = pairs.pair(CP)
        put_record(tdir(copy), held={"root_hash": "ab" * 32})
        refused(root, copy, "the same numbers with another root", "different roots", fast=fast)
        root, copy = pairs.pair(CP)
        put_record(tdir(copy), held=EMPTY_LOG._replace(root_hash="ab" * 32)._asdict())
        refused(root, copy, "an empty log with another root", "0 leaves", fast=fast)
    # a proof that fails refuses nothing by itself
    root, copy = pairs.pair(CP)
    later(root)
    nodes = tdir(root) / log_store.NODES
    good = nodes.read_bytes()
    n_full = 0
    for at in range(0, len(good), 32):
        nodes.write_bytes(good[:at] + b"\xff" * 32 + good[at + 32:])
        s = start(root, copy)
        n_full += s.tenant("t1").open_mode == "full"
        check(s.tenant("t1").size == 15, f"node {at // 32} damaged: opens")
        s.close()
        shutil.copyfile(tdir(copy) / TAIL, tdir(copy) / "keep") if at == 0 else None
        root2, copy2 = pairs.pair(CP)            # the copy is behind again
        shutil.copyfile(tdir(copy2) / TAIL, tdir(copy) / TAIL)
    check(n_full, "one of the damaged hashes is in the proof")
    nodes.write_bytes(good)
    # and a forged one helps nobody
    root, copy = pairs.pair(CP)
    d = tdir(root)
    b = bytearray((d / st.LEAVES).read_bytes())
    other = bytes(b[7 * 32:8 * 32])
    b[7 * 32:8 * 32], b[8 * 32:] = b[8 * 32:], other
    small = starts.record_before_last(tdir(root))
    put_record(tdir(copy), held={**small, "root_hash": "00" * 32})
    for at in range(0, (d / log_store.NODES).stat().st_size, 32):
        nodes_b = bytearray((d / log_store.NODES).read_bytes())
        nodes_b[at:at + 32] = bytes(32)
        (d / log_store.NODES).write_bytes(bytes(nodes_b))
        refused(root, copy, f"a forged node {at // 32}", "first 8 leaves")


def test_every_combination(pairs: Pairs) -> None:
    """S, C and the files, each from one of four states of a log or one of a fork
    of it, or missing: against the rules of A3 written down a second time. The two
    opens take turns; with `--every` each case goes through both."""
    tmp = pairs.tmp / "history"
    tmp.mkdir()
    states: list[tuple[str, int, Path]] = []
    root = tmp / "run"
    s = start(root, None, False)

    def keep(branch: str, step: int) -> None:
        s.tenant("t1").sync()
        d = tmp / f"{branch}{step}"
        shutil.copytree(tdir(root), d)
        states.append((branch, step, d))
    s.tenant("t1")
    keep("both", 0)
    s.append("t1", [doc("a"), doc("b")], T0)
    keep("both", 1)
    s.append("t1", [doc("c")], T0)
    keep("main", 2)
    s.append("t1", [doc("d"), doc("e"), doc("f")], T0)
    keep("main", 3)
    s.close()
    shutil.rmtree(tdir(root))
    shutil.copytree(states[1][2], tdir(root))
    s = start(root, None, False)
    s.append("t1", [doc("other")], T0)           # as long as "main 2", another leaf
    keep("fork", 2)
    s.close()
    held = {d: record_of(d).held for _, _, d in states}

    def one_history(a: Any, b: Any) -> bool:
        return "both" in (a[0], b[0]) or a[0] == b[0]

    def expected(S: Any, C: Any, F: Any) -> str:
        """The rules as sentences: "store", "copy" (what counts) or "refused"."""
        if S is None and C is None:
            return "refused" if F[1] else "new"
        if S is not None and C is not None and not one_history(S, C):
            return "refused"
        ahead = C is not None and (S is None or held[C[2]].size > held[S[2]].size)
        if ahead:
            return "copy" if F == C else "refused"
        return "store" if one_history(S, F) and held[F[2]].size >= held[S[2]].size else "refused"
    outcomes: dict[str, int] = {}
    case = pairs.tmp / "combination"
    for n, (S, C, F) in enumerate(itertools.product([None, *states], [None, *states], states)):
        for fast in (True, False) if "--every" in sys.argv else (n % 2 == 0,):
            shutil.rmtree(case, ignore_errors=True)
            r, c = case / "store", case / "copy"
            shutil.copytree(F[2], tdir(r))
            (tdir(r) / TAIL).unlink()
            tdir(c).mkdir(parents=True)
            for place, state in ((r, S), (c, C)):
                if state is not None:
                    shutil.copyfile(state[2] / TAIL, tdir(place) / TAIL)
            for place in (r, c):
                (place / MARK).write_bytes(tail_copy.MARK_LINE)
            tail_file.write_marker(r, tail_file.READY)
            before = snapshot(case)
            want = expected(S, C, F)
            who = f"store {S and S[:2]}, copy {C and C[:2]}, files {F[:2]}, {'fast' if fast else 'full'}"
            try:
                s = start(r, c, fast)
            except log_store.LogIntegrityError as exc:
                got = "refused"
                check(snapshot(case) == before, f"{who}: nothing changed")
                said = str(exc)
            else:
                said = ""
                log = s.tenant("t1")
                got = ("new" if S is None and C is None else "store" if S is not None and log.held == held[S[2]] and
                       (C is None or held[C[2]].size <= held[S[2]].size) else "copy" if C and log.held == held[C[2]] else "?")
                check(newest_raw(tdir(r)) == newest_raw(tdir(c)), f"{who}: both places say the same")
                s.close()
            outcomes[got] = outcomes.get(got, 0) + 1
            check(got == want, f"{who}: {got}, not {want} ({said})")
    check(set(outcomes) == {"new", "store", "copy", "refused"}, f"every outcome is there ({outcomes})")


def test_changed_while_stopped(pairs: Pairs) -> None:
    """The store alone was changed: a verdict each time, never "not available"."""
    def older(root: Path) -> None:
        """All of the store as it was a batch before."""
        for d in [p for p in root.iterdir() if p.is_dir()]:
            n = starts._size(d) - 1
            held = starts.record_before_last(d)
            t = record_of(d).tenant_id
            with open(d / st.LEAVES, "r+b") as f:
                f.truncate(n * 32)
            with open(d / st.INPUTS, "r+b") as f:
                f.truncate(held["inputs_bytes"])
            put_record(d, held=held, seq=record_of(d).seq + 3, tenant_id=t)

    def no_files(root: Path) -> None:
        for p in tdir(root, "t2").iterdir():
            if p.name != "tenant":
                p.unlink()

    def no_tenants(root: Path) -> None:
        for d in [p for p in root.iterdir() if p.is_dir()]:
            shutil.rmtree(d)

    changes: list[tuple[str, Callable[[Path], Any]]] = [
        ("every log a batch shorter, with a valid newer record", older),
        ("one tenant removed", lambda r: shutil.rmtree(tdir(r, "t2"))),
        ("one tenant emptied", no_files),
        ("every tenant removed", no_tenants)]
    for what, change in changes:
        for marks in ("kept", "mark removed", "marker removed", "both removed"):
            root, copy = pairs.pair("three")
            change(root)
            if marks in ("mark removed", "both removed"):
                (root / MARK).unlink()
            if marks in ("marker removed", "both removed"):
                (root / tail_file.MARKER).unlink()
            refused(root, copy, f"{what}, {marks}", "of the 5 leaves")
            if marks != "both removed" or what == "one tenant emptied":      # that one no WS-10 opens without the copy
                continue
            # WS-10 ran on it without the copy, and the copy is back
            s = start(root, None)
            for t in ("t1", "t2", "t3"):
                s.append(t, [doc(f"new{i}", tenant=t) for i in range(7)], T0)
                s.tenant(t).sync()
            s.close()
            refused(root, copy, f"{what}, and WS-10 ran on it without the copy", "'t2'", "SIZE 5 ROOT")
    root, copy = pairs.pair("three")             # as if it were never upgraded
    for t in ("t1", "t2", "t3"):
        (tdir(root, t) / TAIL).unlink()
    (root / tail_file.MARKER).unlink()
    (root / MARK).unlink()
    opens(root, copy, "the records removed, the entries still there", note="copy's record")
    # known limits, pinned
    root, copy = pairs.pair("three")
    before = {**snapshot(root), **snapshot(copy)}
    s = start(root, copy)
    s.append("t1", [doc("more")], T0)
    s.tenant("t1").sync()
    s.copy_wait(["t1"])
    s.close()
    for path, data in before.items():
        Path(path).write_bytes(data)
    opens(root, copy, "known limit: both places put back to the same earlier state", size=5)


def test_several_logs(pairs: Pairs) -> None:
    for bad in (("t2",), ("t1", "t3"), ("t1", "t2", "t3")):
        for fast in (True, False):
            root, copy = pairs.pair("three")
            for t in ("t1", "t2", "t3"):
                if t in bad:
                    with open(tdir(root, t) / st.LEAVES, "r+b") as f:
                        f.truncate(4 * 32)
                    (tdir(root, t) / TAIL).unlink()
                else:                            # a start would repair this one
                    with open(tdir(root, t) / st.LEAVES, "ab") as f:
                        f.write(b"torn")
            said = refused(root, copy, f"{bad} of three logs", *(f"'{t}'" for t in bad), fast=fast)
            check(said.count("1 of the 5 leaves") == len(bad), f"{bad}: each tenant with what it lacks ({said})")
            check(all(f"'{t}'" not in said for t in ("t1", "t2", "t3") if t not in bad), f"{bad}: and no other ({said})")
    # twice the open files
    root, copy = pairs.pair("three")
    with mock.patch.object(tail_file, "open_file_limit", lambda: 3 * 2 + tail_file.SPARE_FILES - 1):
        try:
            start(root, copy)
            check(False, "a start with too few open files is refused")
        except OSError as exc:
            check("70 open files" in str(exc), f"two files for each log ({exc})")
    with mock.patch.object(tail_file, "open_file_limit", lambda: 3 * 2 + tail_file.SPARE_FILES):
        s = start(root, copy)
        try:
            s.tenant("t4")
            check(False, "a fourth log is one too many")
        except OSError as exc:
            check("72 open files" in str(exc), f"a first message counts two files for each log as well ({exc})")
        s.close()


def test_words(pairs: Pairs) -> None:
    """How `open_sealer` passes the two answers on, and what the log gets."""
    root, copy = pairs.pair(BASE)
    with open(tdir(root) / st.LEAVES, "r+b") as f:
        f.truncate(64)
    (tdir(root) / TAIL).unlink()
    for change, begins in ((lambda: None, "the log does not hold what its copy says: "),
                           (lambda: (copy / MARK).unlink(), "copy not available: ")):
        change()
        with mock.patch.object(ws10, "Sealer", lambda *a, **kw: sl.Sealer(*a, allow_test_signer=True, **kw)):
            try:
                ws10.open_sealer(root, KEYS, copy=copy)
                check(False, "open_sealer refuses")
            except ws10.StartupRefused as exc:
                check(str(exc).startswith(begins), f"{begins!r}: {exc}")
        with contextlib.closing(open(root / ".lock", "rb")):
            pass
    root, copy = pairs.pair(BASE)
    with mock.patch.object(ws10, "Sealer", lambda *a, **kw: sl.Sealer(*a, allow_test_signer=True, **kw)):
        lock, s = ws10.open_sealer(root, KEYS, copy=copy)
    check(s.copy_info()["copy"] == "ok" and s.copy_info()["copy_same_device"] == 1, f"the same drive is shown ({s.copy_info()})")
    s.close()
    lock.release()
    signer = its.InsecureTestSigner(b"retired")
    keys = sl.KeyMap(signer, its.verifier(signer))
    root, copy = pairs.pair(BASE)
    refused(root, copy, "every key unknown", K1.key_id, keys=keys, error=log_store.LogIntegrityError)


def main() -> int:
    Logger.error = Logger.warn = Logger.info = lambda *a, **kw: None     # type: ignore[method-assign,assignment]
    with temp_store() as tmp:
        pairs = Pairs(Path(tmp))
        build(pairs)
        for test in (test_pinned_limit, test_before_the_logs, test_rows_9_to_14, test_earlier_state, test_every_combination,
                     test_changed_while_stopped, test_several_logs, test_words):
            t = time.perf_counter()
            test(pairs)
            print(f"  {test.__name__}: {time.perf_counter() - t:.1f} s")
            close_logs()
    if FAILS:
        print(f"[FAIL] ws10 second copy, starts: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] ws10 second copy, starts: every row of the table in the fast and the full open; an earlier state of the "
          "store is refused, a damaged record is repaired from the copy, a copy that cannot be read is no verdict, and a "
          "refused start changes nothing in either place")
    return 0


if __name__ == "__main__":
    sys.exit(main())
