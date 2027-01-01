"""WS-10: `tail.sig` and the store's marker on disk (ADR-013 Amendment 3, Parts
1 to 3). What the bytes mean is in `tail_record.py`; when they are written, in
`log_store.py` (each log), `sealer.py` (the marker) and `accept_unsigned.py`.

`tail.sig` is created whole under another name and renamed, and then only
overwritten in place, one slot at a time: no directory entry and no size
changes. It stays open with its log, and after each record the open file is
compared with the one under its name.

An error of the system stays an `OSError`: no verdict, nothing changed, try
again. `tail_record.RecordRefused` is a verdict.

With a second copy (Amendment 4, `tail_copy.py`) the same record goes into a
file of the same form on another volume; :func:`put` is the one way to put a
record into a file, for both places.
"""
from __future__ import annotations

import errno
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any, BinaryIO

from shared import seal_state, tail_record
from shared.tail_record import FILE_SIZE, SLOT_SIZE, SLOTS, RecordRefused

TAIL = "tail.sig"
#: Named like a tenant's directory, so that a WS-10 from before this amendment refuses the store.
MARKER = "0" * 32
ACCEPTING, READY, UNKNOWN = "accepting", "ready", "unknown"


#: Files kept free beside the open logs: sockets, and what a batch, a checkpoint and a verify open for a moment.
SPARE_FILES = 64


def open_file_limit() -> int | None:
    """How many files this process may have open (`nofile`), None without a
    limit. Not looked up on Windows, which is for development only."""
    if sys.platform == "win32":
        return None
    import resource
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return None if soft == resource.RLIM_INFINITY else soft


def check_open_files(logs: int, places: int = 1) -> None:
    """Whether so many logs can be open at once: each keeps its `tail.sig` open,
    with a second copy (`places=2`) in both places.
    An OSError before the limit is reached, because at the limit every write of
    every log fails."""
    limit, need = open_file_limit(), logs * places + SPARE_FILES
    if limit is not None and need > limit:
        raise OSError(errno.EMFILE, f"{logs} logs{' with a second copy' if places > 1 else ''} need up to {need} open files, "
                                    f"and this process may open {limit}: raise the limit `nofile` (INTERFACE.md, Capacity)")


def fsync_file(f: Any) -> None:
    f.flush()
    os.fsync(f.fileno())


def fsync_dir(path: Path) -> None:
    """Make a new directory entry durable (POSIX). Skipped on Windows, where a
    directory cannot be opened for fsync: Windows is for development only, and
    there the durability of a new entry (`HALT` included) is not guaranteed."""
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_all(f: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = f.write(view)
        if not n:
            raise OSError("short write")
        view = view[n:]


def replace_file(path: Path, tmp_name: str, data: bytes) -> None:
    """Write `path` whole or not at all: under another name, fsynced, renamed,
    and the directory fsynced."""
    tmp = path.with_name(tmp_name)
    with open(tmp, "wb", opener=no_follow) as f:
        f.write(data)
        fsync_file(f)
    os.replace(tmp, path)
    fsync_dir(path.parent)


def no_follow(path: Any, flags: int) -> int:
    """The opener of a log's files: no link is followed, and a FIFO is an
    error instead of a wait. Neither flag exists on Windows. A new file belongs
    to WS-10's user alone, as its directory does."""
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), 0o600)


def _identity(st: os.stat_result) -> tuple[int, int, int]:
    return st.st_dev, st.st_ino, st.st_size


class TailState:
    """What a running WS-10 remembers of a log's `tail.sig`, also while the log
    is closed for a reopen: the slot with the last good record, the next `seq`
    (never used twice, also not after a failed write), and which file it is."""

    def __init__(self, slot: int, next_seq: int, identity: tuple[int, int, int]):
        self.slot, self.next_seq, self.identity = slot, next_seq, identity

    def take_seq(self) -> int:
        seq, self.next_seq = self.next_seq, self.next_seq + 1
        return seq


class TailFile:
    """The open `tail.sig` of one log. FileNotFoundError without one;
    RecordRefused unless it is a regular file of exactly `FILE_SIZE` bytes and
    no link."""

    def __init__(self, directory: Path):
        self.path = Path(directory) / TAIL
        named = os.lstat(self.path)
        if not stat.S_ISREG(named.st_mode) or named.st_size != FILE_SIZE:
            raise RecordRefused(f"{TAIL} is not a regular file of {FILE_SIZE} bytes")
        self._f: BinaryIO = open(self.path, "r+b", buffering=0, opener=no_follow)
        try:
            self.identity = _identity(os.fstat(self._f.fileno()))
            if self.identity != _identity(named):
                raise RecordRefused(f"{TAIL} was replaced while it was opened")
        except BaseException:
            self._f.close()
            raise

    def close(self) -> None:
        self._f.close()

    def read(self) -> list[bytes]:
        """The bytes of both slots; an OSError if one cannot be read."""
        out = []
        for i in range(SLOTS):
            self._f.seek(i * SLOT_SIZE)
            data = b""
            while len(data) < SLOT_SIZE:
                more = self._f.read(SLOT_SIZE - len(data))
                if not more:
                    raise OSError(f"{self.path}: slot {i} ended after {len(data)} bytes")
                data += more
            out.append(data)
        return out

    def write(self, slot: int, data: bytes) -> None:
        """Write one slot and fsync it."""
        if len(data) != SLOT_SIZE or not 0 <= slot < SLOTS:
            raise ValueError("a slot is written whole")
        self._f.seek(slot * SLOT_SIZE)
        write_all(self._f, data)
        os.fsync(self._f.fileno())

    def in_place(self) -> bool:
        """Whether the open file is still the one under its name."""
        try:
            named = os.lstat(self.path)
        except FileNotFoundError:
            return False
        return _identity(named) == _identity(os.fstat(self._f.fileno())) == self.identity


def exists(directory: Path) -> bool:
    """Whether anything is named `tail.sig` there, a link included."""
    try:
        os.lstat(Path(directory) / TAIL)
    except FileNotFoundError:
        return False
    return True


def create(directory: Path, slot0: bytes) -> None:
    """`tail.sig` with its first record; the other slot stays empty."""
    replace_file(Path(directory) / TAIL, f".{TAIL}.new", slot0.ljust(FILE_SIZE, b"\0"))


def put(directory: Path, have: seal_state.Found | None, raw: bytes, seq: int) -> TailFile:
    """Put the record `raw` with this `seq` into the `tail.sig` of `directory`,
    whose newest record is `have`, and return the open file (Amendment 4, A1):
    the same record again into its own slot, a newer one into the other slot;
    without a record there, or with one whose `seq` is not lower, the file is
    created again."""
    slot = seal_state.where_to_put(have, raw, seq)
    if slot is None:
        create(directory, raw)
        return TailFile(directory)
    f = TailFile(directory)
    try:
        f.write(slot, raw)
    except BaseException:
        f.close()
        raise
    return f


def set_aside(directory: Path, name: str = TAIL) -> str:
    """Rename `tail.sig` to `tail.sig.refused-<ns>` (the command with `--tenant`)."""
    source, name = name, f"{name}.refused-{time.time_ns()}"
    os.replace(Path(directory) / source, Path(directory) / name)
    fsync_dir(Path(directory))
    return name


def claimed_tenant(directory: Path) -> str | None:
    """The tenant a whole record of `tail.sig` names, for a directory whose
    `tenant` file is missing. Nothing is verified here: the open that follows
    does that. None without `tail.sig`; RecordRefused without a whole record."""
    try:
        f = TailFile(directory)
    except FileNotFoundError:
        return None
    try:
        for raw in f.read():
            rec = tail_record.parse_slot(raw).record
            if rec is not None:
                return rec.tenant_id
    finally:
        f.close()
    raise RecordRefused(f"{TAIL} holds no whole record")


def _marker_line(state: str) -> bytes:
    return tail_record.TAG + b" " + state.encode("ascii") + b"\n"


def read_marker(root: Path) -> str | None:
    """`READY`, `ACCEPTING`, `UNKNOWN` for anything else under that name, or
    None without a marker."""
    path = Path(root) / MARKER
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 100:
            return UNKNOWN
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    return next((s for s in (READY, ACCEPTING) if data == _marker_line(s)), UNKNOWN)


def write_marker(root: Path, state: str) -> None:
    replace_file(Path(root) / MARKER, f".{MARKER}.new", _marker_line(state))
