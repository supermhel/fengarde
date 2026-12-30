"""Test helper: WS-10's store on a disk that fails, or loses power, at any call.

A killed process keeps the page cache, so a test that only restarts the sealer
cannot see a write that never reached the disk. Inside ``with FaultDisk()`` the
sealer's own code runs on real files (what the process sees), and beside them
the layer keeps what is on disk:

- a write or a truncation is on disk after a successful fsync of the file; a
  failed fsync drops it for good: it stays readable, as in the page cache, and
  a later fsync succeeds without it unless it is written again;
- a new, renamed or removed name, and a new directory, are on disk after an
  fsync of the directory they are in, also on Windows, where the product skips
  that call: the layer takes its place.

Every write, truncation, fsync, creation, rename, removal and directory fsync is
one call. `stop_at` ends the process (`Stop`) before that call, or after half of
a write with `half`; `fail_at` makes calls fail with an OSError, a write after
half of it. Then `kill` keeps what the process saw, `power_cut` keeps the disk.

The layer works by path, so the second copy of the tail records is in it too.
`trouble(directory, kind)` lets everything below one directory fail: `gone` (not
mounted: the empty mount point is there), `read-only`, `full`, `error`, or
`hang`, which returns only after `trouble` is called again. `power_cut` can lose
different things in different places.

It takes the place of `open`, `os.fsync`, `os.replace`, `os.mkdir`, `os.unlink`
and the two names of the directory fsync, for the modules that write the store.
Not covered: the `published` file (a hint), the store lock, and the directory
of the store itself, taken as on disk (in Compose it is a volume's mount point).
A write of these modules that goes past the layer (`os.open`, `Path.write_bytes`,
`os.rename`, ...) would be counted nowhere: the end of the layer fails on it.
"""
from __future__ import annotations

import builtins
import contextlib
import gc
import io
import os
import shutil
import sys
import tempfile
import threading
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any
from unittest import mock

from shared import seal_state

import accept_unsigned
import log_store
import seal_index
import tail_copy
import tail_file
import tile_store


def close_logs() -> None:
    """Close the `tail.sig` of every log still alive: Windows does not remove an
    open file."""
    for obj in gc.get_objects():
        if isinstance(obj, tail_file.TailFile) and hasattr(obj, "_f"):       # without it, its open failed
            obj.close()


def accept(root: Path, keys: Any) -> None:
    """Take the store's tail records away, so that it is one from before them, and
    accept it as `main.py --accept-unsigned --yes` does."""
    close_logs()
    for f in [*root.glob(f"*/{tail_file.TAIL}"), root / tail_file.MARKER]:
        f.unlink(missing_ok=True)
    with contextlib.redirect_stdout(io.StringIO()):
        assert accept_unsigned.run(root, keys, yes=True, tenant=None) == 0


def make_link(link: Path, target: Path) -> None:
    """A link to a directory; on Windows a junction, which needs no privilege."""
    if os.name == "nt":
        import _winapi  # noqa: PLC0415
        _winapi.CreateJunction(str(target), str(link))      # type: ignore[attr-defined,unused-ignore]
    else:
        os.symlink(target, link, target_is_directory=True)


def snapshot(root: Path) -> dict[str, bytes]:
    """Every file under `root` but the store lock."""
    return {os.path.join(at, name): Path(at, name).read_bytes()
            for at, _, names in os.walk(root) for name in names if name != ".lock"}


def every_log(sealer: Any) -> Any:
    """For a test of how a start treats one log: the sealer if every log opened. If
    one is stopped while others go on, raises why, as a start does that finds no
    good log; `stopped_dirs` of the exception names the directories."""
    stopped = sealer.stopped()
    if not stopped:
        return sealer
    try:
        sealer._refuse_all()
    except Exception as exc:
        exc.stopped_dirs = [s.name for s in stopped]        # type: ignore[attr-defined]
        raise
    finally:
        sealer.close()


@contextlib.contextmanager
def temp_store() -> Iterator[str]:
    """`tempfile.TemporaryDirectory`, with `close_logs` before the removal."""
    with tempfile.TemporaryDirectory() as tmp:
        try:
            yield tmp
        finally:
            close_logs()


STORE_MODULES = ("accept_unsigned", "copy_command", "log_store", "seal_index", "seal_state", "sealer", "tail_copy", "tail_file",
                 "tile_store")
OPENING = (log_store, seal_index, seal_state, tail_copy, tail_file, tile_store)       # the modules that call `open`
WRITE_EVENTS = ("os.link", "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.symlink", "os.truncate")
EXEMPT = ("write_published", "no_follow", "_no_follow")       # the hint; the opener of a file that `_open` opens
_watched: list[list[str]] = []                   # the layers in use: what went past them


def _watch(event: str, args: tuple) -> None:
    """An audit hook (it cannot be removed): whether a store module opens a file
    for writing, or changes a name, other than through the layer."""
    if not _watched or not (event in WRITE_EVENTS or event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR)):
        return
    frame: Any = sys._getframe(1)
    while frame is not None:
        module, function = frame.f_globals.get("__name__"), frame.f_code.co_name
        if module in (__name__, "store_lock") or function in EXEMPT:
            return
        if module in STORE_MODULES:
            _watched[-1].append(f"{module}.{function}: {event} {args[0]}")
            return
        frame = frame.f_back


sys.addaudithook(_watch)


class Stop(BaseException):
    """The process ended at this call."""


class _Inode:
    def __init__(self, disk: bytes):
        self.disk = disk
        self.pending: list[tuple[int, bytes | None]] = []        # (offset, data), or (size, None) for a truncation
        self.lost = False                        # a failed fsync: the file shows what is not on disk


def _apply(data: bytes, ops: Iterable[tuple[int, bytes | None]]) -> bytes:
    out = bytearray(data)
    for at, new in ops:
        out.extend(bytes(max(0, at - len(out))))
        if new is None:
            del out[at:]
        else:
            out[at:at + len(new)] = new
    return bytes(out)


def _half(data: bytes) -> bytes:
    """Half of a write, not counting the zeros that fill up a slot of `tail.sig`."""
    return data[:len(data.rstrip(b"\0")) // 2]


class _File:
    def __init__(self, disk: "FaultDisk", f: Any, inode: _Inode, path: str, append: bool):
        self._disk, self._f, self._inode, self._append = disk, f, inode, append
        self._path, self._name = path, os.path.basename(path)

    def write(self, data: Any) -> int:
        data = bytes(data)
        self._disk._reach(self._path, "write")
        what = self._disk._call(f"write {self._name}", half=True)
        part = _half(data) if what else data
        self._f.flush()
        start = os.fstat(self._f.fileno()).st_size if self._append else self._f.tell()
        self._f.write(part)
        self._f.flush()
        self._inode.pending.append((start, part))
        self._disk._end(what)
        return len(data)

    def truncate(self, size: int | None = None) -> int:
        self._disk._reach(self._path, "write")
        self._disk._end(self._disk._call(f"truncate {self._name}"))
        size = self._f.tell() if size is None else size
        self._f.truncate(size)
        self._inode.pending.append((size, None))
        return size

    def close(self) -> None:
        if not self._f.closed:
            self._disk.fds.pop(self._f.fileno(), None)
            self._f.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._f, name)

    def __enter__(self) -> "_File":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class FaultDisk:
    def __init__(self) -> None:
        self.seen: dict[str, _Inode] = {}        # the files the process wrote, by the name it sees
        self.entries: dict[str, _Inode] = {}     # the names on disk
        self.new_dirs: set[str] = set()
        self.fds: dict[int, _File] = {}
        self.calls: list[str] = []
        self.paths: list[str] = []               # and where each of them went
        self._at = ""
        self.stop_at: int | None = None
        self.half = False
        self.fail_at: set[int] = set()
        self.keep_failed = False
        self.dead = False
        self.in_trouble: tuple[str, str] | None = None
        self.into_the_mount_point: list[str] = []        # written where nothing is mounted
        self._answer = threading.Event()
        self._fail: list[str] = []
        real = (os.replace, os.mkdir, os.unlink)
        self._real_replace, self._real_mkdir, self._real_unlink = real

        def looks(call: Callable[..., Any]) -> Callable[..., Any]:
            def looked(path: Any = ".", *a: Any, **kw: Any) -> Any:
                self._reach(path, "read")
                return call(path, *a, **kw)
            return looked
        self._patches: list[Any] = [
            mock.patch.object(os, "fsync", self._fsync), mock.patch.object(os, "replace", self._replace),
            mock.patch.object(os, "mkdir", self._mkdir), mock.patch.object(os, "unlink", self._unlink),
            mock.patch.object(log_store, "_fsync_dir", self._fsync_dir),
            mock.patch.object(tail_file, "fsync_dir", self._fsync_dir),
            *(mock.patch.object(os, name, looks(getattr(os, name))) for name in ("lstat", "stat", "listdir")),
            *(mock.patch.object(m, "open", self._open, create=True) for m in OPENING)]

    def __enter__(self) -> "FaultDisk":
        for p in self._patches:
            p.start()
        self._past: list[str] = []
        _watched.append(self._past)
        return self

    def __exit__(self, *exc: Any) -> None:
        _watched.remove(self._past)
        self.trouble(None)
        for p in reversed(self._patches):
            p.stop()
        self.kill()
        assert not self._past, f"written past the fault layer: {self._past}"

    # --- what a test does --------------------------------------------------------
    def fail_fsync(self, name: str) -> None:
        """The next fsync of a file of this name fails and loses its writes."""
        self._fail.append(name)

    def arm(self, stop_at: int | None = None, half: bool = False, fail_at: Iterable[int] = (),
            keep_failed: bool = False) -> None:
        """Count the calls from 1 again, and stop or fail at these. A failed fsync
        loses its writes; with `keep_failed` they reach the disk later, as after
        an error that did not concern all of them."""
        self.calls, self.paths, self.stop_at, self.half, self.fail_at = [], [], stop_at, half, set(fail_at)
        self.keep_failed = keep_failed

    def trouble(self, directory: Any, kind: str = "") -> None:
        """From now on everything below `directory` fails like this; None ends it."""
        self._answer.set()
        self._answer = threading.Event()
        self.in_trouble = (str(directory), kind) if directory is not None else None

    def _reach(self, path: Any, how: str) -> None:
        """Before a call at `path`: "read", "write" (of an open file) or "create" (a
        new name, or one removed)."""
        if isinstance(path, int):
            return
        self._at = at = str(path)
        if self.in_trouble is None:
            return
        top, kind = self.in_trouble
        if at != top and not at.startswith(top + os.sep):
            return
        if kind == "hang":
            self._answer.wait(60)
        elif kind == "gone":                     # a file that is still open goes on, on a drive that nobody sees
            if how == "create":
                self.into_the_mount_point.append(at)
            if how != "write" and at != top:
                raise FileNotFoundError(2, "test: nothing is mounted", at)
        elif kind == "error":
            raise OSError(5, "test: Input/output error", at)
        elif how != "read":
            raise OSError(*((30, "test: Read-only file system") if kind == "read-only" else (28, "test: No space left on device")),
                          at)

    def kill(self) -> None:
        """The process ends; the page cache stays, and with it what is not on disk
        yet: a later power cut can still lose it."""
        for f in list(self.fds.values()):
            f.close()
        self.dead = False
        self.arm()

    def power_cut(self, names: str = "lost", data: str = "lost", *, other: tuple[Any, str, str] | None = None) -> None:
        """The disk is what is left. The kernel may have written more than it was
        asked for: with `names="kept"` every directory entry, with `data="kept"`
        every waiting write, with `data="half"` the first half of each file's,
        with `data="zeros"` the new file sizes, but not the bytes. `other`: a
        directory on another drive, with its own `names` and `data`."""
        self.kill()
        after: dict[str, _Inode] = {}
        for drive_names, drive_data, there in ([(names, data, False)] + ([(*other[1:], True)] if other else [])):
            after.update(self._cut(drive_names, drive_data, lambda p, there=there:      # type: ignore[misc]
                                   other is None or p.startswith(str(other[0]) + os.sep) is there))
        self.seen, self.entries, self.new_dirs = dict(after), dict(after), set()

    def _cut(self, names: str, data: str, mine: Callable[[str], bool]) -> dict[str, _Inode]:
        """`power_cut` for the paths of one drive: what is left of them."""
        kept = self.seen if names == "kept" else self.entries
        for path in {*self.seen, *self.entries}:
            if not mine(path):
                continue
            inode = kept.get(path)
            if inode is None:
                if os.path.lexists(path):
                    self._real_unlink(path)
                continue
            if data == "half":
                todo = inode.pending[:(len(inode.pending) + 1) // 2]
                if todo:
                    at, last = todo.pop()
                    todo.append((at, last and _half(last)))
                inode.disk = _apply(inode.disk, todo)
            elif data == "kept":
                inode.disk = _apply(inode.disk, inode.pending)
            elif data == "zeros":
                size = max([len(inode.disk)] + [at + len(new or b"") for at, new in inode.pending])
                inode.disk = inode.disk.ljust(size, b"\0")
            if inode.pending or inode.lost or inode is not self.seen.get(path):
                with builtins.open(path, "wb") as f:
                    f.write(inode.disk)
            inode.pending, inode.lost = [], False
        if names != "kept":
            for d in filter(mine, self.new_dirs):
                shutil.rmtree(d, ignore_errors=True)
                kept = {p: i for p, i in kept.items() if not p.startswith(d + os.sep)}
        return {p: i for p, i in kept.items() if mine(p)}

    # --- the calls ---------------------------------------------------------------
    def _call(self, what: str, half: bool = False) -> str:
        """Count one call. "" to go on; "stop" or "fail" for a write that does
        half of its work first (`_end`)."""
        if self.dead:
            raise Stop(what)
        self.calls.append(what)
        self.paths.append(self._at)
        n = len(self.calls)
        if n == self.stop_at:
            self.dead = True
            if half and self.half:
                return "stop"
            raise Stop(what)
        if n in self.fail_at:
            if half:
                return "fail"
            raise OSError(5, f"test: {what} fails")
        return ""

    def _end(self, what: str) -> None:
        if what == "stop":
            raise Stop
        if what == "fail":
            raise OSError(28, "test: No space left on device")

    def _track(self, path: str) -> None:
        """A file from before the layer is on disk as it is."""
        if path not in self.seen and path not in self.entries and os.path.lexists(path):
            self.seen[path] = self.entries[path] = _Inode(Path(path).read_bytes())

    def _open(self, path: Any, mode: str = "r", *a: Any, **kw: Any) -> Any:
        if "b" not in mode or not any(c in mode for c in "wax+"):
            self._reach(path, "read")
            return builtins.open(path, mode, *a, **kw)
        self._reach(path, "read" if "r" in mode else "create")
        key = str(path)
        self._track(key)
        if key not in self.seen and "r" not in mode:
            self._call(f"create {os.path.basename(key)}")
        f = builtins.open(path, mode, *a, **kw)
        if key not in self.seen:
            self.seen[key] = _Inode(b"")
        elif "w" in mode:
            self.seen[key].pending.append((0, None))
        out = self.fds[f.fileno()] = _File(self, f, self.seen[key], key, "a" in mode)
        return out

    def _fsync(self, fd: int) -> None:
        f = self.fds.get(fd)
        if f is None:                            # not a file of the store
            return
        self._reach(f._path, "write")
        try:
            self._call(f"fsync {f._name}")
            if f._name in self._fail:
                self._fail.remove(f._name)
                raise OSError(5, "Input/output error")
        except OSError:
            if not self.keep_failed:
                f._inode.pending, f._inode.lost = [], True
            raise
        f._inode.disk = _apply(f._inode.disk, f._inode.pending)
        f._inode.pending = []

    def _fsync_dir(self, path: Any) -> None:
        d = str(path)
        self._reach(d, "read")
        self._call("fsync the directory")
        self.entries = {p: i for p, i in self.entries.items() if os.path.dirname(p) != d}
        self.entries.update({p: i for p, i in self.seen.items() if os.path.dirname(p) == d})
        self.new_dirs = {p for p in self.new_dirs if os.path.dirname(p) != d}

    def _replace(self, src: Any, dst: Any) -> None:
        a, b = str(src), str(dst)
        if a not in self.seen:                   # `published`, written past this layer
            return self._real_replace(src, dst)
        self._reach(dst, "create")
        self._end(self._call(f"rename to {os.path.basename(b)}"))
        self._track(b)
        self._real_replace(src, dst)
        self.seen[b] = self.seen.pop(a)

    def _unlink(self, path: Any, **kw: Any) -> None:
        self._reach(path, "create")
        self._end(self._call(f"remove {os.path.basename(str(path))}"))
        self._track(str(path))
        self._real_unlink(path, **kw)
        self.seen.pop(str(path), None)

    def _mkdir(self, path: Any, *a: Any, **kw: Any) -> None:
        if not os.path.isdir(path):
            self._reach(path, "create")
            self._call("mkdir")
            self._real_mkdir(path, *a, **kw)
            if log_store.is_tenant_dir_name(os.path.basename(str(path))):
                self.new_dirs.add(str(path))
        else:
            self._real_mkdir(path, *a, **kw)     # raises FileExistsError, as it does
