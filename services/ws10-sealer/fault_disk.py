"""Test helper: what a power cut leaves on disk, when an fsync has failed.

A killed process keeps the page cache, so a test that only restarts the sealer
cannot see a write that never reached the disk. Inside ``with FaultDisk()``
the sealer's own writes run as they are, and for each file they touch a second
image is kept: what is on disk.

- A successful fsync puts the bytes written since the last one into the image.
- A failed fsync (`fail_fsync`) drops them: they stay readable, as in the page
  cache, and no later fsync writes them unless they are written again.
- `power_cut` puts every image in place of its file. Bytes that never reached
  the disk, with durable bytes after them, are left as zeros.

It follows `log_store` and `seal_index`, which write everything that is
fsynced. Directory entries are not modelled: a new file stays.
"""
from __future__ import annotations

import builtins
import contextlib
import gc
import io
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import accept_unsigned
import log_store
import seal_index
import tail_file


def close_logs() -> None:
    """Close the `tail.sig` of every log still alive: Windows does not remove an
    open file."""
    for obj in gc.get_objects():
        if isinstance(obj, tail_file.TailFile):
            obj.close()


def accept(root: Path, keys: Any) -> None:
    """Take the store's tail records away, so that it is one from before them, and
    accept it as `main.py --accept-unsigned --yes` does."""
    close_logs()
    for f in [*root.glob(f"*/{tail_file.TAIL}"), root / tail_file.MARKER]:
        f.unlink(missing_ok=True)
    with contextlib.redirect_stdout(io.StringIO()):
        assert accept_unsigned.run(root, keys, yes=True, tenant=None) == 0


@contextlib.contextmanager
def temp_store() -> Iterator[str]:
    """`tempfile.TemporaryDirectory`, with `close_logs` before the removal."""
    with tempfile.TemporaryDirectory() as tmp:
        try:
            yield tmp
        finally:
            close_logs()


class _File:
    def __init__(self, disk: "FaultDisk", f: Any, path: str, append: bool):
        self._disk, self._f, self._path, self._append = disk, f, path, append

    def write(self, data: Any) -> int:
        self._f.flush()
        start = os.fstat(self._f.fileno()).st_size if self._append else self._f.tell()
        n = self._f.write(data)
        self._disk.unsynced[self._path].append((start, start + n))
        return n

    def __getattr__(self, name: str) -> Any:
        return getattr(self._f, name)

    def __enter__(self) -> "_File":
        return self

    def __exit__(self, *exc: Any) -> None:
        self._disk.fds.pop(self._f.fileno(), None)
        self._f.close()


class FaultDisk:
    def __init__(self) -> None:
        self.image: dict[str, bytearray] = {}
        self.unsynced: dict[str, list[tuple[int, int]]] = {}
        self.fds: dict[int, str] = {}
        self._fail: list[str] = []
        self._real_fsync, self._real_replace = os.fsync, os.replace
        self._patches: list[Any] = [mock.patch.object(os, "fsync", self._fsync), mock.patch.object(os, "replace", self._replace),
                         mock.patch.object(log_store, "open", self._open, create=True),
                         mock.patch.object(seal_index, "open", self._open, create=True)]

    def __enter__(self) -> "FaultDisk":
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        for p in reversed(self._patches):
            p.stop()

    def fail_fsync(self, name: str) -> None:
        """The next fsync of a file of this name fails and loses its writes."""
        self._fail.append(name)

    def power_cut(self) -> None:
        for path, image in self.image.items():
            if os.path.exists(path):
                with builtins.open(path, "wb") as f:
                    f.write(image)
        self.unsynced = {path: [] for path in self.image}

    def _open(self, path: Any, mode: str = "r", *a: Any, **kw: Any) -> Any:
        if "b" not in mode or not any(c in mode for c in "wax+"):
            return builtins.open(path, mode, *a, **kw)
        key = str(path)
        if key not in self.image:
            old = Path(path)
            self.image[key] = bytearray(old.read_bytes() if old.exists() else b"")
            self.unsynced[key] = []
        f = builtins.open(path, mode, *a, **kw)
        self.fds[f.fileno()] = key
        return _File(self, f, key, "a" in mode)

    def _fsync(self, fd: int) -> None:
        path = self.fds.get(fd)
        if path is None:
            return self._real_fsync(fd)
        name = os.path.basename(path)
        if name in self._fail:
            self._fail.remove(name)
            self.unsynced[path] = []
            raise OSError(5, "Input/output error")
        self._real_fsync(fd)
        data, image = Path(path).read_bytes(), self.image[path]
        del image[len(data):]                         # a truncation is made durable too
        for start, end in self.unsynced[path]:
            end = min(end, len(data))
            if start < end:
                image.extend(bytes(max(0, end - len(image))))
                image[start:end] = data[start:end]
        self.unsynced[path] = []

    def _replace(self, src: Any, dst: Any) -> None:
        self._real_replace(src, dst)
        if str(src) in self.image:
            self.image[str(dst)] = self.image.pop(str(src))
            self.unsynced[str(dst)] = self.unsynced.pop(str(src))
