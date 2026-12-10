"""One writer per seal store (WP-2a design note DN-3).

Two sealer processes on one store would interleave appends and fork the log.
`StoreLock` takes an exclusive, non-blocking OS lock on `<store>/.lock` and
holds it for the life of the process; a second process (or a second lock in
the same process) gets `StoreLocked` at once. The lock is taken BEFORE the
`Sealer` is constructed, because construction already reads and may repair
the logs.

POSIX: `fcntl.flock` (released by the kernel when the process dies, so a crash
leaves no stale lock). Windows: `msvcrt.locking` on the first byte (released
when the handle closes, which the OS does at process exit).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

LOCK_NAME = ".lock"


class StoreLocked(RuntimeError):
    """Another sealer already holds this store."""


class StoreLock:
    def __init__(self, root: Path):
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / LOCK_NAME
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if sys.platform == "win32":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise StoreLocked(f"another sealer holds {self.path}; one writer per store") from None
        self._fd: int | None = fd

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            if sys.platform == "win32":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)               # closing also drops a flock

    def __enter__(self) -> "StoreLock":
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()
