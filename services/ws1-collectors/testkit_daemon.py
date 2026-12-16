"""Test-only helper: learn the ports a real ws1 daemon bound from its own log.

The daemon tests start ``main.py`` with every port set to ``0``, so the OS
picks a free one and two gate runs on one machine can never collide on a fixed
or probe-then-bind port. The daemon already logs each listener's real port
(``syslog over TLS listening``, ``client-certificate HTTP ingest listening``)
and ``shared.runner.serve`` logs the bound health port in its ``serving`` line;
``LogTail`` drains the merged stdout/stderr in a thread and hands those ports
back. Draining in a thread also keeps a chatty daemon from blocking on a full
pipe. Not imported by the daemon itself.
"""

from __future__ import annotations

import json
import threading
import time


class LogTail:
    """Read a ``subprocess.Popen`` (``stdout=PIPE, stderr=STDOUT, text=True``)
    line by line in a daemon thread and keep every line."""

    def __init__(self, proc) -> None:
        self.proc = proc
        self._lines: list[str] = []
        self._cond = threading.Condition()
        self._done = False
        self._thread = threading.Thread(target=self._drain, name="log-tail", daemon=True)
        self._thread.start()

    def _drain(self) -> None:
        try:
            for line in self.proc.stdout:
                with self._cond:
                    self._lines.append(line)
                    self._cond.notify_all()
        finally:
            with self._cond:
                self._done = True
                self._cond.notify_all()

    def _find(self, msg: str, key: str) -> int | None:
        for line in self._lines:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("msg") == msg and isinstance(rec.get(key), int):
                return rec[key]
        return None

    def port(self, msg: str, key: str = "port", timeout: float = 60.0) -> int | None:
        """The ``key`` field of the first JSON log line whose ``msg`` is
        ``msg``; None if the daemon exits or ``timeout`` passes first."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                found = self._find(msg, key)
                if found is not None or self._done:
                    return found
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self._cond.wait(min(left, 0.5))

    def output(self, timeout: float = 20.0) -> str:
        """Everything the daemon printed; waits for the pipe to close (call it
        after the process has been stopped)."""
        self._thread.join(timeout)
        with self._cond:
            return "".join(self._lines)


def stop(proc, tail: LogTail, timeout: float = 20.0) -> str:
    """Terminate ``proc`` (kill if it will not exit) and return its output."""
    import subprocess  # noqa: PLC0415

    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    return tail.output(timeout)
