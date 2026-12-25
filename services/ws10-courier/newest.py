"""WS-10 courier: is the newest object still there? (ADR-013 Amendment 4, step 4)

The courier remembers what it sent and does not send it again, so it would not
notice that the storage lost it. Once an hour :class:`Checker` reads back, for
each tenant, the **one** object of the highest checkpoint that was sent, and
compares its SHA-256 with the one in its name.

- **What it shows:** this one object is there now, with the bytes that were sent.
  Nothing about the older ones, and nothing about the lock.
  `fengarde-verify --outside` over a full download is the full check.
- **No verdict without an answer.** Only a storage that says "no such object" makes
  it `missing`, only an object with other bytes `different`. Everything else (no
  answer, not allowed, an answer that is not understood) is `not checked`.
- **A finding stays until that object is found again,** also over a restart
  (`newest-lost.json` in the tenant's directory on `seal-outside`), and also when
  newer checkpoints arrived meanwhile: they do not bring the lost one back.
- **It only reads.** It never sends anything again: that is for an operator who
  knows why the object was gone.
- **It holds up nothing.** It has its own thread, and shares only files with the
  courier: that one replaces `sent.json` as a whole, this one reads it.
"""
from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple, Protocol

from shared.log import get_logger
from shared.seal_tiles import tenant_dir_name

from bucket import DIFFERENT, MISSING, THERE, BucketError
from courier import SENT, write_file

NOT_CHECKED, NOTHING_SENT, OFF = "not checked", "nothing sent", "off"
LOST = "newest-lost.json"
DEFAULT_INTERVAL_S = 3600
TICK_S = 10.0                    # how often it looks whether a check is due; asks the storage nothing
RETRY_S = 300.0                  # after a check without an answer, if the interval is longer
_NAME = re.compile(r"[0-9a-f]{32,64}/[0-9]{20}-([0-9a-f]{64})\.json")

_log = get_logger("ws10-courier")
WHAT_TO_DO = ("Older objects may be gone too, the courier does not ask for them. It sends nothing again by itself: "
              "services/ws10-courier/INTERFACE.md, If the storage loses objects")


class Storage(Protocol):
    def look(self, name: str, sha256: str) -> str:
        """THERE, MISSING or DIFFERENT. BucketError if the storage did not say."""
        ...


class Lost(NamedTuple):
    name: str
    what: str                    # MISSING or DIFFERENT
    since_ms: int


class _Log:
    """What is known about one tenant's newest object."""

    def __init__(self) -> None:
        self.newest: str | None = None
        self.lost: Lost | None = None
        self.found: float | None = None      # when the newest one was last seen there, all well (`now`)
        self.due = 0.0


def _object(name: Any, directory: str) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name) or not name.startswith(directory + "/"):
        raise ValueError("not the name of an object of this tenant")
    return name


class Checker:
    """`tick` does what is due; `run` calls it. `state` and `count` may be asked from
    another thread."""

    def __init__(self, outside: Path, bucket: Storage, *, interval: float = DEFAULT_INTERVAL_S, prefix: str = "",
                 clock: Callable[[], int], now: Callable[[], float] = time.monotonic):
        self.outside = Path(outside)
        self.bucket = bucket
        self.interval = interval
        self.prefix = prefix
        self.clock = clock                   # milliseconds, for the note
        self.now = now
        self._logs: dict[str, _Log] = {}
        self._why = ""                       # the last reason for "not checked" that was logged

    # --- what is on disk --------------------------------------------------------
    def _read(self) -> dict[str, _Log]:
        """Every tenant that something was sent for, with its newest object."""
        logs: dict[str, _Log] = {}
        for path in sorted([*self.outside.glob(f"*/{SENT}"), *self.outside.glob(f"*/{LOST}")]):
            try:
                obj = json.loads(path.read_bytes())
                tenant, directory = obj["tenant_id"], path.parent.name
                if tenant_dir_name(tenant) != directory:
                    continue
                log = logs.get(tenant) or self._logs.get(tenant) or _Log()
                if path.name == SENT:
                    if not obj["lines"] and log.lost is None:
                        continue             # nothing was sent yet
                    noted = obj.get("newest")
                    newest = _object(noted["object"], directory) if noted else None
                    if newest != log.newest and log.newest is None:
                        log.due = 0.0        # the first one: do not wait an hour
                    log.newest = newest
                elif log.lost is None and tenant not in self._logs:      # after a restart
                    if obj["what"] not in (MISSING, DIFFERENT) or type(obj["since_ms"]) is not int:
                        raise ValueError("not a finding")
                    log.lost = Lost(_object(obj["object"], directory), obj["what"], obj["since_ms"])
                    self._say_lost(tenant, log.lost)
                logs[tenant] = log
            except FileNotFoundError:
                continue
            except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
                if path.name == LOST:
                    _log.warn("a note about a lost object cannot be read", note=f"{path.parent.name}/{path.name}",
                              reason=type(exc).__name__)
                # sent.json: the courier says what is wrong with it. What was known stays known.
                logs.update({t: log for t, log in self._logs.items() if tenant_dir_name(t) == path.parent.name})
        return logs

    # --- asking -------------------------------------------------------------------
    def tick(self, ask: bool = True) -> None:
        """Read what was sent; with `ask`, also ask the storage where that is due."""
        logs = self._read()
        self._logs = logs
        why, asked, unanswered, down = "", 0, 0, False
        for tenant, log in logs.items():
            if not ask or down or self.now() < log.due:
                continue
            try:
                asked += 1
                self._check(tenant, log)
            except BucketError as exc:
                why, down = str(exc), exc.down
                unanswered += 1
                log.found = None
                log.due = self.now() + min(self.interval, RETRY_S)
        if down:                             # nobody else would get an answer now
            for log in logs.values():
                if self.now() >= log.due:
                    unanswered += 1
                    log.found = None
                    log.due = self.now() + min(self.interval, RETRY_S)
        if unanswered and why != self._why:
            _log.warn("NOT CHECKED whether the newest object is still in the bucket: that is neither missing nor in order",
                      logs=unanswered, reason=why)
            self._why = why
        elif asked and not unanswered:
            self._why = ""

    def _check(self, tenant: str, log: _Log) -> None:
        """The lost object first: only if that one is there again is it over."""
        if log.lost is not None:
            what = self._look(log.lost.name)
            if what == THERE:
                _log.info("the object that was missing or different is there again, as it was sent", tenant=tenant,
                          object=self._key(log.lost.name))
                log.lost = None
                try:
                    (self.outside / tenant_dir_name(tenant) / LOST).unlink(missing_ok=True)
                except OSError as exc:
                    _log.warn("the note about the lost object cannot be removed: after a restart it is shown until the next "
                              "check", tenant=tenant, reason=type(exc).__name__)
            elif what != log.lost.what:
                self._note(tenant, log, log.lost._replace(what=what))
        if log.lost is None:
            if log.newest is None:
                raise BucketError("no name of a newest object is noted; it is with the next checkpoint")
            what = self._look(log.newest)
            if what != THERE:
                self._note(tenant, log, Lost(log.newest, what, self.clock()))
        log.found = self.now() if log.lost is None else None
        log.due = self.now() + self.interval

    def _look(self, name: str) -> str:
        m = _NAME.fullmatch(name)
        assert m is not None                 # `_object` let it in
        return self.bucket.look(name, m.group(1))

    def _note(self, tenant: str, log: _Log, lost: Lost) -> None:
        log.lost = lost
        self._say_lost(tenant, lost)
        try:
            write_file(self.outside / tenant_dir_name(tenant) / LOST,
                       {"v": 1, "tenant_id": tenant, "object": lost.name, "what": lost.what, "since_ms": lost.since_ms})
        except OSError as exc:
            _log.error("the note about a lost object cannot be written: after a restart it is only found again by the "
                       "next check", tenant=tenant, reason=type(exc).__name__)

    def _key(self, name: str) -> str:
        return f"{self.prefix}/{name}" if self.prefix else name

    def _say_lost(self, tenant: str, lost: Lost) -> None:
        said = ("the newest object that was sent for this log is NOT IN THE BUCKET any more (deleted, or hidden by a delete "
                "marker). " if lost.what == MISSING else
                "the newest object that was sent for this log has OTHER CONTENT in the bucket now. If it was locked, the one "
                "that was sent is still there as an older version. ")
        _log.error(said + WHAT_TO_DO, tenant=tenant, object=self._key(lost.name), state=lost.what)

    # --- how it stands --------------------------------------------------------------
    def _state(self, log: _Log) -> str:
        lost, found = log.lost, log.found    # the other thread changes them
        if lost is not None:
            return lost.what
        if found is None or self.now() - found > 2 * self.interval + RETRY_S:
            return NOT_CHECKED               # also if this thread hangs: an old answer is not the present one
        return THERE

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys((MISSING, DIFFERENT, NOT_CHECKED, THERE), 0)
        for log in list(self._logs.values()):
            out[self._state(log)] += 1
        return out

    def state(self) -> str:
        """The worst of all tenants."""
        return next((state for state, n in self.counts().items() if n), NOTHING_SENT)

    def run(self, shutdown: threading.Event, may_ask: Callable[[], bool]) -> None:
        while not shutdown.is_set():
            try:
                self.tick(may_ask())
            except Exception as exc:  # noqa: BLE001 -- logged; what is known stays, and gets too old to be `ok`
                _log.error("the check of the newest objects failed", error=f"{type(exc).__name__}: {str(exc)[:300]}")
            shutdown.wait(TICK_S)


__all__ = ["DEFAULT_INTERVAL_S", "NOTHING_SENT", "NOT_CHECKED", "OFF", "Checker"]
