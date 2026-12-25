"""WS-10: the second copy of each log's newest tail record, on another volume
(ADR-013 Amendment 4, Part A). Off without `SEAL_COPY_DIR`.

`<copy>/<tenant directory>/tail.sig` has the form of the store's and gets the
same bytes. `copy.mark` in the copy tells it from a directory that is not
mounted; in the store it says that there is a copy.

- A start reads all of the copy (:func:`read_all`) and compares each log with
  both records (:func:`compare`; `sealer.py` runs it).
- While WS-10 runs, :class:`CopyWriter` writes each new record there, in a
  thread of its own, and receipts, acks and checkpoint messages wait for it. A
  copy that fails does not stop the sealing: its tenants are `behind`, nobody
  waits for them, and they are tried again.

:class:`CopyNotAvailable` says nothing about a log: nothing was compared. A
verdict is `log_store.CopyMismatch`.

The marks are not signed. They guard against mistakes, the records against
changes.
"""
from __future__ import annotations

import contextlib
import os
import stat
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, NamedTuple, Protocol, TypeVar

from shared import seal_state, tail_record
from shared.log import get_logger
from shared.seal_state import Found
from shared.tail_record import RecordRefused

import log_store
import tail_file

MARK = "copy.mark"
MARK_LINE = b"fengarde.seal.copy.v1\n"
ANSWER_S = 30.0                   # a start: how long the copy may take for one answer
SAY_S = 5.0                       # and how often the log says that it still waits
WAIT_S = 2.0                      # running: how long a batch waits for the copy, all its tenants together
RETRY_S = 5.0                     # and how often a tenant that is behind is tried again
REMIND_S = 3600.0                 # and how often the log says that it still is
NOT_AVAILABLE = "copy not available"

_log = get_logger("ws10-sealer")
T = TypeVar("T")


MOUNT_IT = "Mount the copy and start again"
PUT_BACK = ("WS-10 did not put that there: find out what changed the copy, put back what WS-10 wrote (do not only remove this: "
            "what is missing in the copy is not compared), and start again")


class CopyNotAvailable(RuntimeError):
    """The copy cannot be read, or is not there. Nothing was compared and nothing
    was changed, so this is no verdict on any log. `do` is what helps."""

    def __init__(self, what: str, do: str = MOUNT_IT) -> None:
        super().__init__(what)
        self.do = do


class _LeftAlone(Exception):
    """What a tenant's file in the copy holds is no earlier state of its log."""


class Keys(Protocol):
    """What `compare` needs of `sealer.KeyMap`."""

    verify: log_store.VerifyFn

    def knows(self, key_id: str) -> bool: ...


# --- where the copy is, and reading it at a start ---------------------------------------------------

def place_problem(store: Path, copy: Path) -> str | None:
    """Why the copy cannot be kept in this directory, or None: it must be neither
    the store, nor inside it, nor around it. Directories are compared by what
    they are, not only by name, so that a second mount of the store is seen."""
    s, c = Path(os.path.realpath(store)), Path(os.path.realpath(copy))

    def same(a: Path, b: Path) -> bool:
        try:
            return os.path.samefile(a, b)
        except OSError:
            return os.path.normcase(a) == os.path.normcase(b)
    where = ("is the store itself" if same(s, c) else "lies inside the store" if any(same(p, s) for p in c.parents)
             else "contains the store" if any(same(p, c) for p in s.parents) else None)
    return where and f"SEAL_COPY_DIR ({copy}) {where}; it must be a directory on another volume"


def answer_within(timeout_s: float, copy: Path, work: Callable[[Callable[[], None]], T]) -> T:
    """Run `work` in a thread of its own, because a call to a drive that hangs
    never returns. CopyNotAvailable if it neither ends nor calls the function it
    is given for `timeout_s`.

    A3 says "no answer in 30 s". Read as: for one answer, not for the whole
    copy, because 10,000 files on a slow share can take longer and are all there."""
    box: dict[str, Any] = {}
    done = threading.Event()
    began = said = time.monotonic()
    last = [began]

    def alive() -> None:
        last[0] = time.monotonic()

    def run() -> None:
        try:
            box["value"] = work(alive)
        except BaseException as exc:  # noqa: BLE001 -- raised again below
            box["error"] = exc
        finally:
            done.set()
    threading.Thread(target=run, name="seal-copy-read", daemon=True).start()
    while not done.wait(max(0.0, min(last[0] + timeout_s, said + SAY_S) - time.monotonic())):
        now = time.monotonic()
        if now - last[0] >= timeout_s:
            raise CopyNotAvailable(f"no answer from {copy} in {timeout_s:g} s")
        if now - said >= SAY_S:
            said = now
            _log.warn("still reading the second copy of the tail records", copy=str(copy), so_far_s=round(now - began),
                      last_answer_s_ago=round(now - last[0]), gives_up_after_s=timeout_s)
    if "error" in box:
        raise box["error"]
    return box["value"]


def _read_mark(directory: Path) -> bytes | None:
    """What `copy.mark` holds there, None without one or if it is no regular file."""
    path = Path(directory) / MARK
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
    except FileNotFoundError:
        return None
    with open(path, "rb") as f:
        return f.read(len(MARK_LINE) + 1)


def check_mark(copy: Path) -> None:
    """CopyNotAvailable unless `copy` is a directory that was set up as a copy."""
    if not stat.S_ISDIR(os.stat(copy).st_mode):
        raise CopyNotAvailable(f"{copy} (SEAL_COPY_DIR) is not a directory")
    if os.path.lexists(copy / MARK) and not stat.S_ISREG(os.lstat(copy / MARK).st_mode):
        raise CopyNotAvailable(f"{copy / MARK} is not a regular file", PUT_BACK)
    if _read_mark(copy) != MARK_LINE:
        raise CopyNotAvailable(f"{copy} (SEAL_COPY_DIR) has no valid {MARK}: the copy is not mounted there, or was never "
                               "set up (INTERFACE.md, The second copy)")


def check_no_link(d: Path) -> None:
    """CopyNotAvailable if a tenant's directory in the copy is a link. WS-10 makes
    none, and one that leads into the store would make both places the same file,
    which then agree on everything."""
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1):
        raise CopyNotAvailable(f"{d} is a link: a tenant's directory in the copy must be a directory of its own", PUT_BACK)


def store_has_mark(store: Path) -> bool:
    """Whether the store says that it has a copy. Only the name counts."""
    try:
        os.lstat(Path(store) / MARK)
    except FileNotFoundError:
        return False
    return True


def write_mark(directory: Path) -> None:
    tail_file.replace_file(Path(directory) / MARK, f".{MARK}.new", MARK_LINE)


def read_all(copy: Path, timeout_s: float = ANSWER_S) -> dict[str, list[bytes] | None]:
    """The two slots of every `tail.sig` in the copy, by the name of its
    directory: None without the file, `[]` for one that is not a regular file of
    its size (row 9; the caller refuses it). CopyNotAvailable for everything
    else that keeps it from being read whole. The mark is checked before and
    again after, because a copy unmounted in between reads as empty."""
    return read_unmarked(copy, timeout_s, mark=True)


def read_unmarked(copy: Path, timeout_s: float = ANSWER_S, *, mark: bool = False) -> dict[str, list[bytes] | None]:
    """`read_all` without the mark, for the commands."""
    copy = Path(copy)

    def work(alive: Callable[[], None]) -> dict[str, list[bytes] | None]:
        out: dict[str, list[bytes] | None] = {}
        if mark:
            check_mark(copy)
        for name in sorted(os.listdir(copy)):
            alive()
            if not log_store.is_tenant_dir_name(name):
                if log_store.is_tenant_dir_name(name.lower()):
                    raise CopyNotAvailable(f"{copy / name} looks like a tenant's directory, but its name is not lower-case hex",
                                           PUT_BACK)
                continue
            check_no_link(copy / name)
            if not stat.S_ISDIR(os.lstat(copy / name).st_mode):
                raise CopyNotAvailable(f"{copy / name} has the name of a tenant's directory, but is not a directory", PUT_BACK)
            try:
                out[name] = seal_state.read_slots(copy / name)
            except RecordRefused:
                out[name] = []
        if mark:
            check_mark(copy)
        return out
    try:
        return answer_within(timeout_s, copy, work)
    except FileNotFoundError:
        raise CopyNotAvailable(f"{copy} (SEAL_COPY_DIR) is not there") from None
    except PermissionError as exc:
        who = f"uid {os.geteuid()}" if hasattr(os, "geteuid") else "the user it runs as"
        raise CopyNotAvailable(f"WS-10 ({who}) may not read {exc.filename or copy} (SEAL_COPY_DIR is {copy}; {exc!r})",
                               f"Give {who} the copy (owner and mode of the directory and of everything in it) and start again"
                               ) from None
    except OSError as exc:
        raise CopyNotAvailable(f"reading {copy} (SEAL_COPY_DIR) failed ({exc!r})") from None


def check_place(store: Path, copy: Path) -> bool:
    """CopyNotAvailable if the copy cannot be kept there. Otherwise whether both
    directories are on one file system (A5): shown, not refused."""
    def work(alive: Callable[[], None]) -> tuple[str | None, bool]:
        problem = place_problem(store, copy)
        try:
            return problem, os.stat(store).st_dev == os.stat(copy).st_dev
        except OSError:
            return problem, False                # `read_all` says what is wrong
    problem, same_device = answer_within(ANSWER_S, copy, work)
    if problem is not None:
        raise CopyNotAvailable(problem, "Give the copy a directory of its own and start again")
    return same_device


# --- which record counts (A3, rows 9 to 14) ---------------------------------------------------------

class Pair(NamedTuple):
    """The newest record of one log in both places, and which one counts:
    "none", "store" or "copy"."""

    store: Found | None
    copy: Found | None
    counts: str

    def keywords(self) -> dict[str, Any]:
        """For `TenantLog`: the other record must be an earlier state."""
        if self.counts == "copy":
            return {"given": self.copy, "other": self.store and self.store.record.held}
        return {"other": self.copy and self.copy.record.held} if self.counts == "store" else {}

    def note(self) -> str | None:
        """What a start says in the log, None if both places hold the same record."""
        if self.counts == "none":
            return None
        if self.copy is None:
            return "the copy held no record of this log; it gets the store's"
        if self.counts == "copy":
            return ("the store held no whole record; opened with the copy's record" if self.store is None else
                    "the store held an earlier record; opened with the copy's record")
        assert self.store is not None
        if self.store.raw == self.copy.raw:
            return None
        return f"the copy was behind by {self.store.record.held.size - self.copy.record.held.size} leaves"


def compare(root: Path, tenant: str, slots: Sequence[bytes] | None, keys: Keys) -> Pair:
    """Rows 9 to 14 for one log; `slots` is what `read_all` found of it. The
    files are not looked at here: `TenantLog` compares them."""
    d = log_store.tenant_dir(root, tenant)
    try:
        own = seal_state.read_slots(d)
        s = seal_state.newest(own, tenant, log_store.STORE_KIND, keys.verify) if own is not None else None
    except RecordRefused as exc:
        raise log_store.LogIntegrityError(f"tenant {tenant!r}: {exc}") from None
    c = None
    if slots is not None:
        try:
            c = _copy_newest(slots, tenant, keys)
        except RecordRefused as exc:
            raise log_store.CopyMismatch(f"tenant {tenant!r}: {tail_file.TAIL} in the copy ({d.name}) is refused: {exc}"
                                         ) from None
    counts = seal_state.which_counts(s and s.record.held, c and c.record.held)
    if counts == "neither":
        assert s is not None and c is not None
        diff = ", ".join(f"{name} {a} and {b}" for name in seal_state.NUMBERS
                         if (a := getattr(s.record.held, name)) != (b := getattr(c.record.held, name)))
        raise log_store.CopyMismatch(f"tenant {tenant!r}: each of the two records says more than the other in some "
                                     f"number (in the store and in the copy: {diff}); {copy_says(root, tenant, c)}")
    return Pair(s, c, counts)


def open_compared(open_log: Callable[..., log_store.TenantLog], root: Path, tenant: str, pair: Pair, **kw: Any
                  ) -> log_store.TenantLog:
    """Open a log (`open_log(tenant, ...)` makes the `TenantLog`) with the record that
    counts. A refusal because of the copy also says what the copy's record names.
    A checkpoint line whose key is missing stays what it is without a copy: it
    says nothing about what the log holds."""
    try:
        return open_log(tenant, **pair.keywords(), **kw)
    except log_store.LogIntegrityError as exc:
        because = isinstance(exc, log_store.CopyMismatch) or (
            pair.counts == "copy" and not isinstance(exc, log_store.SignatureUnverified)
            and not (log_store.tenant_dir(root, tenant) / log_store.HALT).exists())
        if pair.copy is None or not because:
            raise
        raise log_store.CopyMismatch(f"{exc}; {copy_says(root, tenant, pair.copy)}") from None


def _copy_newest(slots: Sequence[bytes], tenant: str, keys: Keys) -> Found | None:
    if not slots:
        raise RecordRefused(f"it is not a regular file of {tail_record.FILE_SIZE} bytes")
    unknown = [rec.key_id for raw in slots if (rec := tail_record.parse_slot(raw).record) and not keys.knows(rec.key_id)]
    try:
        return seal_state.newest(slots, tenant, log_store.STORE_KIND, keys.verify)
    except RecordRefused as exc:
        if not unknown:
            raise
        raise RecordRefused(f"{exc}. The key {unknown[0]} is unknown: either the copy of another store is mounted, or a "
                            "retired key is missing from SEAL_TRUSTED_KEYS_FILE") from None


def unknown_key(slots: Sequence[bytes] | None, keys: Keys) -> bool:
    """Whether a whole record there names a key that is not configured."""
    for raw in slots or ():
        with contextlib.suppress(RecordRefused):
            rec = tail_record.parse_slot(raw).record
            if rec is not None and not keys.knows(rec.key_id):
                return True
    return False


def copy_says(root: Path, tenant: str, c: Found) -> str:
    """What is missing, with SIZE and ROOT of the copy's signed record: what the
    list of lost entries needs (A6)."""
    held = c.record.held
    have = log_store._size(log_store.tenant_dir(root, tenant) / log_store.LEAVES) // 32
    lacks = f"the store lacks {held.size - have} of the {held.size} leaves that the copy names; " if have < held.size else ""
    return f"{lacks}the copy's record says SIZE {held.size} ROOT {held.root_hash}"


def tenant_of(name: str, slots: Sequence[bytes]) -> str:
    """The tenant of a directory that is only in the copy, from its record; the
    directory must have that tenant's name. CopyMismatch if not, or without a
    whole record (row 10)."""
    try:
        if not slots:
            raise RecordRefused(f"{tail_file.TAIL} is not a regular file of {tail_record.FILE_SIZE} bytes")
        records = [rec for raw in slots if (rec := tail_record.parse_slot(raw).record)]
        if not records:
            raise RecordRefused(f"{tail_file.TAIL} holds no whole record")
        tenant = max(records, key=lambda r: r.seq).tenant_id
        try:
            expected = log_store.tenant_dir(Path(), tenant).name
        except ValueError as exc:
            raise RecordRefused(str(exc)) from None
        if expected != name:
            raise RecordRefused(f"its record names tenant {tenant!r}, whose directory is {expected}")
        return tenant
    except RecordRefused as exc:
        raise log_store.CopyMismatch(f"{name}, which is only in the copy: {exc}") from None


# --- while WS-10 runs (A2) --------------------------------------------------------------------------

class _Tenant:
    def __init__(self) -> None:
        self.raw, self.seq = b"", 0              # the newest record
        self.dirty = False                       # the copy does not have it yet
        self.file: tail_file.TailFile | None = None
        self.have: Found | None = None           # what the open file holds
        self.compared: bytes | None = None       # the record that this start has compared
        self.said = ""


class CopyWriter:
    """Writes each log's newest record into the copy.

    `not_earlier(tenant, found)` says why a record found in the copy is not an
    earlier state of the open log. It takes the service lock; nothing here calls
    it, or touches a file, while holding a lock of its own, so neither a slow
    drive nor a slow answer stops a caller of `submit`.

    `threaded=False`, for tests: `wait` does the work in the calling thread."""

    def __init__(self, copy: Path, not_earlier: Callable[[str, Found], str | None], *, threaded: bool = True):
        self.copy = Path(copy)
        self._ask = not_earlier
        self._cv = threading.Condition()
        self._tenants: dict[str, _Tenant] = {}
        self._fresh: dict[str, None] = {}        # to be written now, and waited for; in order
        self._late: dict[str, float] = {}        # nobody waits for these; tried again at this time
        self._behind: dict[str, float] = {}      # since when the copy lacks the newest record: what is shown
        self._busy: float | None = None          # since when the present write runs
        self._closed = False
        self._reminded = 0.0
        self.errors = self.repairs = 0
        self.same_device = False
        self._thread = threading.Thread(target=self._loop, name="seal-copy", daemon=True) if threaded else None
        if self._thread is not None:
            self._thread.start()

    # --- for the sealer ----------------------------------------------------------
    def compared(self, tenant_id: str, found: Found) -> None:
        """A start has compared this record of the copy with the log, so the first
        write need not ask again if it still finds it."""
        with self._cv:
            self._tenants.setdefault(tenant_id, _Tenant()).compared = found.raw

    def submit(self, tenant_id: str, raw: bytes) -> None:
        """`raw`, now on disk in the store, is the newest record of this log.
        Never waits and never fails. Called under the service lock."""
        record = tail_record.parse_slot(raw).record
        assert record is not None
        with self._cv:
            if self._closed:
                return
            t = self._tenants.setdefault(tenant_id, _Tenant())
            t.raw, t.seq, t.dirty = raw, record.seq, True
            if tenant_id not in self._late:
                self._fresh[tenant_id] = None
            self._cv.notify_all()

    def wait(self, tenants: Iterable[str], spent_s: float = 0.0) -> float:
        """Return when the copy has the newest record of these tenants, and how long
        that took. One that is behind is not waited for. One that is not done when
        `WAIT_S` is used up, less the `spent_s` that the same batch has waited for
        other tenants, or while one call of the thread hangs for `WAIT_S`, is
        behind from then on. Never call it with the service lock held: see
        `not_earlier`."""
        names = set(tenants)
        if self._thread is None:
            self._run_due()
            return 0.0
        began = time.monotonic()
        deadline = began + max(0.0, WAIT_S - spent_s)
        with self._cv:
            while waiting := [n for n in names if (t := self._tenants.get(n)) and t.dirty and n not in self._late]:
                now = time.monotonic()
                until = deadline if self._busy is None else min(deadline, self._busy + WAIT_S)
                if now >= until:
                    for name in waiting:
                        self.errors += 1
                        self._fall_behind(name, f"not written in the {WAIT_S:g} s that a batch waits", now)
                    break
                self._cv.wait(until - now)
        return time.monotonic() - began

    def info(self) -> dict[str, Any]:
        with self._cv:
            since = min(self._behind.values(), default=None)
            return {"copy": "behind" if self._behind else "ok", "copy_behind_tenants": len(self._behind),
                    "copy_behind_s": round(time.monotonic() - since, 1) if since is not None else 0.0,
                    "copy_errors": self.errors, "copy_repairs": self.repairs, "copy_same_device": int(self.same_device)}

    def remind(self) -> None:
        """One error an hour while a tenant is behind. The service's tick calls it,
        not the thread here: a call to the copy that hangs holds the thread up."""
        with self._cv:
            if self._behind and time.monotonic() - self._reminded >= REMIND_S:
                self._reminded = time.monotonic()
                _log.error("the second copy of the tail records is still behind", tenants_behind=len(self._behind),
                           longest_s=round(time.monotonic() - min(self._behind.values())), tenants=sorted(self._behind)[:5])

    def close(self) -> None:
        """Stop the thread. A record it has not written is no loss: the next start
        finds the copy behind and writes it."""
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(WAIT_S)
            if self._thread.is_alive():          # its call hangs; it is a daemon and ends with the process
                return
        for t in self._tenants.values():
            self._close_file(t)

    # --- the thread ----------------------------------------------------------------
    def _loop(self) -> None:
        while True:
            with self._cv:
                while (name := self._next()) is None and not self._closed:
                    at = next(iter(self._late.values()), None)
                    self._cv.wait(None if at is None else max(0.01, at - time.monotonic()))
                if self._closed or name is None:
                    return
            self._write(name)

    def _run_due(self) -> None:
        """What the thread would do now, once."""
        with self._cv:
            due = [*self._fresh, *(n for n, at in self._late.items() if at <= time.monotonic())]
            self._fresh.clear()
        for name in due:
            self._write(name)

    def _next(self) -> str | None:
        """A tenant with a new record, or the one behind that waits longest."""
        for name in self._fresh:
            del self._fresh[name]
            return name
        for name, at in self._late.items():
            return name if at <= time.monotonic() else None
        return None

    def _write(self, name: str) -> None:
        """One write, or one more try. Any failure leaves the tenant behind."""
        with self._cv:
            t = self._tenants[name]
            raw, seq = t.raw, t.seq
            self._busy = time.monotonic()
        why, alone = "", False
        try:
            self._put(name, t, raw, seq)
        except (_LeftAlone, RecordRefused) as exc:
            why, alone = str(exc), True
        except Exception as exc:  # noqa: BLE001 -- the thread goes on, whatever the drive or the comparison did
            why = str(exc) if isinstance(exc, CopyNotAvailable) else repr(exc)
        if why:
            self._close_file(t)
        with self._cv:
            self._busy = None
            if why:
                self.errors += 1
                if alone and t.said != why:
                    _log.error("this tenant's file in the second copy is left alone: what it holds is not an earlier state "
                               "of the log. The next start compares it again and can refuse", tenant=name, reason=why)
                    t.said = why
                self._fall_behind(name, why, time.monotonic() + RETRY_S)
            else:
                t.said = ""
                self._late.pop(name, None)
                if t.raw is raw:
                    t.dirty = False
                    self._caught_up(name)
                else:                            # batches went on meanwhile: they wait again from here on, so it catches up
                    self._fresh[name] = None
            self._cv.notify_all()

    def _fall_behind(self, name: str, why: str, retry_at: float) -> None:
        self._fresh.pop(name, None)
        self._late.pop(name, None)               # to the end of the line
        self._late[name] = retry_at
        if not self._behind:
            self._reminded = time.monotonic()
            _log.error("the second copy of the tail records is behind: sealing goes on, but what is acknowledged from now "
                       "on has no second copy", tenant=name, reason=why, copy=str(self.copy))
        self._behind.setdefault(name, time.monotonic())

    def _caught_up(self, name: str) -> None:
        if self._behind.pop(name, None) is None:
            return
        self.repairs += 1
        if not self._behind:
            _log.info("the second copy of the tail records is up to date again", tenant=name)

    @staticmethod
    def _close_file(t: _Tenant) -> None:
        if t.file is not None:
            with contextlib.suppress(OSError):
                t.file.close()
            t.file = None

    # --- the calls to the copy -------------------------------------------------------
    def _put(self, name: str, t: _Tenant, raw: bytes, seq: int) -> None:
        """Put one record into the tenant's file (A1), and make sure that the file
        is still the one under its name."""
        d = log_store.tenant_dir(self.copy, name)
        opened = t.file is None
        if opened:
            self._look(name, t, d)
        slot = seal_state.where_to_put(t.have, raw, seq)
        if t.file is not None and slot is not None:
            t.file.write(slot, raw)
        else:
            self._close_file(t)                  # Windows renames nothing over an open file
            t.file = tail_file.put(d, t.have, raw, seq)
        if not t.file.in_place():
            raise OSError(f"{t.file.path} is no longer the file that was opened")
        if opened:
            check_mark(self.copy)                # an unmount in between: the file went into the empty mount point
        record = tail_record.parse_slot(raw).record
        assert record is not None
        t.have = Found(record, slot or 0, raw)

    def _look(self, name: str, t: _Tenant, d: Path) -> None:
        """Before a file of the copy is written to for the first time, or again after
        an error: the mark must be there, and what the file holds must be an
        earlier state of the open log. Every whole record is asked about, not only
        the newest: the write would go over the older one, and one that is not of
        this log shows that somebody else writes here."""
        check_mark(self.copy)
        check_no_link(d)
        slots = seal_state.read_slots(d)
        check_mark(self.copy)
        t.have = None
        if slots is not None:
            t.have = seal_state.newest(slots, name, log_store.STORE_KIND, lambda *a: True)     # `_ask` checks signatures
            if t.have is not None and t.have.raw != t.compared:
                for i, raw in enumerate(slots):
                    record = tail_record.parse_slot(raw).record
                    if record is not None and (why := self._ask(name, Found(record, i, raw))):
                        raise _LeftAlone(why)
        t.compared = None
        if slots is None:
            d.mkdir(exist_ok=True)
        tail_file.fsync_dir(self.copy)
        tail_file.fsync_dir(d)
