"""WS-10: `main.py --accept-unsigned [--yes] [--tenant ID]` (ADR-013 Amendment 3,
Part 4). It gives the logs of an existing store their first signed tail record.

What waits for a checkpoint is accepted as it stands, once. Nothing on disk can
show whether that is right: a store whose records were removed looks like one
from before the upgrade. Only the operator knows, and the list says so.

It takes the store lock, so the service must be stopped. Without `--yes` it
changes nothing, and lists every cut and move that `--yes` would make
(`TenantLog.plan`); `--yes` prints the same list, then what it did. A crash or
an error with `--yes` is no dead end: the marker says `accepting`, the service
refuses to start, and the same command goes on.

With a second copy (`SEAL_COPY_DIR`, Amendment 4) the command without `--tenant`
refuses if the copy holds a record. With `--tenant` it is the only way past a
verdict from the copy: the log gets a record of what its files hold, and only
then is the copy's file set aside. Whoever runs it types the size that the
copy's record names (`--copy-size N`), so that nobody passes a verdict unread.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from shared import seal_state
from shared.tail_record import RecordRefused

import log_store
import tail_copy
import tail_file
from sealer import KeyMap
from store_lock import StoreLock, StoreLocked

EXIT_REFUSED = 2
NOTE = """What waits for a checkpoint is accepted as it stands, once. What lies below the last checkpoint is not checked here,
but by the full verify after the next start, as after every start. Go on only if you know that this store comes from
before the upgrade (or, with --tenant, why this log is refused): a store whose records were removed looks the same."""

COPY_NOTE = """
With a second copy: this accepts what is there now and gives up what the copy names beyond it. List the lost entries first
(INTERFACE.md, The second copy)."""

MISFIT = "The files of this log do not fit together, so WS-10 could not run on it."
CHECK_KEYS = ("Check the trusted keys first: if this key was retired and is missing from SEAL_TRUSTED_KEYS_FILE, an intact "
              "log is refused too. Leave the log where it is.")
NOT_ACCEPTED = ("It is not accepted, and nothing was changed. What to do: INTERFACE.md, The signed tail, \"When the command "
                "refuses a log\"")


class Refused(RuntimeError):
    """The command does not apply to this store; the message says why."""


def _has_tail_line(d: Path) -> bool:
    """Whether a checkpoint line was written by a WS-10 with tail records."""
    try:
        with open(d / log_store.CHECKPOINTS, "rb") as f:
            for line in f:
                if b"tail" not in line:
                    continue
                try:
                    local = json.loads(line)["local"]
                    if "tail" in local:
                        return True
                except (ValueError, KeyError, TypeError, RecursionError):
                    pass                      # not a checkpoint line: the open refuses it
    except FileNotFoundError:
        pass
    return False


def _describe(tenant: str, log: log_store.TenantLog) -> str:
    last = log.last_checkpoint
    waiting = log.size - (last["tree_size"] if last else 0)
    when = (datetime.fromtimestamp(last["time_ms"] / 1000, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            if last else "none")
    return "\n".join([f"  tenant {ascii(tenant)}: {log.size} leaves, {waiting} wait for a checkpoint, last checkpoint {when}",
                      *(f"    with --yes: {step}" for step in log.plan)])


class _Command:
    def __init__(self, root: Path, keys: KeyMap, copy: Path | None = None,
                 in_copy: dict[str, list[bytes] | None] | None = None):
        self.root, self.keys = root, keys
        self.copy, self.in_copy = copy, in_copy or {}
        self.marker = tail_file.read_marker(root)
        self.logs: dict[str, Path] = {}
        self.bad: dict[str, Exception] = {}      # directory -> why its log is halted or cannot be looked at
        for d in sorted(root.iterdir()):
            if d.name == tail_file.MARKER or not log_store.is_tenant_dir_name(d.name.lower()):
                continue
            try:
                if not log_store.is_tenant_dir_name(d.name) or not d.is_dir():
                    raise Refused(f"{d} looks like a tenant directory but is not one")
                if log_store.halt_reason(d) is not None:
                    raise Refused(f"{d / log_store.HALT} exists: find out why before anything is accepted")
                tid = log_store.read_tenant_id(d)
                if tid is not None:
                    self.logs[tid] = d
            except (Refused, log_store.LogIntegrityError, OSError) as exc:
                self.bad[d.name.lower()] = exc
        if self.marker == tail_file.UNKNOWN:
            raise Refused(f"{root / tail_file.MARKER} is not the marker WS-10 writes there")
        self.recorded = [t for t, d in self.logs.items() if tail_file.exists(d)]
        self.tail_lines = [t for t, d in self.logs.items() if _has_tail_line(d)]

    def refuse_bad(self, name: str | None = None) -> None:
        """Stop if this directory's log is halted or damaged, or without a name if any is."""
        for bad, exc in self.bad.items():
            if name is None or name == bad:
                raise exc

    def open(self, tenant: str, **kw: Any) -> log_store.TenantLog:
        return log_store.TenantLog(self.root, tenant, self.keys.verify, lambda: self.keys.signer_for(tenant), fast=True,
                                   **kw)

    def describe(self, tenant: str) -> None:
        """Print the log as `--yes` would accept it. These are the checks of a
        fast open: a start opens what passes them, and its full verify checks
        what lies below the last checkpoint."""
        try:
            log = self.open(tenant, accept=True, dry=True)
        except log_store.LogIntegrityError as exc:
            why = CHECK_KEYS if isinstance(exc, log_store.SignatureUnverified) else MISFIT
            raise Refused(f"{exc}. {why} {NOT_ACCEPTED}") from None
        print(_describe(tenant, log))

    def store(self, yes: bool) -> None:
        """Every log of a store that never had records."""
        self.refuse_bad()
        if self.marker == tail_file.READY:
            raise Refused("this store has been accepted, or was new; for one log use --tenant ID")
        if self.marker is None and self.recorded:
            raise Refused(f"the log of tenant {ascii(self.recorded[0])} has a {tail_file.TAIL}, so this store already had "
                          "tail records")
        if in_copy := [name for name, slots in self.in_copy.items() if slots is not None]:
            raise Refused(f"the copy holds a {tail_file.TAIL} ({in_copy[0]}), so this store already had tail records; see "
                          "INTERFACE.md, The second copy")
        if self.tail_lines:
            raise Refused(f"a checkpoint line of tenant {ascii(self.tail_lines[0])} was written by a WS-10 with tail "
                          "records, so they were removed; see INTERFACE.md, The signed tail")
        todo = [t for t in self.logs if t not in self.recorded]
        if self.marker is None and not any(log_store.entries(d) for d in self.logs.values()):
            print("The store holds no entries: nothing to accept, start WS-10.")
            return
        print(f"Logs without a signed tail record in {self.root}: {len(todo)}")
        for t in todo:
            self.describe(t)
        if not yes:
            print(NOTE + "\nNothing was changed. To accept them, run the same command with --yes.")
            return
        tail_file.write_marker(self.root, tail_file.ACCEPTING)
        for t in self.recorded:
            tail_file.fsync_dir(self.logs[t])
        for t in todo:
            self.accept(t)
        tail_file.write_marker(self.root, tail_file.READY)
        print(f"Accepted {len(todo)} log(s). Start WS-10.")

    def accept(self, tenant: str) -> None:
        log = self.open(tenant, accept=True)
        log.close()
        for repair in log.repairs:
            print(f"  tenant {ascii(tenant)}: done: {repair}")

    def one(self, tenant: str, yes: bool, copy_size: int | None = None) -> None:
        """One log that a start refuses because of its record, or that has none. A log
        of another tenant that is halted or damaged is no matter here, once the
        store has its marker."""
        if self.marker == tail_file.ACCEPTING:
            raise Refused("the command without --tenant did not finish on this store; run that one again first")
        d = log_store.tenant_dir(self.root, tenant)
        self.refuse_bad(d.name if self.marker == tail_file.READY else None)
        slots = self.in_copy.get(d.name)
        if self.marker is None and not self.recorded and not self.tail_lines and slots is None:
            raise Refused("this store never had tail records; run the command without --tenant")
        if tenant not in self.logs and slots is None:
            raise Refused(f"the store holds no log of tenant {ascii(tenant)}" + (
                ", and the copy no record: there is nothing to accept" if self.copy is not None else ""))
        try:
            tail_copy.open_compared(self.open, self.root, tenant, tail_copy.compare(self.root, tenant, slots, self.keys),
                                    dry=True, exact=self.marker is None)
        except log_store.LogIntegrityError as exc:
            print(f"A start refuses this log: {exc}")
        else:
            raise Refused(f"a start opens the log of tenant {ascii(tenant)}: there is nothing to accept")
        size = self.size_in_copy(tenant, slots) if self.copy is not None else None
        files = tenant in self.logs and bool(log_store.entries(d) or tail_file.exists(d))
        if files:
            self.describe(tenant)
        else:
            print(f"  tenant {ascii(tenant)}: the store holds no files of this log, so nothing is accepted")
        if slots is not None:
            print(f"    with --yes: {tail_file.TAIL} in the copy ({d.name}): kept as {tail_file.TAIL}.refused-<ns>")
        if self.copy is not None:
            print(f"  The copy's record names {size} leaves (0: no record that passes): --copy-size {size}")
        if not yes:
            print(NOTE + (COPY_NOTE if self.copy is not None else "")
                  + "\nNothing was changed. To accept it, run the same command with --yes.")
            return
        if copy_size != size:
            raise Refused(f"--copy-size must be the size that the list shows for the copy's record, got {copy_size}. Run the "
                          "command without --yes and read the list")
        if files:
            self.accept(tenant)
        if slots is not None and self.copy is not None:
            # After the store's new record is on disk. The other way round, a crash in between leaves an old record
            # in the store as the only one, and it can cut entries that the copy knew.
            name = tail_file.set_aside(self.copy / d.name)
            print(f"  tenant {ascii(tenant)}: done: {tail_file.TAIL} in the copy: kept as {name}")
        print("Accepted.")

    def size_in_copy(self, tenant: str, slots: list[bytes] | None) -> int:
        """What `--copy-size` has to say: 0 if the copy has no record for this tenant,
        or one that fails a check."""
        if tail_copy.unknown_key(slots, self.keys):
            raise Refused("the copy's record names a key that is not configured, so no --copy-size is accepted: mount the right "
                          "copy, or add the retired key to SEAL_TRUSTED_KEYS_FILE; if the copy is lost, run --copy stop --yes, "
                          "then --copy set-up --yes in a new directory")
        try:
            found = seal_state.newest(slots, tenant, log_store.STORE_KIND, self.keys.verify) if slots else None
        except RecordRefused:
            return 0
        return found.record.held.size if found is not None else 0


def _read_copy(store: Path, copy: Path) -> dict[str, list[bytes] | None]:
    """What the copy holds. If the store says that it has one, it must be readable. If
    not, the directory may not be set up yet: a store from before the signed tail
    is accepted first. What lies there is looked at all the same."""
    tail_copy.check_place(store, copy)
    try:
        return tail_copy.read_all(copy, tail_copy.ANSWER_S)
    except tail_copy.CopyNotAvailable:
        if tail_copy.store_has_mark(store):
            raise
    found = tail_copy.read_unmarked(copy, tail_copy.ANSWER_S)
    print(f"{copy} has no valid {tail_copy.MARK}: it is not set up as a copy, or it is not mounted. If this store had a copy "
          "before, stop here and mount it.")
    return found


def run(store: Path, keys: KeyMap, *, yes: bool, tenant: str | None, copy: Path | None = None,
        copy_size: int | None = None) -> int:
    """The command; returns the exit code (0, or 2 when it refuses)."""
    try:
        if not store.is_dir():
            raise Refused(f"there is no store at {store}")
        if copy is None and copy_size is not None:
            raise Refused("--copy-size needs SEAL_COPY_DIR")
        with StoreLock(store):
            if copy is None and tail_copy.store_has_mark(store):
                raise Refused(f"{store / tail_copy.MARK} says that this store has a second copy, but SEAL_COPY_DIR is not set: "
                              "without it nothing can be compared")
            cmd = _Command(store, keys, copy, _read_copy(store, copy) if copy is not None else None)
            if tenant is None:
                cmd.store(yes)
            else:
                cmd.one(tenant, yes, copy_size)
        return 0
    except tail_copy.CopyNotAvailable as exc:
        print(f"ws10-sealer: --accept-unsigned stopped: {tail_copy.NOT_AVAILABLE}: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except (Refused, StoreLocked, log_store.LogIntegrityError, OSError) as exc:
        print(f"ws10-sealer: --accept-unsigned stopped: {exc if not isinstance(exc, OSError) else repr(exc)}", file=sys.stderr)
        return EXIT_REFUSED
