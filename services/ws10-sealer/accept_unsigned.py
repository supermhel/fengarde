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
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import log_store
import tail_file
from sealer import KeyMap
from store_lock import StoreLock, StoreLocked

EXIT_REFUSED = 2
NOTE = """What waits for a checkpoint is accepted as it stands, once. What lies below the last checkpoint is not checked here,
but by the full verify after the next start, as after every start. Go on only if you know that this store comes from
before the upgrade (or, with --tenant, why this log is refused): a store whose records were removed looks the same."""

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
    def __init__(self, root: Path, keys: KeyMap):
        self.root, self.keys = root, keys
        self.marker = tail_file.read_marker(root)
        self.logs: dict[str, Path] = {}
        for d in sorted(root.iterdir()):
            if d.name == tail_file.MARKER or not log_store.is_tenant_dir_name(d.name.lower()):
                continue
            if not log_store.is_tenant_dir_name(d.name) or not d.is_dir():
                raise Refused(f"{d} looks like a tenant directory but is not one")
            if (d / log_store.HALT).exists():
                raise Refused(f"{d / log_store.HALT} exists: find out why before anything is accepted")
            tid = log_store.read_tenant_id(d)
            if tid is not None:
                self.logs[tid] = d
        if self.marker == tail_file.UNKNOWN:
            raise Refused(f"{root / tail_file.MARKER} is not the marker WS-10 writes there")
        self.recorded = [t for t, d in self.logs.items() if tail_file.exists(d)]
        self.tail_lines = [t for t, d in self.logs.items() if _has_tail_line(d)]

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
        if self.marker == tail_file.READY:
            raise Refused("this store has been accepted, or was new; for one log use --tenant ID")
        if self.marker is None and self.recorded:
            raise Refused(f"the log of tenant {ascii(self.recorded[0])} has a {tail_file.TAIL}, so this store already had "
                          "tail records")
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

    def one(self, tenant: str, yes: bool) -> None:
        """One log that a start refuses because of its record, or that has none."""
        if self.marker == tail_file.ACCEPTING:
            raise Refused("the command without --tenant did not finish on this store; run that one again first")
        if self.marker is None and not self.recorded and not self.tail_lines:
            raise Refused("this store never had tail records; run the command without --tenant")
        if tenant not in self.logs:
            raise Refused(f"the store holds no log of tenant {ascii(tenant)}")
        try:
            self.open(tenant, dry=True, exact=self.marker is None)
        except log_store.LogIntegrityError as exc:
            print(f"A start refuses this log: {exc}")
        else:
            raise Refused(f"a start opens the log of tenant {ascii(tenant)}: there is nothing to accept")
        self.describe(tenant)
        if not yes:
            print(NOTE + "\nNothing was changed. To accept it, run the same command with --yes.")
            return
        self.accept(tenant)
        print("Accepted.")


def run(store: Path, keys: KeyMap, *, yes: bool, tenant: str | None) -> int:
    """The command; returns the exit code (0, or 2 when it refuses)."""
    try:
        if not store.is_dir():
            raise Refused(f"there is no store at {store}")
        with StoreLock(store):
            cmd = _Command(store, keys)
            if tenant is None:
                cmd.store(yes)
            else:
                cmd.one(tenant, yes)
        return 0
    except (Refused, StoreLocked, log_store.LogIntegrityError, OSError) as exc:
        print(f"ws10-sealer: --accept-unsigned stopped: {exc if not isinstance(exc, OSError) else repr(exc)}", file=sys.stderr)
        return EXIT_REFUSED
