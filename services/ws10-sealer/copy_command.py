"""WS-10: `main.py --copy set-up|stop [--yes]` (ADR-013 Amendment 4, A4): set up the
second copy of the tail records in `SEAL_COPY_DIR`, or end it.

Both take the store lock, so the service must be stopped. Without `--yes` they
change nothing and list what they would do. After a crash the same command is
run again: `set-up` writes the records first, then the mark in the copy, then
the one in the store, and compares what it finds there like a start.

What they cannot know they ask, in the list: whether this store had a copy
before that is only not mounted, and whether the directory is on another drive.
If the store's own mark says that it has a copy, and the directory is not that
copy, `set-up` does not ask but refuses, also with `--yes`: giving the old copy
up is what `stop` is for, which says what that hides.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import log_store
import tail_copy
import tail_file
from accept_unsigned import EXIT_REFUSED, Refused, _Command
from sealer import MAX_VERDICTS, KeyMap
from store_lock import StoreLock, StoreLocked

QUESTIONS = """Before --yes, only you can answer:
  - Is {copy} on another drive, or on another machine? Two partitions, a virtual disk or a share can sit on one drive.
  - Who can write there? Whoever can write to both places is not stopped by the copy.
  - Does one backup job restore both? Then both come back to the same earlier state, and nothing shows it."""
HAD_ONE = """  - Did this store have a copy before? What such a copy held cannot be compared here. Go on only if there was none,
    or if it is lost for good; if it is only not mounted, mount it."""


def _compare(cmd: _Command) -> dict[str, tail_copy.Pair]:
    """Every log as a start compares it, without a write. Refused with every
    verdict; a store without records is sent to `--accept-unsigned` first."""
    if cmd.marker == tail_file.ACCEPTING:
        raise Refused("--accept-unsigned did not finish on this store; run it again first")
    cmd.refuse_bad()
    tenants, bad = dict(cmd.logs), []
    for name, slots in cmd.in_copy.items():
        if slots is not None and name not in {d.name for d in cmd.logs.values()}:
            try:
                tenants[tail_copy.tenant_of(name, slots)] = cmd.root / name
            except log_store.CopyMismatch as exc:
                bad.append(str(exc))
    if cmd.marker is None and not cmd.recorded and not any(s is not None for s in cmd.in_copy.values()):
        if any(log_store.entries(d) for d in cmd.logs.values()):
            raise Refused("the logs of this store have no signed tail record, so there is nothing to copy; run "
                          "--accept-unsigned first (INTERFACE.md, The signed tail)")
        exact = False
    else:
        exact = cmd.marker is None
    pairs = {}
    for tenant in sorted(tenants):
        try:
            pair = tail_copy.compare(cmd.root, tenant, cmd.in_copy.get(tenants[tenant].name), cmd.keys)
            tail_copy.open_compared(cmd.open, cmd.root, tenant, pair, dry=True, exact=exact)
            pairs[tenant] = pair
        except log_store.LogIntegrityError as exc:
            bad.append(str(exc))
    if bad:
        raise Refused(f"a start would refuse {len(bad)} log(s): {'; '.join(bad[:MAX_VERDICTS])}")
    return pairs


def _set_up(store: Path, copy: Path, keys: KeyMap, yes: bool) -> None:
    same_device = tail_copy.check_place(store, copy)
    try:
        in_copy, marked = tail_copy.read_all(copy, tail_copy.ANSWER_S), True
    except tail_copy.CopyNotAvailable:
        in_copy, marked = tail_copy.read_unmarked(copy, tail_copy.ANSWER_S), False
        if tail_copy.store_has_mark(store):      # written after the copy's own, so no crash of this command leaves it alone
            raise Refused(f"{store / tail_copy.MARK} says that this store has a second copy, and {copy} is not that copy: it has "
                          f"no valid {tail_copy.MARK}. If the copy is only not mounted, mount it. If the store was put back to an "
                          "earlier state, a new copy hides it for good. Only if the copy is lost: INTERFACE.md, \"The copy is "
                          "lost for good\"")
    cmd = _Command(store, keys, copy, in_copy)
    pairs = {t: p for t, p in _compare(cmd).items() if p.counts != "none"}
    print(f"Second copy of the tail records of {store} in {copy}: {len(pairs)} log(s)")
    todo = []
    for tenant, pair in pairs.items():
        found = pair.copy if pair.counts == "copy" else pair.store
        assert found is not None
        held = found.record.held
        print(f"  tenant {ascii(tenant)}: {held.size} leaves, {held.checkpoints} checkpoints"
              + (f"; {note}" if (note := pair.note()) else ""))
        print(f"    with --yes: its record is written to {log_store.tenant_dir(copy, tenant).name}/{tail_file.TAIL} in the copy")
        todo.append((tenant, pair.copy, found))
    print(f"  with --yes: {tail_copy.MARK} is written into the copy, then into the store")
    if not yes:
        print(QUESTIONS.format(copy=copy))
        if not marked:
            print(HAD_ONE)
        if same_device:
            print("Note: both directories are on one file system. That catches a store restored alone, but not a lost drive.")
        print("Nothing was changed. To do it, run the same command with --yes.")
        return
    tail_file.fsync_dir(copy)
    for tenant, have, found in todo:
        d = log_store.tenant_dir(copy, tenant)
        d.mkdir(exist_ok=True)
        tail_file.fsync_dir(copy)
        tail_file.fsync_dir(d)
        tail_file.put(d, have, found.raw, found.record.seq).close()
        print(f"  tenant {ascii(tenant)}: done: its record is in the copy")
    tail_copy.write_mark(copy)
    print(f"  done: {tail_copy.MARK} in the copy")
    tail_copy.write_mark(store)
    print(f"  done: {tail_copy.MARK} in the store\nThe copy is set up. Start WS-10 with SEAL_COPY_DIR={copy}; /health then says "
          "copy: ok.")


def _stop(store: Path, copy: Path, keys: KeyMap, yes: bool) -> None:
    if not tail_copy.store_has_mark(store):
        print(f"The store has no {tail_copy.MARK}: there is no second copy to stop. Start WS-10 without SEAL_COPY_DIR.")
        return
    try:
        tail_copy.check_place(store, copy)
        in_copy = tail_copy.read_all(copy, tail_copy.ANSWER_S)
    except tail_copy.CopyNotAvailable as exc:
        print(f"The copy cannot be read ({exc}).\nNothing was compared: if the store was put back to an earlier state, this "
              "command hides it. If the copy is only not mounted, mount it first.")
    else:
        print(f"Compared with the copy: {len(_compare(_Command(store, keys, copy, in_copy)))} log(s), and a start opens each.")
    print(f"  with --yes: {tail_copy.MARK} is removed from the store; the copy stays as it is")
    if not yes:
        print("Nothing was changed. To do it, run the same command with --yes.")
        return
    os.unlink(store / tail_copy.MARK)
    tail_file.fsync_dir(store)
    print(f"  done: {tail_copy.MARK} is gone from the store\nStart WS-10 without SEAL_COPY_DIR.")


def _run(what: str, store: Path, copy: Path, keys: KeyMap, yes: bool) -> int:
    try:
        if not store.is_dir():
            raise Refused(f"there is no store at {store}")
        with StoreLock(store):
            (_set_up if what == "set-up" else _stop)(store, copy, keys, yes)
        return 0
    except tail_copy.CopyNotAvailable as exc:
        print(f"ws10-sealer: --copy {what} stopped: {tail_copy.NOT_AVAILABLE}: {exc}", file=sys.stderr)
    except (Refused, StoreLocked, log_store.LogIntegrityError, OSError) as exc:
        print(f"ws10-sealer: --copy {what} stopped: {exc if not isinstance(exc, OSError) else repr(exc)}", file=sys.stderr)
    return EXIT_REFUSED


def set_up(store: Path, copy: Path, keys: KeyMap, *, yes: bool) -> int:
    """`--copy set-up`; returns the exit code (0, or 2 when it refuses)."""
    return _run("set-up", store, copy, keys, yes)


def stop(store: Path, copy: Path, keys: KeyMap, *, yes: bool) -> int:
    """`--copy stop`; returns the exit code (0, or 2 when it refuses)."""
    return _run("stop", store, copy, keys, yes)
