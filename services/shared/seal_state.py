"""Two tail records of one log, in two places: which one counts, and whether the
other one is an earlier state of it (ADR-013 Amendment 4, A1 and A3; used by
WS-10's `tail_copy.py` and `log_store.py`).

With `SEAL_COPY_DIR` (off by default) WS-10 keeps its newest tail record a second
time, on another volume, so that an earlier state put back into the store does
not open. A start then reads
both places (:func:`read_slots`, :func:`newest`), asks which record counts
(:func:`which_counts`), and refuses unless the other one is an earlier state of
this log (:func:`not_earlier`). :func:`where_to_put` says into which slot a
record goes.

- `seq` never decides between two places: `--accept-unsigned --tenant` starts
  it at 1 again. It counts only inside one file.
- **A reason that `not_earlier` gives with `proof` is not a verdict yet.** The
  proof comes from `nodes.bin`, which is never fsynced: one damaged hash there
  makes it fail for an honest log. Run the full open, which computes the root
  from the leaves, and ask again with `root`. Only that answer refuses a start.
- `RecordRefused`, a reason with `root`, and a larger number are verdicts. An
  `OSError` is none: nothing was compared. A `ValueError` that is no
  `RecordRefused` is an error of the caller.
- Not noticed, as planned: an input that is a gap in one state only (the number
  of the last gap may just not fall), and another checkpoint line further up. No
  leaf differs then, so no entry is missing.

Pure, except that `read_slots` reads one file. Standard library only.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Literal, NamedTuple, Sequence

from shared import sealing, tail_record
from shared.tail_record import FILE_SIZE, SLOT_SIZE, Held, RecordRefused, TailRecord, VerifyFn

TAIL = "tail.sig"                 # the same name in both places, and in WS-10's tail_file.py
#: A record says at least as much as another if none of these is smaller.
NUMBERS = ("size", "inputs_bytes", "catchup_bytes", "last_gap", "checkpoints")


class Found(NamedTuple):
    """The newest whole record of one `tail.sig`."""

    record: TailRecord
    slot: int
    raw: bytes                    # the 4,096 bytes of its slot


def _no_follow(path: Any, flags: int) -> int:
    """What is put there after the `lstat` is not followed if it is a link, and
    not waited for if it is a FIFO. Neither flag exists on Windows."""
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))


def _identity(st: os.stat_result) -> tuple[int, int, int]:
    return st.st_dev, st.st_ino, st.st_size


def read_slots(directory: Path) -> list[bytes] | None:
    """The bytes of both slots of `tail.sig`, opened for reading only, so that a
    read-only mount will do. None without the file; RecordRefused for a link,
    anything else that is no regular file, or a wrong size.

    Any other error stays an `OSError`, also a slot that cannot be read and a
    file that was replaced or removed while it was opened. (`TailFile` refuses a
    replaced file. The plan names only a link and a wrong size as verdicts, and
    the courier will read while WS-10 runs: trying again tells.)

    None also without the directory, and on Windows without the drive or with a
    file in place of the directory. So None says "no record" only if the second
    place is there: check its `copy.mark` before reading, **and again after all
    of it was read**, because a copy that is unmounted in between reads as None."""
    path = Path(directory) / TAIL
    try:
        named = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(named.st_mode) or named.st_size != FILE_SIZE:
        raise RecordRefused(f"{path} is not a regular file of {FILE_SIZE} bytes")
    with open(path, "rb", buffering=0, opener=_no_follow) as f:
        if _identity(os.fstat(f.fileno())) != _identity(named):
            raise OSError(f"{path} was replaced while it was opened")
        data = b""
        while len(data) < FILE_SIZE:
            more = f.read(FILE_SIZE - len(data))
            if not more:
                raise OSError(f"{path} ended after {len(data)} bytes")
            data += more
    return [data[i:i + SLOT_SIZE] for i in range(0, FILE_SIZE, SLOT_SIZE)]


def newest(slots: Sequence[bytes], tenant_id: str, store: str, verify: VerifyFn) -> Found | None:
    """The whole record with the higher `seq` of one file, None without a whole
    one. RecordRefused (row 9) if a whole record, the older one included, fails a
    check: tenant, store, signature, key, two with one `seq`."""
    parsed = [tail_record.parse_slot(raw) for raw in slots]
    i = tail_record.choose(parsed, tenant_id, store, verify)
    record = None if i is None else parsed[i].record
    if i is None or record is None:
        return None
    return Found(record, i, slots[i])


def _larger(a: Held, b: Held) -> list[str]:
    """The numbers in which `a` says more than `b`."""
    return [name for name in NUMBERS if getattr(a, name) > getattr(b, name)]


def which_counts(store: Held | None, copy: Held | None) -> Literal["none", "store", "copy", "neither"]:
    """Rows 10 to 14 of A3. The store's record counts if it says at least as much
    as the copy's, the copy's if it says more, and neither if each says more than
    the other in some number (refused). With two records the answer is only half
    of it: the other one must be an earlier state (:func:`not_earlier`)."""
    if copy is None:
        return "none" if store is None else "store"
    if store is None:
        return "copy"
    if not _larger(copy, store):
        return "store"
    return "neither" if _larger(store, copy) else "copy"


def not_earlier(small: Held, large: Held, *, line: str | None, root: str | None = None,
                proof: Sequence[bytes] | None = None) -> str | None:
    """Why `small` is not an earlier state of the log that holds what `large`
    says; None if it is one.

    `line` is the SHA-256 of that log's checkpoint line number
    `small.checkpoints`, None if `small` counts no line. The leaves are shown
    either by `root`, computed from the first `small.size` leaves of the log, or
    by `proof`, a consistency proof from `small.size` to `large.size`. The caller
    vouches for `line` and `root`; a wrong `proof` cannot pass.

    None is final with either of them. A reason is final with `root` only: with
    `proof` it may come from a damaged `nodes.bin`, so run the full open and ask
    again with `root` before anything is refused.

    The five numbers come first. If one of `small` is larger, that is the reason,
    and `root` and `proof` are not looked at (the log has nothing to compute them
    from). Otherwise exactly one of the two must be given: ValueError if not, so
    that a forgotten one never reads as "an earlier state", nor as a verdict."""
    if more := _larger(small, large):
        return "it says more than the other record: " + ", ".join(
            f"{name} {getattr(small, name)} instead of {getattr(large, name)}" for name in more)
    if (root is None) == (proof is None):
        raise ValueError("exactly one of root and proof shows the leaves")
    if line != small.last_checkpoint:
        return f"checkpoint line {small.checkpoints} of the log is not the one that it calls the last"
    # Not in the plan's text, but it follows from it, and `root` says nothing about `large`:
    # with the same count, both records must name the same root and the same line.
    if small.checkpoints == large.checkpoints and small.last_checkpoint != large.last_checkpoint:
        return f"both records count {small.checkpoints} checkpoint lines, but name another last one"
    if small.size == large.size and small.root_hash != large.root_hash:
        return f"both records name {small.size} leaves, but different roots"
    if proof is not None:
        if sealing.verify_consistency(small.size, large.size, bytes.fromhex(small.root_hash),
                                      bytes.fromhex(large.root_hash), proof):
            return None
        return f"the proof does not show its {small.size} leaves in the log (only their root, computed from the leaves, can tell)"
    return None if root == small.root_hash else f"the first {small.size} leaves of the log do not have its root"


def where_to_put(have: Found | None, raw: bytes, seq: int) -> int | None:
    """Into which slot of a file goes the record `raw` with this `seq` (A1)?
    `have` is the newest record there. The same record: its own slot, since the
    same bytes cannot damage a good one. A lower `seq` there: the other slot.
    Otherwise None: create the file again with this record."""
    if have is None:
        return None
    if have.raw == raw:
        return have.slot
    if have.record.seq < seq:
        return tail_record.other_slot(have.slot)
    return None
