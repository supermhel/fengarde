"""WS-10 sealer: per-tenant log storage in a local append-only directory
(ADR-013 WP-2a, owner answer 3).

Layout, one directory per tenant under the store root:

    <root>/<sha256(tenant)[:32]>/tenant        the tenant id, UTF-8 bytes (the
                                               directory name is a hash, so no
                                               tenant id can escape the root or
                                               collide on a case-insensitive
                                               file system)
    <root>/<...>/leaves.bin                    32-byte leaf hashes, appended in order
    <root>/<...>/nodes.bin                     the tree's interior hashes (tile_store.py):
                                               derived from leaves.bin, rebuilt at open
                                               where it does not match
    <root>/<...>/checkpoints.jsonl             one signed checkpoint per line:
                                               {"body": <canonical JSON text>, "sig": <hex>}

    <root>/<...>/tail.sig                      the signed tail record (`tail_file`)

After each batch and each checkpoint the log writes a signed record of what it
holds (`tail_record.Held`) into `tail.sig`, after the fsync of the files and
before anything is acknowledged (ADR-013 Amendment 3). A start compares the
files with the record:
- anything missing or different: refused, and the files are left as they are;
- at most one batch more (`MAX_BATCH_LEAVES`, `MAX_BATCH_CATCHUP`), as a crash
  leaves it before the ack: not covered by the record, so it is moved to
  `<file>.torn-<ns>` and cut;
- one checkpoint line more, which a crash between the line and its record
  leaves: a whole one is written again, fsynced and counted; a torn one is cut.
  Every open then writes the last line again, the same bytes in place;
- a log without a record is refused, unless it has no entry: then its creation
  is finished. `accept_unsigned.py` gives an existing log its first record.
Every repair is listed in `TenantLog.repairs`; nothing is cut silently.

The `tenant` file is written under another name and renamed; an empty one in a
directory without entries is replaced. A running sealer opened every log at its
start, so a tenant's first message may only create one (`refuse_existing_log`,
`HALT`).

A write that fails part-way (a full disk, an I/O error) is undone: the file is
truncated back to its last good size. If even that fails, the log is poisoned
and refuses every further write until it is reopened, which re-verifies it.
Any failed fsync, and any failure after data has reached a file, poisons the
log the same way: after a failed fsync a later one can report success over
pages the kernel dropped, so nothing is signed over them.
A failed fsync of `leaves.bin` also cuts it back to `durable_size`, the leaves
the last successful fsync covered, and fsyncs that cut. Otherwise a reopen
would read the unsynced leaves back from the page cache, where they can sit
although their write to disk failed, and treat them as stored. If the cut
fails too, `cut_back_failed` says why, and a `HALT` file with the reason is
written (fsynced, with its directory) into the tenant's directory: every later
open of the log refuses it until an operator removes `HALT`, because once the
kernel has reported the error, the fsync at open would succeed over the same
lost pages. If writing `HALT` fails as well, the message says so and nothing on
disk stops a restart: the operator has to check before starting the sealer.
What an open log holds was fsynced before its record was written, so all of it
is `durable_size`. A write or fsync of the record itself that fails poisons the
log too, but nothing is cut: the record may be on disk, and must not say more
than the files. The reopen first writes a record of what the log held, then cuts.
Before each write the file size must equal what the in-memory tree expects.

A reopen (`Sealer.reopen`) does not take the files on trust, nor `tail.sig`: the
open log knows what it held (:class:`Held`, noted after each record), and the
log opened in its place must hold exactly that. What lies beyond it on disk
was never fsynced, so never acknowledged: it is cut, and its messages come again.
Anything missing or different is refused: with `HALT` (:class:`LogChanged`), or,
where a leaf no longer fits its stored input, as a log that does not verify.
An I/O error while a reopen reads the files is no verdict: the reopen is retried
with the same comparison.

What a log keeps in memory is bounded (the tile store, ADR-013; not the process,
INTERFACE.md "Capacity"): the tree lives in `leaves.bin` and
`nodes.bin` with only its O(log n) right frontier in memory (`tile_store`), and
the checkpoints stay in `checkpoints.jsonl` with the last one and one offset
per 256 lines in memory (:class:`CheckpointIndex`). Opening a log streams both
files once, so a restart needs constant memory however large the log is; its
time grows with the log.

`<root>/<...>/published` holds how many of the tenant's checkpoints were
published to the bus. It is a hint, not evidence, and is replaced rather than
appended: a lost or stale value only republishes checkpoints, which ws3
absorbs (it is idempotent on tenant and tree size).

This store is **local, not write-once**: anyone with write access to the host
can rewrite these files. Opening a log re-checks every stored checkpoint (its
signature, and that its root matches the stored leaves), so a rewrite that does
not also re-sign is refused. A host admin who holds the key can rewrite both.
That is exactly the owner's warning, `shared.sealing.LOCAL_STORE_WARNING`; the
object-lock store (WP-6) closes it.

One process per store root: two writers on one root are not prevented here
(the lock lands with the service in WP-2b).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Callable, NamedTuple

from shared import seal_state, sealing, tail_record
from shared.tail_record import Held

import seal_index
import tail_file
import tile_store
from tail_file import fsync_dir as _fsync_dir, fsync_file as _fsync, no_follow as _no_follow, write_all as _write_all

STORE_KIND = "local"
WARNING = sealing.LOCAL_STORE_WARNING

LEAVES = "leaves.bin"
NODES = "nodes.bin"
CHECKPOINTS = "checkpoints.jsonl"
TENANT_FILE = "tenant"
PUBLISHED = "published"
HALT = "HALT"
NODES_WORDS = f"{NODES}: written again from {LEAVES}, without a copy (derived data)"
TENANT_DIR_HEX = 32                      # sha256(tenant)[:32]: 128 bits, collision-free in practice
_TENANT_DIR_RE = re.compile("[0-9a-f]{%d}" % TENANT_DIR_HEX)

# One batch per tenant, and so the most a crash leaves past the tail record: the handlers' batch
# sizes (service.py) and the limits of a start are the same two numbers.
MAX_BATCH_LEAVES = 500
MAX_BATCH_CATCHUP = 1000

#: What WS-10 reads and writes by name in a tenant's directory, beside `tail.sig` and `HALT`, which have checks of their own.
LOG_FILES = (LEAVES, NODES, CHECKPOINTS, seal_index.st.INPUTS, seal_index.st.CATCHUP, seal_index.st.MAP, TENANT_FILE,
             PUBLISHED)
LEFT_RECORD, LEFT_TENANT, LEFT_INPUTS = f".{tail_file.TAIL}.new", f".{TENANT_FILE}.new", f".{seal_index.st.INPUTS}.new"
LEFT_NODES, LEFT_PUBLISHED = f".{NODES}.rebuild", f".{PUBLISHED}.tmp"
#: Written under these names and then renamed, so a crash can leave them.
LEFTOVERS = (LEFT_RECORD, LEFT_TENANT, LEFT_INPUTS, LEFT_NODES, LEFT_PUBLISHED)
MAX_TENANT_FILE = 64 * 1024              # a longer one is not one WS-10 wrote (`tail_record.check_fits`)

EMPTY_INPUTS = seal_index.st.INPUTS_HEADER + b"0\n"          # inputs.log of a new log
EMPTY_LOG = Held(0, sealing.EMPTY_ROOT.hex(), len(EMPTY_INPUTS), 0, -1, 0, None)

#: verify(key_id, body_bytes, signature) -> bool
VerifyFn = Callable[[str, bytes, bytes], bool]
#: the signer to use now (`sealer.Signer`: `key_id`, `sign`); asked again for every record
SignerFn = Callable[[], Any]


class LogIntegrityError(RuntimeError):
    """The stored log does not match its own signed checkpoints. The sealer
    must not start on it: appending would extend a tampered or corrupt log."""


# A checkpoint line is about 600 bytes plus a consistency proof of at most 64 hashes; a longer line is not
# one the sealer wrote, so the background verify refuses it instead of reading it whole.
MAX_CHECKPOINT_LINE = 64 * 1024


class VerifyJob(NamedTuple):
    """A snapshot for `TenantLog.verify_files`: tree size, the frontier the
    open log holds at that size, how many checkpoints to check, and the map
    state (root record, record count, size, root hash) the open log holds as
    of the last of them (ADR-013 Amendment 1; empty when it has no index)."""

    size: int
    frontier: tuple
    checkpoints: int
    map_state: tuple = ()


class VerifyResult(NamedTuple):
    ok: bool
    kind: str            # "ok", "log", "nodes", "error", "stopped"
    reason: str


class SignatureUnverified(LogIntegrityError):
    """A checkpoint's signature does not verify: the line was changed, or its key
    is not among the trusted ones, and then the log may be intact."""


class LogPoisoned(LogIntegrityError):
    """A write failed and the file could not be restored to its last good size,
    or the file changed underneath the log. The log refuses further writes
    until it is reopened, which re-verifies it."""


class MapMismatch(LogIntegrityError):
    """A checkpoint was refused: a leaf, an input line or a map record it read
    back is not the one the sealer holds or last signed (`seal_index.DocIndex.
    prepare`), or one of the files is gone. A verdict like a failed verify, not
    an I/O error: the service halts the log."""


class LogChanged(LogIntegrityError):
    """A reopened log does not hold what the log open before it had fsynced: a
    leaf or an input that waits for a checkpoint was changed or lost on disk.
    `HALT` is written, because a later start could not tell."""


class TailReplaced(LogIntegrityError):
    """`tail.sig` is no longer the file the open log writes to: its records went
    where no start will look. `HALT` is written."""


class TailNotSigned(LogIntegrityError):
    """The new signature of a tail record does not verify. Nothing was written and
    the files are good, so there is no `HALT`; the service stops."""


class CopyMismatch(LogIntegrityError):
    """A verdict from the second copy of the tail record (ADR-013 Amendment 4, A3):
    the log does not hold what the copy says, or one of the two records is not an
    earlier state of it. Nothing was written, and there is no `HALT`."""


#: How the message of a start begins that is refused for that reason.
COPY_VERDICT = "the log does not hold what its copy says"


class Kept(NamedTuple):
    """What a reopen goes by, never read from the files: what the log held, and
    the state of its `tail.sig`."""

    held: Held
    state: tail_file.TailState


def _tenant_bytes(tenant_id: Any) -> bytes:
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("tenant_id must be a non-empty string")
    if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in tenant_id):
        raise ValueError("tenant_id must not contain control characters")
    try:
        return tenant_id.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("tenant_id must be valid Unicode text (no lone surrogates)") from None


def tenant_dir(root: Path, tenant_id: str) -> Path:
    return Path(root) / hashlib.sha256(_tenant_bytes(tenant_id)).hexdigest()[:TENANT_DIR_HEX]


def is_tenant_dir_name(name: str) -> bool:
    return _TENANT_DIR_RE.fullmatch(name) is not None


def _size(path: Path) -> int:
    """The file's size, 0 without one. Any other error stays an `OSError`."""
    try:
        return os.stat(path).st_size
    except FileNotFoundError:
        return 0


def check_files(d: Path) -> None:
    """LogIntegrityError if something else than a regular file has the name of one
    of the log's files (as `tail.sig`, no link either: WS-10 makes none). Asked
    before they are opened: a FIFO would hold up the sealing of every tenant,
    because the open of one waits for a writer, and a directory would read as an
    I/O error, which is no verdict and is tried again."""
    base = f"{d}{os.sep}"                    # a string: called twice per batch, and 13 Path objects cost more than the calls
    for name in (*LOG_FILES, *LEFTOVERS):
        try:
            mode = os.lstat(base + name).st_mode
        except FileNotFoundError:
            continue
        except NotADirectoryError:
            raise LogIntegrityError(f"{d} is not a directory") from None
        if not stat.S_ISREG(mode):
            raise LogIntegrityError(f"{d / name} is not a regular file")


def halt_reason(d: Path) -> str | None:
    """What `HALT` in this directory says, None without one. Whatever has that name
    halts the log, also if it is empty (a crash came before the reason was on
    disk), a link to nothing, or no file. An I/O error on the way to it stays an
    `OSError`."""
    path = d / HALT
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode):
        return "no reason: it is not a regular file"
    try:
        with open(path, "rb", opener=_no_follow) as f:
            return f.read(4096).decode("utf-8", "replace").strip() or "no reason recorded"
    except OSError as exc:
        return f"unreadable ({exc!r})"


def entries(d: Path) -> list[str]:
    """The files of a log that hold an entry: anything beyond the header of a new
    log in `inputs.log`, anything at all in the other three."""
    return [name for name in (LEAVES, seal_index.st.INPUTS, seal_index.st.CATCHUP, CHECKPOINTS)
            if (size := _size(d / name)) and not (name == seal_index.st.INPUTS and size == len(EMPTY_INPUTS)
                                                  and (d / name).read_bytes() == EMPTY_INPUTS)]


class _Accepted(NamedTuple):
    file: tail_file.TailFile
    held: Held
    seq: int
    slot: int
    raw: bytes               # the slot's bytes, to be written again


def _load_tail(d: Path, tenant_id: str, verify: VerifyFn) -> _Accepted | None:
    """`tail.sig`, opened, with the record that counts; None without the file.
    `tail_record.RecordRefused` for anything a crash does not leave, a file
    without a whole record included: it is renamed into place with one."""
    try:
        f = tail_file.TailFile(d)
    except FileNotFoundError:
        return None
    try:
        raw = f.read()
        slots = [tail_record.parse_slot(r) for r in raw]
        i = tail_record.choose(slots, tenant_id, STORE_KIND, verify)
        rec = slots[i].record if i is not None else None
        if i is None or rec is None:
            raise tail_record.RecordRefused(f"{tail_file.TAIL} holds no whole record")
        return _Accepted(f, rec.held, rec.seq, i, raw[i])
    except BaseException:
        f.close()
        raise


def refuse_existing_log(root: Path, tenant_id: str, verify: VerifyFn) -> None:
    """For a running sealer's first use of a tenant, which may only create a
    log: if a file of the tenant's directory already holds an entry, or
    `tail.sig` anything but a valid record of an empty log, write `HALT` there
    and raise. An I/O error stays an `OSError`."""
    d = tenant_dir(root, tenant_id)
    if halt_reason(d) is not None:                # a halted log: the open refuses it with its own reason
        return
    try:
        check_files(d)
    except LogIntegrityError as exc:
        raise LogIntegrityError(f"tenant {tenant_id!r}: {exc}; {_write_halt_file(d, str(exc))}") from None
    found = " and ".join(entries(d))
    if not found:
        try:
            tail = _load_tail(d, tenant_id, verify)
            if tail is None:
                return
            tail.file.close()
            if tail.held == EMPTY_LOG:
                return
            found = f"a record of {tail.held.size} leaves"
        except tail_record.RecordRefused as exc:
            found = f"a {tail_file.TAIL} that is refused ({exc})"
    reason = (f"tenant {tenant_id!r}: {d} already holds {found}, but the running sealer has no open "
              "log for this tenant; a first message may only create a log")
    raise LogIntegrityError(f"{reason}; {_write_halt_file(d, reason)}")


def _write_halt_file(d: Path, reason: str) -> str:
    """`HALT` with the reason, fsynced, then the directory. Returns a note for
    the error message."""
    try:
        if (there := halt_reason(d)) is not None and not stat.S_ISREG(os.lstat(d / HALT).st_mode):
            return f"{HALT} is there already ({there})"          # a FIFO would never take the reason
        with open(d / HALT, "wb", opener=_no_follow) as f:
            f.write(reason.encode("utf-8") + b"\n")
            _fsync(f)
        _fsync_dir(d)
    except OSError as exc:
        return (f"writing {HALT} failed too ({exc!r}), so it may not survive a restart: an operator must check "
                f"the disk and {LEAVES} before the sealer starts again")
    return f"{HALT} written: the log refuses to open until an operator removes it"


def read_tenant_id(d: Path) -> str | None:
    """The tenant id stored in a tenant directory, checked against the
    directory's name. None for a directory a crash left before its tenant file
    was written (it then holds no log). With a `tail.sig` and no entries, the
    tenant its record names: the open that follows checks the record."""
    check_files(d)
    raw = _read_tenant_file(d)
    if not raw:
        if entries(d):
            raise LogIntegrityError(f"{d} holds a log but no tenant file")
        try:
            claimed = tail_file.claimed_tenant(d)
        except tail_record.RecordRefused as exc:
            raise LogIntegrityError(f"{d} holds no tenant file, and {exc}") from None
        if claimed is None:
            return None
        raw = claimed.encode("utf-8")
    try:
        tid = raw.decode("utf-8")
        expected = tenant_dir(d.parent, tid).name
    except (UnicodeDecodeError, ValueError) as exc:
        raise LogIntegrityError(f"{d}: unreadable tenant id ({exc})") from None
    if expected != d.name:
        raise LogIntegrityError(f"{d} belongs to tenant {tid[:200]!r} according to its tenant file, "
                                f"but that tenant's directory is {expected}")
    return tid


def _read_tenant_file(d: Path) -> bytes:
    try:
        with open(d / TENANT_FILE, "rb", opener=_no_follow) as f:
            return f.read(MAX_TENANT_FILE)
    except FileNotFoundError:
        return b""


def _read_left(path: Path, most: int) -> bytes | None:
    """The bytes of a leftover, None without one, if it is no regular file, or if it
    is longer than `most`."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > most:
        return None
    with open(path, "rb", opener=_no_follow) as f:
        return f.read(most)


def _slots_of(data: bytes | None) -> list[tail_record.Slot]:
    """The whole records in what was written of a `tail.sig`."""
    out = []
    for at in range(0, len(data or b""), tail_record.SLOT_SIZE):
        assert data is not None
        try:
            slot = tail_record.parse_slot(data[at:at + tail_record.SLOT_SIZE].ljust(tail_record.SLOT_SIZE, b"\0"))
        except tail_record.RecordRefused:
            continue
        if slot.record is not None:
            out.append(slot)
    return out


def _is_run_of(path: Path, whole: Path) -> bool:
    """Whether the file at `path` is a run of the hashes in the one at `whole`; its
    last hash may be cut. `.nodes.bin.rebuild` begins at the first node that was
    found wrong, wherever that is."""
    size = sealing.HASH_SIZE
    with open(path, "rb", opener=_no_follow) as a, open(whole, "rb", opener=_no_follow) as b:
        first = a.read(size)
        while len(first) == size and (h := b.read(size)) != first:
            if not h:
                return False
        while chunk := a.read(tile_store.READ_CHUNK):
            if b.read(len(chunk)) != chunk:
                return False
    return True


def _open_append(path: Path) -> BinaryIO:
    """Unbuffered append: after a failed write no buffered bytes are left to be
    flushed behind the truncation that undoes it."""
    return open(path, "ab", buffering=0, opener=_no_follow)


def _rewrite(path: Path, start: int) -> None:
    """Write the file's bytes from `start` on again, in place, and fsync. After a
    failed fsync they can be readable from the page cache and never have reached
    the disk; a plain fsync would report success without writing them."""
    with open(path, "r+b", buffering=0, opener=_no_follow) as f:
        f.seek(start)
        while chunk := f.read(tile_store.READ_CHUNK):
            f.seek(start)
            _write_all(f, chunk)
            start += len(chunk)
        os.fsync(f.fileno())


def _out_of_order(cp: dict, prev: dict | None) -> str | None:
    """Why checkpoint `cp` cannot come right after `prev`, or None. WS-10 never
    signs the same twice (`Sealer.due`: only with new leaves or catch-up lines),
    so a repeated line is a copy put in place of another one, which neither the
    number of lines nor, always, the replay of the map shows."""
    if prev is None:
        return None
    if cp["tree_size"] < prev["tree_size"] or cp["time_ms"] < prev["time_ms"]:
        return "goes backwards"
    return "repeats the one before it" if cp["_body"] == prev["_body"] else None


class CheckpointIndex:
    """A tenant's stored checkpoints, read from `checkpoints.jsonl` on demand.

    A list-like view (`len`, indexing, slicing, iteration) that keeps only the
    last checkpoint and the byte offset of every 256th line in memory. A line
    read back is parsed and its signature checked again (`load`), so a line
    changed on disk after the log was opened is refused, never published."""

    MARK_EVERY = 256

    def __init__(self, path: Path, load: Callable[[bytes, int], dict]):
        self.path = path
        self._load = load
        self._marks: list[int] = []
        self._n = 0
        self._last: dict | None = None
        self.last_offset = 0                     # where the last line starts
        self.end = 0                             # and where it ends: the size the file must have

    def _add(self, offset: int, end: int, rec: dict) -> None:
        """Record line `len(self) + 1`, bytes `offset` to `end`."""
        self._add_offset(offset, end)
        self._last = rec

    def _add_offset(self, offset: int, end: int) -> None:
        """Count line `len(self) + 1` (bytes `offset` to `end`) without reading
        it; the fast open sets the last record itself."""
        if self._n % self.MARK_EVERY == 0:
            self._marks.append(offset)
        self._n += 1
        self.last_offset, self.end = offset, end

    def __len__(self) -> int:
        return self._n

    def __bool__(self) -> bool:
        return self._n > 0

    def __iter__(self) -> Iterator[dict]:
        return self.iter_from(0)

    def __getitem__(self, i):
        if isinstance(i, slice):
            start, stop, step = i.indices(self._n)
            items = list(self.iter_from(start, stop)) if step > 0 else list(self)[i]
            return items[::step] if step > 1 else items
        if i < 0:
            i += self._n
        if not 0 <= i < self._n:
            raise IndexError("checkpoint index out of range")
        if i == self._n - 1:
            assert self._last is not None
            return self._last
        return next(self.iter_from(i, i + 1))

    def iter_from(self, start: int, stop: int | None = None) -> Iterator[dict]:
        """Checkpoints `[start, stop)` in order, read from the file."""
        stop = self._n if stop is None else min(stop, self._n)
        if start >= stop:
            return
        mark = start // self.MARK_EVERY
        n = mark * self.MARK_EVERY
        prev = -1                                   # read-back sizes must not go back (as in _validate)
        with open(self.path, "rb", opener=_no_follow) as f:
            f.seek(self._marks[mark])
            while n < stop:
                if n == self._n - 1:
                    assert self._last is not None
                    cp = self._last
                else:
                    line = f.readline(MAX_CHECKPOINT_LINE + 1)
                    if not line.endswith(b"\n"):
                        raise LogIntegrityError(f"{self.path.name} changed under the open log (line {n + 1} is gone)")
                    if n < start:
                        n += 1
                        continue
                    cp = self._load(line[:-1], n + 1)
                if cp["tree_size"] < prev:
                    raise LogIntegrityError(f"{self.path.name} changed under the open log "
                                            f"(line {n + 1} is out of order)")
                prev = cp["tree_size"]
                yield cp
                if n == self._n - 1:
                    return
                n += 1


class TenantLog:
    """One tenant's Merkle log on disk (`leaves.bin`, `nodes.bin`,
    `checkpoints.jsonl`), with O(log n) of it in memory.

    Not thread-safe: one writer per tenant log, one process per store root.
    The one exception is :meth:`verify_files`, which only reads the files and
    runs beside the writer (the background verify).

    Two ways to open (owner decision, 2026-12-15):
    - full (the default): every leaf and checkpoint is verified before the
      constructor returns; `vouched` is True.
    - fast (`fast=True`, the service's start): sizes are checked and only the
      last checkpoint is (its signature, and its root against the frontier read
      from `nodes.bin`, O(log n) reads); the leaves after it are read from
      `leaves.bin`. The log takes leaves at once, but `vouched` stays False, so
      nothing is signed or published, until :meth:`verify_files` has
      recomputed every leaf, node and checkpoint. Anything unusual (`nodes.bin`
      too short, a last checkpoint that does not match) falls back to the full
      open, which repairs or refuses; `fast_fallback` says why. What lies past
      the tail record is set aside in both.

    `signer` gives the signer of the tail records. `kept` (a reopen, always
    full): what the log open before this one held. The files must hold exactly
    that, or LogChanged (module docstring).

    For the sealer's start and the command: `exact` refuses anything past the
    record too; `accept` takes a log as it stands, without looking at its
    record, and writes the first one; `dry` makes the checks of an open, or of
    `accept`, writes nothing and leaves `tail.sig` closed.

    With a second copy of the record (ADR-013 Amendment 4): `other` does not
    count, and must be an earlier state of this log; `given` is the copy's
    record, which counts in place of the store's: the files must hold exactly
    what it says, and it is put into the store. Both are checked before anything
    is written (:class:`CopyMismatch`). `on_record` gets each record that is on
    disk, a start's too.
    """

    def __init__(self, root: Path, tenant_id: str, verify: VerifyFn, signer: SignerFn, *, fast: bool = False,
                 kept: Kept | None = None, accept: bool = False, dry: bool = False, exact: bool = False,
                 other: Held | None = None, given: seal_state.Found | None = None,
                 on_record: Callable[[bytes], None] | None = None):
        tail_record.check_fits(tenant_id)        # before anything is created
        self.tenant_id = tenant_id
        self._tenant_raw = _tenant_bytes(tenant_id)
        self.dir = tenant_dir(Path(root), tenant_id)
        self._verify = verify
        self._signer = signer
        self._kept, self._dry, self._exact = kept, dry, exact or given is not None
        self._other, self._given, self._on_record = other, given, on_record
        self._other_root: str | None = None      # of the first `other.size` leaves, taken as the full open passes them
        self._not_earlier: tuple[Held, str] | None = None    # the last final answer of `why_not_earlier`
        self._tail: tail_file.TailFile | None = None
        self._tail_state: tail_file.TailState | None = None
        self._tail_raw = b""                     # the accepted record's slot, written again at a start
        self._settled = False                    # steps 1 and 2 of a start are done (a creation)
        self.tail_cut_leaves = 0                 # leaves past the record, set aside by this open
        self.log = tile_store.DiskTree(self.dir / LEAVES, self.dir / NODES)
        self.checkpoints = CheckpointIndex(self.dir / CHECKPOINTS, self._load_stored)
        self.repaired_bytes = 0
        self.repairs: list[str] = []
        self.strange: list[str] = []             # under the name of a crash's leftover, but not one: kept
        self.plan: list[str] = []                # with `accept`, also `dry`: what this open cuts, moves or adds
        self.nodes_rebuilt = 0                   # nodes.bin hashes rewritten or cut at open (derived data)
        self._poisoned: str | None = None
        self.cut_back_failed: str | None = None
        self.vouched = True                      # False after a fast open, until verify_files passes
        self.open_mode = "full"
        self.fast_fallback: str | None = None    # why a fast open fell back to the full one
        self.index = seal_index.DocIndex(self.dir, tenant_id)   # ADR-013 Amendment 1
        try:
            self._open_log(fast, accept)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """Close `tail.sig`, the only file that stays open with the log."""
        if self._tail is not None:
            self._tail.close()

    def check_files(self) -> None:
        """`check_files`, with the tenant in the reason."""
        try:
            check_files(self.dir)
        except LogIntegrityError as exc:
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {exc}") from None

    def kept(self) -> Kept:
        """For the open that replaces this one (`Sealer.reopen`)."""
        assert self._tail_state is not None
        return Kept(self.held, self._tail_state)

    # --- startup ---------------------------------------------------------------
    def _open_log(self, fast: bool, accept: bool) -> None:
        self._open_dir()
        upto: Held | None = None
        if not accept:
            upto = (self._kept.held if self._kept is not None else self._given.record.held if self._given is not None
                    else self._accepted_record())
            if self._kept is None and (left := self._left_record(upto or EMPTY_LOG)) is not None:
                raise self._not_the_record(f"{LEFT_RECORD} holds a signed record of {left.size} leaves and "
                                           f"{left.checkpoints} checkpoints, which says more; no crash leaves that")
            if self._kept is not None:
                self._attach_tail(self._kept.state)
            elif upto is None or (upto == EMPTY_LOG and (not self._exact or self._given is not None)
                                  and not entries(self.dir)):
                self._other_root = sealing.EMPTY_ROOT.hex()
                self._check_other(EMPTY_LOG)
                if self._dry:
                    self.held = EMPTY_LOG
                    self.close()
                    return
                self._create()
                upto = EMPTY_LOG
        if fast and self._kept is None:
            self._open_fast(upto)
        else:
            self._open(upto)
        if accept and tail_file.exists(self.dir):
            self.plan.append(f"{tail_file.TAIL}: kept as {tail_file.TAIL}.refused-<ns>")
        if accept and self._left_record(self._holding()) is not None:
            self.plan.append(f"{LEFT_RECORD}: kept as {LEFT_RECORD}.refused-<ns>")
        if accept and not self._dry:
            self._rewrite_waiting()
            self._create_tail(self._holding())
        elif self.checkpoints and not self._dry:     # at every open (step 1), also a line the record counts already
            _rewrite(self.dir / CHECKPOINTS, self.checkpoints.last_offset)
        self.held = self._holding()              # what the record in `tail.sig` says, here and wherever `held` is set
        if self._dry:
            self.close()
        else:
            self._sweep()

    # --- what a crash leaves under another name -------------------------------------
    def _left_record(self, upto: Held) -> Held | None:
        """A signed record of this tenant in `.tail.sig.new` that says more than
        `upto`, or None. A crash leaves one there only before its rename, and then
        the log holds at least as much: so this one shows that entries are gone."""
        for slot in _slots_of(_read_left(self.dir / LEFT_RECORD, tail_record.FILE_SIZE)):
            try:
                tail_record.check(slot, self.tenant_id, STORE_KIND, self._verify)
            except tail_record.RecordRefused:
                continue
            assert slot.record is not None
            if seal_state.which_counts(upto, slot.record.held) != "store":
                return slot.record.held
        return None

    def _is_leftover(self, name: str) -> bool:
        """Whether this file, written to be renamed, holds nothing but the beginning of
        what WS-10 writes there (or zeros, after a power cut)."""
        path = self.dir / name
        if name == LEFT_NODES:
            return _is_run_of(path, self.dir / NODES)
        most = tail_record.FILE_SIZE if name == LEFT_RECORD else MAX_TENANT_FILE
        data = _read_left(path, most)
        if data is None:
            return False
        if not data.strip(b"\0"):
            return True
        if name == LEFT_TENANT:
            return self._tenant_raw.startswith(data)
        if name == LEFT_INPUTS:
            header = seal_index.st.INPUTS_HEADER
            return header.startswith(data) or re.fullmatch(re.escape(header) + rb"[0-9]*\n?", data) is not None
        if name == LEFT_PUBLISHED:
            return re.fullmatch(rb"[0-9]+\n?", data) is not None
        whole = _slots_of(data)
        if not whole:                            # half a slot: its hash, then the record, and no end
            return (len(data) < tail_record.FILE_SIZE and b"\n" not in data
                    and re.match(rb"[0-9a-f]{1,64}\Z|[0-9a-f]{64} (\{|\Z)", data) is not None)
        for slot in whole:
            try:
                tail_record.check(slot, self.tenant_id, STORE_KIND, self._verify)
            except tail_record.RecordRefused:
                return False
        return self._left_record(self.held) is None

    def _sweep(self) -> None:
        """After a log was opened: remove what a crash left under the names that WS-10
        writes to before a rename, if the content says that it is that. Nothing
        reads those files, but `.nodes.bin.rebuild` can be as large as `nodes.bin`.
        What holds anything else stays, and is named. An error stops nothing."""
        for name in LEFTOVERS:
            path = self.dir / name
            try:
                if not stat.S_ISREG(os.lstat(path).st_mode) or not self._is_leftover(name):
                    self.strange.append(f"{name}: not what a crash of WS-10 leaves there, or damaged; kept, and not used")
                    continue
                whole = name == LEFT_RECORD and _slots_of(_read_left(path, tail_record.FILE_SIZE))
                os.unlink(path)
                self.repairs.append(f"{name}: left by a crash, " + ("and the log holds all it says; removed" if whole else
                                                                     "before it was written or used; removed"))
            except FileNotFoundError:
                continue
            except OSError as exc:
                self.strange.append(f"{name}: cannot be looked at or removed ({exc!r}); not used")

    def _open_dir(self) -> None:
        """The `HALT` refusal, and the tenant file. Writes nothing."""
        reason = halt_reason(self.dir)
        if reason is not None:
            raise LogIntegrityError(f"tenant {self.tenant_id!r} is halted: {self.dir / HALT} exists "
                                    f"({reason}). Check the disk and {LEAVES}, then "
                                    f"remove {HALT} to let the log open (INTERFACE.md, A log that is stopped)")
        self.check_files()
        stored = _read_tenant_file(self.dir)
        if stored and stored != self._tenant_raw:
            raise LogIntegrityError(f"{self.dir} belongs to tenant {stored.decode('utf-8', 'replace')[:200]!r}, "
                                    f"not {self.tenant_id!r}")
        if not stored and entries(self.dir):
            raise LogIntegrityError(f"{self.dir} holds a log but no tenant file")

    # --- the signed tail (ADR-013 Amendment 3) ------------------------------------
    def _accepted_record(self) -> Held | None:
        """A start: what the record that counts says. None for a log without
        `tail.sig` and without entries, whose creation did not finish."""
        try:
            tail = _load_tail(self.dir, self.tenant_id, self._verify)
        except tail_record.RecordRefused as exc:
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {exc}") from None
        if tail is None:
            if self._exact or entries(self.dir):
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: the log has no {tail_file.TAIL}, so nothing signed "
                                        "says what it held (INTERFACE.md, The signed tail)")
            return None
        self._tail, self._tail_raw = tail.file, tail.raw
        self._tail_state = tail_file.TailState(tail.slot, tail.seq + 1, tail.file.identity)
        return tail.held

    def _attach_tail(self, state: tail_file.TailState) -> None:
        """A reopen: open `tail.sig` again. It is not read, and must be the file
        the log had open."""
        try:
            self._tail = tail_file.TailFile(self.dir)
        except (FileNotFoundError, tail_record.RecordRefused):
            raise self._replaced() from None
        self._tail_state = state
        if self._tail.identity != state.identity:
            raise self._replaced()

    def _replaced(self) -> TailReplaced:
        reason = (f"tenant {self.tenant_id!r}: {tail_file.TAIL} is no longer the file the open log writes its records "
                  "to; a start would not find the last ones")
        return TailReplaced(f"{reason}; {self._write_halt(reason)}")

    def _signed_slot(self, held: Held, seq: int) -> bytes:
        """The slot with a new record of `held`, its signature checked."""
        signer = self._signer()
        rec = tail_record.TailRecord(self.tenant_id, STORE_KIND, signer.key_id, seq, held)
        body = tail_record.signed_bytes(rec)
        sig = signer.sign(body)
        if not self._verify(signer.key_id, body, sig):
            raise TailNotSigned(f"tenant {self.tenant_id!r}: the new signature of the tail record does not verify with "
                                f"key {signer.key_id}; nothing was written")
        return tail_record.encode_slot(rec, sig)

    def _put_record(self, held: Held) -> None:
        """Write a record of `held` into the slot that does not hold the last
        good one, fsync it, and make sure the file is still the one under its
        name; only then is it what the log holds. An error stays an `OSError`."""
        tail, state = self._tail, self._tail_state
        assert tail is not None and state is not None
        data = self._signed_slot(held, state.take_seq())
        slot = tail_record.other_slot(state.slot)
        tail.write(slot, data)
        if not tail.in_place():
            raise self._replaced()
        state.slot = slot
        self.held = held
        self._on_disk(data)

    def _on_disk(self, raw: bytes) -> None:
        if self._on_record is not None:
            self._on_record(raw)

    def _put_given(self, given: seal_state.Found) -> None:
        """The copy's record counts: put it into the store, byte for byte."""
        slots = seal_state.read_slots(self.dir)
        have = seal_state.newest(slots, self.tenant_id, STORE_KIND, self._verify) if slots is not None else None
        slot = seal_state.where_to_put(have, given.raw, given.record.seq)
        self._tail, self._tail_raw = tail_file.put(self.dir, have, given.raw, given.record.seq), given.raw
        self._tail_state = tail_file.TailState(slot or 0, given.record.seq + 1, self._tail.identity)

    def _record(self, held: Held) -> None:
        """`_put_record` for the running log, if anything changed. A failure
        poisons it, without a cut: the record may be on disk, so the reopen
        writes one of what the log held before it cuts anything."""
        if held == self.held:
            return
        try:
            self._put_record(held)
        except BaseException as exc:
            self._poisoned = (f"tenant {self.tenant_id!r}: writing the tail record failed ({exc!r}); what is on disk is "
                              "unknown, reopen the log to re-verify it")
            if isinstance(exc, Exception) and not isinstance(exc, LogIntegrityError):
                raise LogPoisoned(self._poisoned) from exc
            raise

    def _create(self) -> None:
        """Create the log, or finish a creation that stopped half-way: the
        directory, the tenant file, `tail.sig` with a record of an empty log,
        then `inputs.log`. Each is written under another name and renamed, and
        durable before the next."""
        given = self._given
        first = self._signed_slot(EMPTY_LOG, 1) if self._tail is None and given is None else b""     # before any write
        self.dir.mkdir(parents=True, exist_ok=True)
        _fsync_dir(self.dir.parent)
        _fsync_dir(self.dir)
        if self._tail is not None and self._tail_state is not None:
            self._tail.write(self._tail_state.slot, self._tail_raw)
        if not _read_tenant_file(self.dir):
            tail_file.replace_file(self.dir / TENANT_FILE, f".{TENANT_FILE}.new", self._tenant_raw)
        if given is not None:
            self._put_given(given)
        elif self._tail is None:
            tail_file.create(self.dir, first)
            self._tail = tail_file.TailFile(self.dir)
            self._tail_state = tail_file.TailState(0, 2, self._tail.identity)
        self._on_disk(first or self._tail_raw)
        if not _size(self.index.inputs_path):
            seal_index.create(self.dir, 0)
            _fsync_dir(self.dir)
        self._settled = True

    def _create_tail(self, held: Held) -> None:
        """The first record of an accepted log; a `tail.sig` already there is kept
        under another name (`main.py --accept-unsigned --tenant`)."""
        slot0 = self._signed_slot(held, 1)
        if tail_file.exists(self.dir):
            self.repairs.append(f"{tail_file.TAIL}: kept as {tail_file.set_aside(self.dir)}")
        if self._left_record(held) is not None:
            self.repairs.append(f"{LEFT_RECORD}: kept as {tail_file.set_aside(self.dir, LEFT_RECORD)}")
        tail_file.create(self.dir, slot0)
        self._tail = tail_file.TailFile(self.dir)
        self._tail_state = tail_file.TailState(0, 2, self._tail.identity)

    def _rewrite_waiting(self) -> None:
        """An accepted log: write what no checkpoint covers, the last checkpoint
        line and `catchup.log` again and fsync them, so that the first record
        says nothing that is only in the page cache (`_rewrite`)."""
        last, idx = self.last_checkpoint, self.index
        for path, start in ((idx.inputs_path, idx.fwd_off if idx.seen_v2 else 0),
                            (self.dir / LEAVES, last["tree_size"] * sealing.HASH_SIZE if last else 0),
                            (idx.catchup_path, 0), (self.dir / CHECKPOINTS, self.checkpoints.last_offset)):
            if path.exists():
                _rewrite(path, start)

    def _survey(self, upto: Held) -> None:
        """A start: the sizes of the files against the record, before they are
        read. Fewer entries than it says are refused, and more than one batch
        past it, which no crash leaves."""
        for path, need, most in ((self.dir / LEAVES, upto.size * sealing.HASH_SIZE, MAX_BATCH_LEAVES),
                                 (self.index.inputs_path, upto.inputs_bytes, MAX_BATCH_LEAVES),
                                 (self.index.catchup_path, upto.catchup_bytes, MAX_BATCH_CATCHUP)):
            over = _size(path) - need
            if over < 0:
                raise self._not_the_record(f"{path.name} ends {-over} bytes before the record says")
            if over and self._exact:
                raise self._not_the_record(f"{path.name} goes on for {over} bytes past the record")
            if path.name == LEAVES:
                n = over // sealing.HASH_SIZE
            elif over > (most + 1) * seal_index.st.MAX_INPUT_LINE:
                n = most + 1
            else:
                with open(path, "rb", opener=_no_follow) if over else io.BytesIO() as f:
                    f.seek(need if over else 0)
                    n = f.read(over).count(b"\n")
            if n > most:
                raise self._not_the_record(f"{path.name} holds more than one batch ({most}) past the record; no crash "
                                           "leaves that")

    def _not_the_record(self, what: str) -> LogIntegrityError:
        if self._given is not None:
            return CopyMismatch(f"tenant {self.tenant_id!r}: the store's record is missing, damaged or earlier, and the "
                                f"files do not hold exactly what the copy's record says: {what}")
        return LogIntegrityError(f"tenant {self.tenant_id!r}: the files do not hold what the signed tail record says: "
                                 f"{what}")

    # --- the other record (ADR-013 Amendment 4, A3) --------------------------------
    def _line_hash(self, n: int) -> str | None:
        """The SHA-256 of checkpoint line `n`, None for 0 or a line the log lacks."""
        return self.checkpoints[n - 1]["_sha256"] if 0 < n <= len(self.checkpoints) else None

    def _why_by_proof(self, other: Held, upto: Held) -> str | None:
        """Why `other` is not shown to be an earlier state of this log at `upto`, by
        a proof from `nodes.bin`. No verdict: that file is never fsynced."""
        try:
            proof = self.log.consistency_proof(other.size, upto.size) if other.size <= upto.size else []
            return seal_state.not_earlier(other, upto, line=self._line_hash(other.checkpoints), proof=proof)
        except (tile_store.TreeReadError, sealing.ProofError, LogIntegrityError) as exc:
            return f"the proof cannot be read ({exc})"

    def _check_other(self, upto: Held) -> None:
        """The verdict on `other`, with the root that the leaves give."""
        if self._other is None:
            return
        why = seal_state.not_earlier(self._other, upto, line=self._line_hash(self._other.checkpoints), root=self._other_root)
        if why is not None:
            whose = "store's own" if self._given is not None else "copy's"
            raise CopyMismatch(f"tenant {self.tenant_id!r}: the {whose} record is not an earlier state of this log: {why}")

    def _advance(self, stream: tile_store.TreeStream, m: int) -> None:
        """`stream.advance_to(m)`, with a stop where `other` ends, for its root."""
        if self._other is not None and self._other_root is None and self._other.size <= m:
            stream.advance_to(self._other.size)
            self._other_root = self.log.root().hex()
        stream.advance_to(m)

    def why_not_earlier(self, other: Held) -> str | None:
        """Why `other`, found in the copy while the log is open, is not an earlier
        state of what the log holds; None if it is one. If the proof fails, the
        root is computed from the leaves, as the full open does. That answer is
        kept, because the caller asks again every few seconds and leaves never
        change. An `OSError` is no answer."""
        if self._not_earlier is not None and self._not_earlier[0] == other:
            return self._not_earlier[1]
        why = self._why_by_proof(other, self.held)
        if why is None or seal_state.which_counts(self.held, other) != "store":      # shown, or a larger number
            return why
        scratch = tile_store.DiskTree(self.dir / LEAVES, self.dir / NODES)
        stream = tile_store.TreeStream(scratch, other.size, None)
        try:
            stream.finish()
        except tile_store.TreeReadError as exc:
            raise OSError(str(exc)) from None
        finally:
            stream.abort()
        why = seal_state.not_earlier(other, self.held, line=self._line_hash(other.checkpoints), root=scratch.root().hex())
        self._not_earlier = (other, why) if why is not None else None
        return why

    def _compare(self, upto: Held, reach: int) -> None:
        """The log read up to `upto` must be `upto` (`reach`: the leaf its input
        lines end at). A start refuses; a reopen writes `HALT` too, because
        what the open log held can no longer be told from what is on disk."""
        now = self._holding()
        if now == upto and reach == upto.size:
            return
        if self._kept is None:
            diff = [f"{k} is {a}, not {b}" for k, a, b in zip(Held._fields, now, upto) if a != b]
            raise self._not_the_record("; ".join(diff) or f"{seal_index.st.INPUTS} ends at leaf {reach}, not {upto.size}")
        if now.size != upto.size or reach != upto.size:
            what = f"{LEAVES} and {seal_index.st.INPUTS} hold {min(now.size, reach)} leaves,"
        elif now.root_hash != upto.root_hash:
            what = f"{LEAVES} is"
        elif (now.checkpoints, now.last_checkpoint) != (upto.checkpoints, upto.last_checkpoint):
            what = f"{CHECKPOINTS} is"
        else:
            what = f"{seal_index.st.INPUTS if now.catchup_bytes == upto.catchup_bytes else seal_index.st.CATCHUP} is"
        reason = (f"tenant {self.tenant_id!r}: {what} no longer what the open log had fsynced ({upto.size} leaves with "
                  "their inputs)")
        raise LogChanged(f"{reason}; {self._write_halt(reason)}")

    def _uncounted(self, rest: bytes, n: int) -> dict | None:
        """What lies past the last checkpoint line the record counts: a crash
        between a line and its record leaves one line, whole or torn. The
        checkpoint if it is whole, None if it is torn; anything else is refused.
        The caller makes the other checks of a stored checkpoint."""
        line = rest.removesuffix(b"\n")
        if self._exact or b"\n" in line or len(line) > MAX_CHECKPOINT_LINE:
            raise self._not_the_record(f"{CHECKPOINTS} holds more than line {n - 1}"
                                       + ("" if self._exact else " and one more; no crash leaves that"))
        try:
            cp = self._parse_line(line, n)
            self._check_well_signed(cp)
        except LogIntegrityError:
            return None
        if not isinstance(cp["_local"], dict) or cp["_local"].get("tail") != 1:
            raise self._not_the_record(f"{CHECKPOINTS} line {n} is not counted and was written by an older WS-10")
        return cp

    def _settle(self, upto: Held | None) -> None:
        """After every check, before the first cut. A start: fsync the
        directories, then write the accepted record again into its own slot,
        byte for byte (after a failed fsync it can be in the page cache only), or
        the copy's record, if that one counts. A
        reopen: fsync the directory, then write a new record of what the log
        held into the other slot."""
        if upto is None or self._settled:
            return
        if self._kept is not None:
            _fsync_dir(self.dir)
            self._put_record(upto)
            return
        _fsync_dir(self.dir.parent)
        _fsync_dir(self.dir)
        if self._given is not None:
            self._put_given(self._given)
        else:
            assert self._tail is not None and self._tail_state is not None
            self._tail.write(self._tail_state.slot, self._tail_raw)
        self._on_disk(self._tail_raw)

    @staticmethod
    def _aside_words(path: Path, keep: int, what: str) -> str:
        """What `_repair` says about a file it cuts; `<ns>` is the time it will be."""
        return f"{path.name}: {what} ({_size(path) - keep} bytes) moved to {path.name}.torn-<ns>"

    @staticmethod
    def _line_words(rest: bytes, cp: dict) -> str:
        lacked = "" if rest.endswith(b"\n") else " that lacked its newline"
        return f"{CHECKPOINTS}: kept a complete, correctly signed checkpoint (line {cp['_line']}){lacked}"

    def _repair(self, aside: list[tuple[Path, int, str]], line: tuple[int, bytes, dict] | None, upto: Held | None) -> None:
        """Copy what lies past `keep` in each file of `aside`, then cut them, then
        take over the uncounted checkpoint `line` (offset, bytes, checkpoint)."""
        cuts = []
        for path, keep, what in aside:
            with open(path, "rb", opener=_no_follow) as f:
                f.seek(keep)
                torn = f.read()
            ns = str(time.time_ns())
            with open(path.with_name(f"{path.name}.torn-{ns}"), "xb", opener=_no_follow) as f:
                f.write(torn)
                _fsync(f)
            cuts.append((path, keep, self._aside_words(path, keep, what).replace("<ns>", ns), len(torn)))
        if cuts:
            _fsync_dir(self.dir)
        for path, keep, repair, n in cuts:
            with open(path, "r+b", opener=_no_follow) as f:
                f.truncate(keep)
                _fsync(f)
            self.repaired_bytes += n
            self.repairs.append(repair)
        if line is None:
            return
        start, rest, cp = line
        whole = rest.removesuffix(b"\n") + b"\n"
        with open(self.dir / CHECKPOINTS, "r+b", buffering=0, opener=_no_follow) as f:
            f.seek(start)
            _write_all(f, whole)
            os.fsync(f.fileno())
        self.checkpoints._add(start, start + len(whole), cp)
        self.repairs.append(self._line_words(rest, cp))
        if upto is not None:
            self._put_record(self._holding())

    @property
    def durable_size(self) -> int:
        """Leaves the last successful fsync covered: what a reopen keeps. One
        value with `held`, so the two cannot drift apart."""
        return self.held.size

    def _holding(self) -> Held:
        idx, last = self.index, self.checkpoints._last
        return Held(self.log.size, self.log.root().hex(), idx.inputs_bytes, idx.catchup_bytes, idx.last_gap,
                    len(self.checkpoints), last["_sha256"] if last is not None else None)

    def _open(self, upto: Held | None) -> None:
        """The full open: verify everything up to `upto` (None: the log as it
        stands, for `accept`), then repair."""
        # 1. stream the leaves and checkpoints, changing nothing: every complete
        # checkpoint is verified as the leaf stream passes its tree size.
        leaves_path = self.dir / LEAVES
        cps_path = self.dir / CHECKPOINTS
        if upto is not None and self._kept is None:
            self._survey(upto)
        lsize = _size(leaves_path)
        n_leaves = lsize // sealing.HASH_SIZE
        cut = "leaves not covered by the tail record"
        if upto is not None:
            n_leaves = min(n_leaves, upto.size)
        short = f"{LEAVES} holds {n_leaves} leaves"
        # ADR-013 Amendment 1: a leaf past the last stored input is cut with the repairs below. A crash leaves
        # it before either was fsynced; with `accept` nothing on disk tells that from a line removed later.
        reach = self._index_precheck(n_leaves, lines=upto is None)
        if reach is not None and reach < n_leaves:
            n_leaves = reach
            cut = f"leaves without an input line in {seal_index.st.INPUTS}"
            short = f"{seal_index.st.INPUTS} stops after {n_leaves} leaves"
        whole = n_leaves * sealing.HASH_SIZE
        counted = upto.checkpoints if upto is not None else None
        stream = self.log.stream(n_leaves, None if self._dry else self.dir / f".{NODES}.rebuild")
        rest, keep, rest_cp = b"", 0, None       # what follows the last checkpoint line, and where
        try:
            prev = None
            n = 0
            if cps_path.exists():
                with open(cps_path, "rb", opener=_no_follow) as f:
                    while counted is None or n < counted:
                        line = f.readline(MAX_CHECKPOINT_LINE + 1)
                        if len(line) > MAX_CHECKPOINT_LINE:
                            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {CHECKPOINTS} line {n + 1} is longer than "
                                                    f"{MAX_CHECKPOINT_LINE} bytes")
                        if not line.endswith(b"\n"):
                            rest = line
                            break
                        n += 1
                        cp = self._parse_line(line[:-1], n)
                        self._verify_streamed(cp, prev, stream, n_leaves, short)
                        self.checkpoints._add(keep, f.tell(), cp)
                        prev = cp
                        keep = f.tell()
                    else:
                        rest = f.read(MAX_CHECKPOINT_LINE + 2)
            # 2. a crash-torn last checkpoint line is kept only if it verifies too
            if rest and counted is None:
                rest_cp = self._try_parse_line(rest, n + 1)
                if rest_cp is not None:
                    try:
                        self._verify_streamed(rest_cp, prev, stream, n_leaves, short)
                    except LogIntegrityError:
                        rest_cp = None
            elif rest and n == counted:
                rest_cp = self._uncounted(rest, n + 1)
                if rest_cp is not None:
                    self._verify_streamed(rest_cp, prev, stream, n_leaves, short)
            self._advance(stream, n_leaves)
            surplus = self._index_replay(rest_cp, n_leaves, upto)
            if upto is not None:
                self._compare(upto, surplus["forward_end"] if surplus is not None else self.size)
                self._check_other(upto)
            aside = self._index_surplus(surplus)
            if whole != lsize:
                self.tail_cut_leaves = (lsize - whole) // sealing.HASH_SIZE
                aside.insert(0, (leaves_path, whole, f"{self.tail_cut_leaves} {cut}" if self.tail_cut_leaves
                                 else "a partial leaf hash"))
            if rest and rest_cp is None:
                aside.append((cps_path, keep, "a partial checkpoint line"))
            if upto is None:
                if stream.mismatch_at is not None or stream.rebuilt or _size(self.dir / NODES) != (
                        tile_store.interior_count(n_leaves) * sealing.HASH_SIZE):
                    self.plan.append(NODES_WORDS)
                self.plan += [self._aside_words(*x) for x in aside]
                if rest_cp is not None:
                    self.plan.append(self._line_words(rest, rest_cp))
            if self._dry:
                stream.abort()
                return
            self._settle(upto)
        except BaseException:
            stream.abort()
            raise

        # 3. only now repair: nodes.bin (derived), a torn leaf, a torn checkpoint line
        self.nodes_rebuilt = stream.commit()
        if self.nodes_rebuilt and upto is None:
            self.repairs.append(NODES_WORDS)
        self._repair(aside, (keep, rest, rest_cp) if rest_cp is not None else None, upto)
        self._index_create()

    # --- the per-document index (ADR-013 Amendment 1; seal_index.py) ------------
    def _index_error(self, exc: BaseException) -> LogIntegrityError:
        return LogIntegrityError(f"tenant {self.tenant_id!r}: per-document index: {exc}")

    def _index_precheck(self, n_leaves: int, *, lines: bool) -> int | None:
        """The header of `inputs.log`; with `lines` also how many leaves the
        stored inputs reach (None: no index yet, or not asked)."""
        if not self.index.exists():
            return None
        try:
            self.index.read_header()
            last = seal_index.last_line_index(self.index.inputs_path) if lines else None
        except (seal_index.IndexCorrupt, FileNotFoundError) as exc:   # any other OSError is no verdict
            raise self._index_error(exc) from None
        assert self.index.N is not None
        if n_leaves < self.index.N:
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {LEAVES} holds {n_leaves} leaves, fewer than the "
                                    f"{self.index.N} it held when the per-document index started")
        if not lines:
            return None
        return self.index.N if last is None else max(self.index.N, last + 1)

    def _index_replay(self, rest_cp: dict | None, n_leaves: int, upto: Held | None) -> dict | None:
        """Replay every checkpoint's map update against the index files (no
        writes); returns what the repairs must cut, None without an index."""
        ends = (None, None) if upto is None else (upto.catchup_bytes, upto.inputs_bytes)
        try:
            leaves = open(self.dir / LEAVES, "rb", opener=_no_follow) if (self.dir / LEAVES).exists() else None
            try:
                for cp in self.checkpoints:
                    self.index.replay_checkpoint(cp, leaves)   # type: ignore[arg-type]
                if rest_cp is not None:
                    self.index.replay_checkpoint(rest_cp, leaves)   # type: ignore[arg-type]
                if self.index.N is None:
                    return None
                if leaves is None:
                    if n_leaves:
                        raise seal_index.IndexCorrupt(f"{LEAVES} is missing")
                    return self.index.scan_rest(0, io.BytesIO(), *ends)
                return self.index.scan_rest(n_leaves, leaves, *ends)
            finally:
                if leaves is not None:
                    leaves.close()
        except (seal_index.IndexCorrupt, FileNotFoundError) as exc:   # any other OSError is no verdict
            raise self._index_error(exc) from None

    def _index_surplus(self, rest: dict | None) -> list[tuple[Path, int, str]]:
        """What the index files hold past what is kept: (file, bytes to keep, what)."""
        if rest is None:
            return []
        return [(path, rest[f"{name}_keep"], what) for name, path, what in (
                ("inputs", self.index.inputs_path, "input lines past the kept leaves, or a torn line"),
                ("catchup", self.index.catchup_path, "catch-up lines not covered by the tail record, or a torn line"),
                ("map", self.index.map_path,
                 "map records that no stored checkpoint covers"))
                if rest[f"{name}_size"] > rest[f"{name}_keep"]]

    def _index_create(self) -> None:
        """Start the index of a log that has none: leaves below the current
        size predate it (the catch-up can cover them later)."""
        if self.index.exists():
            return
        seal_index.create(self.dir, self.size)
        _fsync_dir(self.dir)
        self.index.read_header()

    def _index_fast(self, n: int, top: dict | None, upto: Held | None) -> str | dict:
        """The fast open's index load: the state as of the last checkpoint
        `top`, its root record against the signed root, and the lines after it.
        Returns what `scan_rest` does, or why the full open must run instead."""
        idx = self.index
        if not idx.exists():
            return f"no {seal_index.st.INPUTS} yet"
        try:
            idx.read_header()
            assert idx.N is not None
            if n < idx.N:
                return f"{LEAVES} holds fewer leaves than the index started at"
            if (upto is None or upto.inputs_bytes > idx.header_len) and idx.first_line_index() not in (None, idx.N):
                return f"{seal_index.st.INPUTS} does not start at the leaf its header names"
            if top is not None and top.get("scheme") == sealing.CHECKPOINT_SCHEME_V2:
                local = top.get("_local")
                if not seal_index.valid_local(local):
                    return "the last checkpoint has no local index pointers"
                assert local is not None
                idx.fwd_upto, idx.fwd_off = top["tree_size"], local["inputs_bytes"]
                idx.back_off = local["catchup_bytes"]
                idx.back_from = seal_index.line_index_before(idx.catchup_path, idx.back_off, idx.N)
                idx.applied_gap = top["map_from"] - 1 if top["map_from"] > idx.back_from else -1
                idx.root_ptr, idx.records = local["map_ptr"], local["map_records"]
                idx.size, idx.root_hash = top["map_size"], bytes.fromhex(top["map_root"])
                idx.seen_v2 = True
                idx.check_root_record()
            with open(self.dir / LEAVES, "rb", opener=_no_follow) as leaves:
                rest = idx.scan_rest(n, leaves, *((None, None) if upto is None
                                                  else (upto.catchup_bytes, upto.inputs_bytes)))
        except (seal_index.IndexCorrupt, OSError, ValueError, KeyError, TypeError) as exc:
            return f"the per-document index does not load ({exc})"
        if upto is None and (self._index_surplus(rest) or rest["forward_end"] != n):
            return "the per-document index files need a repair"
        return rest

    def _open_fast(self, upto: Held | None) -> None:
        """The fast open (class docstring); a case it does not handle goes to
        `_open`."""
        if upto is not None:
            self._survey(upto)
        lsize = _size(self.dir / LEAVES)
        n = lsize // sealing.HASH_SIZE if upto is None else upto.size
        if n == 0:
            self._open(upto)                     # nothing to verify: the full open is as fast
            return
        got = self._load_fast(lsize, n, upto)
        if not isinstance(got, str) and upto is not None:
            self._compare(upto, got[0]["forward_end"])
            if self._other is not None and (why := self._why_by_proof(self._other, upto)):
                got = f"the other tail record needs the root from the leaves ({why})"        # only that is a verdict
        if isinstance(got, str):
            self.fast_fallback = got
            self.log = tile_store.DiskTree(self.dir / LEAVES, self.dir / NODES)
            self.checkpoints = CheckpointIndex(self.dir / CHECKPOINTS, self._load_stored)
            self.index = seal_index.DocIndex(self.dir, self.tenant_id)
            self._open(upto)
            return
        surplus, aside, line = got
        self.open_mode = "fast"
        self.vouched = False
        if self._dry:
            return
        self._settle(upto)
        nodes = tile_store.interior_count(n) * sealing.HASH_SIZE
        if _size(self.dir / NODES) > nodes:      # nodes of leaves past the record: derived, so cut without a copy
            with open(self.dir / NODES, "r+b", opener=_no_follow) as f:
                f.truncate(nodes)
        self._repair(aside + self._index_surplus(surplus), line, upto)

    def _load_fast(self, lsize: int, n: int, upto: Held | None
                   ) -> str | tuple[dict, list[tuple[Path, int, str]], tuple[int, bytes, dict] | None]:
        """Load size, frontier and checkpoint index without verifying them.
        Returns why the full open must run instead, or what `scan_rest` found,
        what to set aside, and an uncounted checkpoint line (`_repair`)."""
        whole = n * sealing.HASH_SIZE
        if upto is None and lsize != whole:
            return f"a partial leaf hash at the end of {LEAVES}"
        nodes_path = self.dir / NODES
        nsize = nodes_path.stat().st_size if nodes_path.exists() else -1
        nodes = tile_store.interior_count(n) * sealing.HASH_SIZE
        if nsize < nodes or (upto is None and nsize != nodes):
            return f"{NODES} does not match {LEAVES} in size"
        aside: list[tuple[Path, int, str]] = []
        if lsize != whole:
            self.tail_cut_leaves = (lsize - whole) // sealing.HASH_SIZE
            aside.append((self.dir / LEAVES, whole, f"{self.tail_cut_leaves} leaves not covered by the tail record"
                          if self.tail_cut_leaves else "a partial leaf hash"))
        cps_path = self.dir / CHECKPOINTS
        counted = upto.checkpoints if upto is not None else None
        rest, keep, taken = b"", 0, None
        if cps_path.exists():
            last_start, line = None, b""
            with open(cps_path, "rb", opener=_no_follow) as f:
                pos, line_start = 0, 0
                while (counted is None or len(self.checkpoints) < counted) and (chunk := f.read(tile_store.READ_CHUNK)):
                    i = chunk.find(b"\n")
                    while i != -1:
                        last_start, line_start = line_start, pos + i + 1
                        self.checkpoints._add_offset(last_start, line_start)
                        if len(self.checkpoints) == counted:
                            break
                        i = chunk.find(b"\n", i + 1)
                    pos += len(chunk)
                if counted is None and line_start != pos:
                    return f"a {CHECKPOINTS} line without its newline"
                keep = line_start
                if last_start is not None:
                    if line_start - last_start > MAX_CHECKPOINT_LINE:
                        return f"the last checkpoint line is longer than {MAX_CHECKPOINT_LINE} bytes"
                    f.seek(last_start)
                    line = f.read(line_start - last_start)
                if counted is not None:
                    f.seek(keep)
                    rest = f.read(MAX_CHECKPOINT_LINE + 2)
            if last_start is not None:
                try:
                    self.checkpoints._last = self._load_stored(line[:-1], len(self.checkpoints))
                    if upto is None and len(self.checkpoints) > 1 and (       # no record says which line is the last
                            why := _out_of_order(self.checkpoints._last, self.checkpoints[-2])):
                        return f"the last checkpoint {why}"
                except LogIntegrityError as exc:
                    return f"the last checkpoint does not load ({exc})"
        if counted is not None and len(self.checkpoints) < counted:
            return f"{CHECKPOINTS} holds fewer lines than the tail record says"
        top = last = self.checkpoints._last
        if rest:
            cp = self._uncounted(rest, len(self.checkpoints) + 1)
            if cp is None:
                aside.append((cps_path, keep, "a partial checkpoint line"))
            else:
                try:
                    self._check_signed(cp)
                except LogIntegrityError as exc:
                    return f"the uncounted checkpoint does not load ({exc})"
                if cp["scheme"] != sealing.CHECKPOINT_SCHEME_V2 or _out_of_order(cp, last):
                    return "the uncounted checkpoint does not follow the last one"
                top, taken = cp, (keep, rest, cp)
        try:
            # The frontier in memory is right whatever `nodes.bin` holds, so a reopen can compare with it:
            # up to the last checkpoint by its signed root, after it from the leaves themselves.
            if top is not None:
                if top["tree_size"] > n:
                    return f"the last checkpoint covers {top['tree_size']} leaves, the log holds {n}"
                self.log.load_frontier(top["tree_size"])
                if self.log.root().hex() != top["root_hash"]:
                    return f"the last checkpoint's root does not match {NODES}"
            self.log.load_leaves(n)
        except (tile_store.TreeReadError, sealing.ProofError) as exc:
            return f"reading the tree failed ({exc})"
        surplus = self._index_fast(n, top, upto)
        return surplus if isinstance(surplus, str) else (surplus, aside, taken)

    # --- the background verify (a fast-opened log, and the periodic re-check) ----
    def verify_job(self) -> "VerifyJob":
        """What the next :meth:`verify_files` checks: the log as it stands now.
        Take it under the service lock; run `verify_files` without it."""
        size, frontier = self.log.frontier()
        idx = self.index
        state = (idx.root_ptr, idx.records, idx.size, idx.root_hash) if idx.N is not None else ()
        return VerifyJob(size, frontier, len(self.checkpoints), state)

    def verify_files(self, job: "VerifyJob", *, on_progress: Callable[[int], None] | None = None,
                     pause_s: float = 0.0, stop: Any = None) -> "VerifyResult":
        """Recompute the log from `leaves.bin` up to `job.size`: every node
        against `nodes.bin`, every checkpoint up to `job.checkpoints` (form,
        tenant, signature, store, order, root), and the frontier the open log
        holds. Reads only, so it runs beside the writer without the lock (the
        files are append-only below `job.size`, and a reopen in the meantime
        makes the caller discard the result). `on_progress(leaves_done)` runs
        after each 1 MiB read; `pause_s` sleeps there (a low-priority run);
        `stop` (a threading.Event) ends it early with kind "stopped".

        Result kinds: "ok"; "log" (the leaves or checkpoints do not verify:
        halt); "nodes" (only `nodes.bin` or the loaded frontier differs);
        "error" (an I/O error; try again later); "stopped"."""
        class _Stopped(Exception):
            pass

        def chunk(done: int) -> None:
            if on_progress is not None:
                on_progress(done)
            if stop is not None and stop.is_set():
                raise _Stopped
            if pause_s:
                time.sleep(pause_s)

        who = f"tenant {self.tenant_id!r}"
        scratch = tile_store.DiskTree(self.dir / LEAVES, self.dir / NODES)
        stream: tile_store.TreeStream | None = None
        replay: seal_index.DocIndex | None = None
        leaves_f: BinaryIO | None = None
        try:
            self.check_files()
            stream = tile_store.TreeStream(scratch, job.size, None, on_chunk=chunk)
            replay = self.index.fresh() if self.index.exists() else seal_index.DocIndex(self.dir, self.tenant_id)
            prev: dict | None = None
            if job.checkpoints:
                with open(self.dir / CHECKPOINTS, "rb", opener=_no_follow) as f:
                    for n in range(1, job.checkpoints + 1):
                        line = f.readline(MAX_CHECKPOINT_LINE + 1)
                        if len(line) > MAX_CHECKPOINT_LINE:
                            return VerifyResult(False, "log", f"{who}: {CHECKPOINTS} line {n} is longer than "
                                                              f"{MAX_CHECKPOINT_LINE} bytes")
                        if not line.endswith(b"\n"):
                            return VerifyResult(False, "log", f"{who}: {CHECKPOINTS} line {n} is gone")
                        cp = self._parse_line(line[:-1], n)
                        self._check_signed(cp)
                        if why := _out_of_order(cp, prev):
                            return VerifyResult(False, "log", f"{who}: checkpoint {n} {why}")
                        if cp["tree_size"] > job.size:
                            return VerifyResult(False, "log", f"{who}: checkpoint {n} covers {cp['tree_size']} "
                                                              f"leaves, the log held {job.size}")
                        stream.advance_to(cp["tree_size"])
                        if scratch.root().hex() != cp["root_hash"]:
                            return VerifyResult(False, "log", f"{who}: stored leaves do not match checkpoint {n} "
                                                              f"(tree_size {cp['tree_size']})")
                        if leaves_f is None:
                            leaves_f = open(self.dir / LEAVES, "rb", opener=_no_follow)
                        replay.replay_checkpoint(cp, leaves_f)
                        prev = cp
            stream.finish()
        except _Stopped:
            return VerifyResult(False, "stopped", "")
        except seal_index.IndexCorrupt as exc:
            return VerifyResult(False, "log", f"{who}: per-document index: {exc}")
        except LogIntegrityError as exc:
            return VerifyResult(False, "log", str(exc))
        except tile_store.TreeReadError as exc:
            return VerifyResult(False, "log", f"{who}: {exc}")
        except FileNotFoundError as exc:         # the log is open, so the file was there
            return VerifyResult(False, "log", f"{who}: {exc.filename} is gone")
        except OSError as exc:
            return VerifyResult(False, "error", f"{who}: reading the log failed ({exc!r})")
        finally:
            if stream is not None:
                stream.abort()
            if leaves_f is not None:
                leaves_f.close()
        if on_progress is not None:
            on_progress(job.size)
        if job.map_state and replay is not None and (
                replay.root_ptr, replay.records, replay.size, replay.root_hash) != job.map_state:
            return VerifyResult(False, "nodes", f"{who}: the map state held in memory does not match the files")
        if stream.mismatch_at is not None:
            return VerifyResult(False, "nodes", f"{who}: {NODES} differs from the hashes recomputed from {LEAVES} "
                                                f"(node {stream.mismatch_at})")
        if scratch.frontier() != (job.size, job.frontier):
            return VerifyResult(False, "nodes", f"{who}: the tree held in memory does not match {LEAVES}")
        return VerifyResult(True, "ok", "")

    def halt(self, reason: str) -> str:
        """Write `HALT` (a failed background verify): every later open refuses
        this log until an operator removes it. Returns a note for the log."""
        return self._write_halt(reason)

    def _verify_streamed(self, cp: dict, prev: dict | None, stream: tile_store.TreeStream, n_leaves: int, short: str) -> None:
        """Advance the leaf stream to `cp`'s tree size, then run every check a
        stored checkpoint must pass. `short`: which file ends at `n_leaves`."""
        size = cp.get("tree_size")
        if isinstance(size, int) and not isinstance(size, bool):
            if size > n_leaves:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: {short}, but checkpoint {cp['_line']} covers {size}")
            if size >= stream.tree.size:
                self._advance(stream, size)
        self._validate(cp, prev)

    def _try_parse_line(self, line: bytes, n: int) -> dict | None:
        try:
            return self._parse_line(line, n)
        except LogIntegrityError:
            return None

    def _parse_line(self, line: bytes, n: int) -> dict:
        try:
            rec = json.loads(line.decode("utf-8"))
            if not isinstance(rec, dict):
                raise TypeError("the line is not a JSON object")
            body_text, sig = rec["body"], bytes.fromhex(rec["sig"])
            if not isinstance(body_text, str):
                raise TypeError("body is not a string")
            body_bytes = body_text.encode("ascii")
            body = json.loads(body_text)
            if not isinstance(body, dict):
                raise TypeError("body is not a JSON object")
        except (ValueError, KeyError, TypeError, RecursionError) as exc:   # UnicodeError is a ValueError
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {CHECKPOINTS} line {n} unreadable "
                                    f"({type(exc).__name__}: {str(exc)[:200]})") from None
        return {**body, "_body": body_bytes, "_sig": sig, "_line": n, "_local": rec.get("local"),
                "_sha256": hashlib.sha256(line).hexdigest()}

    def _load_stored(self, line: bytes, n: int) -> dict:
        """A stored checkpoint line read back after open (CheckpointIndex):
        parsed and its form, tenant and signature checked again."""
        cp = self._parse_line(line, n)
        self._check_signed(cp)
        return cp

    def _check_well_signed(self, cp: dict) -> None:
        """Canonical form and signature: what a torn line does not have."""
        n = cp["_line"]
        who = f"tenant {self.tenant_id!r}: checkpoint {n}"
        try:
            rebuilt = sealing.checkpoint_body_of({k: v for k, v in cp.items() if not k.startswith("_")})
        except (KeyError, ValueError, TypeError) as exc:
            raise LogIntegrityError(f"{who} malformed ({exc})") from None
        if rebuilt != cp["_body"] or cp.get("scheme") not in sealing.CHECKPOINT_SCHEMES:
            raise LogIntegrityError(f"{who} is not in canonical form")
        if not self._verify(cp["key_id"], cp["_body"], cp["_sig"]):
            raise SignatureUnverified(f"{who} signature does not verify (key id {cp['key_id']})")

    def _check_signed(self, cp: dict) -> None:
        """Canonical form, signature, tenant and store of one checkpoint."""
        self._check_well_signed(cp)
        who = f"tenant {self.tenant_id!r}: checkpoint {cp['_line']}"
        if cp["tenant_id"] != self.tenant_id:
            raise LogIntegrityError(f"{who} names tenant {cp['tenant_id']!r}")
        if cp["store"] != STORE_KIND:
            raise LogIntegrityError(f"{who} claims store {cp['store']!r}, but this store is {STORE_KIND!r}")

    def _validate(self, cp: dict, prev: dict | None, root: bytes | None = None) -> None:
        """Every check a stored checkpoint must pass, at load and before a write.
        `root`: the tree's root at its size, if `prepare_checkpoint` has it."""
        self._check_signed(cp)
        n = cp["_line"]
        who = f"tenant {self.tenant_id!r}: checkpoint {n}"
        if why := _out_of_order(cp, prev):
            raise LogIntegrityError(f"{who} {why}")
        if cp["tree_size"] > self.size:
            raise LogIntegrityError(f"{who} covers {cp['tree_size']} leaves, the log holds {self.size}")
        if (self.log.root(cp["tree_size"]) if root is None else root).hex() != cp["root_hash"]:
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: stored leaves do not match checkpoint {n} "
                                    f"(tree_size {cp['tree_size']})")

    # --- writes ----------------------------------------------------------------
    @property
    def size(self) -> int:
        return self.log.size

    @property
    def last_checkpoint(self) -> dict | None:
        return self.checkpoints[-1] if self.checkpoints else None

    @property
    def poisoned(self) -> str | None:
        return self._poisoned

    def _check_writable(self) -> None:
        if self._poisoned:
            raise LogPoisoned(self._poisoned)
        self.check_files()

    def _undo(self, f: BinaryIO, size: int, name: str, exc: BaseException) -> None:
        try:
            f.truncate(size)
            os.fsync(f.fileno())
        except OSError as undo_exc:
            self._poisoned = (f"tenant {self.tenant_id!r}: a failed write to {name} ({exc!r}) could not be "
                              f"undone ({undo_exc!r}); reopen the log to re-verify it")

    @contextmanager
    def _poison_on_error(self, what: str) -> Iterator[None]:
        """Any failure inside poisons the log. Used for every fsync and for
        every step after data has reached a file: after a failed fsync the
        kernel may already have dropped the dirty pages, and a later fsync can
        report success over the loss ("fsyncgate"). Only a reopen, which
        re-reads and re-verifies the files, can continue from there."""
        try:
            yield
        except BaseException as exc:
            self._poisoned = (f"tenant {self.tenant_id!r}: {what} failed ({exc!r}); what is on disk is "
                              f"unknown, reopen the log to re-verify it")
            if isinstance(exc, Exception):
                raise LogPoisoned(self._poisoned) from exc
            raise

    def sync(self) -> None:
        """fsync the inputs and `leaves.bin`, then write the signed tail record;
        on success `held`, and with it `durable_size`, takes what the log holds.
        `write_checkpoint` calls it before writing, and WP-2b calls it after
        each batch, before acknowledging. A failed fsync poisons the log
        (`LogPoisoned`, the OSError as its cause) and cuts `leaves.bin` back
        to `durable_size` (see `_cut_back_unsynced`); a failed record poisons it
        without a cut (`_record`)."""
        self._check_writable()
        if self.size == 0:
            return
        try:
            if self.index.N is not None:
                # an input is durable before its leaf, so a durable leaf always has its input
                with self._poison_on_error(f"fsync of {seal_index.st.INPUTS}"):
                    with _open_append(self.index.inputs_path) as f:
                        os.fsync(f.fileno())
            with self._poison_on_error(f"fsync of {LEAVES}"):
                with _open_append(self.dir / LEAVES) as f:
                    os.fsync(f.fileno())
        except LogPoisoned as exc:
            self._cut_back_unsynced()
            raise LogPoisoned(self._poisoned) from exc.__cause__
        self._record(self._holding())

    def _cut_back_unsynced(self) -> None:
        """After a failed fsync of `leaves.bin`: truncate it to the leaves the
        last successful fsync covered (`durable_size`) and fsync the cut. The
        unsynced leaves may still be readable from the page cache although
        their write to disk failed; once cut, a reopen cannot pick them up, so
        no receipt, dedupe entry or checkpoint is ever built on them, and a
        redelivery appends them again. Every checkpoint covers only durable
        leaves (`write_checkpoint` syncs first), so the cut never touches a
        signed leaf. If the cut fails, `cut_back_failed` says why: what is on
        disk is then unknown, and the log must not be reopened automatically,
        so `HALT` is written to refuse every later open (see `_write_halt`)."""
        keep = self.durable_size * sealing.HASH_SIZE
        try:
            with open(self.dir / LEAVES, "r+b", opener=_no_follow) as f:
                if os.fstat(f.fileno()).st_size > keep:
                    f.truncate(keep)
                os.fsync(f.fileno())
        except OSError as exc:
            self.cut_back_failed = (f"tenant {self.tenant_id!r}: after a failed fsync, cutting {LEAVES} back to "
                                    f"its {self.durable_size} fsynced leaves failed too ({exc!r})")
            self.cut_back_failed = f"{self.cut_back_failed}; {self._write_halt(self.cut_back_failed)}"
            self._poisoned = f"{self._poisoned}; {self.cut_back_failed}"
            return
        self._poisoned = (f"{self._poisoned}; {LEAVES} was cut back to its {self.durable_size} fsynced leaves "
                          f"({self.size - self.durable_size} unsynced leaves removed)")

    def _write_halt(self, reason: str) -> str:
        """Persist the refusal after a failed cut-back: `HALT` with the reason,
        fsynced, then the directory. The in-memory `cut_back_failed` dies with
        the process, and a restart's fsync at open would succeed (the kernel
        reports a failed write once), so only a file stops the next start.
        Returns a note for the error message."""
        return _write_halt_file(self.dir, reason)

    # --- the publish watermark (a hint, not evidence) ---------------------------
    def read_published(self) -> int | None:
        """How many checkpoints were published, from the `published` file;
        None if it is missing or unreadable (the caller republishes)."""
        try:
            with open(self.dir / PUBLISHED, "rb", opener=_no_follow) as f:
                n = int(f.read(64).decode("ascii").strip())
        except (OSError, ValueError):
            return None
        return n if n >= 0 else None

    def write_published(self, n: int) -> None:
        """Replace the `published` file (temp file + rename, no fsync: losing
        it only republishes). Raises OSError."""
        tmp = self.dir / f".{PUBLISHED}.tmp"
        with open(tmp, "w", encoding="ascii", opener=_no_follow) as f:
            f.write(f"{int(n)}\n")
        os.replace(tmp, self.dir / PUBLISHED)

    def append(self, leaf_hashes: list[bytes], inputs: list | None = None) -> list[int]:
        """Append leaf hashes (in order); returns their leaf indexes. Written
        (not yet fsynced) before the in-memory tree changes, and undone if the
        write fails, so the tree and the file never disagree.

        `inputs` are the leaf inputs, one per hash (ADR-013 Amendment 1): each
        is written to `inputs.log` before its leaf, and must hash to it. An
        input that is None, or not a document or raw leaf input of this
        tenant, is stored as a gap: the map cannot vouch for documents below it."""
        for h in leaf_hashes:
            if not isinstance(h, bytes) or len(h) != sealing.HASH_SIZE:
                raise ValueError("leaf hash must be 32 bytes")
        if inputs is not None:
            if len(inputs) != len(leaf_hashes):
                raise ValueError("one input per leaf hash")
            for h, x in zip(leaf_hashes, inputs):
                if x is not None and (not isinstance(x, bytes) or sealing.leaf_hash(x) != h):
                    raise ValueError("an input does not hash to its leaf")
        if not leaf_hashes:
            return []
        self._check_writable()
        expected = self.size * sealing.HASH_SIZE
        path = self.dir / LEAVES
        new_file = not _size(path)               # or empty: a first write that failed left its name, not on disk yet
        undo_inputs = self._append_inputs(inputs if inputs is not None else [None] * len(leaf_hashes))
        with _open_append(path) as f:
            actual = os.fstat(f.fileno()).st_size
            if actual != expected:
                self._poisoned = (f"tenant {self.tenant_id!r}: {LEAVES} holds {actual} bytes, "
                                  f"the log expects {expected}; reopen the log to re-verify it")
                raise LogPoisoned(self._poisoned)
            try:
                _write_all(f, b"".join(leaf_hashes))
            except BaseException as exc:
                self._undo(f, expected, LEAVES, exc)
                undo_inputs(exc)
                raise
        self.index.note_appended(*self._inputs_pending)
        if new_file:
            with self._poison_on_error(f"fsync of the directory entry for a new {LEAVES}"):
                _fsync_dir(self.dir)
        # The leaves are in the file; a failure adding their nodes poisons the
        # log, and the reopen rebuilds nodes.bin from leaves.bin.
        with self._poison_on_error(f"writing {NODES}"):
            return self.log.append_hashes(leaf_hashes)

    def _append_inputs(self, inputs: list) -> Callable[[BaseException], None]:
        """Write the input lines of the leaves about to be appended (before the
        leaves). Returns the undo for a failed leaf write."""
        idx = self.index
        self._inputs_pending: tuple[int, int, int, list[seal_index.Cut]] = (0, 0, -1, [])
        if idx.N is None:
            return lambda exc: None
        data, gap, cuts = idx.encode_inputs(self.size, inputs)
        start = idx.inputs_bytes
        with _open_append(idx.inputs_path) as f:
            actual = os.fstat(f.fileno()).st_size
            if actual != start or idx.fwd_end != self.size:
                self._poisoned = (f"tenant {self.tenant_id!r}: {seal_index.st.INPUTS} holds {actual} bytes for "
                                  f"{idx.fwd_end} leaves, the log expects {start} for {self.size}; reopen the log "
                                  "to re-verify it")
                raise LogPoisoned(self._poisoned)
            try:
                _write_all(f, data)
            except BaseException as exc:
                self._undo(f, start, seal_index.st.INPUTS, exc)
                raise
        self._inputs_pending = (len(inputs), len(data), gap, cuts)

        def undo(exc: BaseException) -> None:
            with open(idx.inputs_path, "r+b", buffering=0, opener=_no_follow) as f:
                self._undo(f, start, seal_index.st.INPUTS, exc)
        return undo

    def add_catchup(self, records: list[tuple[int, bytes]]) -> list[str]:
        """The gap-free catch-up (owner answer 2): record the inputs of leaves
        below the index's start, recovered from receipts. Each record is taken
        only for the leaf just below the run already held (`frontier - 1`),
        and only if it is a document leaf input of this tenant whose hash
        equals `leaves.bin` at that index. Returns one status per record:
        "accepted", "duplicate" (already held), "gap" (not the next leaf: the
        catch-up stops there) or "refused" (does not match the leaf). The
        accepted lines are fsynced and in the tail record before this returns;
        the next checkpoint applies them to the map."""
        self._check_writable()
        idx = self.index
        if idx.N is None:
            raise ValueError("this log has no per-document index")
        out: list[str] = []
        lines: list[bytes] = []
        frontier = idx.frontier
        with open(self.dir / LEAVES, "rb", opener=_no_follow) as leaves:
            for index, leaf_input in records:
                if not isinstance(index, int) or isinstance(index, bool) or index < 0:
                    out.append("refused")
                    continue
                if index >= frontier:
                    out.append("duplicate")
                    continue
                if index != frontier - 1:
                    out.append("gap")
                    continue
                try:
                    doc = seal_index.st.doc_of_input(leaf_input)
                    leaves.seek(index * sealing.HASH_SIZE)
                    ok = (doc is not None and doc[0] == self.tenant_id
                          and leaves.read(sealing.HASH_SIZE) == sealing.leaf_hash(leaf_input)
                          and seal_index.storable(self.tenant_id, leaf_input))
                except (ValueError, TypeError, UnicodeDecodeError, AttributeError):
                    ok = False
                if not ok:
                    out.append("refused")
                    continue
                lines.append(seal_index.st.input_line(index, leaf_input))
                frontier -= 1
                out.append("accepted")
        if not lines:
            return out
        data = b"".join(lines)
        path = idx.catchup_path
        new_file = not _size(path)               # or empty: a first write that failed left its name, not on disk yet
        with _open_append(path) as f:
            start = os.fstat(f.fileno()).st_size
            if start != idx.catchup_bytes:
                self._poisoned = (f"tenant {self.tenant_id!r}: {seal_index.st.CATCHUP} holds {start} bytes, the log "
                                  f"expects {idx.catchup_bytes}; reopen the log to re-verify it")
                raise LogPoisoned(self._poisoned)
            try:
                _write_all(f, data)
            except BaseException as exc:
                self._undo(f, start, seal_index.st.CATCHUP, exc)
                raise
            with self._poison_on_error(f"fsync of {seal_index.st.CATCHUP}"):
                os.fsync(f.fileno())
        if new_file:
            with self._poison_on_error(f"fsync of the directory entry for a new {seal_index.st.CATCHUP}"):
                _fsync_dir(self.dir)
        idx.note_catchup(len(lines), len(data))
        self._record(self.held._replace(catchup_bytes=idx.catchup_bytes))   # fsynced above; the leaves may not be yet
        return out

    def catchup_waiting(self) -> int:
        """How many catch-up lines no checkpoint has applied yet."""
        return self.index.back_from - self.index.frontier if self.index.N is not None else 0

    def catchup_unapplied(self) -> bool:
        """Catch-up lines held that no checkpoint has applied yet."""
        return self.index.N is not None and self.index.catchup_bytes > self.index.back_off

    def _write_map(self, prep: "seal_index.Prepared") -> None:
        """Append and fsync a checkpoint's map records (before its line)."""
        records = prep.delta.records
        if not records:
            return
        idx = self.index
        path = idx.map_path
        new_file = not _size(path)               # or empty: a first write that failed left its name, not on disk yet
        expected = idx.records * seal_index.st.MAP_REC
        with _open_append(path) as f:
            actual = os.fstat(f.fileno()).st_size
            if actual > expected and actual % seal_index.st.MAP_REC == 0:
                # records of a checkpoint whose line write failed and was undone:
                # no checkpoint points at them, so they are cut before the retry
                with self._poison_on_error(f"cutting unreferenced {seal_index.st.MAP} records"):
                    f.truncate(expected)
                    os.fsync(f.fileno())
                actual = expected
            if actual != expected:
                self._poisoned = (f"tenant {self.tenant_id!r}: {seal_index.st.MAP} holds {actual} bytes, the log "
                                  f"expects {expected}; reopen the log to re-verify it")
                raise LogPoisoned(self._poisoned)
            try:
                _write_all(f, b"".join(records))
            except BaseException as exc:
                self._undo(f, expected, seal_index.st.MAP, exc)
                raise
            with self._poison_on_error(f"fsync of {seal_index.st.MAP}"):
                os.fsync(f.fileno())
        if new_file:
            with self._poison_on_error(f"fsync of the directory entry for a new {seal_index.st.MAP}"):
                _fsync_dir(self.dir)

    def _next_cut(self) -> "seal_index.Cut":
        last = self.last_checkpoint
        return self.index.next_cut(last["tree_size"] if last is not None else 0)

    def prepare_checkpoint(self) -> "seal_index.Prepared | None":
        """The map update and the root the next checkpoint signs (None: no
        index, v1). It covers at most `seal_index.MAX_CHECKPOINT_LEAVES` new
        leaves; the rest waits for the ones after it.
        Raises MapMismatch when what it reads was changed on disk, and an
        `OSError` when it cannot be read: no verdict, nothing was written, and the
        next tick tries again."""
        self._check_writable()
        if self.index.N is None:
            return None
        try:
            cut, last = self._next_cut(), self.last_checkpoint
            prep = self.index.prepare(self.size, cut, self.log.checked_leaves)
            signed = last["tree_size"] if last is not None else 0
            before = bytes.fromhex(last["root_hash"]) if last is not None else sealing.EMPTY_ROOT
            return prep._replace(root=self.log.root_after(signed, before, cut.size, seal_index.MAX_CHECKPOINT_LEAVES))
        except (seal_index.IndexCorrupt, tile_store.TreeReadError, FileNotFoundError) as exc:
            raise MapMismatch(str(self._index_error(exc))) from None

    def write_checkpoint(self, body: bytes, sig: bytes, prep: "seal_index.Prepared | None" = None) -> dict:
        """Persist a signed checkpoint. It must pass exactly the checks a stored
        checkpoint passes at load (canonical form, tenant, signature, store,
        order, root over the stored leaves); otherwise ValueError and nothing
        is written. The leaves it covers are fsynced first, so a checkpoint on
        disk never covers leaves that are not. The tail record that counts the
        line comes after the line's fsync.

        A file of another size than the open log's poisons the log, as in
        `append`: somebody else added to it or cut it, and only a reopen can say
        what. A write that fails is undone (as in `append`). Any fsync failure, and
        any failure once the line is written, poisons the log (`LogPoisoned`):
        the line may or may not be on disk, and the next start decides by
        re-verifying it."""
        self._check_writable()
        try:
            rec: dict[str, Any] = {"body": body.decode("ascii"), "sig": sig.hex()}
            rec["local"] = {**(prep.local if prep is not None else {}), "tail": 1}     # an older WS-10 refuses the key
            line = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode("ascii")
            cp = self._parse_line(line, len(self.checkpoints) + 1)
            self._validate(cp, self.last_checkpoint, prep.root if prep is not None else None)
            self._match_prepared(cp, prep)
        except (LogIntegrityError, ValueError, AttributeError) as exc:
            raise ValueError(f"refusing to write the checkpoint: {exc}") from None
        self.sync()
        if prep is not None:
            self._write_map(prep)
        path = self.dir / CHECKPOINTS
        new_file = not _size(path)               # or empty: a first write that failed left its name, not on disk yet
        with _open_append(path) as f:
            start = os.fstat(f.fileno()).st_size
            if start != self.checkpoints.end:
                self._poisoned = (f"tenant {self.tenant_id!r}: {CHECKPOINTS} holds {start} bytes, the log expects "
                                  f"{self.checkpoints.end}; reopen the log to re-verify it")
                raise LogPoisoned(self._poisoned)
            try:
                _write_all(f, line + b"\n")
            except BaseException as exc:
                self._undo(f, start, CHECKPOINTS, exc)
                raise
            with self._poison_on_error(f"fsync of {CHECKPOINTS}"):
                os.fsync(f.fileno())
        if new_file:
            with self._poison_on_error(f"fsync of the directory entry for a new {CHECKPOINTS}"):
                _fsync_dir(self.dir)
        self._record(self.held._replace(checkpoints=len(self.checkpoints) + 1, last_checkpoint=cp["_sha256"]))
        self.checkpoints._add(start, start + len(line) + 1, cp)
        if prep is not None:
            self.index.commit(prep)
        return cp

    def _match_prepared(self, cp: dict, prep: "seal_index.Prepared | None") -> None:
        """A v2 checkpoint signs exactly the prepared map update; a v1 one is
        refused once the log has a v2 checkpoint or an index to sign."""
        if cp.get("scheme") == sealing.CHECKPOINT_SCHEME_V2:
            if prep is None:
                raise ValueError("a v2 checkpoint needs its prepared map update")
            if (cp["tree_size"] != prep.tree_size or cp["map_root"] != prep.delta.root_hash.hex()
                    or cp["map_size"] != prep.delta.size or cp["map_from"] != prep.map_from):
                raise ValueError("the checkpoint does not sign the prepared map update")
            if prep.tree_size != self._next_cut().size:
                raise ValueError("the prepared map update is stale")
        else:
            if prep is not None:
                raise ValueError("a v1 checkpoint carries no map update")
            if self.index.seen_v2:
                raise ValueError("a v1 checkpoint after a v2 checkpoint")
