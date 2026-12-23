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

Files are only ever opened for append. The exception is crash recovery, which
runs only AFTER every complete checkpoint has been verified (so a log that is
refused is left exactly as it was found):
- a partial leaf hash (fewer than 32 bytes) at the end of `leaves.bin`, which no
  checkpoint can cover, is moved to `leaves.bin.torn-<ns>` and cut;
- a last checkpoint line without its newline is kept (the newline is added) if
  it is a complete, valid, correctly signed checkpoint; otherwise it is moved to
  `checkpoints.jsonl.torn-<ns>` and cut.
Every repair is listed in `TenantLog.repairs`; nothing is cut silently.
Every open then writes the last checkpoint line again, the same bytes in place,
and fsyncs it (`_rewrite_last_checkpoint`).

The `tenant` file is written under another name and renamed; an empty one in a
directory without leaves and checkpoints is replaced. A running sealer opened
every log at its start, so a tenant's first message may only create one
(`refuse_existing_log`, `HALT`).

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
Opening a log fsyncs `leaves.bin` and the inputs, so every leaf an open log
holds is `durable_size` (an fsync that fails at open refuses the log).
Before each write the file size must equal what the in-memory tree expects.

A reopen (`Sealer.reopen`) does not take the files on trust: no checkpoint
covers the leaves and inputs that wait for one, so nothing signed says what they
were. The open log knows (:class:`Held`, noted after each successful fsync), and
the log opened in its place must hold exactly that. What lies beyond it on disk
was never fsynced, so never acknowledged: it is cut, and its messages come again.
Anything missing or different is refused: with `HALT` (:class:`LogChanged`), or,
where a leaf no longer fits its stored input, as a log that does not verify.
An I/O error while a reopen reads the files is no verdict: the reopen is retried
with the same comparison.

Memory is bounded (the tile store, ADR-013): the tree lives in `leaves.bin` and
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
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Callable, NamedTuple

from shared import sealing

import seal_index
import tile_store

STORE_KIND = "local"
WARNING = sealing.LOCAL_STORE_WARNING

LEAVES = "leaves.bin"
NODES = "nodes.bin"
CHECKPOINTS = "checkpoints.jsonl"
TENANT_FILE = "tenant"
PUBLISHED = "published"
HALT = "HALT"
TENANT_DIR_HEX = 32                      # sha256(tenant)[:32]: 128 bits, collision-free in practice
_TENANT_DIR_RE = re.compile("[0-9a-f]{%d}" % TENANT_DIR_HEX)

#: verify(key_id, body_bytes, signature) -> bool
VerifyFn = Callable[[str, bytes, bytes], bool]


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


class Held(NamedTuple):
    """What an open log holds and has fsynced, compared when it is reopened.

    The frontier fixes the leaves, and a leaf's hash fixes its input, so a line
    of `inputs.log` is either the right one or a gap, which has nothing to hash.
    Where the lines end and the highest gap show an input that was dropped or
    supplied: if neither moved, it lies below that gap, where the map vouches for
    nothing. A line of `catchup.log` cannot be a gap: where they end is enough."""

    size: int
    frontier: tuple          # `DiskTree.frontier()` at that size
    inputs_bytes: int
    last_gap: int
    catchup_bytes: int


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


def _no_tenant_id(d: Path) -> bool:
    """No tenant file, or an empty one (a first write that failed), in a
    directory without leaves and checkpoints."""
    tfile = d / TENANT_FILE
    if (d / LEAVES).exists() or (d / CHECKPOINTS).exists():
        return False
    return not tfile.exists() or tfile.stat().st_size == 0


def refuse_existing_log(root: Path, tenant_id: str) -> None:
    """For a running sealer's first use of a tenant, which may only create a
    log: if the tenant's directory already holds leaves or checkpoints, write
    `HALT` there and raise. An I/O error stays an `OSError`."""
    d = tenant_dir(root, tenant_id)
    found = []
    for name in (LEAVES, CHECKPOINTS):
        try:
            if (d / name).stat().st_size:
                found.append(name)
        except FileNotFoundError:
            pass
    if not found or (d / HALT).exists():          # a halted log: the open refuses it with its own reason
        return
    reason = (f"tenant {tenant_id!r}: {d} already holds {' and '.join(found)}, but the running sealer has no open "
              "log for this tenant; a first message may only create a log")
    raise LogIntegrityError(f"{reason}; {_write_halt_file(d, reason)}")


def _write_halt_file(d: Path, reason: str) -> str:
    """`HALT` with the reason, fsynced, then the directory. Returns a note for
    the error message."""
    try:
        with open(d / HALT, "wb") as f:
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
    was written (it then holds no log)."""
    tfile = d / TENANT_FILE
    if _no_tenant_id(d):
        return None
    if not tfile.exists():
        if (d / LEAVES).exists() or (d / CHECKPOINTS).exists():
            raise LogIntegrityError(f"{d} holds a log but no tenant file")
    try:
        tid = tfile.read_bytes().decode("utf-8")
        expected = tenant_dir(d.parent, tid).name
    except (UnicodeDecodeError, ValueError) as exc:
        raise LogIntegrityError(f"{d}: unreadable tenant id ({exc})") from None
    if expected != d.name:
        raise LogIntegrityError(f"{d} belongs to tenant {tid!r} according to its tenant file, "
                                f"but that tenant's directory is {expected}")
    return tid


def _fsync(f) -> None:
    f.flush()
    os.fsync(f.fileno())


def _fsync_dir(path: Path) -> None:
    """Make a new directory entry durable (POSIX). Skipped on Windows, where a
    directory cannot be opened for fsync: Windows is for development only, and
    there the durability of a new entry (`HALT` included) is not guaranteed."""
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _open_append(path: Path) -> BinaryIO:
    """Unbuffered append: after a failed write no buffered bytes are left to be
    flushed behind the truncation that undoes it."""
    return open(path, "ab", buffering=0)


def _write_all(f: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = f.write(view)
        if not n:
            raise OSError("short write")
        view = view[n:]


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

    def _add(self, offset: int, rec: dict) -> None:
        """Record line `len(self) + 1`, which starts at byte `offset`."""
        self._add_offset(offset)
        self._last = rec

    def _add_offset(self, offset: int) -> None:
        """Count line `len(self) + 1` (at byte `offset`) without reading it;
        the fast open sets the last record itself."""
        if self._n % self.MARK_EVERY == 0:
            self._marks.append(offset)
        self._n += 1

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
        with open(self.path, "rb") as f:
            f.seek(self._marks[mark])
            while n < stop:
                if n == self._n - 1:
                    assert self._last is not None
                    cp = self._last
                else:
                    line = f.readline()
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
      recomputed every leaf, node and checkpoint. Anything unusual (a torn
      leaf or checkpoint line, `nodes.bin` of the wrong size, a last
      checkpoint that does not match) falls back to the full open, which
      repairs or refuses exactly as before; `fast_fallback` says why.

    `held` (a reopen, always full): what the log open before this one held. The
    files must hold exactly that, or LogChanged (module docstring).
    """

    def __init__(self, root: Path, tenant_id: str, verify: VerifyFn, *, fast: bool = False,
                 held: Held | None = None):
        self.tenant_id = tenant_id
        self._tenant_raw = _tenant_bytes(tenant_id)
        self.dir = tenant_dir(Path(root), tenant_id)
        self._verify = verify
        self.log = tile_store.DiskTree(self.dir / LEAVES, self.dir / NODES)
        self.checkpoints = CheckpointIndex(self.dir / CHECKPOINTS, self._load_stored)
        self.repaired_bytes = 0
        self.repairs: list[str] = []
        self.nodes_rebuilt = 0                   # nodes.bin hashes rewritten or cut at open (derived data)
        self._poisoned: str | None = None
        self.cut_back_failed: str | None = None
        self.vouched = True                      # False after a fast open, until verify_files passes
        self.open_mode = "full"
        self.fast_fallback: str | None = None    # why a fast open fell back to the full one
        self.index = seal_index.DocIndex(self.dir, tenant_id)   # ADR-013 Amendment 1
        self._open_dir()
        if fast and held is None:
            self._open_fast()
        else:
            self._open(held)
        self.held = self._holding()              # all of it is fsynced, here and wherever `held` is set

    # --- startup ---------------------------------------------------------------
    def _open_dir(self) -> None:
        """The tenant directory, the HALT refusal, and the tenant file."""
        new_dir = not self.dir.exists()
        self.dir.mkdir(parents=True, exist_ok=True)
        if new_dir:
            _fsync_dir(self.dir.parent)
        halt = self.dir / HALT
        if halt.exists():
            try:
                reason = halt.read_text(encoding="utf-8", errors="replace").strip()
            except OSError as exc:
                reason = f"unreadable ({exc!r})"
            raise LogIntegrityError(f"tenant {self.tenant_id!r} is halted: {halt} exists "
                                    f"({reason or 'no reason recorded'}). Check the disk and {LEAVES}, then "
                                    f"remove {HALT} to let the log open (INTERFACE.md, Operations)")
        tfile = self.dir / TENANT_FILE
        if tfile.exists() and not _no_tenant_id(self.dir):
            stored = tfile.read_bytes()
            if stored != self._tenant_raw:
                raise LogIntegrityError(f"{self.dir} belongs to tenant {stored.decode('utf-8', 'replace')!r}, "
                                        f"not {self.tenant_id!r}")
        else:   # written whole or not at all: under another name, then renamed
            tmp = self.dir / f".{TENANT_FILE}.new"
            with open(tmp, "wb") as f:
                f.write(self._tenant_raw)
                _fsync(f)
            os.replace(tmp, tfile)
            _fsync_dir(self.dir)

    @property
    def durable_size(self) -> int:
        """Leaves the last successful fsync covered: what a reopen keeps. One
        value with `held`, so the two cannot drift apart."""
        return self.held.size

    def _holding(self) -> Held:
        size, frontier = self.log.frontier()
        return Held(size, frontier, self.index.inputs_bytes, self.index.last_gap, self.index.catchup_bytes)

    def _check_held(self, held: Held) -> None:
        """Raise LogChanged, with `HALT` written, unless the files hold `held`."""
        now = self._holding()
        if now == held:
            return
        if now.size != held.size:
            what = f"{LEAVES} and {seal_index.st.INPUTS} hold {now.size} leaves,"
        elif now.frontier != held.frontier:
            what = f"{LEAVES} is"
        else:
            what = f"{seal_index.st.INPUTS if now.catchup_bytes == held.catchup_bytes else seal_index.st.CATCHUP} is"
        reason = (f"tenant {self.tenant_id!r}: {what} no longer what the open log had fsynced ({held.size} leaves with "
                  "their inputs)")
        raise LogChanged(f"{reason}; {self._write_halt(reason)}")

    def _open(self, held: Held | None = None) -> None:
        """The full open: verify everything, then repair."""
        # 1. stream the leaves and checkpoints, changing nothing: every complete
        # checkpoint is verified as the leaf stream passes its tree size.
        leaves_path = self.dir / LEAVES
        cps_path = self.dir / CHECKPOINTS
        lsize = leaves_path.stat().st_size if leaves_path.exists() else 0
        n_leaves = lsize // sealing.HASH_SIZE
        cut = "a partial leaf hash"
        # ADR-013 Amendment 1: a leaf past the last stored input was appended but its
        # input never reached the disk, so neither was fsynced: no receipt and no
        # checkpoint can cover it. It is cut with the repairs below.
        reach = self._index_precheck(n_leaves)
        if reach is not None and reach < n_leaves:
            n_leaves = reach
            cut = "leaves without a stored input (appended, never fsynced with their inputs)"
        if held is not None and n_leaves > held.size:
            n_leaves = held.size
            cut = "leaves past the last fsync (never acknowledged)"
        whole = n_leaves * sealing.HASH_SIZE
        stream = self.log.stream(n_leaves, self.dir / f".{NODES}.rebuild")
        tail, keep, tail_cp = b"", 0, None
        try:
            prev = None
            n = 0
            if cps_path.exists():
                with open(cps_path, "rb") as f:
                    while True:
                        offset = f.tell()
                        line = f.readline()
                        if not line:
                            break
                        if not line.endswith(b"\n"):
                            tail = line
                            break
                        n += 1
                        cp = self._parse_line(line[:-1], n)
                        self._verify_streamed(cp, prev, stream, n_leaves)
                        self.checkpoints._add(offset, cp)
                        prev = cp
                    keep = offset if tail else f.tell()
            # 2. a crash-torn last checkpoint line is kept only if it verifies too
            if tail:
                tail_cp = self._try_parse_line(tail, n + 1)
                if tail_cp is not None:
                    try:
                        self._verify_streamed(tail_cp, prev, stream, n_leaves)
                    except LogIntegrityError:
                        tail_cp = None
            stream.finish()
            rest = self._index_replay(tail_cp, n_leaves, held.catchup_bytes if held is not None else None)
            if held is not None:
                self._check_held(held)
        except BaseException:
            stream.abort()
            raise

        # 3. only now repair: nodes.bin (derived), a torn leaf, a torn checkpoint line
        self.nodes_rebuilt = stream.commit()
        if whole != lsize:
            with open(leaves_path, "rb") as f:
                f.seek(whole)
                torn = f.read()
            n_cut = len(torn) // sealing.HASH_SIZE
            self._quarantine(leaves_path, torn, whole, f"{n_cut} {cut}" if n_cut else cut)
        if tail:
            if tail_cp is not None:
                with _open_append(cps_path) as fa:
                    _write_all(fa, b"\n")
                    os.fsync(fa.fileno())
                self.checkpoints._add(keep, tail_cp)
                self.repairs.append(f"{CHECKPOINTS}: kept a complete, correctly signed checkpoint "
                                    f"(line {tail_cp['_line']}) that lacked its newline")
            else:
                self._quarantine(cps_path, tail, keep, "a partial checkpoint line")
        self._index_repair(rest)

        self._fsync_at_open()
        self._index_create()

    # --- the per-document index (ADR-013 Amendment 1; seal_index.py) ------------
    def _index_error(self, exc: BaseException) -> LogIntegrityError:
        return LogIntegrityError(f"tenant {self.tenant_id!r}: per-document index: {exc}")

    def _index_precheck(self, n_leaves: int) -> int | None:
        """How many leaves the stored inputs reach (None: no index yet)."""
        if not self.index.exists():
            return None
        try:
            self.index.read_header()
            last = seal_index.last_line_index(self.index.inputs_path)
        except (seal_index.IndexCorrupt, FileNotFoundError) as exc:   # any other OSError is no verdict
            raise self._index_error(exc) from None
        assert self.index.N is not None
        if n_leaves < self.index.N:
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {LEAVES} holds {n_leaves} leaves, fewer than the "
                                    f"{self.index.N} it held when the per-document index started")
        return self.index.N if last is None else max(self.index.N, last + 1)

    def _index_replay(self, tail_cp: dict | None, n_leaves: int, catchup_upto: int | None) -> dict | None:
        """Replay every checkpoint's map update against the index files (no
        writes); returns what the repairs must cut, None without an index."""
        try:
            leaves = open(self.dir / LEAVES, "rb") if (self.dir / LEAVES).exists() else None
            try:
                for cp in self.checkpoints:
                    self.index.replay_checkpoint(cp, leaves)   # type: ignore[arg-type]
                if tail_cp is not None:
                    self.index.replay_checkpoint(tail_cp, leaves)   # type: ignore[arg-type]
                if self.index.N is None:
                    return None
                if leaves is None:
                    if n_leaves:
                        raise seal_index.IndexCorrupt(f"{LEAVES} is missing")
                    return self.index.scan_rest(0, io.BytesIO(), catchup_upto)
                return self.index.scan_rest(n_leaves, leaves, catchup_upto)
            finally:
                if leaves is not None:
                    leaves.close()
        except (seal_index.IndexCorrupt, FileNotFoundError) as exc:   # any other OSError is no verdict
            raise self._index_error(exc) from None

    def _index_repair(self, rest: dict | None) -> None:
        if rest is None:
            return
        for path, keep, size, what in (
                (self.index.inputs_path, rest["inputs_keep"], rest["inputs_size"],
                 "input lines past the stored leaves, or a torn line"),
                (self.index.catchup_path, rest["catchup_keep"], rest["catchup_size"],
                 "catch-up lines past the last fsync, or a torn line"),
                (self.index.map_path, rest["map_keep"], rest["map_size"],
                 "map records past the last checkpoint (written, the checkpoint was not)")):
            if size > keep:
                with open(path, "rb") as f:
                    f.seek(keep)
                    torn = f.read()
                self._quarantine(path, torn, keep, what)

    def _index_create(self) -> None:
        """Start the index of a log that has none: leaves below the current
        size predate it (the catch-up can cover them later)."""
        if self.index.exists():
            return
        seal_index.create(self.dir, self.size)
        _fsync_dir(self.dir)
        self.index.read_header()

    def _index_fast(self, n: int) -> str | None:
        """The fast open's index load: the state as of the last checkpoint, its
        root record against the signed root, and the lines after it. Returns
        why the full open must run instead, or None."""
        idx = self.index
        if not idx.exists():
            return f"no {seal_index.st.INPUTS} yet"
        try:
            idx.read_header()
            assert idx.N is not None
            if n < idx.N:
                return f"{LEAVES} holds fewer leaves than the index started at"
            top = self.checkpoints._last
            if top is not None and top.get("scheme") == sealing.CHECKPOINT_SCHEME_V2:
                local = top.get("_local")
                if not isinstance(local, dict) or sorted(local) != list(seal_index.LOCAL_KEYS):
                    return "the last checkpoint has no local index pointers"
                idx.fwd_upto, idx.fwd_off = top["tree_size"], local["inputs_bytes"]
                idx.back_off = local["catchup_bytes"]
                idx.back_from = seal_index.line_index_before(idx.catchup_path, idx.back_off, idx.N)
                idx.applied_gap = top["map_from"] - 1 if top["map_from"] > idx.back_from else -1
                idx.root_ptr, idx.records = local["map_ptr"], local["map_records"]
                idx.size, idx.root_hash = top["map_size"], bytes.fromhex(top["map_root"])
                idx.seen_v2 = True
                idx.check_root_record()
            with open(self.dir / LEAVES, "rb") as leaves:
                rest = idx.scan_rest(n, leaves)
        except (seal_index.IndexCorrupt, OSError, ValueError, KeyError, TypeError) as exc:
            return f"the per-document index does not load ({exc})"
        if (rest["inputs_keep"], rest["catchup_keep"], rest["map_keep"], rest["forward_end"]) != (
                rest["inputs_size"], rest["catchup_size"], rest["map_size"], n):
            return "the per-document index files need a repair"
        return None

    def _fsync_at_open(self) -> None:
        # 4. the leaves and inputs a previous process appended may never have been
        # fsynced (it died between append and sync): fsync them now, inputs first
        # as in `sync`, so every leaf an open log holds is durable with its input.
        # A failure here refuses the log: retrying could report success over pages
        # the kernel dropped. The last checkpoint line is written again too.
        for path in (self.index.inputs_path, self.index.catchup_path, self.dir / LEAVES):
            if self.size == 0 or not path.exists():
                continue
            with _open_append(path) as f:          # a failed open lost nothing: it stays an OSError
                try:
                    os.fsync(f.fileno())
                except OSError as exc:
                    raise LogIntegrityError(f"tenant {self.tenant_id!r}: fsync of {path.name} at open failed "
                                            f"({exc!r}); what is on disk is unknown") from None
        self._rewrite_last_checkpoint()

    def _rewrite_last_checkpoint(self) -> None:
        """Write the last checkpoint line again, the same bytes in place, and
        fsync. After a failed fsync of `checkpoints.jsonl` the line can be
        readable from the page cache and never have reached the disk; a plain
        fsync would report success without writing it. An error stays an
        `OSError`: a retry writes the bytes again, so it can be trusted."""
        path = self.dir / CHECKPOINTS
        if not path.exists() or not path.stat().st_size:
            return
        with open(path, "r+b", buffering=0) as f:
            start = max(0, os.fstat(f.fileno()).st_size - MAX_CHECKPOINT_LINE - 1)
            f.seek(start)
            tail = f.read()
            last = tail.rfind(b"\n", 0, len(tail) - 1) + 1       # the byte after the newline before the last
            f.seek(start + last)
            _write_all(f, tail[last:])
            os.fsync(f.fileno())

    def _open_fast(self) -> None:
        """The fast open (class docstring). On disk it only fsyncs the leaves and
        inputs and writes the last checkpoint line again (`_fsync_at_open`); a
        case it does not handle goes to `_open`."""
        leaves_path = self.dir / LEAVES
        lsize = leaves_path.stat().st_size if leaves_path.exists() else 0
        if lsize == 0:
            self._open()                         # nothing to verify: the full open is as fast
            return
        why = self._load_fast(lsize)
        if why is not None:
            self.fast_fallback = why
            self.log = tile_store.DiskTree(self.dir / LEAVES, self.dir / NODES)
            self.checkpoints = CheckpointIndex(self.dir / CHECKPOINTS, self._load_stored)
            self.index = seal_index.DocIndex(self.dir, self.tenant_id)
            self._open()
            return
        self._fsync_at_open()
        self.open_mode = "fast"
        self.vouched = False

    def _load_fast(self, lsize: int) -> str | None:
        """Load size, frontier and checkpoint index without verifying them.
        Returns why the full open must run instead, or None."""
        if lsize % sealing.HASH_SIZE:
            return f"a partial leaf hash at the end of {LEAVES}"
        n = lsize // sealing.HASH_SIZE
        nodes_path = self.dir / NODES
        nsize = nodes_path.stat().st_size if nodes_path.exists() else -1
        if nsize != tile_store.interior_count(n) * sealing.HASH_SIZE:
            return f"{NODES} does not match {LEAVES} in size"
        cps_path = self.dir / CHECKPOINTS
        if cps_path.exists():
            last_start, line = None, b""
            with open(cps_path, "rb") as f:
                pos, line_start = 0, 0
                while chunk := f.read(tile_store.READ_CHUNK):
                    i = chunk.find(b"\n")
                    while i != -1:
                        self.checkpoints._add_offset(line_start)
                        last_start, line_start = line_start, pos + i + 1
                        i = chunk.find(b"\n", i + 1)
                    pos += len(chunk)
                if line_start != pos:
                    return f"a {CHECKPOINTS} line without its newline"
                if last_start is not None:
                    f.seek(last_start)
                    line = f.read(pos - last_start)
            if last_start is not None:
                try:
                    last = self._load_stored(line[:-1], len(self.checkpoints))
                except LogIntegrityError as exc:
                    return f"the last checkpoint does not load ({exc})"
                if last["tree_size"] > n:
                    return f"the last checkpoint covers {last['tree_size']} leaves, {LEAVES} holds {n}"
                self.checkpoints._last = last
        try:
            # The frontier in memory is right whatever `nodes.bin` holds, so a reopen can compare with it:
            # up to the last checkpoint by its signed root, after it from the leaves themselves.
            top = self.checkpoints._last
            if top is not None:
                self.log.load_frontier(top["tree_size"])
                if self.log.root().hex() != top["root_hash"]:
                    return f"the last checkpoint's root does not match {NODES}"
            self.log.load_leaves(n)
        except (tile_store.TreeReadError, sealing.ProofError) as exc:
            return f"reading the tree failed ({exc})"
        return self._index_fast(n)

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
        stream = tile_store.TreeStream(scratch, job.size, None, on_chunk=chunk)
        replay: seal_index.DocIndex | None = None
        leaves_f: BinaryIO | None = None
        try:
            replay = self.index.fresh() if self.index.exists() else seal_index.DocIndex(self.dir, self.tenant_id)
            prev: dict | None = None
            if job.checkpoints:
                with open(self.dir / CHECKPOINTS, "rb") as f:
                    for n in range(1, job.checkpoints + 1):
                        line = f.readline(MAX_CHECKPOINT_LINE + 1)
                        if len(line) > MAX_CHECKPOINT_LINE:
                            return VerifyResult(False, "log", f"{who}: {CHECKPOINTS} line {n} is longer than "
                                                              f"{MAX_CHECKPOINT_LINE} bytes")
                        if not line.endswith(b"\n"):
                            return VerifyResult(False, "log", f"{who}: {CHECKPOINTS} line {n} is gone")
                        cp = self._parse_line(line[:-1], n)
                        self._check_signed(cp)
                        if prev is not None and (cp["tree_size"] < prev["tree_size"]
                                                 or cp["time_ms"] < prev["time_ms"]):
                            return VerifyResult(False, "log", f"{who}: checkpoint {n} goes backwards")
                        if cp["tree_size"] > job.size:
                            return VerifyResult(False, "log", f"{who}: checkpoint {n} covers {cp['tree_size']} "
                                                              f"leaves, the log held {job.size}")
                        stream.advance_to(cp["tree_size"])
                        if scratch.root().hex() != cp["root_hash"]:
                            return VerifyResult(False, "log", f"{who}: stored leaves do not match checkpoint {n} "
                                                              f"(tree_size {cp['tree_size']})")
                        if leaves_f is None:
                            leaves_f = open(self.dir / LEAVES, "rb")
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
        except OSError as exc:
            return VerifyResult(False, "error", f"{who}: reading the log failed ({exc!r})")
        finally:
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

    def _verify_streamed(self, cp: dict, prev: dict | None, stream: tile_store.TreeStream, n_leaves: int) -> None:
        """Advance the leaf stream to `cp`'s tree size, then run every check a
        stored checkpoint must pass."""
        size = cp.get("tree_size")
        if isinstance(size, int) and not isinstance(size, bool):
            if size > n_leaves:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: {LEAVES} holds {n_leaves} leaves, "
                                        f"but checkpoint {cp['_line']} covers {size}")
            if size >= stream.tree.size:
                stream.advance_to(size)
        self._validate(cp, prev)

    def _quarantine(self, path: Path, torn: bytes, keep: int, what: str) -> None:
        q = path.with_name(f"{path.name}.torn-{time.time_ns()}")
        with open(q, "xb") as f:
            f.write(torn)
            _fsync(f)
        _fsync_dir(self.dir)
        with open(path, "r+b") as f:
            f.truncate(keep)
            _fsync(f)
        self.repaired_bytes += len(torn)
        self.repairs.append(f"{path.name}: {what} ({len(torn)} bytes) moved to {q.name}")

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
        return {**body, "_body": body_bytes, "_sig": sig, "_line": n, "_local": rec.get("local")}

    def _load_stored(self, line: bytes, n: int) -> dict:
        """A stored checkpoint line read back after open (CheckpointIndex):
        parsed and its form, tenant and signature checked again."""
        cp = self._parse_line(line, n)
        self._check_signed(cp)
        return cp

    def _check_signed(self, cp: dict) -> None:
        """Canonical form, tenant, signature and store of one checkpoint."""
        n = cp["_line"]
        who = f"tenant {self.tenant_id!r}: checkpoint {n}"
        try:
            rebuilt = sealing.checkpoint_body_of({k: v for k, v in cp.items() if not k.startswith("_")})
        except (KeyError, ValueError, TypeError) as exc:
            raise LogIntegrityError(f"{who} malformed ({exc})") from None
        if rebuilt != cp["_body"] or cp.get("scheme") not in sealing.CHECKPOINT_SCHEMES:
            raise LogIntegrityError(f"{who} is not in canonical form")
        if cp["tenant_id"] != self.tenant_id:
            raise LogIntegrityError(f"{who} names tenant {cp['tenant_id']!r}")
        if not self._verify(cp["key_id"], cp["_body"], cp["_sig"]):
            raise LogIntegrityError(f"{who} signature does not verify")
        if cp["store"] != STORE_KIND:
            raise LogIntegrityError(f"{who} claims store {cp['store']!r}, but this store is {STORE_KIND!r}")

    def _validate(self, cp: dict, prev: dict | None) -> None:
        """Every check a stored checkpoint must pass, at load and before a write."""
        self._check_signed(cp)
        n = cp["_line"]
        who = f"tenant {self.tenant_id!r}: checkpoint {n}"
        if prev is not None and (cp["tree_size"] < prev["tree_size"] or cp["time_ms"] < prev["time_ms"]):
            raise LogIntegrityError(f"{who} goes backwards")
        if cp["tree_size"] > self.size:
            raise LogIntegrityError(f"{who} covers {cp['tree_size']} leaves, the log holds {self.size}")
        if self.log.root(cp["tree_size"]).hex() != cp["root_hash"]:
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
        """fsync `leaves.bin`; on success `held`, and with it `durable_size`,
        takes what the log holds.
        `write_checkpoint` calls it before writing, and WP-2b calls it after
        each batch, before acknowledging. A failure poisons the log
        (`LogPoisoned`, the OSError as its cause) and cuts `leaves.bin` back
        to `durable_size` (see `_cut_back_unsynced`)."""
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
        self.held = self._holding()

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
            with open(self.dir / LEAVES, "r+b") as f:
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
            n = int((self.dir / PUBLISHED).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            return None
        return n if n >= 0 else None

    def write_published(self, n: int) -> None:
        """Replace the `published` file (temp file + rename, no fsync: losing
        it only republishes). Raises OSError."""
        tmp = self.dir / f".{PUBLISHED}.tmp"
        tmp.write_text(f"{int(n)}\n", encoding="ascii")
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
        new_file = not path.exists()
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
        self._inputs_pending = (0, 0, -1)
        if idx.N is None:
            return lambda exc: None
        data, gap = idx.encode_inputs(self.size, inputs)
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
        self._inputs_pending = (len(inputs), len(data), gap)

        def undo(exc: BaseException) -> None:
            with open(idx.inputs_path, "r+b", buffering=0) as f:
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
        accepted lines are fsynced before this returns; the next checkpoint
        applies them to the map."""
        self._check_writable()
        idx = self.index
        if idx.N is None:
            raise ValueError("this log has no per-document index")
        out: list[str] = []
        lines: list[bytes] = []
        frontier = idx.frontier
        with open(self.dir / LEAVES, "rb") as leaves:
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
        new_file = not path.exists()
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
        self.held = self.held._replace(catchup_bytes=idx.catchup_bytes)   # fsynced above; the leaves may not be yet
        return out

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
        new_file = not path.exists()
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

    def prepare_checkpoint(self) -> "seal_index.Prepared | None":
        """The map update the next checkpoint signs (None: no index, v1).
        Raises MapMismatch when what it reads was changed on disk."""
        self._check_writable()
        if self.index.N is None:
            return None
        try:
            return self.index.prepare(self.size, self.log.checked_leaves)
        except (seal_index.IndexCorrupt, tile_store.TreeReadError, FileNotFoundError) as exc:
            raise MapMismatch(str(self._index_error(exc))) from None
        except OSError as exc:
            raise self._index_error(exc) from None

    def write_checkpoint(self, body: bytes, sig: bytes, prep: "seal_index.Prepared | None" = None) -> dict:
        """Persist a signed checkpoint. It must pass exactly the checks a stored
        checkpoint passes at load (canonical form, tenant, signature, store,
        order, root over the stored leaves); otherwise ValueError and nothing
        is written. The leaves it covers are fsynced first, so a checkpoint on
        disk never covers leaves that are not.

        A write that fails is undone (as in `append`). Any fsync failure, and
        any failure once the line is written, poisons the log (`LogPoisoned`):
        the line may or may not be on disk, and the next start decides by
        re-verifying it."""
        self._check_writable()
        try:
            rec: dict[str, Any] = {"body": body.decode("ascii"), "sig": sig.hex()}
            if prep is not None:
                rec["local"] = prep.local
            line = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode("ascii")
            cp = self._parse_line(line, len(self.checkpoints) + 1)
            self._validate(cp, self.last_checkpoint)
            self._match_prepared(cp, prep)
        except (LogIntegrityError, ValueError, AttributeError) as exc:
            raise ValueError(f"refusing to write the checkpoint: {exc}") from None
        self.sync()
        if prep is not None:
            self._write_map(prep)
        path = self.dir / CHECKPOINTS
        new_file = not path.exists()
        with _open_append(path) as f:
            start = os.fstat(f.fileno()).st_size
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
        self.checkpoints._add(start, cp)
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
            if prep.tree_size != self.size:
                raise ValueError("the prepared map update is stale")
        else:
            if prep is not None:
                raise ValueError("a v1 checkpoint carries no map update")
            if self.index.seen_v2:
                raise ValueError("a v1 checkpoint after a v2 checkpoint")
