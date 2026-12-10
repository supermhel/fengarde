"""WS-10 sealer: per-tenant log storage in a local append-only directory
(ADR-013 WP-2a, owner answer 3).

Layout, one directory per tenant under the store root:

    <root>/<sha256(tenant)[:32]>/tenant        the tenant id, UTF-8 bytes (the
                                               directory name is a hash, so no
                                               tenant id can escape the root or
                                               collide on a case-insensitive
                                               file system)
    <root>/<...>/leaves.bin                    32-byte leaf hashes, appended in order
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
Opening a log fsyncs `leaves.bin`, so every leaf an open log holds is
`durable_size` (an fsync that fails at open refuses the log).
Before each write the file size must equal what the in-memory tree expects.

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
import json
import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Callable

from shared import sealing

STORE_KIND = "local"
WARNING = sealing.LOCAL_STORE_WARNING

LEAVES = "leaves.bin"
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


class LogPoisoned(LogIntegrityError):
    """A write failed and the file could not be restored to its last good size,
    or the file changed underneath the log. The log refuses further writes
    until it is reopened, which re-verifies it."""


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


def read_tenant_id(d: Path) -> str | None:
    """The tenant id stored in a tenant directory, checked against the
    directory's name. None for a directory a crash left before its tenant file
    was written (it then holds no log)."""
    tfile = d / TENANT_FILE
    if not tfile.exists():
        if (d / LEAVES).exists() or (d / CHECKPOINTS).exists():
            raise LogIntegrityError(f"{d} holds a log but no tenant file")
        return None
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


class TenantLog:
    """One tenant's Merkle log on disk plus its in-memory tree.

    Not thread-safe: one writer per tenant log, one process per store root.
    """

    def __init__(self, root: Path, tenant_id: str, verify: VerifyFn):
        self.tenant_id = tenant_id
        self._tenant_raw = _tenant_bytes(tenant_id)
        self.dir = tenant_dir(Path(root), tenant_id)
        self._verify = verify
        self.log = sealing.MerkleLog()
        self.checkpoints: list[dict] = []
        self.repaired_bytes = 0
        self.repairs: list[str] = []
        self._poisoned: str | None = None
        self.durable_size = 0                    # leaves the last successful fsync of leaves.bin covered
        self.cut_back_failed: str | None = None
        self._open()

    # --- startup ---------------------------------------------------------------
    def _open(self) -> None:
        new_dir = not self.dir.exists()
        self.dir.mkdir(parents=True, exist_ok=True)
        if new_dir:
            _fsync_dir(self.dir.parent)
        tfile = self.dir / TENANT_FILE
        if tfile.exists():
            stored = tfile.read_bytes()
            if stored != self._tenant_raw:
                raise LogIntegrityError(f"{self.dir} belongs to tenant {stored.decode('utf-8', 'replace')!r}, "
                                        f"not {self.tenant_id!r}")
        else:
            with open(tfile, "xb") as f:
                f.write(self._tenant_raw)
                _fsync(f)
            _fsync_dir(self.dir)
        halt = self.dir / HALT
        if halt.exists():
            try:
                reason = halt.read_text(encoding="utf-8", errors="replace").strip()
            except OSError as exc:
                reason = f"unreadable ({exc!r})"
            raise LogIntegrityError(f"tenant {self.tenant_id!r} is halted: {halt} exists "
                                    f"({reason or 'no reason recorded'}). Check the disk and {LEAVES}, then "
                                    f"remove {HALT} to let the log open (INTERFACE.md, Operations)")

        # 1. read, without changing anything
        leaves_path = self.dir / LEAVES
        data = leaves_path.read_bytes() if leaves_path.exists() else b""
        cps_path = self.dir / CHECKPOINTS
        cps_data = cps_path.read_bytes() if cps_path.exists() else b""
        keep = cps_data.rfind(b"\n") + 1
        records = [self._parse_line(line, n) for n, line in enumerate(cps_data[:keep].split(b"\n")[:-1], 1)]
        tail = cps_data[keep:]
        covered = records[-1]["tree_size"] if records else 0
        whole = len(data) - len(data) % sealing.HASH_SIZE
        if whole < covered * sealing.HASH_SIZE:
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {LEAVES} holds {whole // 32} leaves, "
                                    f"but checkpoint covers {covered}")
        for i in range(0, whole, sealing.HASH_SIZE):
            self.log.append_hash(data[i:i + sealing.HASH_SIZE])

        # 2. verify every complete checkpoint (raises LogIntegrityError)
        prev = None
        for cp in records:
            self._validate(cp, prev)
            prev = cp

        # 3. only now repair a crash-torn tail
        if whole != len(data):
            self._quarantine(leaves_path, data[whole:], whole, "a partial leaf hash")
        if tail:
            tail_cp = self._try_parse_line(tail, len(records) + 1)
            if tail_cp is not None:
                try:
                    self._validate(tail_cp, prev)
                except LogIntegrityError:
                    tail_cp = None
            if tail_cp is not None:
                with _open_append(cps_path) as f:
                    _write_all(f, b"\n")
                    os.fsync(f.fileno())
                records.append(tail_cp)
                self.repairs.append(f"{CHECKPOINTS}: kept a complete, correctly signed checkpoint "
                                    f"(line {tail_cp['_line']}) that lacked its newline")
            else:
                self._quarantine(cps_path, tail, keep, "a partial checkpoint line")
        self.checkpoints = records

        # 4. the leaves a previous process appended may never have been fsynced
        # (it died between append and sync): fsync them now, so every leaf an
        # open log holds is durable. A failure here refuses the log: retrying
        # could report success over pages the kernel dropped.
        if self.size:
            try:
                with _open_append(leaves_path) as f:
                    os.fsync(f.fileno())
            except OSError as exc:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: fsync of {LEAVES} at open failed ({exc!r}); "
                                        "what is on disk is unknown") from None
        self.durable_size = self.size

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
        except (ValueError, KeyError, TypeError) as exc:      # UnicodeError is a ValueError
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {CHECKPOINTS} line {n} unreadable ({exc})") from None
        return {**body, "_body": body_bytes, "_sig": sig, "_line": n}

    def _validate(self, cp: dict, prev: dict | None) -> None:
        """Every check a stored checkpoint must pass, at load and before a write."""
        n = cp["_line"]
        who = f"tenant {self.tenant_id!r}: checkpoint {n}"
        try:
            rebuilt = sealing.checkpoint_body(
                tenant_id=cp["tenant_id"], kind=cp["kind"], store=cp["store"], tree_size=cp["tree_size"],
                root_hash=cp["root_hash"], time_ms=cp["time_ms"], key_id=cp["key_id"])
        except (KeyError, ValueError, TypeError) as exc:
            raise LogIntegrityError(f"{who} malformed ({exc})") from None
        if rebuilt != cp["_body"] or cp.get("scheme") != sealing.CHECKPOINT_SCHEME:
            raise LogIntegrityError(f"{who} is not in canonical form")
        if cp["tenant_id"] != self.tenant_id:
            raise LogIntegrityError(f"{who} names tenant {cp['tenant_id']!r}")
        if not self._verify(cp["key_id"], cp["_body"], cp["_sig"]):
            raise LogIntegrityError(f"{who} signature does not verify")
        if cp["store"] != STORE_KIND:
            raise LogIntegrityError(f"{who} claims store {cp['store']!r}, but this store is {STORE_KIND!r}")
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
        """fsync `leaves.bin`; on success `durable_size` becomes `size`.
        `write_checkpoint` calls it before writing, and WP-2b calls it after
        each batch, before acknowledging. A failure poisons the log
        (`LogPoisoned`, the OSError as its cause) and cuts `leaves.bin` back
        to `durable_size` (see `_cut_back_unsynced`)."""
        self._check_writable()
        if self.size == 0:
            return
        try:
            with self._poison_on_error(f"fsync of {LEAVES}"):
                with _open_append(self.dir / LEAVES) as f:
                    os.fsync(f.fileno())
        except LogPoisoned as exc:
            self._cut_back_unsynced()
            raise LogPoisoned(self._poisoned) from exc.__cause__
        self.durable_size = self.size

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
        try:
            with open(self.dir / HALT, "wb") as f:
                f.write(reason.encode("utf-8") + b"\n")
                _fsync(f)
            _fsync_dir(self.dir)
        except OSError as exc:
            return (f"writing {HALT} failed too ({exc!r}), so it may not survive a restart: an operator must check "
                    f"the disk and {LEAVES} before the sealer starts again")
        return f"{HALT} written: the log refuses to open until an operator removes it"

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

    def append(self, leaf_hashes: list[bytes]) -> list[int]:
        """Append leaf hashes (in order); returns their leaf indexes. Written
        (not yet fsynced) before the in-memory tree changes, and undone if the
        write fails, so the tree and the file never disagree."""
        for h in leaf_hashes:
            if not isinstance(h, bytes) or len(h) != sealing.HASH_SIZE:
                raise ValueError("leaf hash must be 32 bytes")
        if not leaf_hashes:
            return []
        self._check_writable()
        expected = self.size * sealing.HASH_SIZE
        path = self.dir / LEAVES
        new_file = not path.exists()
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
                raise
        if new_file:
            with self._poison_on_error(f"fsync of the directory entry for a new {LEAVES}"):
                _fsync_dir(self.dir)
        return [self.log.append_hash(h) for h in leaf_hashes]

    def write_checkpoint(self, body: bytes, sig: bytes) -> dict:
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
            line = json.dumps({"body": body.decode("ascii"), "sig": sig.hex()}, separators=(",", ":")).encode("ascii")
            cp = self._parse_line(line, len(self.checkpoints) + 1)
            self._validate(cp, self.last_checkpoint)
        except (LogIntegrityError, ValueError, AttributeError) as exc:
            raise ValueError(f"refusing to write the checkpoint: {exc}") from None
        self.sync()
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
        self.checkpoints.append(cp)
        return cp
