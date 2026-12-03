"""WS-10 sealer: per-tenant log storage in a local append-only directory
(ADR-013 WP-2a, owner answer 3).

Layout, one directory per tenant under the store root:

    <root>/<sha256(tenant)[:32]>/tenant        the tenant id (the directory name
                                               is a hash, so no tenant id can
                                               escape the root or collide on a
                                               case-insensitive file system)
    <root>/<...>/leaves.bin                    32-byte leaf hashes, appended in order
    <root>/<...>/checkpoints.jsonl             one signed checkpoint per line:
                                               {"body": <canonical JSON text>, "sig": <hex>}

Files are only ever opened for append. The one exception is crash recovery: a
partial leaf hash (fewer than 32 bytes) at the end of `leaves.bin`, which no
checkpoint can cover, is cut back to the last whole leaf.

This store is **local, not write-once**: anyone with write access to the host
can rewrite these files. Opening a log re-checks every stored checkpoint (its
signature, and that its root matches the stored leaves), so a rewrite that does
not also re-sign is refused at startup. A host admin who holds the key can
rewrite both. That is exactly the owner's warning,
`shared.sealing.LOCAL_STORE_WARNING`; the object-lock store (WP-6) closes it.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Callable

from shared import sealing

STORE_KIND = "local"
WARNING = sealing.LOCAL_STORE_WARNING

LEAVES = "leaves.bin"
CHECKPOINTS = "checkpoints.jsonl"
TENANT_FILE = "tenant"

#: verify(key_id, body_bytes, signature) -> bool
VerifyFn = Callable[[str, bytes, bytes], bool]


class LogIntegrityError(RuntimeError):
    """The stored log does not match its own signed checkpoints. The sealer
    must not start on it: appending would extend a tampered or corrupt log."""


def tenant_dir(root: Path, tenant_id: str) -> Path:
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("tenant_id must be a non-empty string")
    return root / hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:32]


def _fsync(f) -> None:
    f.flush()
    os.fsync(f.fileno())


class TenantLog:
    """One tenant's Merkle log on disk plus its in-memory tree.

    Not thread-safe: the sealer has one writer per tenant log (ADR-013).
    """

    def __init__(self, root: Path, tenant_id: str, verify: VerifyFn):
        self.tenant_id = tenant_id
        self.dir = tenant_dir(Path(root), tenant_id)
        self._verify = verify
        self.log = sealing.MerkleLog()
        self.checkpoints: list[dict] = []
        self.repaired_bytes = 0
        self._open()

    # --- startup ---------------------------------------------------------------
    def _open(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tfile = self.dir / TENANT_FILE
        if tfile.exists():
            stored = tfile.read_text(encoding="utf-8")
            if stored != self.tenant_id:
                raise LogIntegrityError(f"{self.dir} belongs to tenant {stored!r}, not {self.tenant_id!r}")
        else:
            with open(tfile, "x", encoding="utf-8") as f:
                f.write(self.tenant_id)
                _fsync(f)

        leaves_path = self.dir / LEAVES
        data = leaves_path.read_bytes() if leaves_path.exists() else b""
        cps = self._read_checkpoints()
        covered = cps[-1]["tree_size"] if cps else 0
        whole = len(data) - len(data) % sealing.HASH_SIZE
        if whole < covered * sealing.HASH_SIZE:
            raise LogIntegrityError(f"tenant {self.tenant_id!r}: {LEAVES} holds {whole // 32} leaves, "
                                    f"but checkpoint covers {covered}")
        if whole != len(data):
            # A crash mid-append left a partial hash no checkpoint covers: cut it.
            self.repaired_bytes += len(data) - whole
            with open(leaves_path, "r+b") as f:
                f.truncate(whole)
                _fsync(f)
            data = data[:whole]
        for i in range(0, len(data), sealing.HASH_SIZE):
            self.log.append_hash(data[i:i + sealing.HASH_SIZE])
        self._check_checkpoints(cps)
        self.checkpoints = cps

    def _read_checkpoints(self) -> list[dict]:
        path = self.dir / CHECKPOINTS
        if not path.exists():
            return []
        out = []
        data = path.read_bytes()
        keep = data.rfind(b"\n") + 1
        if keep != len(data):
            # The last line has no newline: a crash mid-write. It was never
            # acknowledged as written, so it is cut, not trusted (and the next
            # checkpoint must not be glued onto it).
            self.repaired_bytes += len(data) - keep
            with open(path, "r+b") as f:
                f.truncate(keep)
                _fsync(f)
            data = data[:keep]
        lines = data.decode("utf-8").split("\n")[:-1]
        for n, line in enumerate(lines, 1):
            try:
                rec = json.loads(line)
                body_text, sig = rec["body"], bytes.fromhex(rec["sig"])
                body = json.loads(body_text)
            except (ValueError, KeyError, TypeError) as exc:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: {CHECKPOINTS} line {n} unreadable ({exc})") from None
            out.append({**body, "_body": body_text.encode("ascii"), "_sig": sig, "_line": n})
        return out

    def _check_checkpoints(self, cps: list[dict]) -> None:
        prev_size, prev_time = 0, -1
        for cp in cps:
            n = cp["_line"]
            try:
                rebuilt = sealing.checkpoint_body(
                    tenant_id=cp["tenant_id"], kind=cp["kind"], store=cp["store"], tree_size=cp["tree_size"],
                    root_hash=cp["root_hash"], time_ms=cp["time_ms"], key_id=cp["key_id"])
            except (KeyError, ValueError, TypeError) as exc:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: checkpoint {n} malformed ({exc})") from None
            if rebuilt != cp["_body"] or cp.get("scheme") != sealing.CHECKPOINT_SCHEME:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: checkpoint {n} is not in canonical form")
            if cp["tenant_id"] != self.tenant_id:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: checkpoint {n} names tenant {cp['tenant_id']!r}")
            if not self._verify(cp["key_id"], cp["_body"], cp["_sig"]):
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: checkpoint {n} signature does not verify")
            if cp["tree_size"] < prev_size or cp["time_ms"] < prev_time:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: checkpoint {n} goes backwards")
            if self.log.root(cp["tree_size"]).hex() != cp["root_hash"]:
                raise LogIntegrityError(f"tenant {self.tenant_id!r}: stored leaves do not match checkpoint {n} "
                                        f"(tree_size {cp['tree_size']})")
            prev_size, prev_time = cp["tree_size"], cp["time_ms"]

    # --- writes ----------------------------------------------------------------
    @property
    def size(self) -> int:
        return self.log.size

    @property
    def last_checkpoint(self) -> dict | None:
        return self.checkpoints[-1] if self.checkpoints else None

    def append(self, leaf_hashes: list[bytes]) -> list[int]:
        """Append leaf hashes (in order); returns their leaf indexes. Written
        (not yet fsynced) before the in-memory tree changes, so the tree never
        holds a leaf the file lacks."""
        for h in leaf_hashes:
            if not isinstance(h, bytes) or len(h) != sealing.HASH_SIZE:
                raise ValueError("leaf hash must be 32 bytes")
        if not leaf_hashes:
            return []
        with open(self.dir / LEAVES, "ab") as f:
            f.write(b"".join(leaf_hashes))
            f.flush()
        return [self.log.append_hash(h) for h in leaf_hashes]

    def write_checkpoint(self, body: bytes, sig: bytes) -> dict:
        """Persist a signed checkpoint. The leaves it covers are fsynced first,
        so a checkpoint on disk never covers leaves that are not."""
        cp = json.loads(body)
        if cp.get("tenant_id") != self.tenant_id:
            raise ValueError("checkpoint names another tenant")
        if cp.get("tree_size", -1) > self.size:
            raise ValueError("checkpoint covers leaves the log does not hold")
        with open(self.dir / LEAVES, "ab") as f:
            _fsync(f)
        line = json.dumps({"body": body.decode("ascii"), "sig": sig.hex()}, separators=(",", ":"))
        with open(self.dir / CHECKPOINTS, "a", encoding="utf-8", newline="\n") as f:
            f.write(line + "\n")
            _fsync(f)
        rec = {**cp, "_body": body, "_sig": sig, "_line": len(self.checkpoints) + 1}
        self.checkpoints.append(rec)
        return rec
