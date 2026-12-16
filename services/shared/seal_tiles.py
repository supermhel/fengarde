"""Read-only access to WS-10's tile store (ADR-013 WP-4): inclusion and
consistency proofs for the evidence package, without the sealer.

ADR-013 decision 1: proofs are computed from the log's tiles (hashes only, no
secret), which WS-10 writes and WS-3 reads read-only. This module is that read
side. It never writes, never takes WS-10's store lock, and trusts nothing it
reads: a proof built from a changed `leaves.bin` or `nodes.bin` fails against
the signed root in the verifier, it cannot make a false one pass.

Layout (written by `services/ws10-sealer/log_store.py` and `tile_store.py`):

    <root>/<sha256(tenant)[:32]>/tenant       the tenant id (UTF-8)
    <root>/<...>/leaves.bin                   32-byte leaf hashes in order
    <root>/<...>/nodes.bin                    every complete interior subtree hash,
                                              at :func:`node_offset`

`interior_count` and `node_offset` are the layout itself: WS-10's tile store
imports them from here, so writer and reader cannot drift apart.

Standard library only.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO

from shared import sealing

H = sealing.HASH_SIZE
TENANT_DIR_HEX = 32
LEAVES = "leaves.bin"
NODES = "nodes.bin"
TENANT_FILE = "tenant"


class TileError(OSError):
    """The tile store cannot answer: no log for the tenant, a file missing or
    shorter than the requested tree, or a tenant file that does not match."""


def interior_count(n: int) -> int:
    """How many interior nodes `nodes.bin` holds for `n` leaves."""
    return n - bin(n).count("1")


def node_offset(h: int, i: int) -> int:
    """Byte offset in `nodes.bin` of the interior node of height `h` (>= 1)
    and index `i`. The node is completed by leaf number `k = (i + 1) * 2**h`,
    together with the nodes of heights 1..tz(k) above that leaf (tz = trailing
    zero bits), written lowest first; the highest is the last node stored."""
    k = (i + 1) << h
    tz = (k & -k).bit_length() - 1
    return (interior_count(k) - 1 - (tz - h)) * H


def tenant_dir_name(tenant_id: str) -> str:
    """The tenant's directory name under the store root."""
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("tenant_id must be a non-empty string")
    return hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:TENANT_DIR_HEX]


class TileReader:
    """One tenant's tree, read from WS-10's files. Every call opens the files
    read-only and closes them again; the files may grow meanwhile (WS-10
    appends), which never changes a node of a tree size already written."""

    def __init__(self, root: str | Path, tenant_id: str):
        self.dir = Path(root) / tenant_dir_name(tenant_id)
        self.tenant_id = tenant_id
        tfile = self.dir / TENANT_FILE
        try:
            stored = tfile.read_bytes().decode("utf-8")
        except FileNotFoundError:
            raise TileError(f"no sealing log for tenant {tenant_id!r} under {root}") from None
        except (OSError, UnicodeDecodeError) as exc:
            raise TileError(f"tenant file unreadable: {type(exc).__name__}") from None
        if stored != tenant_id:
            raise TileError("the tenant file does not name this tenant")

    def size(self) -> int:
        """Leaves currently in `leaves.bin` (whole hashes only)."""
        try:
            return (self.dir / LEAVES).stat().st_size // H
        except OSError as exc:
            raise TileError(f"{LEAVES} unreadable: {type(exc).__name__}") from None

    def _node(self, leaves: BinaryIO, nodes: BinaryIO | None, h: int, i: int) -> bytes:
        f, off = (leaves, i * H) if h == 0 else (nodes, node_offset(h, i))
        if f is None:
            raise TileError(f"{NODES} is missing")
        f.seek(off)
        b = f.read(H)
        if len(b) != H:
            raise TileError(f"hash (height {h}, index {i}) is missing from its file")
        return b

    def _mth(self, leaves: BinaryIO, nodes: BinaryIO | None, lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 0:
            return sealing.EMPTY_ROOT
        if n & (n - 1) == 0 and lo % n == 0:
            return self._node(leaves, nodes, n.bit_length() - 1, lo // n)
        k = sealing._split(n)
        return sealing.node_hash(self._mth(leaves, nodes, lo, lo + k), self._mth(leaves, nodes, lo + k, hi))

    def _open(self) -> tuple[BinaryIO, BinaryIO | None]:
        try:
            leaves = open(self.dir / LEAVES, "rb")
        except OSError as exc:
            raise TileError(f"{LEAVES} unreadable: {type(exc).__name__}") from None
        try:
            nodes: BinaryIO | None = open(self.dir / NODES, "rb")
        except FileNotFoundError:
            nodes = None
        except OSError as exc:
            leaves.close()
            raise TileError(f"{NODES} unreadable: {type(exc).__name__}") from None
        return leaves, nodes

    def _check(self, tree_size: int) -> None:
        if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 0:
            raise TileError(f"tree size {tree_size!r} is not a size")
        if tree_size > self.size():
            raise TileError(f"tree size {tree_size} is beyond the {self.size()} leaves on disk")

    def root(self, tree_size: int) -> bytes:
        self._check(tree_size)
        leaves, nodes = self._open()
        try:
            return self._mth(leaves, nodes, 0, tree_size)
        finally:
            leaves.close()
            if nodes is not None:
                nodes.close()

    def leaf_hash_at(self, index: int) -> bytes:
        self._check(index + 1 if isinstance(index, int) and not isinstance(index, bool) else -1)
        leaves, nodes = self._open()
        try:
            return self._node(leaves, nodes, 0, index)
        finally:
            leaves.close()
            if nodes is not None:
                nodes.close()

    def inclusion_proof(self, index: int, tree_size: int) -> list[bytes]:
        """RFC 9162 PATH(index, D[tree_size])."""
        self._check(tree_size)
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < tree_size:
            raise TileError(f"leaf index {index!r} out of range for size {tree_size}")
        leaves, nodes = self._open()
        try:
            return self._path(leaves, nodes, index, 0, tree_size)
        finally:
            leaves.close()
            if nodes is not None:
                nodes.close()

    def _path(self, leaves: BinaryIO, nodes: BinaryIO | None, m: int, lo: int, hi: int) -> list[bytes]:
        n = hi - lo
        if n == 1:
            return []
        k = sealing._split(n)
        if m < k:
            return self._path(leaves, nodes, m, lo, lo + k) + [self._mth(leaves, nodes, lo + k, hi)]
        return self._path(leaves, nodes, m - k, lo + k, hi) + [self._mth(leaves, nodes, lo, lo + k)]
