"""WS-10 sealer: one tenant's Merkle tree kept on disk (the sealer's tile store,
ADR-013; replaces the in-memory `shared.sealing.MerkleLog` inside `log_store`).

Two files in the tenant's directory hold every hash of the tree:

    leaves.bin   the 32-byte leaf hashes in order (the log itself, unchanged)
    nodes.bin    the 32-byte hash of every complete, aligned interior subtree
                 (height >= 1), in the order the appends complete them

`nodes.bin` holds `n - popcount(n)` hashes for `n` leaves, and the node of
height `h` and index `i` (leaves `[i * 2**h, (i + 1) * 2**h)`) sits at a fixed,
computable offset (:func:`node_offset`). A root, inclusion proof or consistency
proof for any tree size therefore needs O(log n) reads of 32 bytes. In memory
the tree keeps only its right frontier: one hash per set bit of the size, so
O(log n) hashes however many leaves the log holds.

`nodes.bin` is derived data. It is never fsynced and never trusted: opening a
log streams `leaves.bin` once (in 1 MiB reads), recomputes every node, compares
it with `nodes.bin`, and rebuilds `nodes.bin` from the first node that does not
match (a crash, a truncation, a rewrite, or a log written before this store).
The rebuilt tail is written to a temporary file while the log is verified and
only moved into place once every checkpoint has verified, so a log that is
refused is left as it was found. Proofs are computed from `nodes.bin`; a
verifier checks them against signed roots, so a changed `nodes.bin` can make a
proof fail, never make a false one pass.

Not thread-safe: one writer per tenant log (ws10's design).
"""
from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Callable

from shared import seal_tiles, sealing

from tail_file import no_follow

H = sealing.HASH_SIZE
READ_CHUNK = 1 << 20                      # leaves.bin is streamed 1 MiB at a time


class TreeReadError(OSError):
    """A hash the tree needs is missing from its file, or the hashes read are
    not those of the tree in memory (a file was cut, replaced or changed
    underneath the open log)."""


# The layout is shared with WS-3's read-only reader (ADR-013 WP-4,
# shared/seal_tiles.py), so the writer and the reader cannot drift apart.
interior_count = seal_tiles.interior_count
node_offset = seal_tiles.node_offset


def _open_or_none(path: Path) -> BinaryIO | None:
    try:
        return open(path, "rb", opener=no_follow)
    except FileNotFoundError:
        return None


def _write_all(f: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = f.write(view)
        if not n:
            raise OSError("short write")
        view = view[n:]


class _Reader:
    def __init__(self, leaves: BinaryIO | None, nodes: BinaryIO | None):
        self.leaves, self.nodes = leaves, nodes

    def node(self, h: int, i: int) -> bytes:
        f, off = (self.leaves, i * H) if h == 0 else (self.nodes, node_offset(h, i))
        if f is None:
            raise TreeReadError(f"the tree's {'leaf' if h == 0 else 'node'} file is missing")
        f.seek(off)
        b = f.read(H)
        if len(b) != H:
            raise TreeReadError(f"hash (height {h}, index {i}) is missing from its file")
        return b


def _mth(r: _Reader, held: list[tuple[int, int, bytes]], leaf: Callable[[int], bytes], lo: int, hi: int) -> bytes:
    """The tree hash of leaves [lo, hi): from the leaves `held`, and from stored nodes where none of those lies below.
    Not a function inside `checked_leaves`: one that calls itself is a reference cycle and kept `held` in memory."""
    n = hi - lo
    if n & (n - 1) == 0 and lo % n == 0 and all(hi <= a or b <= lo for a, b, _ in held):
        return r.node(n.bit_length() - 1, lo // n)
    if n == 1:
        return leaf(lo)
    k = sealing._split(n)
    return sealing.node_hash(_mth(r, held, leaf, lo, lo + k), _mth(r, held, leaf, lo + k, hi))


class DiskTree:
    """RFC 9162 Merkle tree over `leaves.bin` + `nodes.bin`, with the same
    read interface as `shared.sealing.MerkleLog` (`size`, `root`,
    `leaf_hash_at`, `inclusion_proof`, `consistency_proof`).

    Writes: `log_store.TenantLog` appends the leaf hashes to `leaves.bin`
    itself, then calls :meth:`append_hashes`, which updates the frontier and
    appends the new interior nodes to `nodes.bin` in one write."""

    def __init__(self, leaves_path: Path, nodes_path: Path):
        self.leaves_path = Path(leaves_path)
        self.nodes_path = Path(nodes_path)
        self._size = 0
        # _frontier[h] = hash of the complete subtree of height h at the right
        # edge, for every set bit h of the size; None for a clear bit.
        self._frontier: list[bytes | None] = []

    @property
    def size(self) -> int:
        return self._size

    def frontier_hashes(self) -> int:
        """How many hashes the tree holds in memory (for tests and metrics)."""
        return sum(1 for f in self._frontier if f is not None)

    def frontier(self) -> tuple[int, tuple[bytes | None, ...]]:
        """The size and a copy of the right frontier, trailing empty levels
        dropped (compared by the background verify, log_store)."""
        f = list(self._frontier)
        while f and f[-1] is None:
            f.pop()
        return self._size, tuple(f)

    def load_frontier(self, n: int) -> None:
        """Set this (empty) tree to `n` leaves by reading its right frontier
        from the files: one hash per set bit of `n` (O(log n) reads). Nothing
        is checked here: the frontier comes from `nodes.bin`. The fast open of
        log_store loads it at the last checkpoint's size, where its root must
        be the signed one, and goes on with :meth:`load_leaves`."""
        if self._size:
            raise ValueError("load_frontier() needs an empty tree")
        frontier: list[bytes | None] = [None] * n.bit_length()
        start = 0
        with self._reader() as r:
            for h in range(n.bit_length() - 1, -1, -1):
                if n >> h & 1:
                    frontier[h] = r.node(h, start >> h)
                    start += 1 << h
        self._frontier, self._size = frontier, n

    def load_leaves(self, n: int) -> None:
        """Grow this tree in memory to `n` leaves with the hashes that follow
        in `leaves.bin`; writes nothing. For the leaves after the last
        checkpoint (the fast open of log_store): no signed root covers them,
        and `nodes.bin` may be damaged, so they are taken from the log itself."""
        if self._size == n:
            return
        out: list[bytes] = []
        with open(self.leaves_path, "rb", opener=no_follow) as f:
            f.seek(self._size * H)
            while self._size < n:
                data = f.read(min(READ_CHUNK, (n - self._size) * H))
                if not data or len(data) % H:
                    raise TreeReadError(f"{self.leaves_path.name} ended early while the log was opened")
                for i in range(0, len(data), H):
                    self._push(data[i:i + H], out)
                out.clear()

    # --- building ----------------------------------------------------------------
    def _push(self, h: bytes, out: list[bytes]) -> None:
        """Fold leaf hash `h` into the frontier; the interior nodes it completes
        go to `out`, lowest first."""
        n, level, carry = self._size, 0, h
        while n & 1:
            left = self._frontier[level]
            assert left is not None
            carry = sealing.node_hash(left, carry)
            out.append(carry)
            self._frontier[level] = None
            level += 1
            n >>= 1
        if level == len(self._frontier):
            self._frontier.append(carry)
        else:
            self._frontier[level] = carry
        self._size += 1

    def append_hashes(self, hashes: list[bytes]) -> list[int]:
        """Add leaf hashes (already in `leaves.bin`); returns their indexes. The
        new interior nodes are appended to `nodes.bin` in one write. On any
        failure the in-memory tree is left as it was and the error propagates:
        the caller poisons the log, and the reopen repairs `nodes.bin`."""
        for h in hashes:
            if not isinstance(h, bytes) or len(h) != H:
                raise ValueError("leaf hash must be 32 bytes")
        size0, frontier0 = self._size, list(self._frontier)
        out: list[bytes] = []
        try:
            first = self._size
            for h in hashes:
                self._push(h, out)
            if out:
                with open(self.nodes_path, "ab", buffering=0, opener=no_follow) as f:
                    actual = os.fstat(f.fileno()).st_size
                    if actual != interior_count(size0) * H:
                        raise TreeReadError(f"{self.nodes_path.name} holds {actual} bytes, "
                                            f"the tree expects {interior_count(size0) * H}")
                    _write_all(f, b"".join(out))
        except BaseException:
            self._size, self._frontier = size0, frontier0
            raise
        return list(range(first, first + len(hashes)))

    # --- reading -----------------------------------------------------------------
    @contextmanager
    def _reader(self) -> Iterator[_Reader]:
        leaves = _open_or_none(self.leaves_path)
        try:
            nodes = _open_or_none(self.nodes_path)
            try:
                yield _Reader(leaves, nodes)
            finally:
                if nodes is not None:
                    nodes.close()
        finally:
            if leaves is not None:
                leaves.close()

    def _check_size(self, tree_size: int | None) -> int:
        if tree_size is None:
            return self._size
        if isinstance(tree_size, bool) or not isinstance(tree_size, int) or not 0 <= tree_size <= self._size:
            raise sealing.ProofError(f"tree size {tree_size!r} out of range 0..{self._size}")
        return tree_size

    def _frontier_root(self) -> bytes:
        acc: bytes | None = None
        for h, f in enumerate(self._frontier):
            if f is not None:
                acc = f if acc is None else sealing.node_hash(f, acc)
        return sealing.EMPTY_ROOT if acc is None else acc

    def _mth(self, r: _Reader, lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 0:
            return sealing.EMPTY_ROOT
        if n & (n - 1) == 0 and lo % n == 0:
            return r.node(n.bit_length() - 1, lo // n)
        k = sealing._split(n)
        return sealing.node_hash(self._mth(r, lo, lo + k), self._mth(r, lo + k, hi))

    def root(self, tree_size: int | None = None) -> bytes:
        """Root of the first `tree_size` leaves (default: all; no disk read)."""
        n = self._check_size(tree_size)
        if n == self._size:
            return self._frontier_root()
        with self._reader() as r:
            return self._mth(r, 0, n)

    def leaf_hash_at(self, index: int) -> bytes:
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < self._size:
            raise sealing.ProofError(f"leaf index {index} out of range for size {self._size}")
        with self._reader() as r:
            return r.node(0, index)

    def leaf_hashes(self, lo: int, hi: int) -> list[bytes]:
        """Leaf hashes `[lo, hi)` in one read (the service's dedupe window)."""
        lo, hi = max(0, lo), min(hi, self._size)
        if lo >= hi:
            return []
        with open(self.leaves_path, "rb", opener=no_follow) as f:
            f.seek(lo * H)
            data = f.read((hi - lo) * H)
        if len(data) != (hi - lo) * H:
            raise TreeReadError(f"{self.leaves_path.name} is shorter than the open log")
        return [data[i:i + H] for i in range(0, len(data), H)]

    def checked_leaves(self, ranges: list[tuple[int, int]]) -> Callable[[int], bytes]:
        """The leaf hashes of `ranges` (disjoint `[lo, hi)`), as a function of
        the leaf index, read once from `leaves.bin` and given out only if they
        are the leaves of this tree: hashed up with the nodes beside them they
        must give the root held in memory, the one a checkpoint signs. Neither
        file is trusted: a change to one can make this raise TreeReadError,
        never let another leaf through."""
        held: list[tuple[int, int, bytes]] = []

        def leaf(i: int) -> bytes:
            for lo, hi, data in held:
                if lo <= i < hi:
                    return data[(i - lo) * H:(i - lo + 1) * H]
            raise TreeReadError(f"leaf {i} is not one of the leaves that were checked")

        with self._reader() as r:
            for lo, hi in ranges:
                if r.leaves is None:
                    raise TreeReadError(f"{self.leaves_path.name} is missing")
                r.leaves.seek(lo * H)
                data = r.leaves.read((hi - lo) * H)
                if len(data) != (hi - lo) * H:
                    raise TreeReadError(f"{self.leaves_path.name} is shorter than the open log")
                held.append((lo, hi, data))
            if held and _mth(r, held, leaf, 0, self._size) != self._frontier_root():
                raise TreeReadError(f"{self.leaves_path.name} or {self.nodes_path.name} was changed: the leaves read "
                                    "do not give the root of the tree held in memory")
        return leaf

    def inclusion_proof(self, index: int, tree_size: int | None = None) -> list[bytes]:
        """RFC 9162 PATH(index, D[tree_size])."""
        n = self._check_size(tree_size)
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < n:
            raise sealing.ProofError(f"leaf index {index!r} out of range for size {n}")
        with self._reader() as r:
            return self._path(r, index, 0, n)

    def _path(self, r: _Reader, m: int, lo: int, hi: int) -> list[bytes]:
        n = hi - lo
        if n == 1:
            return []
        k = sealing._split(n)
        if m < k:
            return self._path(r, m, lo, lo + k) + [self._mth(r, lo + k, hi)]
        return self._path(r, m - k, lo + k, hi) + [self._mth(r, lo, lo + k)]

    def root_after(self, signed: int, signed_root: bytes, n: int, step: int) -> bytes:
        """The root of the first `n` leaves, for a checkpoint to sign while more
        wait. Hashed from the frontier at the last checkpoint, which must give
        its signed root, and the leaves after it, `step` at a time through
        :meth:`checked_leaves`. TreeReadError if a file gives anything else, so
        a changed one is never signed."""
        if n == self._size:
            return self._frontier_root()
        tree = DiskTree(self.leaves_path, self.nodes_path)
        tree.load_frontier(signed)
        if tree.root() != signed_root:
            raise TreeReadError(f"{self.nodes_path.name} does not give the root of the last checkpoint")
        out: list[bytes] = []
        for lo in range(signed, n, step):
            hi = min(lo + step, n)
            leaf = self.checked_leaves([(lo, hi)])
            for i in range(lo, hi):
                tree._push(leaf(i), out)
            out.clear()
        return tree.root()

    def consistency_proof(self, first: int, second: int | None = None) -> list[bytes]:
        """RFC 9162 PROOF(first, D[second]). Empty when first is 0 or equals second."""
        n = self._check_size(second)
        if first is None:
            raise sealing.ProofError("first size is required")
        m = self._check_size(first)
        if m > n:
            raise sealing.ProofError(f"first size {m} is larger than second size {n}")
        if m == 0 or m == n:
            return []
        with self._reader() as r:
            return self._subproof(r, m, 0, n, True)

    def _subproof(self, r: _Reader, m: int, lo: int, hi: int, start: bool) -> list[bytes]:
        n = hi - lo
        if m == n:
            return [] if start else [self._mth(r, lo, hi)]
        k = sealing._split(n)
        if m <= k:
            return self._subproof(r, m, lo, lo + k, start) + [self._mth(r, lo + k, hi)]
        return self._subproof(r, m - k, lo + k, hi, False) + [self._mth(r, lo, lo + k)]

    # --- opening: stream, verify, repair -------------------------------------------
    def stream(self, n_leaves: int, rebuild_path: Path | None) -> "TreeStream":
        """Start rebuilding this (empty) tree from the first `n_leaves` leaves of
        `leaves.bin`; see :class:`TreeStream`. With `rebuild_path=None` the
        stream only checks: it writes nothing and records the first node of
        `nodes.bin` that does not match (`mismatch_at`)."""
        if self._size:
            raise ValueError("stream() needs an empty tree")
        return TreeStream(self, n_leaves, Path(rebuild_path) if rebuild_path is not None else None)


class TreeStream:
    """Rebuilds a :class:`DiskTree` from `leaves.bin` at open, in constant
    memory. `advance_to(m)` folds leaves up to `m` into the frontier, so the
    caller can check each checkpoint's root (`tree.root()`) as the stream
    passes its size. Every recomputed node is compared with `nodes.bin`;
    from the first mismatch on, the nodes go to a temporary file instead, and
    :meth:`commit` (called only once the log has verified) moves them into
    `nodes.bin`. :meth:`abort` removes the temporary file.

    Check-only (`rebuild_path=None`, the background verify): nothing is
    written; `mismatch_at` is the position of the first node of `nodes.bin`
    that differs (None: every node matched), and comparing stops there.
    `on_chunk(leaves_done)` is called after each read of `leaves.bin`."""

    def __init__(self, tree: DiskTree, n_leaves: int, rebuild_path: Path | None,
                 on_chunk: "Callable[[int], None] | None" = None):
        self.tree = tree
        self.n_leaves = n_leaves
        self.rebuild_path = rebuild_path
        self.on_chunk = on_chunk
        self.mismatch_at: int | None = None
        self.nodes_ok = 0                       # leading nodes of nodes.bin that matched
        self.rebuilt = 0                        # nodes written to the rebuild file
        self._leaves: BinaryIO | None = None
        self._nodes: BinaryIO | None = None
        self._out: BinaryIO | None = None
        self._buf = b""
        self._pos = 0
        try:
            if n_leaves:
                self._leaves = open(tree.leaves_path, "rb", opener=no_follow)
            if tree.nodes_path.exists():
                self._nodes = open(tree.nodes_path, "rb", opener=no_follow)
        except BaseException:
            self._close()
            raise

    def _next_leaf(self) -> bytes:
        if self._pos == len(self._buf):
            assert self._leaves is not None
            if self.on_chunk is not None and self.tree.size:
                self.on_chunk(self.tree.size)
            left = (self.n_leaves - self.tree.size) * H
            self._buf = b""                     # drop the old chunk first: one buffer at a time
            self._buf = self._leaves.read(min(READ_CHUNK, left))
            self._pos = 0
            if len(self._buf) < H:
                raise TreeReadError(f"{self.tree.leaves_path.name} ended early while the log was opened")
        h = self._buf[self._pos:self._pos + H]
        self._pos += H
        return h

    def _check(self, node: bytes) -> None:
        if self.rebuild_path is None:                   # check-only
            if self.mismatch_at is None:
                stored = self._nodes.read(H) if self._nodes is not None else b""
                if stored == node:
                    self.nodes_ok += 1
                else:
                    self.mismatch_at = self.nodes_ok
            return
        if self._out is None:
            stored = self._nodes.read(H) if self._nodes is not None else b""
            if stored == node:
                self.nodes_ok += 1
                return
            self._out = open(self.rebuild_path, "wb", opener=no_follow)
        self._out.write(node)
        self.rebuilt += 1

    def advance_to(self, m: int) -> None:
        if m > self.n_leaves:
            raise ValueError(f"cannot stream to {m} leaves, the file holds {self.n_leaves}")
        out: list[bytes] = []
        while self.tree.size < m:
            self.tree._push(self._next_leaf(), out)
            for node in out:
                self._check(node)
            out.clear()

    def finish(self) -> None:
        """Stream the remaining leaves."""
        self.advance_to(self.n_leaves)

    def _close(self) -> None:
        for f in (self._leaves, self._nodes, self._out):
            if f is not None:
                f.close()
        self._leaves = self._nodes = None

    def abort(self) -> None:
        self._close()
        self._out = None
        if self.rebuild_path is None:
            return
        try:
            self.rebuild_path.unlink()
        except FileNotFoundError:
            pass

    def commit(self) -> int:
        """Make `nodes.bin` exactly the recomputed nodes: keep the matching
        prefix, cut the rest, append the rebuilt tail. Returns how many node
        positions changed past the matching prefix: the longer of the rebuilt
        tail and the old tail (0: `nodes.bin` was already right). No fsync:
        the file is derived, and the next open checks it again."""
        if self.rebuild_path is None:
            raise ValueError("a check-only stream has nothing to commit")
        had_out = self._out is not None
        self._close()
        self._out = None
        expected = interior_count(self.tree.size) * H
        actual = self.tree.nodes_path.stat().st_size if self.tree.nodes_path.exists() else 0
        if not had_out and actual == expected:
            return 0
        keep = self.nodes_ok * H
        with open(self.tree.nodes_path, "ab", opener=no_follow) as dst:
            dst.truncate(keep)
            if had_out:
                with open(self.rebuild_path, "rb", opener=no_follow) as src:
                    while chunk := src.read(READ_CHUNK):
                        dst.write(chunk)
        if had_out:
            self.rebuild_path.unlink()
        return max(self.rebuilt, max(0, actual - keep) // H)
