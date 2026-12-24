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
import json
import os
from collections.abc import Iterator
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

    def consistency_proof(self, first: int, second: int) -> list[bytes]:
        """RFC 9162 PROOF(first, D[second]): the tree of `second` leaves holds the
        tree of `first` leaves unchanged. Empty for `first` 0 and for equal sizes.
        Like every proof here it is only as good as the files: check it against
        both roots (`sealing.verify_consistency`) before relying on it."""
        self._check(first)
        self._check(second)
        if first > second:
            raise TileError(f"no consistency proof from size {first} to the smaller size {second}")
        if first in (0, second):
            return []
        leaves, nodes = self._open()
        try:
            return self._subproof(leaves, nodes, first, 0, second, True)
        finally:
            leaves.close()
            if nodes is not None:
                nodes.close()

    def _subproof(self, leaves: BinaryIO, nodes: BinaryIO | None, m: int, lo: int, hi: int,
                  whole: bool) -> list[bytes]:
        """RFC 9162 SUBPROOF(m, D[lo:hi], whole)."""
        n = hi - lo
        if m == n:
            return [] if whole else [self._mth(leaves, nodes, lo, hi)]
        k = sealing._split(n)
        if m <= k:
            return self._subproof(leaves, nodes, m, lo, lo + k, whole) + [self._mth(leaves, nodes, lo + k, hi)]
        return self._subproof(leaves, nodes, m - k, lo + k, hi, False) + [self._mth(leaves, nodes, lo, lo + k)]


# --- ADR-013 Amendment 1: the per-document index (inputs, map, checkpoints) ----
#
#     <root>/<...>/inputs.log      "#from N" then one line per leaf from N on, in leaf order:
#                                  "<leaf index> <leaf input>" (the input is canonical JSON, ASCII,
#                                  no newline). Leaves below N were appended before the index existed.
#     <root>/<...>/catchup.log     inputs for leaves below N, recovered by the catch-up from receipts
#                                  (each checked against leaves.bin by WS-10): N-1, N-2, ... with no gap.
#     <root>/<...>/map.bin         the map's nodes, MAP_REC bytes each, append-only, children before
#                                  their parent; each checkpoint appends the nodes it changed.
#     <root>/<...>/checkpoints.jsonl  {"body", "sig", "local": {"map_ptr", "map_records", "inputs_bytes"}}:
#                                  `local` is not signed; a reader recomputes what it points to.
#
# The record layout lives here so WS-10's writer and WS-3's reader cannot drift apart.

INPUTS = "inputs.log"
CATCHUP = "catchup.log"
MAP = "map.bin"
CHECKPOINTS = "checkpoints.jsonl"
INPUTS_HEADER = b"#from "
MAP_REC = 81
MAP_NONE = (1 << 64) - 1                 # no child: an empty subtree
_ENTRY, _INNER = 1, 2
MAX_INPUT_LINE = 4096
MAX_CHECKPOINT_LINE = 64 * 1024          # with its newline, as WS-10 reads them (log_store.py)
LINE_MARK = 1024                         # checkpoint_lines remembers where every so many-th line starts


def map_record_entry(key: bytes, leaf_index: int, doc_hash: str) -> bytes:
    return bytes([_ENTRY]) + key + bytes.fromhex(doc_hash) + leaf_index.to_bytes(8, "big") + bytes(8)


def map_record_inner(left_hash: bytes, right_hash: bytes, left_ptr: int, right_ptr: int) -> bytes:
    return bytes([_INNER]) + left_hash + right_hash + left_ptr.to_bytes(8, "big") + right_ptr.to_bytes(8, "big")


def decode_map_record(rec: bytes, ptr: int) -> tuple:
    """("entry", key, leaf_index, doc_sha256) or ("inner", left_hash, right_hash,
    left_ptr, right_ptr). A child pointer must be below `ptr` (children are
    written first), so a damaged file cannot make a reader loop. Raises TileError."""
    if len(rec) != MAP_REC:
        raise TileError(f"{MAP} record {ptr} is short")
    if rec[0] == _ENTRY:
        if rec[73:] != bytes(8):
            raise TileError(f"{MAP} record {ptr} is malformed")
        return ("entry", rec[1:33], int.from_bytes(rec[65:73], "big"), rec[33:65].hex())
    if rec[0] == _INNER:
        lp, rp = int.from_bytes(rec[65:73], "big"), int.from_bytes(rec[73:81], "big")
        for p, h in ((lp, rec[1:33]), (rp, rec[33:65])):
            if p == MAP_NONE:
                if h != sealing.MAP_EMPTY:
                    raise TileError(f"{MAP} record {ptr}: an empty child with a hash")
            elif p >= ptr:
                raise TileError(f"{MAP} record {ptr}: a child pointer that is not below it")
        if lp == MAP_NONE and rp == MAP_NONE:
            raise TileError(f"{MAP} record {ptr}: an inner node without children")
        return ("inner", rec[1:33], rec[33:65], lp, rp)
    raise TileError(f"{MAP} record {ptr} has an unknown type")


def map_record_hash(decoded: tuple) -> bytes:
    if decoded[0] == "entry":
        return sealing.map_entry_hash(decoded[1], decoded[2], decoded[3])
    return sealing.map_node_hash(decoded[1], decoded[2])


def checked_map_record(rec: bytes, ptr: int, expect: bytes, root: bool = False) -> tuple:
    """`decode_map_record`, and the record must hash to `expect`: the hash its
    parent holds for it or, for the root record (`root`), the signed map root.
    Followed from the root down, every record read is then the one that was
    signed. WS-10's cut and WS-3's lookup both read through here. An inner
    node's hash covers its children's hashes, not its two pointers: a changed
    pointer shows when the record it leads to is read. Raises TileError."""
    decoded = decode_map_record(rec, ptr)
    if map_record_hash(decoded) != expect:
        raise TileError(f"{MAP} root record {ptr} does not match the signed map root" if root else
                        f"{MAP} record {ptr} does not match the hash its parent holds")
    return decoded


def input_line(index: int, leaf_input: bytes) -> bytes:
    return b"%d %s\n" % (index, leaf_input)


def parse_input_line(line: bytes) -> tuple[int, bytes]:
    """(leaf index, leaf input) of one inputs.log / catchup.log line (without
    its newline). Raises ValueError."""
    head, sep, rest = line.partition(b" ")
    if not sep or not head.isdigit() or (len(head) > 1 and head[:1] == b"0") or not rest:
        raise ValueError("not an input line")
    return int(head), rest


def doc_of_input(leaf_input: bytes) -> tuple[str, str, str, str] | None:
    """(tenant, doc_type, doc_id, doc_sha256) of a document leaf input, None for
    any other leaf (a raw leaf). Raises ValueError for an input that is not the
    canonical encoding it claims to be."""
    v = json.loads(leaf_input.decode("ascii"))
    if not isinstance(v, list) or not v or v[0] != sealing.DOC_LEAF_SCHEME:
        if isinstance(v, list) and v and v[0] == sealing.RAW_LEAF_SCHEME:
            return None
        raise ValueError("unknown leaf input")
    if len(v) != 5:
        raise ValueError("document leaf input has the wrong length")
    _, tenant, doc_type, doc_id, sh = v
    if sealing.doc_leaf_input(tenant, doc_type, doc_id, sh) != leaf_input:
        raise ValueError("document leaf input is not canonical")
    return tenant, doc_type, doc_id, sh


class IndexReader(TileReader):
    """WS-10's per-document index for one tenant, read-only (WS-3's evidence
    route). Every answer is recomputed from what it reads: the newest
    checkpoint's root against the tiles, each input line against
    `leaves.bin`, each map record on a lookup's path against the hash its
    parent holds, and the root record against the checkpoint's `map_root`.
    It holds no key: whether the checkpoint's signature is good is for the
    package's verifier."""

    MAX_TAIL = 64 * 1024

    def __init__(self, root: str | Path, tenant_id: str):
        super().__init__(root, tenant_id)
        self._lines_file: tuple[int, int] | None = None
        self._line_marks: list[tuple[int, int]] = [(1, 0)]      # (line number, where it starts)

    def checkpoint_lines(self, first: int, count: int) -> Iterator[tuple[int, bytes]]:
        """Up to `count` lines of `checkpoints.jsonl` from number `first` on, as
        (number, line without its newline). Numbers start at 1, as in the tail
        record's `checkpoints`. A line without its newline is not a line yet.

        Nothing about a line is checked, not even that a record counts it: that
        is up to the caller. This reader remembers where every 1,024th line
        starts, so a later call does not read the file from its beginning. It
        forgets that when the file is another one or got shorter. A file
        changed in place at the same length can make a remembered place wrong:
        take a new reader if the lines do not fit the record."""
        for name, value in (("first", first), ("count", count)):
            if not isinstance(value, int) or isinstance(value, bool) or value < (1 if name == "first" else 0):
                raise TileError(f"{name} {value!r} is not a line number or a count")
        try:
            f = open(self.dir / CHECKPOINTS, "rb")
        except FileNotFoundError:
            return
        except OSError as exc:
            raise TileError(f"{CHECKPOINTS} unreadable: {type(exc).__name__}") from None
        with f:
            try:
                st = os.fstat(f.fileno())
                if self._lines_file != (st.st_dev, st.st_ino) or st.st_size < self._line_marks[-1][1]:
                    self._lines_file, self._line_marks = (st.st_dev, st.st_ino), [(1, 0)]
                number, start = max(m for m in self._line_marks if m[0] <= first)
                f.seek(start)
                while number < first + count:
                    line = f.readline(MAX_CHECKPOINT_LINE + 1)
                    if len(line) > MAX_CHECKPOINT_LINE:
                        raise TileError(f"{CHECKPOINTS}: line {number} is longer than {MAX_CHECKPOINT_LINE} bytes")
                    if not line.endswith(b"\n"):
                        return
                    start += len(line)
                    if number >= first:
                        yield number, line[:-1]
                    number += 1
                    if number % LINE_MARK == 0 and number > self._line_marks[-1][0]:
                        self._line_marks.append((number, start))
            except TileError:
                raise
            except OSError as exc:
                raise TileError(f"{CHECKPOINTS} unreadable: {type(exc).__name__}") from None

    def latest_checkpoint(self) -> dict | None:
        """The last complete line of `checkpoints.jsonl`, parsed: its body's
        fields, `signature` (hex) and `_local` (the unsigned pointers). Its
        body must be canonical and name this tenant, and its root must equal
        the tiles' root at its size; otherwise TileError. None: no checkpoint."""
        path = self.dir / CHECKPOINTS
        try:
            with open(path, "rb") as f:
                f.seek(0, 2)
                end = f.tell()
                start = max(0, end - self.MAX_TAIL)
                f.seek(start)
                tail = f.read(end - start)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise TileError(f"{CHECKPOINTS} unreadable: {type(exc).__name__}") from None
        lines = tail.split(b"\n")
        complete = lines[:-1]                    # the last element is "" or a torn line
        if start > 0:
            complete = complete[1:]              # the first may be cut by the tail window
        if not complete:
            if start > 0:
                raise TileError(f"{CHECKPOINTS}: no complete line in its last {self.MAX_TAIL} bytes")
            return None
        try:
            rec = json.loads(complete[-1].decode("utf-8"))
            body_text = rec["body"]
            body = json.loads(body_text)
            local = rec.get("local")
            sig = rec["sig"]
            if not isinstance(body, dict) or not isinstance(sig, str):
                raise TypeError("malformed")
            if sealing.checkpoint_body_of(body) != body_text.encode("ascii"):
                raise ValueError("not canonical")
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise TileError(f"{CHECKPOINTS}: the last line is not a checkpoint ({type(exc).__name__})") from None
        if body.get("tenant_id") != self.tenant_id:
            raise TileError(f"{CHECKPOINTS}: the last checkpoint names another tenant")
        if body.get("scheme") not in sealing.CHECKPOINT_SCHEMES:
            raise TileError(f"{CHECKPOINTS}: unknown checkpoint scheme")
        if self.root(body["tree_size"]).hex() != body["root_hash"]:
            raise TileError(f"{CHECKPOINTS}: the last checkpoint's root does not match {LEAVES}")
        out = {k: v for k, v in body.items() if k != "scheme"}
        out["scheme"] = body["scheme"]
        out["signature"] = sig
        out["_local"] = local if isinstance(local, dict) else None
        return out

    def inputs_after(self, cp: dict, limit: int = 200_000):
        """Yield (leaf index, document tuple) for every leaf WS-10 holds an
        input for at or after `cp`'s tree size: received, not yet in a
        checkpoint. Each input is checked against `leaves.bin` at its index;
        a line that does not match, or a leaf not on disk yet, is skipped.
        TileError when the checkpoint's position (it is not signed) is not one
        in the file, or the file cannot be read."""
        local = cp.get("_local") or {}
        off = local.get("inputs_bytes")
        if not isinstance(off, int) or isinstance(off, bool) or off < 0:
            raise TileError("the checkpoint has no inputs position")
        size = self.size()
        for line in self._input_lines(off, limit):
            try:
                index, leaf_input = parse_input_line(line)
            except ValueError:
                continue
            if index < cp["tree_size"] or index >= size:
                continue
            try:
                if self.leaf_hash_at(index) != sealing.leaf_hash(leaf_input):
                    continue
                doc = doc_of_input(leaf_input)
            except (TileError, ValueError, UnicodeDecodeError):
                continue
            if doc is not None:
                yield index, doc

    def _input_lines(self, off: int, limit: int) -> Iterator[bytes]:
        """At most `limit` complete lines of `inputs.log` from byte `off` on."""
        try:
            with open(self.dir / INPUTS, "rb") as f:
                if off > f.seek(0, 2):
                    raise TileError(f"the checkpoint's inputs position is past the end of {INPUTS}")
                f.seek(off)
                for _ in range(limit):
                    line = f.readline(MAX_INPUT_LINE + 1)
                    if not line.endswith(b"\n"):
                        return
                    yield line[:-1]
        except TileError:
            raise
        except OSError as exc:
            raise TileError(f"{INPUTS} unreadable: {type(exc).__name__}") from None

    def map_lookup(self, cp: dict, key: bytes) -> dict:
        """The lookup proof of `key` in the map of checkpoint `cp` (a v2
        checkpoint), read from `map.bin`: {"siblings", "found", "other"} as
        `sealing.map_lookup` gives it. Raises TileError unless every record
        on the path matches, from the checkpoint's signed `map_root` down
        (the position of the root record is not signed), so a proof it
        returns always verifies against that root."""
        try:
            expect = bytes.fromhex(cp["map_root"])
        except (KeyError, TypeError, ValueError):
            raise TileError("the checkpoint signs no map root") from None
        local = cp.get("_local") or {}
        ptr = local.get("map_ptr")
        nrec = local.get("map_records")
        if not isinstance(ptr, int) or isinstance(ptr, bool) or not isinstance(nrec, int) or isinstance(nrec, bool):
            raise TileError("the checkpoint has no map position")
        siblings: list[bytes] = []
        if ptr == -1:
            if expect != sealing.MAP_EMPTY:
                raise TileError("the checkpoint's map position names an empty map, its signed map root does not")
            return {"siblings": siblings, "found": None, "other": None}
        if not 0 <= ptr < nrec:
            raise TileError("the checkpoint's map position is out of range")
        try:
            f = open(self.dir / MAP, "rb")
        except OSError as exc:
            raise TileError(f"{MAP} unreadable: {type(exc).__name__}") from None
        with f:
            for depth in range(sealing.MAP_KEY_BITS + 1):
                f.seek(ptr * MAP_REC)
                rec = checked_map_record(f.read(MAP_REC), ptr, expect, root=depth == 0)
                if rec[0] == "entry":
                    _, k, li, sh = rec
                    if k == key:
                        return {"siblings": siblings, "found": (li, sh), "other": None}
                    return {"siblings": siblings, "found": None, "other": (k, li, sh)}
                _, lh, rh, lp, rp = rec
                if sealing.key_bit(key, depth):
                    siblings.append(lh)
                    ptr, expect = rp, rh
                else:
                    siblings.append(rh)
                    ptr, expect = lp, lh
                if ptr == MAP_NONE:
                    return {"siblings": siblings, "found": None, "other": None}
            raise TileError(f"{MAP}: a path deeper than 256 bits")
