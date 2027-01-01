"""WS-10: the per-document index (ADR-013 Amendment 1).

Beside each tenant's log (`log_store.TenantLog`) WS-10 keeps, in the same
directory (layout in `shared/seal_tiles.py`):

- `inputs.log`: the leaf input of every leaf appended since the index
  existed (`#from N`, then one line per leaf N, N+1, ...). A leaf whose input
  cannot be stored (none was given, or it is not a document or raw leaf
  input) gets the line `<index> -`: a gap, which the map then cannot vouch
  below (`map_from`).
- `catchup.log`: inputs for leaves below N, from the gap-free catch-up (owner
  answer 2): leaf N-1, then N-2, ..., each accepted only for the leaf just
  below the run already held, and only if its leaf hash equals `leaves.bin`.
- `map.bin`: a compact sparse Merkle map from each document's key to its
  newest leaf (`shared.sealing` defines the hashing), stored as append-only
  records, path-copied once per checkpoint, so every checkpoint keeps its own
  root and a reader can read it while WS-10 writes the next.

A v2 checkpoint signs the map's root, its size and `map_from`: the lowest leaf
from which the map has seen every leaf, i.e. max(the catch-up frontier, one
above the highest gap). Its line in `checkpoints.jsonl` also carries `local`
pointers (map root record, map record count, the inputs.log and catchup.log
positions it was cut at); they are not signed, and every reader recomputes
what they point to.

Verification (`DocIndex.replay_checkpoint`, run by the full open and the
background verify): for every v2 checkpoint, the inputs it covers are read
again, each checked against `leaves.bin`, the map update is recomputed from
the previous checkpoint's map, and the records it appends, its root, size,
`map_from` and the local pointers must equal what is stored and signed. The
records are deterministic (sorted keys, children before parents, left before
right), so the check is byte for byte.

Writing (`prepare` -> `log_store.TenantLog.write_checkpoint` -> `commit`):
the map records are fsynced before the checkpoint line; records past the last
checkpoint (a crash in between) are cut at the next open.

What a cut reads back from the disk is checked before it is used, against what
the sealer holds in memory (`prepare`):
- The hashes of the leaves it applies (the new ones, and the caught-up ones)
  must be leaves of the tree whose root the same checkpoint signs
  (`tile_store.DiskTree.checked_leaves`), and each input line must hash to its
  leaf. Where the lines end, and the highest gap, must be what the sealer
  noted when it wrote or loaded them: a gap has no input to check.
- A map update reads the stored records on the paths it changes and hashes on
  from them. Each one must hash to what its parent holds, up to the root the
  last checkpoint signed (`apply_updates`).
So no checkpoint is signed over a leaf, an input line or a map record that was
changed on disk after the log was opened: a mismatch raises, and the service
halts the log as after a failed verify.

Not checked by a cut: map records off those paths are not read, and a pointer
that is only copied is not checked (a node's hash does not cover its
pointers). The new root is right either way, a lookup through such a record
fails, and the next background verify halts the log.

Leaves and inputs that no checkpoint covers yet: a log reopened by the running
sealer must hold those the open one had fsynced (`log_store.Held`), and at a
start the signed tail record says what they were (ADR-013 Amendment 3).
"""
from __future__ import annotations

import mmap
import os
from collections import deque
from pathlib import Path
from typing import BinaryIO, Callable, NamedTuple

from shared import seal_tiles as st
from shared import sealing

from tail_file import no_follow

H = sealing.HASH_SIZE
NO_INPUT = b"-"
# A checkpoint covers at most this many leaves after the last one, and applies at most this many catch-up lines
# (ADR-013 Part 6): the memory to sign it, and to check it again at every full check, grows with both.
MAX_CHECKPOINT_LEAVES = 10_000


class Cut(NamedTuple):
    """A leaf up to which a checkpoint can sign while more wait, with what the
    forward lines up to it held when they were written or loaded."""

    size: int
    inputs_bytes: int
    last_gap: int
LOCAL_KEYS = ("catchup_bytes", "inputs_bytes", "map_ptr", "map_records")
_MAX_STORED_INPUT = st.MAX_INPUT_LINE - 24
# Every document leaf WS-10 accepts fits one inputs.log line (review of #340, M1).
assert sealing.MAX_DOC_LEAF_INPUT <= _MAX_STORED_INPUT


class IndexCorrupt(Exception):
    """The index files do not match the leaves or the signed checkpoints."""


class MapRecordChanged(IndexCorrupt):
    """A stored map record is not the one the last signed map root commits to."""


#: leaf index -> the 32-byte hash of that leaf
LeafHash = Callable[[int], bytes]


def valid_local(local) -> bool:
    """The unsigned pointers of a v2 checkpoint line: `LOCAL_KEYS`, integers, and
    since ADR-013 Amendment 3 `tail: 1` (a log with tail records)."""
    return (isinstance(local, dict) and set(local) - {"tail"} == set(LOCAL_KEYS)
            and all(isinstance(v, int) and not isinstance(v, bool) for v in local.values()) and local.get("tail", 1) == 1)


def storable(tenant_id: str, leaf_input) -> bool:
    """Whether `leaf_input` is stored as an input (a document leaf of this
    tenant, or a raw leaf); anything else is stored as a gap."""
    if (not isinstance(leaf_input, bytes) or not leaf_input or len(leaf_input) > _MAX_STORED_INPUT
            or b"\n" in leaf_input or leaf_input == NO_INPUT):
        return False
    try:
        doc = st.doc_of_input(leaf_input)
    except (ValueError, UnicodeDecodeError, TypeError):
        return False
    return doc is None or doc[0] == tenant_id


class MapDelta(NamedTuple):
    records: list[bytes]     # appended in this order, from record number `base`
    root_ptr: int            # -1: the empty map
    root_hash: bytes
    size: int                # documents in the map


class _MapUpdate:
    """The work of one `apply_updates`. A class, not functions inside it: a nested
    function that calls itself is a reference cycle, which kept `new` (all records
    of the checkpoint) until a full pass of Python's garbage collector."""

    def __init__(self, read: Callable[[int], bytes], base: int, root_ptr: int) -> None:
        self.read, self.base, self.root_ptr = read, base, root_ptr
        self.new: list[bytes] = []

    def rec(self, ptr: int, expect: bytes) -> tuple:
        try:
            return st.checked_map_record(self.read(ptr), ptr, expect, root=ptr == self.root_ptr)
        except st.TileError as exc:
            raise MapRecordChanged(str(exc)) from None

    def emit(self, b: bytes) -> int:
        self.new.append(b)
        return self.base + len(self.new) - 1

    def build(self, items: list, depth: int) -> tuple[int, bytes]:
        if not items:
            return st.MAP_NONE, sealing.MAP_EMPTY
        if len(items) == 1:
            k, li, sh = items[0]
            return self.emit(st.map_record_entry(k, li, sh)), sealing.map_entry_hash(k, li, sh)
        if depth >= sealing.MAP_KEY_BITS:
            raise IndexCorrupt("two map entries with one key")
        left = [x for x in items if not sealing.key_bit(x[0], depth)]
        right = [x for x in items if sealing.key_bit(x[0], depth)]
        lp, lh = self.build(left, depth + 1)
        rp, rh = self.build(right, depth + 1)
        return self.emit(st.map_record_inner(lh, rh, lp, rp)), sealing.map_node_hash(lh, rh)

    def upd(self, ptr: int, expect: bytes, depth: int, items: list) -> tuple[int, bytes, int]:
        if ptr == st.MAP_NONE:
            if expect != sealing.MAP_EMPTY:      # else the documents below it would drop out of the map
                raise MapRecordChanged(f"{st.MAP}: a pointer to no record, but its hash is not the empty map's")
            p, h = self.build(items, depth)
            return p, h, len(items)
        r = self.rec(ptr, expect)
        if r[0] == "entry":
            _, k0, l0, s0 = r
            merged, seen, changed = [], False, False
            for k, li, sh in items:
                if k == k0:
                    seen = True
                    if li > l0:
                        merged.append((k, li, sh))
                        changed = True
                    else:
                        merged.append((k0, l0, s0))
                else:
                    merged.append((k, li, sh))
            if not seen:
                merged.append((k0, l0, s0))
            if len(merged) == 1 and not changed:
                return ptr, expect, 0
            merged.sort()
            p, h = self.build(merged, depth)
            return p, h, len(items) - (1 if seen else 0)
        if depth >= sealing.MAP_KEY_BITS:
            raise IndexCorrupt("a map path deeper than 256 bits")
        _, lh, rh, lp, rp = r
        left = [x for x in items if not sealing.key_bit(x[0], depth)]
        right = [x for x in items if sealing.key_bit(x[0], depth)]
        nlp, nlh, a1 = self.upd(lp, lh, depth + 1, left) if left else (lp, lh, 0)
        nrp, nrh, a2 = self.upd(rp, rh, depth + 1, right) if right else (rp, rh, 0)
        if nlp == lp and nrp == rp:
            return ptr, expect, 0
        return self.emit(st.map_record_inner(nlh, nrh, nlp, nrp)), sealing.map_node_hash(nlh, nrh), a1 + a2


def apply_updates(read: Callable[[int], bytes], base: int, root_ptr: int, root_hash: bytes, size: int,
                  updates: dict[bytes, tuple[int, str]]) -> MapDelta:
    """Apply {key: (leaf_index, doc_sha256)} to the map at `root_ptr`, whose
    root is `root_hash` (`read(ptr)` gives a stored record's bytes; the new
    ones are numbered from `base`). A key's entry changes only to a higher
    leaf index: an older leaf (the catch-up) never replaces a newer one. Pure
    and deterministic. Every record read must hash to what its parent holds,
    the root record to `root_hash`; else MapRecordChanged."""
    work = _MapUpdate(read, base, root_ptr)
    if root_ptr < 0 and root_hash != sealing.MAP_EMPTY:
        raise MapRecordChanged("the map has no root record, but its signed root is not the empty map's")
    if not updates:
        if root_ptr >= 0:
            work.rec(root_ptr, root_hash)        # the root is signed again: its record must still be there
        return MapDelta([], root_ptr, root_hash, size)
    items = sorted((k, li, sh) for k, (li, sh) in updates.items())
    p, h, added = work.upd(st.MAP_NONE if root_ptr < 0 else root_ptr, root_hash, 0, items)
    return MapDelta(work.new, -1 if p == st.MAP_NONE else p, h, size + added)


class Prepared(NamedTuple):
    """A map update for a checkpoint not yet written (`DocIndex.prepare`)."""

    tree_size: int
    delta: MapDelta
    map_from: int
    local: dict
    state: tuple
    root: bytes | None = None    # the tree's root at `tree_size` (`TenantLog.prepare_checkpoint`)


class DocIndex:
    """One tenant's index files and the state of the map as of its last v2
    checkpoint. Not thread-safe, like `TenantLog`; `replay` objects built by
    `fresh()` read the files on their own (the background verify)."""

    def __init__(self, directory: Path, tenant_id: str):
        self.dir = Path(directory)
        self.tenant_id = tenant_id
        self.inputs_path = self.dir / st.INPUTS
        self.catchup_path = self.dir / st.CATCHUP
        self.map_path = self.dir / st.MAP
        self.N: int | None = None          # leaves below N predate the index
        self.header_len = 0
        # what the last v2 checkpoint applied
        self.fwd_upto = 0                  # forward leaves [N, fwd_upto) applied
        self.fwd_off = 0                   # inputs.log offset of the line for leaf fwd_upto
        self.back_from = 0                 # catch-up leaves [back_from, N) applied
        self.back_off = 0                  # catchup.log offset after the applied lines
        self.applied_gap = -1              # highest gap among the applied forward leaves
        self.root_ptr = -1
        self.root_hash = sealing.MAP_EMPTY
        self.size = 0
        self.records = 0
        self.seen_v2 = False
        # what the files hold beyond it
        self.fwd_end = 0                   # next forward leaf index (one past the last line)
        self.inputs_bytes = 0
        self.frontier = 0                  # catch-up leaves [frontier, N) held
        self.catchup_bytes = 0
        self.last_gap = -1                 # highest gap among all forward lines
        self.cuts: deque[Cut] = deque()    # every MAX_CHECKPOINT_LEAVES leaves after `fwd_upto`

    # --- reading -----------------------------------------------------------
    def exists(self) -> bool:
        return self.inputs_path.exists()

    def read_header(self) -> None:
        """Read `#from N` (IndexCorrupt if malformed)."""
        with open(self.inputs_path, "rb", opener=no_follow) as f:
            line = f.readline(64)
        if not line.startswith(st.INPUTS_HEADER) or not line.endswith(b"\n"):
            raise IndexCorrupt(f"{st.INPUTS} has no '#from N' header")
        num = line[len(st.INPUTS_HEADER):-1]
        if not num.isdigit() or (len(num) > 1 and num[:1] == b"0"):
            raise IndexCorrupt(f"{st.INPUTS} has no '#from N' header")
        self.N = int(num)
        self.header_len = len(line)
        self.reset_state()

    def first_line_index(self) -> int | None:
        """The leaf of the first input line, None without one. It must be `N`: the
        fast open does not read the lines a checkpoint applied."""
        with open(self.inputs_path, "rb", opener=no_follow) as f:
            f.seek(self.header_len)
            line = f.readline(st.MAX_INPUT_LINE + 1)
        return st.parse_input_line(line[:-1])[0] if line else None

    def reset_state(self) -> None:
        assert self.N is not None
        self.fwd_upto = self.fwd_end = self.N
        self.fwd_off = self.inputs_bytes = self.header_len
        self.back_from = self.frontier = self.N
        self.back_off = self.catchup_bytes = 0
        self.applied_gap = self.last_gap = -1
        self.root_ptr, self.root_hash, self.size, self.records = -1, sealing.MAP_EMPTY, 0, 0
        self.seen_v2 = False

    def fresh(self) -> "DocIndex":
        """A copy that replays the files from the start (the background verify)."""
        other = DocIndex(self.dir, self.tenant_id)
        other.read_header()
        return other

    def map_reader(self, f: BinaryIO | mmap.mmap) -> Callable[[int], bytes]:
        if isinstance(f, mmap.mmap):
            m = f
            return lambda ptr: m[ptr * st.MAP_REC:(ptr + 1) * st.MAP_REC]

        def read(ptr: int) -> bytes:
            f.seek(ptr * st.MAP_REC)
            return f.read(st.MAP_REC)
        return read

    @staticmethod
    def _leaf_reader(leaves: BinaryIO) -> LeafHash:
        def leaf(index: int) -> bytes:
            leaves.seek(index * H)
            b = leaves.read(H)
            if len(b) != H:
                raise IndexCorrupt(f"leaf {index} is not in leaves.bin")
            return b
        return leaf

    def _check_input(self, leaf: LeafHash, index: int, leaf_input: bytes, *, catchup: bool):
        """(key, sha) for a document input, None for a raw leaf or a gap.
        IndexCorrupt when the input does not belong to this leaf and tenant."""
        if leaf_input == NO_INPUT:
            if catchup:
                raise IndexCorrupt(f"{st.CATCHUP}: leaf {index} has no input")
            return None
        if sealing.leaf_hash(leaf_input) != leaf(index):
            raise IndexCorrupt(f"the stored input of leaf {index} does not match leaves.bin")
        try:
            doc = st.doc_of_input(leaf_input)
        except (ValueError, UnicodeDecodeError, TypeError):
            raise IndexCorrupt(f"the stored input of leaf {index} is not a leaf input") from None
        if doc is None:
            if catchup:
                raise IndexCorrupt(f"{st.CATCHUP}: leaf {index} is not a document leaf")
            return None
        if doc[0] != self.tenant_id:
            raise IndexCorrupt(f"the stored input of leaf {index} names another tenant")
        return sealing.map_key(doc[0], doc[1], doc[2]), doc[3]

    def _collect(self, tree_size: int, catchup_upto: int, leaf: LeafHash, back_to: int = 0) -> tuple[dict, tuple]:
        """The updates of a checkpoint over [fwd_upto, tree_size) and the
        catch-up lines up to byte `catchup_upto`, at most down to leaf
        `back_to`, and the state after them."""
        assert self.N is not None
        if tree_size < self.fwd_upto:
            raise IndexCorrupt(f"a checkpoint of {tree_size} leaves after one that applied {self.fwd_upto}")
        updates: dict[bytes, tuple[int, str]] = {}

        def put(key: bytes, li: int, sh: str) -> None:
            if key not in updates or li > updates[key][0]:
                updates[key] = (li, sh)

        fwd_upto, fwd_off, gap = self.fwd_upto, self.fwd_off, self.applied_gap
        if tree_size > fwd_upto:
            with open(self.inputs_path, "rb", opener=no_follow) as f:
                f.seek(fwd_off)
                while fwd_upto < tree_size:
                    line = f.readline(st.MAX_INPUT_LINE + 1)
                    if not line.endswith(b"\n"):
                        raise IndexCorrupt(f"{st.INPUTS} has no input line for leaf {fwd_upto}")
                    try:
                        index, leaf_input = st.parse_input_line(line[:-1])
                    except ValueError:
                        raise IndexCorrupt(f"{st.INPUTS}: line for leaf {fwd_upto} is malformed") from None
                    if index != fwd_upto:
                        raise IndexCorrupt(f"{st.INPUTS}: expected leaf {fwd_upto}, found {index}")
                    kv = self._check_input(leaf, index, leaf_input, catchup=False)
                    if leaf_input == NO_INPUT:
                        gap = index
                    elif kv is not None:
                        put(kv[0], index, kv[1])
                    fwd_off += len(line)
                    fwd_upto += 1
        back_from, back_off = self.back_from, self.back_off
        if catchup_upto < back_off:
            raise IndexCorrupt(f"a checkpoint's {st.CATCHUP} position goes back")
        if catchup_upto > back_off:
            with open(self.catchup_path, "rb", opener=no_follow) as f:
                f.seek(back_off)
                while back_off < catchup_upto and back_from > back_to:
                    line = f.readline(st.MAX_INPUT_LINE + 1)
                    if not line.endswith(b"\n") or back_off + len(line) > catchup_upto:
                        raise IndexCorrupt(f"{st.CATCHUP} does not hold the lines a checkpoint applied")
                    try:
                        index, leaf_input = st.parse_input_line(line[:-1])
                    except ValueError:
                        raise IndexCorrupt(f"{st.CATCHUP}: a malformed line") from None
                    if index != back_from - 1:
                        raise IndexCorrupt(f"{st.CATCHUP}: expected leaf {back_from - 1}, found {index}")
                    kv = self._check_input(leaf, index, leaf_input, catchup=True)
                    assert kv is not None
                    put(kv[0], index, kv[1])
                    back_off += len(line)
                    back_from -= 1
        return updates, (fwd_upto, fwd_off, back_from, back_off, gap)

    def _delta(self, updates: dict, map_f: BinaryIO | mmap.mmap | None) -> MapDelta:
        def missing(ptr: int) -> bytes:
            raise MapRecordChanged(f"{st.MAP} is missing")
        read = missing if map_f is None else self.map_reader(map_f)
        return apply_updates(read, self.records, self.root_ptr, self.root_hash, self.size, updates)

    def _open_map(self) -> BinaryIO | None:
        try:
            return open(self.map_path, "rb", opener=no_follow)
        except FileNotFoundError:
            return None

    def _mapped(self) -> BinaryIO | mmap.mmap | None:
        """`map.bin` for one cut, mapped read-only: a cut reads thousands of
        single records, and mapping saves more time than checking them costs.
        For the cut only, which holds the service lock and unmaps before
        anything is written: Windows refuses to truncate a mapped file. A
        file that cannot be mapped (empty, or a file system without mmap) is
        read as usual."""
        f = self._open_map()
        if f is None:
            return None
        try:
            m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError):
            return f
        f.close()
        return m

    # --- the replay (full open, background verify) ----------------------------
    def replay_checkpoint(self, cp: dict, leaves: BinaryIO) -> None:
        """Check one stored checkpoint against the index files and adopt its
        state. v1 checkpoints carry no map (allowed only before the first v2)."""
        if self.N is None:
            if cp.get("scheme") == sealing.CHECKPOINT_SCHEME_V2:
                raise IndexCorrupt("a v2 checkpoint, but there is no inputs.log")
            return
        if cp.get("scheme") != sealing.CHECKPOINT_SCHEME_V2:
            if self.seen_v2:
                raise IndexCorrupt(f"checkpoint {cp.get('_line')} is v1 after a v2 checkpoint")
            return
        who = f"checkpoint {cp.get('_line')}"
        local = cp.get("_local")
        if not valid_local(local):
            raise IndexCorrupt(f"{who} has no valid local index pointers")
        assert local is not None
        if cp["tree_size"] < self.N:
            raise IndexCorrupt(f"{who} is v2 but covers fewer leaves than the index starts at")
        updates, state = self._collect(cp["tree_size"], local["catchup_bytes"], self._leaf_reader(leaves))
        map_f = self._open_map()
        try:
            delta = self._delta(updates, map_f)
            stored = b""
            if delta.records:
                if map_f is None:
                    raise IndexCorrupt(f"{st.MAP} is missing")
                map_f.seek(self.records * st.MAP_REC)
                stored = map_f.read(len(delta.records) * st.MAP_REC)
        finally:
            if map_f is not None:
                map_f.close()
        if stored != b"".join(delta.records):
            raise IndexCorrupt(f"{st.MAP} does not hold the map update of {who}")
        _, _, back_from, back_off, gap = state
        map_from = max(back_from, gap + 1)
        if (cp.get("map_root") != delta.root_hash.hex() or cp.get("map_size") != delta.size
                or cp.get("map_from") != map_from):
            raise IndexCorrupt(f"{who}: the signed map root, size or map_from does not match the inputs")
        if (local["map_ptr"] != delta.root_ptr or local["map_records"] != self.records + len(delta.records)
                or local["inputs_bytes"] != state[1] or local["catchup_bytes"] != back_off):
            raise IndexCorrupt(f"{who}: its local index pointers do not match the files")
        self._adopt(cp["tree_size"], delta, state)

    def _adopt(self, tree_size: int, delta: MapDelta, state: tuple) -> None:
        self.fwd_upto, self.fwd_off, self.back_from, self.back_off, self.applied_gap = state
        self.records += len(delta.records)
        self.root_ptr, self.root_hash, self.size = delta.root_ptr, delta.root_hash, delta.size
        self.seen_v2 = True
        while self.cuts and self.cuts[0].size <= tree_size:
            self.cuts.popleft()

    def scan_rest(self, n_leaves: int, leaves: BinaryIO, catchup_upto: int | None = None,
                  inputs_upto: int | None = None) -> dict:
        """After the replay: check the lines no checkpoint applied yet, and say
        what a repair must cut. Returns {"inputs_keep", "catchup_keep",
        "map_keep", "forward_end"}: byte sizes to keep (a torn last line, input
        lines for leaves past `n_leaves`, and what lies past byte `inputs_upto`
        or `catchup_upto`, which is not read, are cut) and the leaf the forward
        lines reach."""
        assert self.N is not None
        leaf = self._leaf_reader(leaves)
        isize = self.inputs_path.stat().st_size
        fwd_end, off, last_gap = self.fwd_upto, self.fwd_off, self.applied_gap
        cuts: deque[Cut] = deque()
        with open(self.inputs_path, "rb", opener=no_follow) as f:
            f.seek(off)
            while inputs_upto is None or off < inputs_upto:
                line = f.readline(st.MAX_INPUT_LINE + 1)
                if not line.endswith(b"\n"):
                    break
                try:
                    index, leaf_input = st.parse_input_line(line[:-1])
                except ValueError:
                    raise IndexCorrupt(f"{st.INPUTS}: line for leaf {fwd_end} is malformed") from None
                if index != fwd_end:
                    raise IndexCorrupt(f"{st.INPUTS}: expected leaf {fwd_end}, found {index}")
                if index >= n_leaves:
                    break                       # an input whose leaf never reached leaves.bin: cut
                self._check_input(leaf, index, leaf_input, catchup=False)
                if leaf_input == NO_INPUT:
                    last_gap = index
                off += len(line)
                fwd_end += 1
                if (fwd_end - self.fwd_upto) % MAX_CHECKPOINT_LEAVES == 0:
                    cuts.append(Cut(fwd_end, off, last_gap))
        csize = self.catchup_path.stat().st_size if self.catchup_path.exists() else 0
        coff, frontier = self.back_off, self.back_from
        if csize > coff:
            with open(self.catchup_path, "rb", opener=no_follow) as f:
                f.seek(coff)
                while catchup_upto is None or coff < catchup_upto:
                    line = f.readline(st.MAX_INPUT_LINE + 1)
                    if not line.endswith(b"\n"):
                        break
                    try:
                        index, leaf_input = st.parse_input_line(line[:-1])
                    except ValueError:
                        raise IndexCorrupt(f"{st.CATCHUP}: a malformed line") from None
                    if index != frontier - 1:
                        raise IndexCorrupt(f"{st.CATCHUP}: expected leaf {frontier - 1}, found {index}")
                    self._check_input(leaf, index, leaf_input, catchup=True)
                    coff += len(line)
                    frontier -= 1
        msize = self.map_path.stat().st_size if self.map_path.exists() else 0
        for name, size, end in ((st.INPUTS, isize, self.fwd_off), (st.CATCHUP, csize, self.back_off),
                                (st.MAP, msize, self.records * st.MAP_REC)):
            if size < end:
                raise IndexCorrupt(f"{name} is shorter than its last checkpoint says")
        self.fwd_end, self.inputs_bytes, self.last_gap, self.cuts = fwd_end, off, last_gap, cuts
        self.frontier, self.catchup_bytes = frontier, coff
        return {"inputs_keep": off, "inputs_size": isize, "catchup_keep": coff, "catchup_size": csize,
                "map_keep": self.records * st.MAP_REC, "map_size": msize, "forward_end": fwd_end}

    # --- writing -----------------------------------------------------------------
    def encode_inputs(self, start: int, inputs: list) -> tuple[bytes, int, list[Cut]]:
        """The inputs.log lines for leaves start, start+1, ..., the highest gap
        among them (-1 for none) and the cuts they reach."""
        out, gap = [], -1
        cuts, end = [], self.inputs_bytes
        for i, leaf_input in enumerate(inputs):
            if storable(self.tenant_id, leaf_input):
                out.append(st.input_line(start + i, leaf_input))
            else:
                out.append(st.input_line(start + i, NO_INPUT))
                gap = start + i
            end += len(out[-1])
            if (start + i + 1 - self.fwd_upto) % MAX_CHECKPOINT_LEAVES == 0:
                cuts.append(Cut(start + i + 1, end, max(self.last_gap, gap)))
        return b"".join(out), gap, cuts

    def note_appended(self, n: int, nbytes: int, gap: int, cuts: list[Cut]) -> None:
        self.fwd_end += n
        self.cuts.extend(cuts)
        self.inputs_bytes += nbytes
        if gap >= 0:
            self.last_gap = gap

    def note_catchup(self, n: int, nbytes: int) -> None:
        self.frontier -= n
        self.catchup_bytes += nbytes

    def map_from_now(self) -> int:
        return max(self.frontier, self.last_gap + 1)

    def next_cut(self, signed: int) -> Cut:
        """Up to where the next checkpoint signs, `signed` leaves being signed: at
        most MAX_CHECKPOINT_LEAVES more, everything if no more than that wait."""
        for cut in self.cuts:
            if cut.size > signed:                  # below it only after a v1 checkpoint, which applies no lines
                return cut
        return Cut(self.fwd_end, self.inputs_bytes, self.last_gap)

    def prepare(self, tree_size: int, cut: Cut,
                checked_leaves: Callable[[list[tuple[int, int]]], LeafHash]) -> Prepared:
        """The map update of a checkpoint over the leaves up to `cut` (`next_cut`; `tree_size` = the
        log size) and the next MAX_CHECKPOINT_LEAVES catch-up lines held. `checked_leaves` gives the
        leaf hashes of ranges, checked against the tree the checkpoint signs
        (`tile_store.DiskTree.checked_leaves`). IndexCorrupt when the files do
        not hold what this object does."""
        if self.N is None:
            raise IndexCorrupt("no inputs.log")
        if self.fwd_end != tree_size:
            raise IndexCorrupt(f"{st.INPUTS} reaches leaf {self.fwd_end}, the log holds {tree_size}")
        back_to = max(self.frontier, self.back_from - MAX_CHECKPOINT_LEAVES)
        ranges = [(lo, hi) for lo, hi in ((back_to, self.back_from), (self.fwd_upto, cut.size)) if lo < hi]
        updates, state = self._collect(cut.size, self.catchup_bytes, checked_leaves(ranges), back_to)
        # The rest of `state` cannot differ here: the walk ends at leaf `cut.size` and at `back_to` or byte
        # `catchup_bytes`, or it raises; and as each catch-up line is the one its leaf hash allows, as many bytes
        # hold as many of them, so it does not end before `back_to`.
        if (state[1], state[4]) != (cut.inputs_bytes, cut.last_gap):
            raise IndexCorrupt(f"{st.INPUTS} or {st.CATCHUP} was changed: a leaf since the last checkpoint has lost or "
                               "gained its input")
        map_f = self._mapped()
        try:
            delta = self._delta(updates, map_f)
        finally:
            if map_f is not None:
                map_f.close()
        map_from = max(state[2], state[4] + 1)
        local = {"catchup_bytes": state[3], "inputs_bytes": state[1], "map_ptr": delta.root_ptr,
                 "map_records": self.records + len(delta.records)}
        return Prepared(cut.size, delta, map_from, local, state)

    def commit(self, prep: Prepared) -> None:
        self._adopt(prep.tree_size, prep.delta, prep.state)

    def check_root_record(self) -> None:
        """Fast open: the root record of the last checkpoint hashes to its root."""
        if self.root_ptr < 0:
            if self.root_hash != sealing.MAP_EMPTY:
                raise IndexCorrupt("an empty map with a non-empty root")
            return
        f = self._open_map()
        if f is None:
            raise IndexCorrupt(f"{st.MAP} is missing")
        with f:
            rec = st.decode_map_record(self.map_reader(f)(self.root_ptr), self.root_ptr)
            if st.map_record_hash(rec) != self.root_hash:
                raise IndexCorrupt(f"{st.MAP}: the root record does not match the signed map root")


def create(directory: Path, n: int) -> None:
    """Create `inputs.log` with its `#from n` header: written to a temporary
    file, fsynced, renamed, and the directory fsynced."""
    tmp = Path(directory) / f".{st.INPUTS}.new"
    with open(tmp, "wb", opener=no_follow) as f:
        f.write(st.INPUTS_HEADER + b"%d\n" % n)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, Path(directory) / st.INPUTS)


def _tail_lines(path: Path, end: int) -> list[bytes]:
    """The complete lines ending at or before byte `end` in the last 8 KiB."""
    start = max(0, end - 2 * st.MAX_INPUT_LINE)
    with open(path, "rb", opener=no_follow) as f:
        f.seek(start)
        chunk = f.read(end - start)
    lines = chunk.split(b"\n")[:-1]          # the part after the last newline is torn or empty
    if start > 0 and lines:
        lines = lines[1:]                    # the first may be cut by the window
    return lines


def last_line_index(path: Path) -> int | None:
    """The leaf index of the last complete input line of inputs.log, None if
    it holds only its header."""
    lines = _tail_lines(path, path.stat().st_size)
    if not lines:
        raise IndexCorrupt(f"{path.name} has no complete line")
    if lines[-1].startswith(st.INPUTS_HEADER):
        return None
    try:
        return st.parse_input_line(lines[-1])[0]
    except ValueError:
        raise IndexCorrupt(f"{path.name}: the last line is malformed") from None


def line_index_before(path: Path, end: int, n: int) -> int:
    """The leaf index of the catch-up line that ends at byte `end` (the lowest
    catch-up leaf applied); `n` when `end` is 0."""
    if end == 0:
        return n
    lines = _tail_lines(path, end)
    if not lines:
        raise IndexCorrupt(f"{path.name}: no line ends at {end}")
    try:
        return st.parse_input_line(lines[-1])[0]
    except ValueError:
        raise IndexCorrupt(f"{path.name}: the line before {end} is malformed") from None
