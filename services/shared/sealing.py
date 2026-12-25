"""Evidence-sealing primitives (ADR-013 WP-1): leaf hashing, an append-only
Merkle log, inclusion and consistency proofs, and the checkpoint body.

Pure standard library: no I/O, no clock, no key. Signing a checkpoint body
(Ed25519) is WP-2's job in ws10-sealer; this module only fixes the bytes that
get signed, so ws10, ws3, ws1 and the offline verifier all compute the same
leaves, roots and proofs.

Tree hashing follows RFC 9162 section 2.1 (the Certificate Transparency v2
Merkle tree, unchanged from RFC 6962):

- leaf hash = SHA-256(0x00 || leaf input)
- node hash = SHA-256(0x01 || left || right)
- the root of the empty tree = SHA-256("")
- a tree of n > 1 leaves splits at k, the largest power of two below n.

Leaf inputs are canonical JSON arrays that start with a scheme tag, so a raw
leaf can never equal a document leaf and every field boundary is unambiguous
(a JSON array is an injective encoding of its strings, unlike "a|b").

Canonical JSON here is the evidence package's rule (sort_keys, compact
separators, ASCII escapes), plus allow_nan=False: NaN and infinity are
rejected rather than given a non-standard encoding.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable, Sequence

#: Scheme tags. A new leaf layout gets a new tag, never a changed old one.
RAW_LEAF_SCHEME = "fengarde.seal.raw.v1"
DOC_LEAF_SCHEME = "fengarde.seal.doc.v1"
CHECKPOINT_SCHEME = "fengarde.seal.checkpoint.v1"
#: ADR-013 Amendment 1: v1 plus the per-document map's root, size and start.
CHECKPOINT_SCHEME_V2 = "fengarde.seal.checkpoint.v2"
CHECKPOINT_SCHEMES = (CHECKPOINT_SCHEME, CHECKPOINT_SCHEME_V2)
MAP_KEY_SCHEME = "fengarde.seal.mapkey.v1"
MAP_VALUE_SCHEME = "fengarde.seal.mapval.v1"
#: ADR-013 Amendment 5 (planned; nothing writes these leaves yet): a signed
#: batch of raw lines, and an entry of the collector key list. What they stand
#: for is built and checked in `shared/raw_seal.py`.
BATCH_LEAF_SCHEME = "fengarde.seal.raw-batch-leaf.v1"
KEY_LEAF_SCHEME = "fengarde.seal.collector-key.v1"

#: Checkpoint kinds (ADR-013 decisions 2 and 6).
CHECKPOINT_KINDS = ("regular", "backfill")
#: Where a checkpoint was written (ADR-013 decision 2).
CHECKPOINT_STORES = ("object-lock", "local")

#: Exact wording fixed by the owner (ADR-013 answers 3 and 6). Every package,
#: verifier line and console view that needs them imports them from here.
LOCAL_STORE_WARNING = "local, not write-once: detects changes made through OpenSearch, not by the host admin"
BACKFILL_LABEL = "state at backfill time, not arrival"

#: Document types that get a document leaf (ADR-013 option A).
DOC_TYPES = ("event", "alert")

HASH_SIZE = 32
EMPTY_ROOT = hashlib.sha256(b"").digest()

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


class ProofError(ValueError):
    """A proof or log request that cannot be answered (bad index or size)."""


# --- canonical encoding and content hashes ---------------------------------

def canonical_json(obj: Any) -> bytes:
    """The canonical bytes of a JSON value. Raises ValueError on NaN/inf and
    TypeError on values JSON cannot encode."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def raw_sha256(raw: Any) -> str:
    """Hash of a raw record as ws1 published it. Text is hashed as its UTF-8
    bytes: that is the text ws1 published after decoding the line as UTF-8 with
    replacement and stripping the line ending, so for a line with invalid UTF-8
    or a trailing CR it is not `sha256sum` of the bytes on the wire. Bytes are
    hashed as they are. A structured record (dict or list, e.g. an HTTP JSON
    body) is hashed as canonical JSON. A text record and a structured record
    with identical canonical bytes hash equal, by design: they are the same
    content."""
    if isinstance(raw, str):
        return sha256_hex(_utf8("raw record", raw))
    if isinstance(raw, (bytes, bytearray)):
        return sha256_hex(bytes(raw))
    if isinstance(raw, (dict, list)):
        return sha256_hex(canonical_json(raw))
    raise TypeError(f"raw record must be str, bytes, dict or list, not {type(raw).__name__}")


def doc_sha256(doc: dict) -> str:
    """Hash of a document (an event or alert as first recorded)."""
    if not isinstance(doc, dict):
        raise TypeError(f"document must be a dict, not {type(doc).__name__}")
    return sha256_hex(canonical_json(doc))


def _utf8(name: str, value: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{name} must be valid Unicode text (no lone surrogates)") from None


def _require_text(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    _utf8(name, value)
    return value


def _require_int(name: str, value: Any, minimum: int = 0) -> int:
    # bool is an int subclass; True must not pass as 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def _require_hex(name: str, value: Any, nbytes: int = HASH_SIZE) -> str:
    # A full match on the alphabet, not bytes.fromhex: fromhex skips embedded
    # whitespace, so "00 00" would pass a character-length check and decode short.
    if not isinstance(value, str) or re.fullmatch("[0-9a-f]{%d}" % (2 * nbytes), value) is None:
        raise ValueError(f"{name} must be {2 * nbytes} lowercase hex characters")
    return value


def raw_leaf_input(tenant_id: str, ingest_id: str, received_at: int, raw_hash: str) -> bytes:
    """Leaf input for a raw record: tenant, ws1's ingest id, ws1's receive time
    (epoch seconds, as `meta.received_at` carries it) and `raw_sha256(raw)`."""
    return canonical_json([RAW_LEAF_SCHEME, _require_text("tenant_id", tenant_id),
                           _require_text("ingest_id", ingest_id),
                           _require_int("received_at", received_at),
                           _require_hex("raw_sha256", raw_hash)])


def doc_leaf_input(tenant_id: str, doc_type: str, doc_id: str, doc_hash: str) -> bytes:
    """Leaf input for an event or alert document: tenant, type, the id it is
    indexed under, and `doc_sha256(doc)`."""
    if doc_type not in DOC_TYPES:
        raise ValueError(f"doc_type must be one of {DOC_TYPES}")
    return canonical_json([DOC_LEAF_SCHEME, _require_text("tenant_id", tenant_id), doc_type,
                           _require_text("doc_id", doc_id),
                           _require_hex("doc_sha256", doc_hash)])


def batch_leaf_input(tenant_id: str, collector: str, run: str, batch: int, statement_sha256: str) -> bytes:
    """Leaf input for one signed batch statement: tenant, the collector's key
    id, its run, the batch number and the sha256 of the statement's bytes."""
    return canonical_json([BATCH_LEAF_SCHEME, _require_text("tenant_id", tenant_id),
                           _require_hex("collector", collector, nbytes=8), _require_hex("run", run, nbytes=8),
                           _require_int("batch", batch, 1), _require_hex("statement_sha256", statement_sha256)])


def key_leaf_input(tenant_id: str, public_key: str, name: str, ended_ms: int | None,
                   stolen_since_ms: int | None) -> bytes:
    """Leaf input for one state of a collector's key: a line of the key list as
    it was read. A changed line (an end, "stolen since") is a new leaf."""
    return canonical_json([KEY_LEAF_SCHEME, _require_text("tenant_id", tenant_id),
                           _require_hex("public_key", public_key), _require_text("name", name),
                           None if ended_ms is None else _require_int("ended_ms", ended_ms),
                           None if stolen_since_ms is None else _require_int("stolen_since_ms", stolen_since_ms)])


#: The longest document leaf input WS-10 seals, in bytes of canonical JSON
#: (review of #340, M1). WS-10's index stores every input on one inputs.log
#: line (`seal_index`), so a longer one could only be stored as a gap, and a
#: gap moves the signed `map_from` up for good. A longer leaf is refused at the
#: edges instead (WS-3 does not publish it, WS-10 dead-letters it): that one
#: document stays unsealed, visibly and counted, and no gap opens. This caps the
#: doc_id: with the fixed parts (scheme, tenant, type, hash: about 150 bytes) a
#: doc_id may take about 3,800 bytes once JSON-escaped (a non-ASCII character
#: escapes to 6 or 12 bytes).
MAX_DOC_LEAF_INPUT = 4000


class LeafTooLong(ValueError):
    """A document leaf input longer than MAX_DOC_LEAF_INPUT (its doc_id is too long)."""


def sealable_doc_leaf_input(tenant_id: str, doc_type: str, doc_id: str, doc_hash: str) -> bytes:
    """`doc_leaf_input`, refusing one WS-10 would not seal: raises LeafTooLong
    (a ValueError) when it is longer than MAX_DOC_LEAF_INPUT bytes."""
    leaf_input = doc_leaf_input(tenant_id, doc_type, doc_id, doc_hash)
    if len(leaf_input) > MAX_DOC_LEAF_INPUT:
        raise LeafTooLong(f"doc_id too long to seal: the leaf input is {len(leaf_input)} bytes, "
                          f"at most {MAX_DOC_LEAF_INPUT}")
    return leaf_input


# --- RFC 9162 tree hashing --------------------------------------------------

def leaf_hash(leaf_input: bytes) -> bytes:
    return hashlib.sha256(_LEAF_PREFIX + leaf_input).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two strictly below n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


class MerkleLog:
    """An append-only Merkle log held in memory.

    Stores every complete, aligned subtree hash (about 2n hashes for n leaves),
    so append is O(log n) and a root, inclusion proof or consistency proof for
    any earlier tree size is O(log n) hashes. It holds every hash in memory:
    ws10 uses the on-disk equivalent (`services/ws10-sealer/tile_store.py`),
    and this class stays the reference the tests and verifiers rebuild from
    leaf hashes (`from_leaf_hashes`).

    Not thread-safe: ws10 has one writer per tenant log by design.
    """

    def __init__(self) -> None:
        # _levels[h][i] = hash of leaves [i * 2**h, (i + 1) * 2**h)
        self._levels: list[list[bytes]] = [[]]

    @classmethod
    def from_leaf_hashes(cls, hashes: Iterable[bytes]) -> "MerkleLog":
        log = cls()
        for h in hashes:
            log.append_hash(h)
        return log

    @property
    def size(self) -> int:
        return len(self._levels[0])

    def append(self, leaf_input: bytes) -> int:
        """Append a leaf by its input; returns its leaf index."""
        return self.append_hash(leaf_hash(leaf_input))

    def append_hash(self, h: bytes) -> int:
        """Append a leaf by its (already computed) leaf hash."""
        if not isinstance(h, bytes) or len(h) != HASH_SIZE:
            raise ValueError("leaf hash must be 32 bytes")
        index = self.size
        self._levels[0].append(h)
        level, i = 0, index
        while i & 1:                       # this node completes a pair: hash it upward
            parent = node_hash(self._levels[level][i - 1], self._levels[level][i])
            level += 1
            if len(self._levels) == level:
                self._levels.append([])
            self._levels[level].append(parent)
            i >>= 1
        return index

    def leaf_hash_at(self, index: int) -> bytes:
        if not 0 <= index < self.size:
            raise ProofError(f"leaf index {index} out of range for size {self.size}")
        return self._levels[0][index]

    def _mth(self, lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 0:
            return EMPTY_ROOT
        if n & (n - 1) == 0 and lo % n == 0:
            return self._levels[n.bit_length() - 1][lo // n]
        k = _split(n)
        return node_hash(self._mth(lo, lo + k), self._mth(lo + k, hi))

    def _check_size(self, tree_size: int | None) -> int:
        if tree_size is None:
            return self.size
        if isinstance(tree_size, bool) or not isinstance(tree_size, int) or not 0 <= tree_size <= self.size:
            raise ProofError(f"tree size {tree_size!r} out of range 0..{self.size}")
        return tree_size

    def root(self, tree_size: int | None = None) -> bytes:
        """Root hash of the first `tree_size` leaves (default: all)."""
        return self._mth(0, self._check_size(tree_size))

    def inclusion_proof(self, index: int, tree_size: int | None = None) -> list[bytes]:
        """RFC 9162 PATH(index, D[tree_size])."""
        n = self._check_size(tree_size)
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < n:
            raise ProofError(f"leaf index {index!r} out of range for size {n}")
        return self._path(index, 0, n)

    def _path(self, m: int, lo: int, hi: int) -> list[bytes]:
        n = hi - lo
        if n == 1:
            return []
        k = _split(n)
        if m < k:
            return self._path(m, lo, lo + k) + [self._mth(lo + k, hi)]
        return self._path(m - k, lo + k, hi) + [self._mth(lo, lo + k)]

    def consistency_proof(self, first: int, second: int | None = None) -> list[bytes]:
        """RFC 9162 PROOF(first, D[second]). Empty when first is 0 or equals second."""
        n = self._check_size(second)
        if first is None:
            raise ProofError("first size is required")
        m = self._check_size(first)
        if m > n:
            raise ProofError(f"first size {m} is larger than second size {n}")
        if m == 0 or m == n:
            return []
        return self._subproof(m, 0, n, True)

    def _subproof(self, m: int, lo: int, hi: int, start: bool) -> list[bytes]:
        n = hi - lo
        if m == n:
            return [] if start else [self._mth(lo, hi)]
        k = _split(n)
        if m <= k:
            return self._subproof(m, lo, lo + k, start) + [self._mth(lo + k, hi)]
        return self._subproof(m - k, lo + k, hi, False) + [self._mth(lo, lo + k)]


# --- RFC 9162 proof verification (sections 2.1.3.2 and 2.1.4.2) ------------

def _valid_hashes(hashes: Sequence[Any]) -> bool:
    return all(isinstance(h, bytes) and len(h) == HASH_SIZE for h in hashes)


def verify_inclusion(index: int, tree_size: int, leaf: bytes, proof: Sequence[bytes], root: bytes) -> bool:
    """True iff `proof` shows that leaf hash `leaf` sits at `index` in the tree
    of `tree_size` leaves whose root is `root`. Never raises on bad input.

    An RFC 9162 proof does not bind the tree size by itself: the same proof can
    check out against a root for a neighbouring size with the same tree shape.
    Always take `tree_size` and `root` together from one signed checkpoint."""
    if (isinstance(index, bool) or isinstance(tree_size, bool) or not isinstance(index, int)
            or not isinstance(tree_size, int) or not 0 <= index < tree_size):
        return False
    if not _valid_hashes([leaf, root]) or not _valid_hashes(proof):
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not (fn & 1 or fn == 0):
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes,
                       proof: Sequence[bytes]) -> bool:
    """True iff `proof` shows the tree of `second` leaves (root `second_root`)
    extends the tree of `first` leaves (root `first_root`) by appends only.
    Never raises on bad input. As with inclusion, each (size, root) pair must
    come from one signed checkpoint."""
    if (isinstance(first, bool) or isinstance(second, bool) or not isinstance(first, int)
            or not isinstance(second, int) or not 0 <= first <= second):
        return False
    if not _valid_hashes([first_root, second_root]) or not _valid_hashes(proof):
        return False
    if first == 0:
        return not proof and first_root == EMPTY_ROOT
    if first == second:
        return not proof and first_root == second_root
    if not proof:
        return False
    path = list(proof)
    if first & (first - 1) == 0:           # first is a power of two: its root is a node of the larger tree
        path.insert(0, first_root)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not (fn & 1 or fn == 0):
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


# --- wire helpers ------------------------------------------------------------

def proof_to_hex(proof: Sequence[bytes]) -> list[str]:
    return [h.hex() for h in proof]


def proof_from_hex(items: Any) -> list[bytes]:
    """Decode a proof from its wire form; raises ValueError on anything that is
    not a list of 64-character lowercase hex strings."""
    if not isinstance(items, list):
        raise ValueError("proof must be a list of hex strings")
    return [bytes.fromhex(_require_hex("proof element", h)) for h in items]


# --- checkpoints and keys ----------------------------------------------------

def key_id(public_key: bytes) -> str:
    """ADR-013 key id: the first 16 hex characters of sha256(public key)."""
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return sha256_hex(public_key)[:16]


def _checkpoint_fields(tenant_id: str, kind: str, store: str, tree_size: int, root_hash: str,
                       time_ms: int, key_id: str) -> dict:
    if kind not in CHECKPOINT_KINDS:
        raise ValueError(f"kind must be one of {CHECKPOINT_KINDS}")
    if store not in CHECKPOINT_STORES:
        raise ValueError(f"store must be one of {CHECKPOINT_STORES}")
    return {
        "tenant_id": _require_text("tenant_id", tenant_id),
        "kind": kind,
        "store": store,
        "tree_size": _require_int("tree_size", tree_size),
        "root_hash": _require_hex("root_hash", root_hash),
        "time_ms": _require_int("time_ms", time_ms),
        "key_id": _require_hex("key_id", key_id, nbytes=8),
    }


def checkpoint_body(*, tenant_id: str, kind: str, store: str, tree_size: int, root_hash: str,
                    time_ms: int, key_id: str) -> bytes:
    """The exact bytes ws10 signs for a checkpoint. `store` is signed too, so a
    "local" checkpoint cannot be relabelled "object-lock" without the key, and
    `kind` is signed so a backfill checkpoint cannot pass as a regular one."""
    return canonical_json({"scheme": CHECKPOINT_SCHEME,
                           **_checkpoint_fields(tenant_id, kind, store, tree_size, root_hash, time_ms, key_id)})


def checkpoint_body_v2(*, tenant_id: str, kind: str, store: str, tree_size: int, root_hash: str,
                       time_ms: int, key_id: str, map_root: str, map_size: int, map_from: int) -> bytes:
    """Checkpoint body v2 (ADR-013 Amendment 1): the v1 fields plus the root of
    the per-document map (`map_root`), how many documents it holds
    (`map_size`), and `map_from`: the lowest leaf index from which the map has
    every document leaf (WS-10 holds no input for leaf `map_from - 1`). A
    block's leaf L is proven the newest of its document as of this checkpoint
    exactly when L >= map_from and the map entry for its document is (L, its
    hash)."""
    fields = _checkpoint_fields(tenant_id, kind, store, tree_size, root_hash, time_ms, key_id)
    mf = _require_int("map_from", map_from)
    if mf > fields["tree_size"]:
        raise ValueError("map_from must not exceed tree_size")
    return canonical_json({"scheme": CHECKPOINT_SCHEME_V2, **fields,
                           "map_root": _require_hex("map_root", map_root),
                           "map_size": _require_int("map_size", map_size), "map_from": mf})


def checkpoint_body_of(cp: Any) -> bytes:
    """The signed body of a checkpoint given as a dict of its fields (a stored
    line, a `seal.checkpoints` message, a package's checkpoint): v2 when it
    carries `map_root`, else v1. Raises KeyError/ValueError/TypeError."""
    if not isinstance(cp, dict):
        raise TypeError("a checkpoint is an object")
    base = dict(tenant_id=cp["tenant_id"], kind=cp["kind"], store=cp["store"], tree_size=cp["tree_size"],
                root_hash=cp["root_hash"], time_ms=cp["time_ms"], key_id=cp["key_id"])
    if "map_root" in cp:
        return checkpoint_body_v2(**base, map_root=cp["map_root"], map_size=cp["map_size"], map_from=cp["map_from"])
    return checkpoint_body(**base)


# --- the per-document map (ADR-013 Amendment 1, option A) ----------------------
#
# A compact sparse Merkle map from a document key to the document's newest
# leaf. Keys are 256 bits, read most significant bit first. A subtree holding
# no entry hashes to MAP_EMPTY (32 zero bytes); one entry, to that entry's
# hash (collapsed: it sits at the shortest prefix no other key shares); two or
# more, to map_node_hash(left, right) over the next bit. The root is a function
# of the key -> value set only, never of insertion order. The 0x02 and 0x03
# prefixes keep map hashes apart from the log's RFC 9162 hashes (0x00, 0x01).

MAP_EMPTY = bytes(HASH_SIZE)
MAP_KEY_BITS = 8 * HASH_SIZE
_MAP_ENTRY_PREFIX = b"\x02"
_MAP_NODE_PREFIX = b"\x03"


def map_key(tenant_id: str, doc_type: str, doc_id: str) -> bytes:
    """The map key of a document: sha256 of its canonical (tenant, type, id)."""
    if doc_type not in DOC_TYPES:
        raise ValueError(f"doc_type must be one of {DOC_TYPES}")
    return hashlib.sha256(canonical_json([MAP_KEY_SCHEME, _require_text("tenant_id", tenant_id), doc_type,
                                          _require_text("doc_id", doc_id)])).digest()


def map_value(leaf_index: int, doc_hash: str) -> bytes:
    """The hashed map value: the document's newest leaf and its content hash."""
    return hashlib.sha256(canonical_json([MAP_VALUE_SCHEME, _require_int("leaf_index", leaf_index),
                                          _require_hex("doc_sha256", doc_hash)])).digest()


def map_entry_hash(key: bytes, leaf_index: int, doc_hash: str) -> bytes:
    if not isinstance(key, bytes) or len(key) != HASH_SIZE:
        raise ValueError("map key must be 32 bytes")
    return hashlib.sha256(_MAP_ENTRY_PREFIX + key + map_value(leaf_index, doc_hash)).digest()


def map_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_MAP_NODE_PREFIX + left + right).digest()


def key_bit(key: bytes, depth: int) -> int:
    """Bit `depth` of a key, most significant first."""
    return (key[depth >> 3] >> (7 - (depth & 7))) & 1


def _map_build(items: list, depth: int) -> bytes:
    """Reference hash of a subtree; `items` = [(key, entry hash)] sharing `depth` bits."""
    if not items:
        return MAP_EMPTY
    if len(items) == 1:
        return items[0][1]
    if depth >= MAP_KEY_BITS:
        raise ValueError("duplicate map key")
    left = [x for x in items if not key_bit(x[0], depth)]
    right = [x for x in items if key_bit(x[0], depth)]
    return map_node_hash(_map_build(left, depth + 1), _map_build(right, depth + 1))


def map_root(entries: dict) -> bytes:
    """Reference root of a map held in memory: {key: (leaf_index, doc_sha256)}.
    WS-10 builds the same root on disk (ws10-sealer/seal_index.py); the tests
    and verifiers rebuild it from here."""
    return _map_build([(k, map_entry_hash(k, li, sh)) for k, (li, sh) in entries.items()], 0)


def map_lookup(entries: dict, key: bytes) -> dict:
    """Reference lookup proof for `key` in an in-memory map: {"siblings": [hash
    at depth 0, 1, ...], "found": (leaf_index, sha) or None, "other": (key,
    leaf_index, sha) or None}. Both None: the path ends in an empty subtree."""
    items = [(k, map_entry_hash(k, li, sh)) for k, (li, sh) in entries.items()]
    siblings: list[bytes] = []
    depth = 0
    while True:
        if not items:
            return {"siblings": siblings, "found": None, "other": None}
        if len(items) == 1:
            k = items[0][0]
            if k == key:
                return {"siblings": siblings, "found": tuple(entries[k]), "other": None}
            return {"siblings": siblings, "found": None, "other": (k, *entries[k])}
        mine = [x for x in items if key_bit(x[0], depth) == key_bit(key, depth)]
        theirs = [x for x in items if key_bit(x[0], depth) != key_bit(key, depth)]
        siblings.append(_map_build(theirs, depth + 1))
        items, depth = mine, depth + 1


def verify_map_lookup(key: bytes, siblings: Sequence[bytes], found: Any, other: Any, root: bytes) -> bool:
    """True iff the proof shows, under map root `root`, that `key` maps to
    `found` = (leaf_index, doc_sha256) (a member), or, with `found` None, that
    `key` is absent: the path ends in an empty subtree (`other` None) or in the
    collapsed entry `other` = (key2, leaf_index, doc_sha256) of a different key
    sharing the path's prefix. Never raises on bad input."""
    try:
        if not isinstance(key, bytes) or len(key) != HASH_SIZE or not _valid_hashes([root]):
            return False
        if not isinstance(siblings, (list, tuple)) or len(siblings) > MAP_KEY_BITS or not _valid_hashes(siblings):
            return False
        depth = len(siblings)
        if found is not None and other is not None:
            return False
        if found is not None:
            li, sh = found
            h = map_entry_hash(key, li, sh)
        elif other is not None:
            k2, li, sh = other
            if not isinstance(k2, bytes) or len(k2) != HASH_SIZE or k2 == key:
                return False
            if any(key_bit(k2, d) != key_bit(key, d) for d in range(depth)):
                return False
            h = map_entry_hash(k2, li, sh)
        else:
            h = MAP_EMPTY
        for d in range(depth - 1, -1, -1):
            sib = siblings[d]
            h = map_node_hash(h, sib) if key_bit(key, d) == 0 else map_node_hash(sib, h)
        return h == root
    except (TypeError, ValueError):
        return False


def map_lookup_to_wire(proof: dict) -> dict:
    """A lookup proof in its package form (hex strings)."""
    found, other = proof.get("found"), proof.get("other")
    return {"siblings": [h.hex() for h in proof["siblings"]],
            "found": None if found is None else {"leaf_index": found[0], "doc_sha256": found[1]},
            "other": None if other is None else {"key": other[0].hex(), "leaf_index": other[1],
                                                 "doc_sha256": other[2]}}


def map_lookup_from_wire(wire: Any) -> dict:
    """Decode a package lookup proof; raises ValueError on any malformed part."""
    if not isinstance(wire, dict) or sorted(wire) != ["found", "other", "siblings"]:
        raise ValueError("map lookup must have exactly the keys found, other, siblings")
    sibs = wire["siblings"]
    if not isinstance(sibs, list) or len(sibs) > MAP_KEY_BITS:
        raise ValueError("map lookup siblings must be a list of at most 256 hashes")
    siblings = [bytes.fromhex(_require_hex("map sibling", h)) for h in sibs]
    found = other = None
    if wire["found"] is not None:
        f = wire["found"]
        if not isinstance(f, dict) or sorted(f) != ["doc_sha256", "leaf_index"]:
            raise ValueError("map lookup found must have exactly the keys doc_sha256, leaf_index")
        found = (_require_int("leaf_index", f["leaf_index"]), _require_hex("doc_sha256", f["doc_sha256"]))
    if wire["other"] is not None:
        o = wire["other"]
        if not isinstance(o, dict) or sorted(o) != ["doc_sha256", "key", "leaf_index"]:
            raise ValueError("map lookup other must have exactly the keys doc_sha256, key, leaf_index")
        other = (bytes.fromhex(_require_hex("key", o["key"])), _require_int("leaf_index", o["leaf_index"]),
                 _require_hex("doc_sha256", o["doc_sha256"]))
    if found is not None and other is not None:
        raise ValueError("map lookup has both found and other")
    return {"siblings": siblings, "found": found, "other": other}
