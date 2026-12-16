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


def checkpoint_body(*, tenant_id: str, kind: str, store: str, tree_size: int, root_hash: str,
                    time_ms: int, key_id: str) -> bytes:
    """The exact bytes ws10 signs for a checkpoint. `store` is signed too, so a
    "local" checkpoint cannot be relabelled "object-lock" without the key, and
    `kind` is signed so a backfill checkpoint cannot pass as a regular one."""
    if kind not in CHECKPOINT_KINDS:
        raise ValueError(f"kind must be one of {CHECKPOINT_KINDS}")
    if store not in CHECKPOINT_STORES:
        raise ValueError(f"store must be one of {CHECKPOINT_STORES}")
    return canonical_json({
        "scheme": CHECKPOINT_SCHEME,
        "tenant_id": _require_text("tenant_id", tenant_id),
        "kind": kind,
        "store": store,
        "tree_size": _require_int("tree_size", tree_size),
        "root_hash": _require_hex("root_hash", root_hash),
        "time_ms": _require_int("time_ms", time_ms),
        "key_id": _require_hex("key_id", key_id, nbytes=8),
    })
