"""WS-3: what an evidence package cites from WS-10's seal (ADR-013 WP-4,
Amendment 1 / WP-4b).

For each alert and event of an incident, :func:`plan` reads WS-10's store,
mounted read-only (``WS3_SEAL_TILES_DIR``; ``shared/seal_tiles.py``): the
checkpoint the package cites is WS-10's newest one from its own
``checkpoints.jsonl`` (its root checked against the tiles), never one from
OpenSearch (review finding F6).

Before a block reads ``sealed`` or ``superseded``, WS-3 checks it with the offline
verifier's own function (``evidence_package.verify_seals``: content hash, leaf,
inclusion proof, map lookup, checkpoint signature), once per package, with the
public keys in ``WS3_SEAL_TRUSTED_KEYS``. It never holds a signing key. ``sealed``
is what ``fengarde-verify --trusted-key`` passes with the same keys. What WS-3
could not confirm keeps its proofs and carries a ``reason`` (roadmap C4):

* ``invalid``: checked, and it does not hold (a proof does not match, or no
  trusted key signed the checkpoint);
* ``unverified``: the proofs match, but the signature could not be checked (no
  key set, an unusable key, no crypto library), or this version is not proven to
  be the newest (its leaf is below ``map_from``, or the checkpoint is v1). Not an
  alarm;
* ``superseded`` with a ``reason``: the signature could not be checked. The status
  stays, because it warns of a rollback.

The statuses below are what the store says, before that check.

With a v2 checkpoint (it signs the per-document map: Amendment 1) a block
with stored hash ``h`` is, in this order:

* ``sealed`` when the signed map names ``(L, h)`` for its document: leaf L
  is this version, and it is the newest as of the checkpoint when
  ``L >= map_from``; the package carries the map lookup proof (v3);
* ``pending`` when WS-10 received this version after the checkpoint (its
  ``inputs.log``, checked against ``leaves.bin``): only WS-10 can say so,
  not a receipt alone (G5);
* when the map names another version ``(L', h')``: ``superseded`` if a
  receipt of an older leaf with ``h`` is on disk, else ``mismatch`` (409:
  WS-10 has no record of this version);
* with no map entry (the document's leaves are all below ``map_from``):
  the WP-4 rules from receipts, below ``map_from`` only.

With only v1 checkpoints (a log that has not cut a v2 one yet) the WP-4
rules apply to every block, and nothing proves a sealed version is the
newest (the verifier says so, and fails it with a pinned key unless
--allow-unsealed). Without the mount every block is ``unsealed``: WS-3 then
has no way to ask WS-10 anything.

Receipts are read from OpenSearch one document at a time, newest first, and
count only when the leaf on disk at their index is the leaf they describe
(a forged receipt is skipped). At most ``RECEIPT_PAGES`` pages of
``RECEIPT_PAGE`` receipts are read per document; past that the document
reads as having no matching receipt.
"""
from __future__ import annotations

import os
import re
from typing import Any, Iterable

import evidence_package
import seal
from router import route_with_tenant
from shared import sealing
from shared.log import get_logger
from shared.seal_tiles import IndexReader, TileError

_LOG = get_logger("ws3-indexer")

TILES_ENV = "WS3_SEAL_TILES_DIR"
#: The public keys (64 hex characters each, separated by commas or spaces) WS-3 trusts to
#: have signed WS-10's checkpoints; `ws10-seal-keygen` prints it as `public_key=`.
KEYS_ENV = "WS3_SEAL_TRUSTED_KEYS"
_SIGNATURE = re.compile(r"[0-9a-f]{128}")
RECEIPT_PAGE = 100
RECEIPT_PAGES = 10
_CP_FIELDS = ("tenant_id", "kind", "store", "tree_size", "root_hash", "time_ms", "key_id", "signature")
_MAP_FIELDS = ("map_root", "map_size", "map_from")


def tiles_root() -> str | None:
    """`WS3_SEAL_TILES_DIR`: WS-10's store root, mounted read-only (unset: no proofs)."""
    v = os.getenv(TILES_ENV, "").strip()
    return v or None


def trusted_keys() -> tuple[Any, str | None]:
    """The keys in `WS3_SEAL_TRUSTED_KEYS`, or (None, why no signature can be checked).
    One unusable entry makes the whole list unusable: a typo must show, not shrink the list."""
    texts = os.getenv(KEYS_ENV, "").replace(",", " ").split()
    if not texts:
        return None, f"{KEYS_ENV} is not set"
    try:
        from shared.ed25519_trust import TrustedKeys
    except ImportError:
        return None, "cryptography is not installed"
    try:
        return TrustedKeys([bytes.fromhex(t) for t in texts]), None
    except ValueError as exc:
        return None, f"{KEYS_ENV} is not usable: {exc}"


class SealPlan:
    """The seal of every alert and event of one package, and its checkpoint."""

    def __init__(self, checkpoint: dict | None, seals: dict[tuple[str, str], dict], note: str | None):
        self.checkpoint = checkpoint
        self._seals = seals
        self.note = note

    def seal_of(self, block_type: str, content: Any) -> dict:
        key = _key(block_type, content)
        if key is not None and key in self._seals:
            return self._seals[key]
        return {"status": "unsealed", "reason": "not a sealed document (no event or alert id, or not routable)"}


def _key(block_type: str, content: Any) -> tuple[str, str] | None:
    if not isinstance(content, dict):
        return None
    try:
        index, doc_id, _tenant = route_with_tenant(content)
    except ValueError:
        return None
    if seal.doc_type_for(index) != block_type:
        return None
    return block_type, doc_id


def _unsealed(reason: str) -> dict:
    return {"status": "unsealed", "reason": reason}


def _pending(doc_type: str, doc_id: str, h: str, leaf_index: int, reason: str) -> dict:
    return {"status": "pending", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
            "leaf_index": leaf_index, "reason": reason}


def _mismatch(doc_type: str, doc_id: str, h: str, versions: list[tuple[int, str]], reason: str) -> dict:
    return {"status": "mismatch", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
            "sealed_versions": [{"leaf_index": li, "doc_sha256": sh} for li, sh in versions[:20]],
            "reason": reason}


class _Planner:
    def __init__(self, store, tenant: str, reader: IndexReader, cp: dict | None):
        self.store, self.tenant, self.reader, self.cp = store, tenant, reader, cp
        self.v2 = cp is not None and cp.get("scheme") == sealing.CHECKPOINT_SCHEME_V2
        self.received = self._received()

    def _received(self) -> dict[tuple[str, str, str], int]:
        """(doc_type, doc_id, sha) -> the newest leaf WS-10 received after the
        checkpoint (or since its index began, with no v2 checkpoint). TileError
        when a v2 checkpoint's inputs cannot be read: a version waiting for a
        checkpoint would then read as one WS-10 has no record of."""
        cp = self.cp
        if cp is not None and cp.get("_local"):
            base = cp
        else:
            base = {"tree_size": cp["tree_size"] if cp is not None else 0, "_local": {"inputs_bytes": 0}}
        out: dict[tuple[str, str, str], int] = {}
        try:
            for index, (tenant, doc_type, doc_id, sh) in self.reader.inputs_after(base):
                if tenant == self.tenant:
                    k = (doc_type, doc_id, sh)
                    out[k] = max(index, out.get(k, -1))
        except TileError:
            if self.v2:
                raise
            # no index yet: nothing reads as pending from it
        return out

    def on_disk(self, doc_type: str, doc_id: str, li: int, sh: str) -> bool:
        """The leaf at `li` is this version's leaf (a forged receipt is not)."""
        try:
            return self.reader.leaf_hash_at(li) == sealing.leaf_hash(
                sealing.doc_leaf_input(self.tenant, doc_type, doc_id, sh))
        except (TileError, ValueError):
            return False

    def newest_receipt(self, doc_type: str, doc_id: str, sha: str | None, ok) -> tuple[int, str] | None:
        """The newest receipt of this document (with `sha` when given) whose
        leaf passes `ok` and is on disk, paging newest first."""
        below = None
        for _ in range(RECEIPT_PAGES):
            page = self.store.find_doc_receipts(self.tenant, doc_type, doc_id, sha256=sha, below=below,
                                                limit=RECEIPT_PAGE)
            for r in page:
                li, sh = r.get("leaf_index") if isinstance(r, dict) else None, r.get("sha256") if isinstance(r, dict) else None
                if not isinstance(li, int) or isinstance(li, bool) or li < 0 or not isinstance(sh, str):
                    continue
                if r.get("tenant_id") != self.tenant or r.get("doc_type") != doc_type or r.get("doc_id") != doc_id:
                    continue
                if (sha is None or sh == sha) and ok(li) and self.on_disk(doc_type, doc_id, li, sh):
                    return li, sh
            idx: list[int] = [r["leaf_index"] for r in page
                              if isinstance(r, dict) and isinstance(r.get("leaf_index"), int)]
            if len(page) < RECEIPT_PAGE or not idx:
                return None
            below = min(idx)
        return None

    def proof(self, li: int) -> list[str] | None:
        cp = self.cp
        if cp is None or li >= cp["tree_size"]:
            return None
        try:
            return sealing.proof_to_hex(self.reader.inclusion_proof(li, cp["tree_size"]))
        except TileError:
            return None

    def plan_one(self, doc_type: str, doc_id: str, h: str) -> dict:
        cp = self.cp
        pend = self.received.get((doc_type, doc_id, h))
        if cp is None:
            if pend is not None:
                return _pending(doc_type, doc_id, h, pend, "WS-10 holds this version; no checkpoint covers it yet")
            return self.from_receipts(doc_type, doc_id, h, lambda li: True, None)
        lookup = None
        if self.v2:
            try:
                lk = self.reader.map_lookup(cp, sealing.map_key(self.tenant, doc_type, doc_id))
            except (TileError, ValueError) as exc:
                return _unsealed(f"WS-10's per-document map could not be read: {exc}")
            lookup = sealing.map_lookup_to_wire(lk)
            found = lk["found"]
            if found is not None and found[1] == h:
                p = self.proof(found[0])
                if p is None:
                    return _unsealed("the tile store could not give an inclusion proof for the map's leaf")
                return {"status": "sealed", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
                        "leaf_index": found[0], "inclusion_proof": p, "map_lookup": lookup}
            if pend is not None:
                return _pending(doc_type, doc_id, h, pend, f"WS-10 received this version (leaf {pend}) after its "
                                                         f"newest checkpoint ({cp['tree_size']} leaves); the next "
                                                         "checkpoint covers it")
            if found is not None:
                n_li, n_sh = found
                mine = self.newest_receipt(doc_type, doc_id, h, lambda li: li < n_li)
                if mine is None:
                    return _mismatch(doc_type, doc_id, h, [found],
                                     f"changed after sealing: WS-10's signed map names another version (leaf "
                                     f"{n_li}) as the newest, and WS-10 has no record of this version")
                return self.superseded(doc_type, doc_id, h, mine[0], (n_li, n_sh), lookup)
            map_from = cp["map_from"]
            tree = cp["tree_size"]
            # absent from the map: every leaf of this document is below map_from (or after the checkpoint)
            return self.from_receipts(doc_type, doc_id, h, lambda li: li < map_from or li >= tree, lookup)
        if pend is not None:
            return _pending(doc_type, doc_id, h, pend, f"WS-10 received this version (leaf {pend}) after its "
                                                     f"newest checkpoint ({cp['tree_size']} leaves)")
        return self.from_receipts(doc_type, doc_id, h, lambda li: True, None)

    def superseded(self, doc_type, doc_id, h, mine: int, newest: tuple[int, str], lookup) -> dict:
        p, np_ = self.proof(mine), self.proof(newest[0])
        if p is None or np_ is None:
            return _unsealed("the tile store could not give an inclusion proof")
        out = {"status": "superseded", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
               "leaf_index": mine, "inclusion_proof": p,
               "newest": {"doc_sha256": newest[1], "leaf_index": newest[0], "inclusion_proof": np_}}
        if lookup is not None:
            out["map_lookup"] = lookup
        return out

    def from_receipts(self, doc_type: str, doc_id: str, h: str, ok, lookup) -> dict:
        """The WP-4 rules: the newest receipt with this hash, and the newest of any."""
        cp = self.cp
        top = self.newest_receipt(doc_type, doc_id, None, ok)
        if top is None:
            return _unsealed("no receipt for this document: recorded before sealing was enabled, its leaf was "
                             "not sealed (tenant not allowed, or seal.leaves off), or the receipt is not in the "
                             "store")
        mine = top if top[1] == h else self.newest_receipt(doc_type, doc_id, h, ok)
        if mine is None:
            return _mismatch(doc_type, doc_id, h, [top], "the stored content matches none of this document's "
                                                         "sealed versions: changed after sealing")
        size = cp["tree_size"] if cp is not None else 0
        if mine[0] >= size:
            return _pending(doc_type, doc_id, h, mine[0], f"no signed checkpoint covers leaf {mine[0]} yet "
                                                          f"(the newest covers {size} leaves)")
        if top[0] > mine[0] and top[1] != h:
            if top[0] >= size:
                return _pending(doc_type, doc_id, h, mine[0], f"a newer sealed version (leaf {top[0]}) exists: "
                                                              f"no signed checkpoint covers it yet")
            return self.superseded(doc_type, doc_id, h, mine[0], top, lookup)
        p = self.proof(mine[0])
        if p is None:
            return _unsealed("the tile store could not give an inclusion proof")
        out = {"status": "sealed", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
               "leaf_index": mine[0], "inclusion_proof": p}
        if lookup is not None:
            out["map_lookup"] = lookup
        return out


def _confirm(tenant: str, seals: dict[tuple[str, str], dict], checkpoint: dict, v3: bool) -> None:
    """Keep `sealed` only on the blocks the offline verifier passes with WS-3's own keys,
    and `superseded` only where it reports the same; the others say in a reason what is
    wrong (`invalid`) or not proven (`unverified`), and keep their proofs."""
    claimed = {f"{t}:{d}": (t, d) for (t, d), s in seals.items() if s["status"] in ("sealed", "superseded")}
    if not claimed:
        return
    keys, no_keys = trusted_keys()
    report = evidence_package.verify_seals(
        {"schema": evidence_package.SCHEMA_V3 if v3 else evidence_package.SCHEMA_V2,
         "seal": {"checkpoint": checkpoint},
         "blocks": [{"type": key[0], "block_id": bid, "seal": seals[key]} for bid, key in claimed.items()]},
        sealing, keys if keys is not None else ())      # no keys: the proofs are still checked
    not_newest = {b["block_id"]: b["reason"] for b in report["not_newest"]}
    invalid: list[str] = []
    for bid, key in claimed.items():
        status, reason = "invalid", report["failed_blocks"].get(bid)
        if reason is None and keys is not None and not report["signed"]:
            reason = report["failures"][0].replace("--trusted-key", KEYS_ENV)   # the checkpoint's own failure
        if reason is not None:
            invalid.append(reason)
        else:
            unsigned = f"the checkpoint's signature was not checked: {no_keys}" if keys is None else None
            reason = "; ".join(r for r in (unsigned, not_newest.get(bid)) if r)
            if not reason:
                continue
            status = "superseded" if seals[key]["status"] == "superseded" else "unverified"
        seals[key] = {**seals[key], "status": status, "reason": reason}
    if invalid:
        _LOG.error("seal check failed: WS-10's store does not prove what it states", tenant_id=tenant,
                   blocks=len(invalid), tree_size=checkpoint["tree_size"], reason=invalid[0])


def plan(store, tenant_id: str | None, docs: Iterable[tuple[str, dict]], *,
         tiles_dir: str | None = None) -> SealPlan:
    """Seal information for `docs` (``(block_type, content)`` pairs: the alerts
    and events of one package) of tenant `tenant_id`. A document of another
    tenant gets no seal at all (it is not in the package: F7)."""
    tenant = tenant_id or "default"
    wanted: dict[tuple[str, str], str] = {}
    seals: dict[tuple[str, str], dict] = {}
    for block_type, content in docs:
        if not isinstance(content, dict):
            continue
        try:
            index, doc_id, doc_tenant = route_with_tenant(content)
        except ValueError:
            continue
        if seal.doc_type_for(index) != block_type:
            continue
        key = (block_type, doc_id)
        if doc_tenant != tenant:
            seals[key] = _unsealed("the document belongs to another tenant than the incident")
            continue
        try:
            wanted[key] = seal.sealed_sha256(content)
        except (TypeError, ValueError):
            seals[key] = _unsealed("the document is not canonical JSON, so WS-3 could not seal it")
    if not wanted:
        return SealPlan(None, seals, None)

    root = tiles_dir if tiles_dir is not None else tiles_root()
    reason = None
    reader = cp = planner = None
    if root is None:
        reason = f"WS-10's store is not mounted ({TILES_ENV} unset): WS-3 cannot read what WS-10 sealed"
    else:
        try:
            reader = IndexReader(root, tenant)
            cp = reader.latest_checkpoint()
            if cp is not None and not _SIGNATURE.fullmatch(cp["signature"]):
                raise TileError("the last checkpoint's signature is not 64 bytes of hex")
            if cp is not None and cp["tree_size"] == 0:
                cp = None               # signed over an empty log: it covers no leaf, so there is nothing to cite
            planner = _Planner(store, tenant, reader, cp)
        except TileError as exc:
            reason = f"WS-10's store could not be read: {exc}"
    if planner is None:
        for key in wanted:
            seals[key] = _unsealed(str(reason))
        return SealPlan(None, seals, reason)

    for (doc_type, doc_id), h in wanted.items():
        seals[(doc_type, doc_id)] = planner.plan_one(doc_type, doc_id, h)
    checkpoint = None
    if cp is not None:
        checkpoint = {k: cp.get(k) for k in _CP_FIELDS + (_MAP_FIELDS if planner.v2 else ())}
        _confirm(tenant, seals, checkpoint, planner.v2)
    return SealPlan(checkpoint, seals, None)
