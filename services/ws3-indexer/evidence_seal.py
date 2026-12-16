"""WS-3: what an evidence package v2 cites from WS-10's seal (ADR-013 WP-4).

For each alert and event of an incident, :func:`plan` finds the document's
sealed versions (the ``seal-receipts`` WS-3 indexed from ``seal.receipts``),
picks the signed checkpoint the package cites (``seal-checkpoints``), and
reads the inclusion proofs from WS-10's tile store, mounted read-only
(``WS3_SEAL_TILES_DIR``; ``shared/seal_tiles.py``). It checks nothing
cryptographic: WS-3 never holds or checks a key. It only states, block by
block, what it found; ``evidence_package.verify_seals`` checks it.

Per block (statuses in ``evidence_package.SEAL_STATUSES``):

* the stored document is hashed as WS-3 sealed it (``seal.sealed_sha256``:
  without ``triage``) and looked up among its receipts;
* no receipt at all -> ``unsealed`` (recorded before sealing was enabled,
  its leaf was dead-lettered, or the receipt is not in the store);
* receipts, none with this hash -> ``mismatch`` (changed after sealing, or
  the newest receipt has not arrived yet); the package fails verification;
* the newest receipt with this hash at leaf ``i``, and a receipt with another
  hash at a later leaf ``j`` -> ``superseded`` (both proofs carried);
  otherwise ``sealed``;
* no checkpoint covers the leaf yet, or no tile store is mounted, or the
  tiles cannot answer -> ``pending`` (receipted, not provable yet).

Receipts are read from OpenSearch, which anyone who can change a document
can change too. So when the tile store is mounted, a receipt counts only if
the leaf on disk at its index is the leaf it describes, and the checkpoint
only if its root equals the tiles' root at its size; a forged receipt or
checkpoint is skipped, never cited. What the store can still hide is a
receipt itself: a document whose receipts were all deleted reads
``unsealed``, and a rollback whose newer receipt was deleted reads
``sealed`` instead of ``superseded`` (``fengarde-verify`` with a pinned key
fails the first; the second is a stated limit, docs/claims.yml, and so is
a superseded block relabelled sealed in the file: superseded is not signed).
"""
from __future__ import annotations

import os
from typing import Any, Iterable

import seal
from router import route_with_tenant
from shared import sealing
from shared.seal_tiles import TileError, TileReader

TILES_ENV = "WS3_SEAL_TILES_DIR"


def tiles_root() -> str | None:
    """`WS3_SEAL_TILES_DIR`: WS-10's store root, mounted read-only (unset: no proofs)."""
    v = os.getenv(TILES_ENV, "").strip()
    return v or None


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


def _pick_checkpoint(cps: list[dict], tiles: TileReader | None) -> dict | None:
    """The largest checkpoint, and when the tiles are mounted the largest one
    whose root the tiles reproduce (a forged or forked one is skipped)."""
    ok = []
    for cp in cps:
        size = cp.get("tree_size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 1:
            continue
        ok.append(cp)
    ok.sort(key=lambda c: (c["tree_size"], str(c.get("signature"))), reverse=True)
    if tiles is None:
        return ok[0] if ok else None
    for cp in ok:
        try:
            if tiles.root(cp["tree_size"]).hex() == cp.get("root_hash"):
                return cp
        except TileError:
            continue
    return None


def plan(store, tenant_id: str | None, docs: Iterable[tuple[str, dict]], *,
         tiles_dir: str | None = None) -> SealPlan:
    """Seal information for `docs` (``(block_type, content)`` pairs: the alerts
    and events of one package) of tenant `tenant_id`."""
    tenant = tenant_id or "default"
    wanted: dict[tuple[str, str], tuple[str, Any]] = {}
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
            h = seal.sealed_sha256(content)
        except (TypeError, ValueError):
            seals[key] = _unsealed("the document is not canonical JSON, so WS-3 could not seal it")
            continue
        wanted[key] = (h, content)

    tiles: TileReader | None = None
    note: str | None = None
    root = tiles_dir if tiles_dir is not None else tiles_root()
    if root is None:
        note = f"no tile store mounted ({TILES_ENV} unset): proofs cannot be built"
    else:
        try:
            tiles = TileReader(root, tenant)
        except TileError as exc:
            note = f"tile store: {exc}"

    receipts = store.find_seal_receipts(tenant, sorted({k[1] for k in wanted})) if wanted else []
    checkpoint = _pick_checkpoint(store.find_seal_checkpoints(tenant), tiles) if wanted else None

    by_doc: dict[tuple[str, str], dict[tuple[int, str], dict]] = {}
    for r in receipts:
        if not isinstance(r, dict) or r.get("tenant_id") != tenant or r.get("leaf_kind") != "doc":
            continue
        li, sh = r.get("leaf_index"), r.get("sha256")
        if not isinstance(li, int) or isinstance(li, bool) or li < 0 or not isinstance(sh, str):
            continue
        r_type, r_id = r.get("doc_type"), r.get("doc_id")
        if not isinstance(r_type, str) or not isinstance(r_id, str):
            continue
        key = (r_type, r_id)
        if key not in wanted:
            continue
        by_doc.setdefault(key, {})[(li, sh)] = r                    # copies on two days dedupe here

    def on_disk(doc_type: str, doc_id: str, li: int, sh: str) -> bool:
        """With tiles: the leaf at `li` is this receipt's leaf (a forged receipt is not)."""
        if tiles is None:
            return True
        try:
            leaf = sealing.leaf_hash(sealing.doc_leaf_input(tenant, doc_type, doc_id, sh))
            return tiles.leaf_hash_at(li) == leaf
        except (TileError, ValueError):
            return False

    def proof(li: int) -> list[str] | None:
        if tiles is None or checkpoint is None or li >= checkpoint["tree_size"]:
            return None
        try:
            return sealing.proof_to_hex(tiles.inclusion_proof(li, checkpoint["tree_size"]))
        except TileError:
            return None

    def why_no_proof(li: int) -> str:
        if tiles is None:
            return note or "no tile store"
        if checkpoint is None:
            return "no signed checkpoint of this tenant matches the tile store yet"
        if li >= checkpoint["tree_size"]:
            return f"no signed checkpoint covers leaf {li} yet (the newest covers {checkpoint['tree_size']} leaves)"
        return "the tile store could not give a proof"

    for key, (h, _content) in wanted.items():
        doc_type, doc_id = key
        versions = sorted((li, sh) for (li, sh) in by_doc.get(key, {}) if on_disk(doc_type, doc_id, li, sh))
        if not versions:
            seals[key] = _unsealed("no receipt for this document: recorded before sealing was enabled, its leaf "
                                   "was not sealed (tenant not allowed, or seal.leaves off), or the receipt is "
                                   "not in the store")
            continue
        matches = [li for li, sh in versions if sh == h]
        if not matches:
            seals[key] = {"status": "mismatch", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
                          "sealed_versions": [{"leaf_index": li, "doc_sha256": sh}
                                              for li, sh in versions[-20:]],
                          "reason": "the stored content matches none of this document's sealed versions"}
            continue
        mine = max(matches)
        newer = [(li, sh) for li, sh in versions if li > mine and sh != h]
        p = proof(mine)
        if p is None:
            seals[key] = _pending(doc_type, doc_id, h, mine, why_no_proof(mine))
            continue
        if not newer:
            seals[key] = {"status": "sealed", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
                          "leaf_index": mine, "inclusion_proof": p}
            continue
        n_li, n_sh = max(newer)
        np_ = proof(n_li)
        if np_ is None:
            seals[key] = _pending(doc_type, doc_id, h, mine, f"a newer sealed version (leaf {n_li}) exists: "
                                  + why_no_proof(n_li))
            continue
        seals[key] = {"status": "superseded", "doc_type": doc_type, "doc_id": doc_id, "doc_sha256": h,
                      "leaf_index": mine, "inclusion_proof": p,
                      "newest": {"doc_sha256": n_sh, "leaf_index": n_li, "inclusion_proof": np_}}
    return SealPlan(checkpoint, seals, note)
