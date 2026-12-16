"""WS-3's side of evidence sealing (ADR-013 WP-3).

Two duties, both bus-only (ADR-004); WS-3 never holds the signing key and never
checks a signature:

1. **Leaves out (`seal.leaves`).** For every event or alert message WS-3 acks,
   one leaf `{v: 1, tenant_id, doc_type, doc_id, doc_sha256, recorded_at_ms}`
   goes to WS-10, AFTER the write and BEFORE the ack. If the publish fails the
   message stays unacked; its redelivery rewrites the same document
   (idempotent on `siem.ingest_id` / `alert_id`) and publishes the same leaf
   again, which WS-10 dedupes on the leaf hash. So no stored event or alert
   message is acked before its leaf is on the bus. Exceptions, acked without a
   leaf: a document with a NaN or infinite number (it cannot be hashed; counted
   in `leaves_unhashable`, and OpenSearch rejects it anyway), and a write that
   stored nothing (`main.NOT_WRITTEN`: an alert skipped for routing drift whose
   stored copy differs). A benign no-op write (a create-only event that is
   already stored, a drift skip whose stored copy is this same version) still
   publishes its leaf: an earlier delivery may have written the document and
   then failed to publish. In a batch, the leaf is for the payload actually
   written: repeats of one id coalesce to one write and one leaf.

   `doc_sha256` is `shared.sealing.doc_sha256` of the document **without the
   unsealed fields** (:data:`UNSEALED_FIELDS`). Those are the fields that change
   after WS-3 wrote the document from the bus: only `triage`, which the triage
   API sets on a stored alert. Every other field is sealed as written. Every
   version WS-3 writes from the bus gets its own leaf: the normalized copy of an
   event and its scored copy (with `siem.score`), and each re-emission of an
   alert. A verifier recomputes the hash of the stored document minus the
   unsealed fields and looks for a receipt with that hash: a document changed
   in OpenSearch to content that no sealed version had has none. Rolling a
   document back to an EARLIER sealed version (the normalized copy of a scored
   event, an earlier emission of an alert with fewer `event_ids`) still has a
   receipt; detecting that needs the verifier to report a document's sealed
   versions (WP-4).

   Sealed: documents that route to an `events-*` or `alerts*` index (the WS-5
   enriched `ai-*` alerts included, which arrive on `alerts`; `ai.results`
   payloads carry no `alert_id` or `siem.ingest_id`, so they do not route and
   nothing on that topic is stored or sealed today). Not sealed (ADR-013 seals events and
   alerts only): incidents, incident graphs, entities, reports.

2. **Checkpoints and receipts in (`seal.checkpoints`, `seal.receipts`).** Each
   is checked for shape (never for its signature: that is the verifier's job,
   WP-4), then stored create-only in a per-tenant index, so the evidence
   package can find a document's leaf index and the checkpoint that covers it
   without calling WS-10:

   * `seal-checkpoints[-{tenant}]-YYYY.MM.DD` (day of the checkpoint's
     `time_ms`), id `{tree_size}-{digest}`;
   * `seal-receipts[-{tenant}]-YYYY.MM.DD` (day WS-3 stored it), one document
     per receipted leaf, id `{leaf_index}-{digest}`.

   The digest covers every stored field (for a receipt, every field but
   `tree_size`, which a re-receipted duplicate changes), so a redelivery is
   idempotent, and a second, different checkpoint for the same
   `(tenant_id, tree_size)` (a forked or forged log) is stored beside the first
   instead of replacing it: the conflict stays visible to the verifier. The same
   holds for a receipt naming a different hash for a leaf index.
   A redelivered receipt processed on a later day lands in that day's index as
   an identical copy; readers dedupe on the fields.

   A message that fails the shape check is dropped, counted and logged with
   the failing field's name, never its content (WS-3's policy for unroutable
   documents).
"""
from __future__ import annotations

import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable

from router import DEFAULT_TENANT, _date_suffix, _validated_tenant, route_with_tenant, template_for
from shared import sealing

LEAF_TOPIC = "seal.leaves"
CHECKPOINT_TOPIC = "seal.checkpoints"
RECEIPT_TOPIC = "seal.receipts"
SEAL_TOPICS = (CHECKPOINT_TOPIC, RECEIPT_TOPIC)

# Fields excluded from a document's sealed hash: they are changed after WS-3
# wrote the document from the bus. `triage` is set by POST /alerts/{id}/triage
# (triage_api.py) and carried across re-emissions by main.py's CAS merge.
UNSEALED_FIELDS: tuple[str, ...] = ("triage",)

LEAF_KINDS = ("doc", "raw")
RECEIPT_MAX_LEAVES = 1000          # WS-10's chunk size (service.RECEIPT_MAX_LEAVES)
_MAX_ID_LEN = 512                  # OpenSearch's _id limit is 512 bytes
_MAX_PROOF_LEN = 64                # log2 of any tree size WS-10 can hold, with margin
_HEX64 = re.compile(r"[0-9a-f]{64}")
_KEY_ID = re.compile(r"[0-9a-f]{16}")
_SIG = re.compile(r"(?:[0-9a-f]{2}){16,256}")


class InvalidSeal(ValueError):
    """A seal.checkpoints / seal.receipts message that fails the shape check.
    The message names the field, never its content."""


def leaves_enabled() -> bool:
    """`WS3_SEAL_LEAVES` (default on): publish `seal.leaves`."""
    return os.getenv("WS3_SEAL_LEAVES", "1").strip().lower() not in ("0", "false", "no", "off")


# --- leaves ------------------------------------------------------------------

def sealed_view(doc: dict) -> dict:
    """The document as sealed: without :data:`UNSEALED_FIELDS`."""
    return {k: v for k, v in doc.items() if k not in UNSEALED_FIELDS}


def sealed_sha256(doc: dict) -> str:
    """The `doc_sha256` WS-3 seals for `doc` (and a verifier recomputes from
    the stored document)."""
    return sealing.doc_sha256(sealed_view(doc))


def doc_type_for(index: str) -> str | None:
    """`event`, `alert`, or None for an index family that is not sealed."""
    family = template_for(index)
    if family.startswith("events-"):
        return "event"
    if family == "alerts":
        return "alert"
    return None


class LeafPublisher:
    """Builds and publishes the `seal.leaves` message for a document WS-3 wrote."""

    def __init__(self, bus, *, clock: Callable[[], int] | None = None, log=None):
        self.bus = bus
        self.clock = clock or (lambda: int(time.time() * 1000))
        self._log = log
        self.stats = {"leaves_published": 0, "leaf_publish_errors": 0, "leaves_unhashable": 0,
                      "leaves_unsealable": 0}

    def leaf_for(self, doc: Any) -> dict | None:
        """The leaf message for `doc`, or None when it is not sealed (not an
        event or alert, unroutable, or not hashable as canonical JSON)."""
        if not isinstance(doc, dict):
            return None
        try:
            index, doc_id, tenant = route_with_tenant(doc)
        except ValueError:
            return None
        doc_type = doc_type_for(index)
        if doc_type is None:
            return None
        try:
            h = sealed_sha256(doc)
        except (TypeError, ValueError) as exc:     # NaN/inf or a value JSON cannot encode
            self.stats["leaves_unhashable"] += 1
            self._warn("document not sealed: not canonical JSON", doc_type=doc_type,
                       error=type(exc).__name__)
            return None
        try:
            sealing.sealable_doc_leaf_input(tenant, doc_type, doc_id, h)
        except sealing.LeafTooLong:
            # Review of #340, M1: WS-10 would dead-letter it; the document stays unsealed (its
            # evidence block reads unsealed), counted here, and no gap opens in WS-10's index.
            self.stats["leaves_unsealable"] += 1
            self._warn("document not sealed: doc_id too long to seal", doc_type=doc_type,
                       doc_id_chars=len(doc_id))
            return None
        except ValueError:
            pass                                   # WS-10 refuses it with its own reason
        return {"v": 1, "tenant_id": tenant, "doc_type": doc_type, "doc_id": doc_id,
                "doc_sha256": h, "recorded_at_ms": int(self.clock())}

    def publish(self, doc: Any) -> None:
        """Publish `doc`'s leaf (no-op when it is not sealed). Raises when the
        bus does: the caller must then leave the message unacked."""
        leaf = self.leaf_for(doc)
        if leaf is None:
            return
        try:
            self.bus.produce(LEAF_TOPIC, key=leaf["tenant_id"], payload=leaf)
        except Exception:
            self.stats["leaf_publish_errors"] += 1
            raise
        self.stats["leaves_published"] += 1

    def _warn(self, msg: str, **fields) -> None:
        if self._log is None:
            from shared.log import get_logger
            self._log = get_logger("ws3-indexer")
        self._log.warn(msg, **fields)


# --- checkpoints and receipts ------------------------------------------------

def _int(payload: dict, name: str, minimum: int = 0, label: str | None = None) -> int:
    v = payload.get(name)
    if isinstance(v, bool) or not isinstance(v, int) or v < minimum:
        raise InvalidSeal(f"{label or name} must be an integer >= {minimum}")
    return v


def _match(payload: dict, name: str, pattern: re.Pattern, label: str | None = None) -> str:
    v = payload.get(name)
    if not isinstance(v, str) or not pattern.fullmatch(v):
        raise InvalidSeal(f"{label or name} has the wrong format")
    return v


def _tenant(payload: dict) -> str:
    t = payload.get("tenant_id")
    if not isinstance(t, str):
        raise InvalidSeal("tenant_id must be a string")
    try:
        return _validated_tenant(t)
    except ValueError:
        raise InvalidSeal("tenant_id is not a valid tenant id") from None


def _index(family: str, tenant: str, epoch_ms: int) -> str:
    base = family if tenant == DEFAULT_TENANT else f"{family}-{tenant}"
    try:
        return f"{base}-{_date_suffix(epoch_ms)}"
    except ValueError:
        raise InvalidSeal("time is out of range") from None


def _digest(doc: dict) -> str:
    # The full SHA-256: a fork must never collide into the first checkpoint's id
    # and pass as a redelivery (a 64-bit prefix would take ~2^32 work).
    return sealing.sha256_hex(sealing.canonical_json(doc))


def checkpoint_doc(payload: Any) -> tuple[str, str, dict]:
    """`(index, doc_id, document)` for a `seal.checkpoints` message. Raises
    :class:`InvalidSeal`. Only the contract's fields are stored."""
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise InvalidSeal("v must be 1")
    tenant = _tenant(payload)
    kind = payload.get("kind")
    if kind not in sealing.CHECKPOINT_KINDS:
        raise InvalidSeal("kind is not a checkpoint kind")
    store = payload.get("store")
    if store not in sealing.CHECKPOINT_STORES:
        raise InvalidSeal("store is not a checkpoint store")
    tree_size = _int(payload, "tree_size", 1)
    prev = _int(payload, "prev_tree_size", 0)
    if prev >= tree_size:
        raise InvalidSeal("prev_tree_size must be below tree_size")
    time_ms = _int(payload, "time_ms", 1)
    proof = payload.get("consistency_proof")
    if (not isinstance(proof, list) or len(proof) > _MAX_PROOF_LEN
            or not all(isinstance(p, str) and _HEX64.fullmatch(p) for p in proof)):
        raise InvalidSeal("consistency_proof must be a list of 64-hex hashes")
    doc = {"tenant_id": tenant, "kind": kind, "store": store, "tree_size": tree_size,
           "root_hash": _match(payload, "root_hash", _HEX64), "time_ms": time_ms,
           "key_id": _match(payload, "key_id", _KEY_ID),
           "signature": _match(payload, "signature", _SIG),
           "prev_tree_size": prev, "consistency_proof": list(proof)}
    # ADR-013 Amendment 1: a v2 checkpoint also signs the per-document map; all three or none
    map_keys = ("map_root", "map_size", "map_from")
    present = [k for k in map_keys if k in payload]
    if present:
        if len(present) != 3:
            raise InvalidSeal("a v2 checkpoint has map_root, map_size and map_from together")
        doc["map_root"] = _match(payload, "map_root", _HEX64)
        doc["map_size"] = _int(payload, "map_size", 0)
        map_from = _int(payload, "map_from", 0)
        doc["map_from"] = map_from
        if map_from > tree_size:
            raise InvalidSeal("map_from must not exceed tree_size")
    return _index("seal-checkpoints", tenant, time_ms), f"{tree_size}-{_digest(doc)}", doc


def receipt_docs(payload: Any, now_ms: int) -> list[tuple[str, str, dict]]:
    """`(index, doc_id, document)` per leaf of a `seal.receipts` message,
    stored in the index of the day `now_ms`. Raises :class:`InvalidSeal`; one
    bad entry rejects the whole message (WS-10 never sends one)."""
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise InvalidSeal("v must be 1")
    tenant = _tenant(payload)
    tree_size = _int(payload, "tree_size", 1)
    leaves = payload.get("leaves")
    if not isinstance(leaves, list) or not 1 <= len(leaves) <= RECEIPT_MAX_LEAVES:
        raise InvalidSeal(f"leaves must be a list of 1 to {RECEIPT_MAX_LEAVES} entries")
    index = _index("seal-receipts", tenant, now_ms)
    out = []
    for leaf in leaves:
        if not isinstance(leaf, dict):
            raise InvalidSeal("leaves[] entries must be objects")
        kind = leaf.get("leaf_kind")
        if kind not in LEAF_KINDS:
            raise InvalidSeal("leaves[].leaf_kind is not a leaf kind")
        doc_type = leaf.get("doc_type")
        if kind == "doc" and doc_type not in sealing.DOC_TYPES:
            raise InvalidSeal("leaves[].doc_type is not a document type")
        if kind == "raw" and doc_type is not None:
            raise InvalidSeal("leaves[].doc_type must be absent on a raw leaf")
        leaf_id = leaf.get("id")
        if not isinstance(leaf_id, str) or not leaf_id or len(leaf_id.encode("utf-8", "replace")) > _MAX_ID_LEN:
            raise InvalidSeal("leaves[].id must be a non-empty string")
        leaf_index = _int(leaf, "leaf_index", 0, "leaves[].leaf_index")
        if leaf_index >= tree_size:
            raise InvalidSeal("leaves[].leaf_index must be below tree_size")
        doc = {"tenant_id": tenant, "leaf_kind": kind, "doc_type": doc_type, "doc_id": leaf_id,
               "sha256": _match(leaf, "sha256", _HEX64, "leaves[].sha256"),
               "leaf_index": leaf_index}
        # The id leaves tree_size out: a re-receipted duplicate (same leaf, a later
        # tree_size) is the same receipt, so the first one stored stays.
        doc_id = f"{leaf_index}-{_digest(doc)}"
        out.append((index, doc_id, {**doc, "tree_size": tree_size}))
    return out


def _now_ms() -> int:
    return int(datetime.now(tz=timezone.utc).timestamp() * 1000)
