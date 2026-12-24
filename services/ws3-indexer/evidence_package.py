"""WP-3-B evidence package: an immutable, hash-chained incident artifact.

STORY: an auditor hands an incident to a regulator and must prove the story —
which alerts fired, which underlying normalized events back them, in what
order, with a tamper-evident chain. This module builds that artifact (and
verifies it) purely from the already-indexed docs the WS-3 pipeline holds:
the incidents-topic document, its member alert docs, and the underlying
normalized OCSF events, plus the optional incident.graph payload.

INTERFACE NOTE (delivered standalone): this is a NEW artifact. Nothing in the
existing ws3-indexer code imports it — no triage_api.py, reporting.py or
main.py change. The orchestrator decides later whether a route consumes it.
The only seam it feeds is contracts/reporting.md (frozen, no new cross-repo
contract): to_reporting_payload() renders the reporting REQUEST payload
(alert / triage / events / requested_at) from a built package, filling the
contract's explicitly open follow-up ("events is currently always []") with
the package's event blocks.

Hash-chain design (Merkle-style hash list, documented here):

    blocks = [ incident, alert*, event*, graph? ]   (graph block optional)

Every block carries:
    type         'incident' | 'alert' | 'event' | 'graph'
    block_id     unique within the package
    index        position in the chain (0-based)
    content      the evidence payload itself (deep-copied from the input)
    content_hash sha256 hex over the canonical JSON of `content`
    prev_hash    header hash of the previous block ('0'*64 for the first)

    header hash of a block := sha256(canonical{type, block_id, index,
    prev_hash, content_hash}) — the entire header, including its content
    commitment and its link to the previous block.

The chain is a linear Merkle chain (a hash list): each block's header commits
to every block before it, and chain.head_hash is the root — the header hash
of the last block. Verification recomputes every content hash, walks every
prev_hash link, checks the head, and re-derives the package_id digest; any
single-byte mutation of a block's content, a reordering of blocks, a swapped
incident, or an edited link/head breaks at least one check and the failure
names the offending block.

Determinism: canonical form is json.dumps(sort_keys=True,
separators=(",", ":")). now_ms is injected and never read from the clock
inside this module — the same inputs plus the same now_ms produce a
byte-identical package.

package_id determinism:
    package_id = f"{package_id_prefix}:{incident_id}:{digest}" where digest
    is sha256 over the canonical JSON of the ordered list of each block's
    {type, block_id, content_hash}. It never includes built_at_ms, so
    building the same incident twice — even at different wall-clock times —
    yields the same package_id (idempotent under at-least-once redelivery,
    the same discipline as alert_id / report_id).
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
from collections import Counter

SCHEMA = "fengarde.evidence-package.v1"
ZERO_HASH = "0" * 64
_BLOCK_TYPES = ("incident", "alert", "event", "graph")


def _canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _block_content_hash(content) -> str:
    return _sha256_hex(_canonical_json(content))


def _header_hash(block: dict) -> str:
    """Header digest of one block: commits to type, block_id, position, the
    previous link and the content commitment. This is what the next block's
    prev_hash (and the chain head) references."""
    header = {
        "type": block.get("type"),
        "block_id": block.get("block_id"),
        "index": block.get("index"),
        "prev_hash": block.get("prev_hash"),
        "content_hash": block.get("content_hash"),
    }
    return _sha256_hex(_canonical_json(header))


def _package_digest(blocks: list[dict]) -> str:
    """Content digest of the whole chain: sha256 over the canonical form of
    each block's {type, block_id, content_hash} in chain order. Never includes
    build time, so the package_id is rebuild-stable."""
    knots = [
        {"type": b.get("type"), "block_id": b.get("block_id"), "content_hash": b.get("content_hash")}
        for b in blocks
    ]
    return _sha256_hex(_canonical_json(knots))


def _make_block(btype: str, block_id: str, index: int, content, prev_hash: str) -> dict:
    return {
        "type": btype,
        "block_id": block_id,
        "index": index,
        "prev_hash": prev_hash,
        "content_hash": _block_content_hash(content),
        "content": content,
    }


def _sort_time(value) -> "int | float":
    return value if isinstance(value, (int, float)) else 0


def _event_handle(ev: dict) -> str | None:
    """The joinable handle for a normalized event: event_id, else
    siem.ingest_id, else None. Provenance joins alert.event_ids on this."""
    ev_id = ev.get("event_id")
    if ev_id is not None and ev_id != "":
        return str(ev_id)
    siem = ev.get("siem")
    if isinstance(siem, dict) and siem.get("ingest_id") not in (None, ""):
        return str(siem["ingest_id"])
    return None


def _dedupe_events(events: list) -> list:
    """Keep the first occurrence of each event (keyed by handle, else by
    canonical content), then order chronologically for the story order."""
    seen, out = set(), []
    for ev in events:
        handle = _event_handle(ev)
        key = handle if handle is not None else "content:" + _canonical_json(ev)
        if key not in seen:
            seen.add(key)
            out.append(ev)
    out.sort(key=lambda ev: (_sort_time(ev.get("time")), _event_handle(ev) or ""))
    return out


def _raw_fragment(ev: dict):
    """The raw payload fragment when the normalized event carried one
    (siem.raw, else raw); None when it did not. The chain reaches the raw
    event handle either way via event_id / siem.ingest_id."""
    siem = ev.get("siem")
    if isinstance(siem, dict) and siem.get("raw") is not None:
        return siem["raw"]
    return ev.get("raw")


def _build_provenance(alerts_sorted: list, blocks: list) -> list:
    """alert -> its event_ids -> the packaged event block + raw fragment.
    Every event maps by BOTH event_id and siem.ingest_id so the join works
    whichever handle the alert references. Unresolvable ids are listed
    honestly under unresolved_event_ids rather than dropped."""
    by_handle = {}
    for blk in blocks:
        if blk.get("type") != "event":
            continue
        content = blk.get("content") or {}
        handle = _event_handle(content)
        siem_value = content.get("siem")
        siem: dict = siem_value if isinstance(siem_value, dict) else {}
        for key in (handle, content.get("event_id"), siem.get("ingest_id")):
            if key is not None:
                by_handle[str(key)] = blk
    entries = []
    for alert in alerts_sorted:
        alert_id = alert.get("alert_id")
        event_ids = [str(e) for e in (alert.get("event_ids") or [])]
        resolved, unresolved = [], []
        for event_id in event_ids:
            blk = by_handle.get(event_id)
            if blk is None:
                unresolved.append(event_id)
                continue
            ev = blk.get("content") or {}
            resolved.append({
                "event_handle": _event_handle(ev),
                "block_id": blk.get("block_id"),
                "time": ev.get("time"),
                "class_uid": ev.get("class_uid"),
                "raw_fragment": _raw_fragment(ev),
            })
        entries.append({
            "alert_id": alert_id,
            "block_id": f"alert:{alert_id}",
            "event_ids": event_ids,
            "resolved": resolved,
            "unresolved_event_ids": unresolved,
        })
    return entries


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def missing_events_of(blocks) -> dict:
    """The events the chained ALERT blocks reference that no chained EVENT block holds
    (roadmap S11). Derived from hashed block content only, so the verifier recomputes it and
    an edited ``missing_events`` field is detected. An event block answers to its event_id and
    its siem.ingest_id (the same two handles ``_build_provenance`` joins on).

    Returns ``{"count", "event_ids", "by_alert", "alerts_without_evidence", "uncited_by_cap"}``:
    ``event_ids`` in first reference order without repeats, ``by_alert`` only for alerts with a
    missing event, ``alerts_without_evidence`` every alert that cites no event at all (its
    ``event_ids`` absent, empty, or not a list -- S11 review F3: such an alert used to count as
    "complete" with nothing behind it), and ``uncited_by_cap`` the sum of the alerts' own
    ``event_ids_omitted`` (contributing events WS-4 did not cite because of its per-alert cap, so
    the package cannot name them either; summed per alert, so overlapping alerts can count an
    event twice: an upper bound). A package is complete when ``count`` is 0 and
    ``alerts_without_evidence`` is empty (:func:`is_complete`)."""
    held: set = set()
    for blk in blocks if isinstance(blocks, list) else []:
        if not isinstance(blk, dict) or blk.get("type") != "event":
            continue
        content = _as_dict(blk.get("content"))
        siem = _as_dict(content.get("siem"))
        for key in (_event_handle(content), content.get("event_id"), siem.get("ingest_id")):
            if key not in (None, ""):
                held.add(str(key))
    order: list = []
    by_alert: list = []
    bare: list = []
    uncited = 0
    for blk in blocks if isinstance(blocks, list) else []:
        if not isinstance(blk, dict) or blk.get("type") != "alert":
            continue
        content = _as_dict(blk.get("content"))
        refs = content.get("event_ids")
        if not isinstance(refs, list) or not refs:
            reason = ("no event_ids" if "event_ids" not in content
                      else "event_ids is not a list" if not isinstance(refs, list) else "event_ids is empty")
            bare.append({"alert_id": content.get("alert_id"), "reason": reason})
        refs = refs if isinstance(refs, list) else []
        gone = [str(e) for e in refs if str(e) not in held]
        if gone:
            by_alert.append({"alert_id": content.get("alert_id"), "event_ids": gone})
            for e in gone:
                if e not in order:
                    order.append(e)
        omitted = content.get("event_ids_omitted")
        if isinstance(omitted, int) and not isinstance(omitted, bool) and omitted > 0:
            uncited += omitted
    return {"count": len(order), "event_ids": order, "by_alert": by_alert,
            "alerts_without_evidence": bare, "uncited_by_cap": uncited}


def missing_alerts_of(blocks) -> list:
    """The member alerts the chained INCIDENT block names that no chained ALERT block holds, in the
    incident's order (roadmap C4). Derived from hashed block content, as :func:`missing_events_of`.
    The incident block is not sealed, so this is complete only as far as the incident document is."""
    named: list = []
    held: set = set()
    for blk in blocks if isinstance(blocks, list) else []:
        if not isinstance(blk, dict):
            continue
        content = _as_dict(blk.get("content"))
        if blk.get("type") == "incident" and isinstance(content.get("member_alert_ids"), list):
            named += [str(i) for i in content["member_alert_ids"]]
        elif blk.get("type") == "alert":
            held.add(str(content.get("alert_id")))
    return [i for i in dict.fromkeys(named) if i not in held]


def _whole_ms(value) -> "int | None":
    """A time as WS-8 stores it (whole milliseconds), or None for what is no finite number."""
    return int(value) if isinstance(value, (int, float)) and math.isfinite(value) else None


#: WS-8's default CORRELATION_HORIZON_SECONDS, which WS-3 does not know.
_HORIZON_MS = 24 * 3600 * 1000


def _incident_and_alerts(blocks) -> "tuple[dict, list[dict]]":
    content: dict = {}
    alerts: list[dict] = []
    for b in blocks or []:
        if isinstance(b, dict) and isinstance(b.get("content"), dict):
            if b.get("type") == "incident":
                content = content or b["content"]
            elif b.get("type") == "alert":
                alerts.append(b["content"])
    return content, alerts


def _older_alerts_missing(blocks) -> bool:
    """Whether WS-8 dropped older alerts without saying so (its horizon leaves `truncated` false): a tactic of
    the incident has no listed alert, or no listed alert has its `first_seen` and it spans 24 h or more.
    Below 24 h a first_seen before every alert is normal (an alert raised again with a later time), see
    :func:`incident_notes`. Not asked while a listed alert is missing from the package: that one may hold
    both, and it is named as missing. A guess from what is left: the incident's members_recorded and
    members_left (roadmap C27) replace this rule."""
    content, alerts = _incident_and_alerts(blocks)
    if missing_alerts_of(blocks):
        return False
    tactics = content.get("tactics")
    held = {str(a["mitre"].get("tactic")) for a in alerts if isinstance(a.get("mitre"), dict)}
    if isinstance(tactics, list) and any(str(t) not in held for t in tactics):
        return True
    first, last = _whole_ms(content.get("first_seen")), _whole_ms(content.get("last_seen"))
    if first is None or any(_whole_ms(a.get("time")) == first for a in alerts):
        return False
    return last is None or last - first >= _HORIZON_MS


def starts_before_alerts(blocks) -> int:
    """Seconds (rounded up) by which a short incident (under 24 h) starts before its earliest listed alert;
    0 when it does not, or when this is already a cut or a missing alert."""
    content, alerts = _incident_and_alerts(blocks)
    first, last = _whole_ms(content.get("first_seen")), _whole_ms(content.get("last_seen"))
    times = [t for t in (_whole_ms(a.get("time")) for a in alerts) if t is not None]
    if first is None or last is None or last - first >= _HORIZON_MS or not times or missing_alerts_of(blocks):
        return 0
    return max(0, -((first - min(times)) // 1000))


def incident_notes(blocks) -> list[str]:
    """What a reader should know that changes no verdict."""
    early = starts_before_alerts(blocks)
    return [f"The incident starts {early} s before its earliest listed alert. Usually that alert was raised "
            "again with a later time; an alert that left the incident cannot be ruled out."] if early else []


def cut_of(blocks) -> dict:
    """What the incident no longer holds, from the chained blocks: whether it reached WS-8's member cap
    (`truncated`), whether older alerts are missing without it (:func:`_older_alerts_missing`), how many
    alerts it kept, and how many events WS-4 did not cite because of its per-alert cap. A cut package is not
    the whole incident, however well it verifies."""
    content = next((b.get("content") for b in blocks or []
                    if isinstance(b, dict) and b.get("type") == "incident"), None)
    content = content if isinstance(content, dict) else {}
    return {"member_cap_reached": bool(content.get("truncated")),
            "older_alerts_missing": _older_alerts_missing(blocks),
            "alerts_kept": len(content.get("member_alert_ids") or []),
            "uncited_events": missing_events_of(blocks)["uncited_by_cap"]}


def is_cut(cut: dict) -> bool:
    return bool(cut["member_cap_reached"] or cut["older_alerts_missing"] or cut["uncited_events"])


def is_complete(missing: dict, missing_alerts=()) -> bool:
    """Every member alert and referenced event is held and every alert cites at least one event."""
    return not missing_alerts and not missing.get("count") and not missing.get("alerts_without_evidence")


def _build_blocks(incident: dict, alerts: list, events: list, graph) -> tuple[str, list, list]:
    """(incident_id, alerts in chain order, blocks): the chain v1 and v2 share."""
    if not isinstance(incident, dict) or not incident.get("incident_id"):
        raise ValueError("incident must be an incidents-topic doc with an incident_id")
    incident_id = str(incident["incident_id"])
    alerts_sorted = sorted(alerts, key=lambda a: (_sort_time(a.get("time")), str(a.get("alert_id", ""))))
    blocks = [_make_block("incident", "incident", 0, copy.deepcopy(incident), ZERO_HASH)]
    for alert in alerts_sorted:
        blocks.append(_make_block("alert", f"alert:{alert.get('alert_id')}", len(blocks),
                                  copy.deepcopy(alert), _header_hash(blocks[-1])))
    for event in _dedupe_events(events):
        handle = _event_handle(event)
        block_id = f"event:{handle}" if handle is not None else f"event:#{len(blocks)}"
        blocks.append(_make_block("event", block_id, len(blocks),
                                  copy.deepcopy(event), _header_hash(blocks[-1])))
    if graph is not None:
        blocks.append(_make_block("graph", "graph", len(blocks),
                                  copy.deepcopy(graph), _header_hash(blocks[-1])))

    return incident_id, alerts_sorted, blocks


def build_evidence_package(incident: dict, alerts: list, events: list, graph,
                           *, now_ms: int, package_id_prefix: str) -> dict:
    """Build an immutable, hash-chained evidence package for an incident.

    `incident` is an incidents-topic document (incident_id, tenant_id,
    entity_type, entity_value, first_seen, last_seen, tactics,
    member_alert_ids, member_count, severity, truncated). `alerts` are the
    member alert docs (alert_id, time, rule_id, level, score, mitre,
    src_endpoint, actor, event_ids), `events` the underlying normalized OCSF
    events (event_id / siem.ingest_id, time, class_uid, ...). `graph` is the
    incident.graph payload (v1 or v2) or None — treated as an opaque evidence
    block; None means no graph block. `now_ms` is injected (never read from
    the clock) so the same inputs plus the same now_ms produce a
    byte-identical package. `package_id_prefix` names the producer's
    namespace; the resulting package_id is deterministic per incident content
    and rebuild-stable (see module docstring).

    Block layout: incident (genesis) -> alerts (chronological) -> events
    (chronological) -> optional graph. The primary alert, used by
    to_reporting_payload, is the chronological first member alert.
    """
    incident_id, alerts_sorted, blocks = _build_blocks(incident, alerts, events, graph)
    digest = _package_digest(blocks)
    return {
        "schema": SCHEMA,
        "package_id": f"{package_id_prefix}:{incident_id}:{digest}",
        "incident_id": incident_id,
        "tenant_id": incident.get("tenant_id"),
        "built_at_ms": now_ms,
        "primary_alert_id": alerts_sorted[0]["alert_id"] if alerts_sorted else None,
        "blocks": blocks,
        "chain": {"block_count": len(blocks), "head_hash": _header_hash(blocks[-1])},
        "provenance": _build_provenance(alerts_sorted, blocks),
        # roadmap S11: what the alerts reference but the package does not hold, stated
        # explicitly (aged out by retention, never stored, or not found) instead of a silent PASS
        "missing_events": missing_events_of(blocks),
    }


def verify_evidence_package(pkg: dict) -> list[str]:
    """Return a list of failure strings; an empty list means the package is
    valid. Recomputes every block's content hash, walks every prev_hash link,
    checks the chain head and block count, re-derives the package_id digest,
    and validates the envelope (schema, block order/indices, unique ids,
    incident identity). Mutating any block's content, reordering blocks,
    swapping the incident, or altering the hash chain yields at least one
    failure that names the offending block. Never raises on malformed input —
    it returns failure strings instead.

    A v2 package (``fengarde.evidence-package.v2``, ADR-013 WP-4) gets the v2
    checks (:func:`_verify_v2`): the same chain, plus the manifest block, no
    unknown keys, and the shape of every seal. A v3 package (Amendment 1) gets
    the same checks plus the signed map fields and a map lookup on every
    sealed and superseded block. Signature and proofs need a trusted key and
    are checked by :func:`verify_seals`."""
    if isinstance(pkg, dict) and pkg.get("schema") in (SCHEMA_V2, SCHEMA_V3):
        return _verify_v2(pkg)
    failures: list[str] = []
    _verify_envelope(pkg, failures)
    _verify_chain(pkg, failures)
    _verify_missing_events(pkg, failures)
    return failures


def _verify_missing_events(pkg: dict, failures: list[str]) -> None:
    """``missing_events`` is derived from the chained blocks, so a package that states it must
    state it truthfully (an emptied or shortened list is an edit). A package without the field
    (built before roadmap S11) is not failed for that; callers recompute it with
    ``missing_events_of(pkg["blocks"])``."""
    if not isinstance(pkg, dict) or "missing_events" not in pkg:
        return
    if pkg.get("missing_events") != missing_events_of(pkg.get("blocks")):
        failures.append("missing_events does not match the events the chained alert blocks reference "
                        "but the package does not hold (edited)")


def _verify_envelope(pkg: dict, failures: list[str]) -> None:
    if not isinstance(pkg, dict):
        failures.append(f"package must be a dict, got {type(pkg).__name__}")
        return
    for key in ("schema", "package_id", "incident_id", "built_at_ms", "blocks", "chain", "provenance"):
        if key not in pkg:
            failures.append(f"package missing required key {key!r}")
    if pkg.get("schema") != SCHEMA:
        failures.append(f"package schema must be {SCHEMA!r}, got {pkg.get('schema')!r}")
    blocks = pkg.get("blocks")
    if not isinstance(blocks, list):
        if "blocks" in pkg:
            failures.append(f"package blocks must be a list, got {type(blocks).__name__}")
        return
    if not blocks:
        failures.append("package has no blocks (an incident block is mandatory)")
        return
    for position, blk in enumerate(blocks):
        if not isinstance(blk, dict):
            failures.append(f"blocks[{position}] must be a dict, got {type(blk).__name__}")
            continue
        if blk.get("type") not in _BLOCK_TYPES:
            failures.append(f"block {blk.get('block_id')!r} has unknown type {blk.get('type')!r}")
        if blk.get("index") != position:
            failures.append(f"block {blk.get('block_id')!r} index {blk.get('index')} != chain position {position}")
    if isinstance(blocks[0], dict):
        if blocks[0].get("type") != "incident":
            failures.append("first block must be the incident block")
        content0 = blocks[0].get("content")
        if not isinstance(content0, dict):
            failures.append("incident block content must be a dict")
        elif content0.get("incident_id") != pkg.get("incident_id"):
            failures.append(f"incident block content.incident_id {content0.get('incident_id')!r} "
                            f"!= package incident_id {pkg.get('incident_id')!r}")
    ids = []
    for b in blocks:
        if isinstance(b, dict) and isinstance(b.get("block_id"), str):
            ids.append(b["block_id"])
    # Counter, not `ids.count(x)` inside a loop (O(n) instead of O(n^2) in
    # block count, and each duplicated id is named ONCE instead of once per
    # occurrence).
    dups = sorted(x for x, n in Counter(ids).items() if n > 1)
    if dups:
        failures.append(f"block_ids not unique: {dups}")
    chain = pkg.get("chain")
    if not isinstance(chain, dict):
        failures.append("package chain must be a dict")
        return
    head_hash = chain.get("head_hash")
    if not isinstance(head_hash, str) or len(head_hash) != 64:
        failures.append("chain.head_hash must be a 64-char sha256 hex digest")


def _verify_chain(pkg: dict, failures: list[str], digest_of=None) -> None:
    """The hash-chain verification: recompute every content hash, walk every
    prev_hash link up to the head, and re-derive the package_id digest. This
    is the single function the mutation-soundness test removes; deleting it
    must make content tampering invisible."""
    blocks = pkg.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        return
    prev = ZERO_HASH
    for blk in blocks:
        if not isinstance(blk, dict):
            continue
        block_id = blk.get("block_id")
        if blk.get("content_hash") != _block_content_hash(blk.get("content")):
            failures.append(f"block {block_id!r} ({blk.get('type')}) content_hash mismatch: "
                            "tampered content")
        if blk.get("prev_hash") != prev:
            failures.append(f"block {block_id!r} prev_hash does not link to the previous "
                            "block (reordered or hash chain altered)")
        prev = _header_hash(blk)
    chain = pkg.get("chain")
    if isinstance(chain, dict):
        if chain.get("block_count") != len(blocks):
            failures.append(f"chain.block_count {chain.get('block_count')} != {len(blocks)} blocks")
        if chain.get("head_hash") != prev:
            failures.append("chain.head_hash does not match the recomputed chain root "
                            "(hash chain altered)")
    digest = _package_digest(digest_of(blocks) if digest_of is not None else blocks)
    pid = str(pkg.get("package_id", ""))
    if not pid.endswith(":" + digest):
        failures.append(f"package_id {pid!r} does not end with the recomputed content digest "
                        "(package altered)")
    else:
        incident_id = pkg.get("incident_id")
        if incident_id is not None and not pid[: -(len(digest) + 1)].endswith(str(incident_id)):
            failures.append(f"package_id {pid!r} does not name packaged incident {incident_id!r}")


# --- package v2 (ADR-013 WP-4): seals, manifest, strict keys ------------------------------
#
# A v2 package is the v1 chain plus:
#   * a `seal` object on every alert and event block (the document's leaf in WS-10's
#     per-tenant log and its inclusion proof, or why it has none);
#   * a top-level `seal` section: the signed checkpoint the proofs are against, the
#     fields left out of a sealed hash, and the storage warning;
#   * a last block of type `manifest` whose content holds the envelope fields
#     (schema, incident_id, tenant_id, primary_alert_id, built_at_ms, provenance,
#     missing_events) and the sha256 of the seal section and of every block seal, so
#     each of them is in the chain;
#   * no unknown keys: an extra top-level key or an extra key inside a block fails.
#
# The chain itself has no anchor: whoever re-hashes every block end to end can still
# produce a consistent chain. What a re-hash cannot produce is a seal: a block marked
# `sealed` is proven by an RFC 9162 inclusion proof of its document leaf against a
# checkpoint root that WS-10 signed (Ed25519), checked by `verify_seals` with a key the
# verifier pins (`fengarde-verify --trusted-key`). A key that only comes inside the
# package proves nothing, so the package carries only the key id.
#
# This module stays standard-library only (the offline verifier loads it by path); the
# Merkle and leaf code (`shared/sealing.py`) and the Ed25519 check
# (`shared/ed25519_trust.py`) are passed in to `verify_seals`.

SCHEMA_V2 = "fengarde.evidence-package.v2"
#: ADR-013 Amendment 1: the cited checkpoint signs the per-document map (map_root,
#: map_size, map_from), and every sealed or superseded block carries its map lookup
#: proof, so "the newest version as of the checkpoint" is signed, not stated.
SCHEMA_V3 = "fengarde.evidence-package.v3"
DEFAULT_TENANT = "default"          # ws3-indexer/router.py DEFAULT_TENANT (a test pins them equal)
SCHEMAS = (SCHEMA, SCHEMA_V2, SCHEMA_V3)

#: Fields WS-3 leaves out of a document's sealed hash: changed after WS-3 wrote the
#: document from the bus (ws3-indexer/seal.py UNSEALED_FIELDS; a test pins the two equal).
SEAL_UNSEALED_FIELDS: tuple[str, ...] = ("triage",)

#: Exact owner wording (ADR-013 answers 3 and 6); equal to shared.sealing's (a test pins it).
LOCAL_STORE_WARNING = "local, not write-once: detects changes made through OpenSearch, not by the host admin"
BACKFILL_LABEL = "state at backfill time, not arrival"

#: Per-block seal statuses.
#:   sealed      the stored content is a sealed version, proven the newest one as of the
#:               package checkpoint. WS-3 checked the proofs and the checkpoint's signature
#:               with its own trusted key
#:   unverified  as sealed, with the same proofs, and they match the checkpoint, but WS-3
#:               could not check its signature, or this version is not proven to be the
#:               newest (`reason`)
#:   invalid     as sealed or superseded (then with `newest`), with the same proofs, but WS-3
#:               checked them and they do not hold (`reason`): a proof does not match, or no
#:               trusted key signed the checkpoint
#:   superseded  the stored content is a sealed version, but WS-10's signed map names a
#:               later seal entry of the same document as the newest (a rollback, a stale
#:               copy, or the order of two seal entries for one event); both proofs are
#:               carried. Neither a pass nor tamper. With a `reason`
#:               when WS-3 could not check the checkpoint's signature
#:   pending     sealed (a receipt names the leaf), but no proof yet: no checkpoint
#:               covers the leaf, or the builder had no tile store to read proofs from
#:   unsealed    no receipt for this document (recorded before sealing was enabled, its
#:               leaf was refused, or the receipt is not in the store)
#:   mismatch    the stored content is no version WS-10 sealed or received for this
#:               document: changed after sealing (v3: WS-10's signed map names another
#:               version and WS-10 has no record of this one)
SEAL_STATUSES = ("sealed", "unverified", "invalid", "superseded", "pending", "unsealed", "mismatch")
#: What WS-3 could not confirm. Such a block carries what a sealed (or superseded) one
#: carries, so :func:`verify_seals` checks it as one: the verifier's own key decides, not WS-3's.
UNCONFIRMED = ("unverified", "invalid")
SEALED_BLOCK_TYPES = ("alert", "event")
_V2_BLOCK_TYPES = _BLOCK_TYPES + ("manifest",)
_V2_TOP_KEYS = ("schema", "package_id", "incident_id", "tenant_id", "built_at_ms", "primary_alert_id",
                "blocks", "chain", "provenance", "missing_events", "seal")
_V2_BLOCK_KEYS = ("type", "block_id", "index", "prev_hash", "content_hash", "content")
_SEAL_SECTION_KEYS = ("unsealed_fields", "checkpoint", "warning")
_CHECKPOINT_KEYS = ("tenant_id", "kind", "store", "tree_size", "root_hash", "time_ms", "key_id", "signature")
_CHECKPOINT_KEYS_V3 = _CHECKPOINT_KEYS + ("map_root", "map_size", "map_from")
_SEAL_KEYS = {
    "sealed": ("status", "doc_type", "doc_id", "doc_sha256", "leaf_index", "inclusion_proof"),
    "unverified": ("status", "doc_type", "doc_id", "doc_sha256", "leaf_index", "inclusion_proof", "reason"),
    "invalid": ("status", "doc_type", "doc_id", "doc_sha256", "leaf_index", "inclusion_proof", "reason"),
    "superseded": ("status", "doc_type", "doc_id", "doc_sha256", "leaf_index", "inclusion_proof", "newest"),
    "pending": ("status", "doc_type", "doc_id", "doc_sha256", "leaf_index", "reason"),
    "unsealed": ("status", "reason"),
    "mismatch": ("status", "doc_type", "doc_id", "doc_sha256", "sealed_versions", "reason"),
}
_NEWEST_KEYS = ("doc_sha256", "leaf_index", "inclusion_proof")
_MAP_LOOKUP_KEYS = ["found", "other", "siblings"]
#: The reason every sealed block of a v2 package is "newest not proven" (owner answer 3a).
V2_NOT_NEWEST = "v2 package: its checkpoint does not sign which version is the newest"


def _seal_keys(schema, seal: dict) -> tuple:
    status = seal["status"]
    keys = _SEAL_KEYS[status]
    optional = "newest" if status in UNCONFIRMED else "reason" if status == "superseded" else ""
    if optional and optional in seal:
        keys = keys + (optional,)
    if schema == SCHEMA_V3 and status in ("sealed", "superseded", *UNCONFIRMED):
        keys = keys + ("map_lookup",)
    return keys


_MAX_PROOF = 64
_MAX_VERSIONS_LISTED = 20


def _strict_canonical(obj) -> str:
    """shared.sealing.canonical_json as text: NaN and infinity are refused (ValueError)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sealed_doc_sha256(content) -> str:
    """The doc_sha256 WS-3 seals for a stored document: sha256 of the canonical JSON of
    the document without :data:`SEAL_UNSEALED_FIELDS` (ws3-indexer/seal.sealed_sha256).
    Raises ValueError/TypeError for content that is not canonical JSON."""
    if not isinstance(content, dict):
        raise TypeError("a sealed document is a JSON object")
    view = {k: v for k, v in content.items() if k not in SEAL_UNSEALED_FIELDS}
    return _sha256_hex(_strict_canonical(view))


def doc_id_of(block_type: str, content) -> str | None:
    """The id WS-3 indexes (and seals) a document under: an alert's alert_id, an
    event's siem.ingest_id (ws3-indexer/router.py)."""
    if not isinstance(content, dict):
        return None
    if block_type == "alert":
        v = content.get("alert_id")
    elif block_type == "event":
        v = _as_dict(content.get("siem")).get("ingest_id")
    else:
        return None
    return None if v is None or v == "" else str(v)


def _block_seals(blocks) -> list:
    """[[block_id, seal], ...] for every alert and event block, in chain order: what
    the manifest's `block_seals_sha256` covers."""
    return [[b.get("block_id"), b.get("seal")] for b in blocks
            if isinstance(b, dict) and b.get("type") in SEALED_BLOCK_TYPES]


def _manifest_content(pkg: dict, blocks: list) -> dict:
    content = {
        "schema": SCHEMA_V3 if pkg.get("schema") == SCHEMA_V3 else SCHEMA_V2,
        "incident_id": pkg.get("incident_id"),
        "tenant_id": pkg.get("tenant_id"),
        "primary_alert_id": pkg.get("primary_alert_id"),
        "built_at_ms": pkg.get("built_at_ms"),
        "provenance": pkg.get("provenance"),
        "missing_events": pkg.get("missing_events"),
        "seal_sha256": _sha256_hex(_canonical_json(pkg.get("seal"))),
        "block_seals_sha256": _sha256_hex(_canonical_json(_block_seals(blocks))),
    }
    for key in ("missing_alerts", "notes"):
        if key in pkg:
            content[key] = pkg[key]
    return content


def _evidence_blocks(blocks) -> list:
    """The blocks the package_id digest covers: every block but the manifest (which
    holds built_at_ms), so the id stays rebuild-stable as in v1."""
    return [b for b in blocks if not (isinstance(b, dict) and b.get("type") == "manifest")]


def build_evidence_package_v2(incident: dict, alerts: list, events: list, graph, *, now_ms: int,
                              package_id_prefix: str, seal_of=None, checkpoint: dict | None = None) -> dict:
    """Build a v2 package: the v1 chain, a `seal` on every alert and event block, the
    top-level seal section and the manifest block (see the section comment above).

    `seal_of(block_type, content) -> dict | None` gives each alert and event block its
    seal (WS-3's ``evidence_seal.SealPlan.seal_of``); None, or no `seal_of`, marks the
    block unsealed. `checkpoint` is the signed checkpoint every proof is against
    (tenant_id, kind, store, tree_size, root_hash, time_ms, key_id, signature), or None
    when there is none. A checkpoint that also has map_root, map_size and map_from (a
    v2 checkpoint, ADR-013 Amendment 1) makes the package v3. Nothing is checked here:
    the builder states, :func:`verify_evidence_package` and :func:`verify_seals` check
    (WS-3 runs the latter in ``evidence_seal.plan``, before it states anything)."""
    incident_id, alerts_sorted, blocks = _build_blocks(incident, alerts, events, graph)
    for blk in blocks:
        if blk["type"] not in SEALED_BLOCK_TYPES:
            continue
        seal = seal_of(blk["type"], blk["content"]) if seal_of is not None else None
        blk["seal"] = copy.deepcopy(seal) if seal is not None else {
            "status": "unsealed", "reason": "no seal information was available to the builder"}
    v3 = checkpoint is not None and "map_root" in checkpoint
    cp = None if checkpoint is None else {k: checkpoint.get(k) for k in
                                          (_CHECKPOINT_KEYS_V3 if v3 else _CHECKPOINT_KEYS)}
    pkg = {
        "schema": SCHEMA_V3 if v3 else SCHEMA_V2,
        "package_id": "",
        "incident_id": incident_id,
        # WS-3 routes a document without tenant_id to the tenant "default" (router.py), and
        # seals it there, so the v2 envelope names that tenant explicitly.
        "tenant_id": incident.get("tenant_id") or DEFAULT_TENANT,
        "built_at_ms": now_ms,
        "primary_alert_id": alerts_sorted[0]["alert_id"] if alerts_sorted else None,
        "blocks": blocks,
        "chain": {},
        "provenance": _build_provenance(alerts_sorted, blocks),
        "missing_events": missing_events_of(blocks),
        "seal": {
            "unsealed_fields": list(SEAL_UNSEALED_FIELDS),
            "checkpoint": cp,
            "warning": LOCAL_STORE_WARNING if cp is not None and cp.get("store") == "local" else None,
        },
    }
    # only when there is one, so a whole package stays readable for an older verifier
    gone = missing_alerts_of(blocks)
    if gone:
        pkg["missing_alerts"] = gone
    notes = incident_notes(blocks)
    if notes:
        pkg["notes"] = notes
    blocks.append(_make_block("manifest", "manifest", len(blocks), _manifest_content(pkg, blocks),
                              _header_hash(blocks[-1])))
    pkg["package_id"] = f"{package_id_prefix}:{incident_id}:{_package_digest(_evidence_blocks(blocks))}"
    pkg["chain"] = {"block_count": len(blocks), "head_hash": _header_hash(blocks[-1])}
    return pkg


def _is_int(v, minimum: int = 0) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= minimum


def _is_hex(v, n: int) -> bool:
    return isinstance(v, str) and len(v) == n and all(c in "0123456789abcdef" for c in v)


def _is_proof(v) -> bool:
    return isinstance(v, list) and len(v) <= _MAX_PROOF and all(_is_hex(h, 64) for h in v)


def _verify_v2(pkg: dict) -> list[str]:
    failures: list[str] = []
    unknown = sorted(str(k) for k in pkg if k not in _V2_TOP_KEYS + ("missing_alerts", "notes"))
    if unknown:
        failures.append(f"unknown top-level key(s) {unknown}: a v2 package has no unhashed fields")
    for key in _V2_TOP_KEYS:
        if key not in pkg:
            failures.append(f"package missing required key {key!r}")
    blocks = pkg.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        failures.append("package blocks must be a non-empty list")
        return failures
    for position, blk in enumerate(blocks):
        if not isinstance(blk, dict):
            failures.append(f"blocks[{position}] must be a dict, got {type(blk).__name__}")
            continue
        bid = blk.get("block_id")
        if blk.get("type") not in _V2_BLOCK_TYPES:
            failures.append(f"block {bid!r} has unknown type {blk.get('type')!r}")
        if blk.get("index") != position:
            failures.append(f"block {bid!r} index {blk.get('index')} != chain position {position}")
        allowed = _V2_BLOCK_KEYS + (("seal",) if blk.get("type") in SEALED_BLOCK_TYPES else ())
        extra = sorted(str(k) for k in blk if k not in allowed)
        if extra:
            failures.append(f"block {bid!r} has unknown key(s) {extra}")
        if blk.get("type") in SEALED_BLOCK_TYPES and "seal" not in blk:
            failures.append(f"block {bid!r} has no seal (every alert and event block states one)")
    first = blocks[0]
    if isinstance(first, dict):
        if first.get("type") != "incident":
            failures.append("first block must be the incident block")
        content0 = first.get("content")
        if not isinstance(content0, dict) or content0.get("incident_id") != pkg.get("incident_id"):
            failures.append("incident block content.incident_id does not match the package incident_id")
    manifests = [i for i, b in enumerate(blocks) if isinstance(b, dict) and b.get("type") == "manifest"]
    if manifests != [len(blocks) - 1]:
        failures.append("a v2 package has exactly one manifest block, and it is the last block")
    ids = [b["block_id"] for b in blocks if isinstance(b, dict) and isinstance(b.get("block_id"), str)]
    dups = sorted(x for x, n in Counter(ids).items() if n > 1)
    if dups:
        failures.append(f"block_ids not unique: {dups}")
    chain = pkg.get("chain")
    if not isinstance(chain, dict) or not _is_hex(chain.get("head_hash"), 64):
        failures.append("chain.head_hash must be a 64-char sha256 hex digest")
    _verify_chain(pkg, failures, digest_of=_evidence_blocks)
    _verify_missing_events(pkg, failures)
    if "missing_alerts" in pkg and pkg["missing_alerts"] != missing_alerts_of(blocks):
        failures.append("missing_alerts does not match the member alerts the chained incident block names "
                        "but the package does not hold (edited)")
    # absent is fine (a package built before notes); a stated one must be what the blocks give
    if "notes" in pkg and pkg["notes"] != incident_notes(blocks):
        failures.append("notes does not match what the chained incident and alert blocks give (edited)")
    if manifests == [len(blocks) - 1] and isinstance(blocks[-1], dict):
        stated = blocks[-1].get("content")
        expected = _manifest_content(pkg, blocks)
        if not isinstance(stated, dict):
            failures.append("manifest block content must be a dict")
        else:
            for key in sorted(set(stated) | set(expected)):
                if stated.get(key, ...) != expected.get(key, ...):
                    failures.append(f"manifest: {key} does not match the package (edited after the build)")
    _verify_seal_shapes(pkg, blocks, failures)
    return failures


def _verify_seal_section(pkg: dict, failures: list[str]) -> dict | None:
    """The top-level seal section's shape; returns the checkpoint (or None)."""
    section = pkg.get("seal")
    if not isinstance(section, dict):
        failures.append("seal section must be an object")
        return None
    extra = sorted(str(k) for k in section if k not in _SEAL_SECTION_KEYS)
    if extra or any(k not in section for k in _SEAL_SECTION_KEYS):
        failures.append(f"seal section must have exactly the keys {list(_SEAL_SECTION_KEYS)}")
    if section.get("unsealed_fields") != list(SEAL_UNSEALED_FIELDS):
        failures.append(f"seal.unsealed_fields must be {list(SEAL_UNSEALED_FIELDS)} (what WS-3 leaves out "
                        "of a sealed hash)")
    cp = section.get("checkpoint")
    v3 = pkg.get("schema") == SCHEMA_V3
    cp_keys = _CHECKPOINT_KEYS_V3 if v3 else _CHECKPOINT_KEYS
    if cp is None:
        if v3:
            failures.append("a v3 package cites a checkpoint (it is built only from a v2 checkpoint)")
        if section.get("warning") is not None:
            failures.append("seal.warning is set but there is no checkpoint")
        return None
    if not isinstance(cp, dict) or sorted(cp) != sorted(cp_keys):
        failures.append(f"seal.checkpoint must have exactly the keys {list(cp_keys)}")
        return None
    problems = []
    if cp.get("tenant_id") != pkg.get("tenant_id"):
        problems.append("tenant_id is not the package tenant")
    if not _is_int(cp.get("tree_size"), 1):
        problems.append("tree_size")
    if not _is_int(cp.get("time_ms"), 0):
        problems.append("time_ms")
    if not _is_hex(cp.get("root_hash"), 64):
        problems.append("root_hash")
    if not _is_hex(cp.get("key_id"), 16):
        problems.append("key_id")
    if not _is_hex(cp.get("signature"), 128):
        problems.append("signature")
    if v3:
        if not _is_hex(cp.get("map_root"), 64):
            problems.append("map_root")
        if not _is_int(cp.get("map_size"), 0):
            problems.append("map_size")
        map_from, tree_size = cp.get("map_from"), cp.get("tree_size")
        if not _is_int(map_from, 0) or (_is_int(tree_size, 1) and map_from > tree_size):  # type: ignore[operator]
            problems.append("map_from")
    if problems:
        failures.append(f"seal.checkpoint malformed: {', '.join(problems)}")
        return None
    expected_warning = LOCAL_STORE_WARNING if cp.get("store") == "local" else None
    if section.get("warning") != expected_warning:
        failures.append(f"seal.warning must be {expected_warning!r} for a checkpoint in store "
                        f"{cp.get('store')!r}")
    return cp


def _verify_seal_shapes(pkg: dict, blocks: list, failures: list[str]) -> None:
    """Every block seal is well formed and names this block's document and content.
    A `mismatch` always fails. A `sealed` or `superseded` block needs the checkpoint."""
    cp = _verify_seal_section(pkg, failures)
    for blk in blocks:
        if not isinstance(blk, dict) or blk.get("type") not in SEALED_BLOCK_TYPES or "seal" not in blk:
            continue
        bid, seal = blk.get("block_id"), blk.get("seal")
        # a status that is not text (e.g. a list) is a failure, never a TypeError from the dict lookup
        if not isinstance(seal, dict) or not isinstance(seal.get("status"), str) or seal["status"] not in _SEAL_KEYS:
            failures.append(f"block {bid!r} seal has no valid status")
            continue
        status = seal["status"]
        keys = _seal_keys(pkg.get("schema"), seal)
        if sorted(seal) != sorted(keys):
            failures.append(f"block {bid!r} seal ({status}) must have exactly the keys {list(keys)}")
            continue
        if "map_lookup" in keys:
            lk = seal.get("map_lookup")
            if not isinstance(lk, dict) or sorted(lk) != _MAP_LOOKUP_KEYS:
                failures.append(f"block {bid!r} seal map_lookup must have exactly the keys {_MAP_LOOKUP_KEYS}")
                continue
        if status == "unsealed":
            if not isinstance(seal.get("reason"), str):
                failures.append(f"block {bid!r} seal reason must be text")
            continue
        content = blk.get("content")
        if seal.get("doc_type") != blk.get("type"):
            failures.append(f"block {bid!r} seal names doc_type {seal.get('doc_type')!r}, the block is "
                            f"{blk.get('type')!r}")
        if seal.get("doc_id") != doc_id_of(str(blk.get("type")), content):
            failures.append(f"block {bid!r} seal names a different document id than its content")
        try:
            actual = sealed_doc_sha256(content)
        except (TypeError, ValueError):
            actual = None
        if seal.get("doc_sha256") != actual:
            failures.append(f"block {bid!r} seal names doc_sha256 {str(seal.get('doc_sha256'))[:16]}..., "
                            f"but the block content hashes to {str(actual)[:16]}... (content changed)")
        if status == "mismatch":
            versions = seal.get("sealed_versions")
            ok = isinstance(versions, list) and all(
                isinstance(v, dict) and sorted(v) == ["doc_sha256", "leaf_index"] and _is_int(v.get("leaf_index"))
                and _is_hex(v.get("doc_sha256"), 64) for v in versions)
            if not ok:
                failures.append(f"block {bid!r} seal sealed_versions malformed")
            failures.append(f"block {bid!r} ({blk.get('type')}): its content matches none of the "
                            f"{len(versions) if isinstance(versions, list) else '?'} sealed version(s) of this "
                            "document: changed after sealing (WS-10 has no record of this version)")
            continue
        if not _is_int(seal.get("leaf_index")):
            failures.append(f"block {bid!r} seal leaf_index must be an integer >= 0")
            continue
        if status == "pending":
            if not isinstance(seal.get("reason"), str):
                failures.append(f"block {bid!r} seal reason must be text")
            continue
        # sealed / unverified / invalid / superseded: proven against the package checkpoint
        if "reason" in keys and not isinstance(seal.get("reason"), str):
            failures.append(f"block {bid!r} seal reason must be text")
        if cp is None:
            failures.append(f"block {bid!r} is marked {status} but the package carries no checkpoint "
                            "(missing checkpoint)")
            continue
        if seal["leaf_index"] >= cp["tree_size"]:
            failures.append(f"block {bid!r} leaf {seal['leaf_index']} is not covered by the checkpoint "
                            f"(tree_size {cp['tree_size']})")
        if not _is_proof(seal.get("inclusion_proof")):
            failures.append(f"block {bid!r} inclusion_proof must be a list of 64-hex hashes")
        if "newest" in keys:
            newest = seal.get("newest")
            if not isinstance(newest, dict) or sorted(newest) != sorted(_NEWEST_KEYS):
                failures.append(f"block {bid!r} seal newest must have exactly the keys {list(_NEWEST_KEYS)}")
                continue
            if not _is_int(newest.get("leaf_index")) or not _is_hex(newest.get("doc_sha256"), 64) \
                    or not _is_proof(newest.get("inclusion_proof")):
                failures.append(f"block {bid!r} seal newest malformed")
                continue
            if newest["leaf_index"] <= seal["leaf_index"] or newest["doc_sha256"] == seal.get("doc_sha256"):
                failures.append(f"block {bid!r} seal newest must be a later leaf with a different hash")
            if newest["leaf_index"] >= cp["tree_size"]:
                failures.append(f"block {bid!r} newest leaf {newest['leaf_index']} is not covered by the "
                                f"checkpoint (tree_size {cp['tree_size']})")


def verify_seals(pkg: dict, sealing, trusted) -> dict:
    """Check a v2 package's seals: the checkpoint signature against the pinned keys, and
    every sealed or superseded block's inclusion proof against the signed root.

    `sealing` is ``shared/sealing.py`` (leaf input, leaf hash, RFC 9162 proof check,
    checkpoint body); `trusted` has ``key_id in trusted`` and
    ``trusted.verify(key_id, body, signature) -> bool`` (``shared/ed25519_trust.TrustedKeys``).
    Run :func:`verify_evidence_package` first: this assumes the shapes it checks.

    A v3 package (ADR-013 Amendment 1) also checks every sealed and superseded block's
    map lookup proof against the signed ``map_root``. A block stated sealed while the
    signed map names a newer version of its document fails (owner answer 3b); a block
    whose newest version is not proven (its leaf below ``map_from``, or every sealed
    block of a v2 package) is listed in ``not_newest`` (owner answer 3a: with a pinned
    key that fails unless --allow-unsealed).

    A block WS-3 stated ``unverified`` or ``invalid`` is checked, and counted, as a sealed one
    (as a superseded one when it names a ``newest`` version).

    Returns ``{"failures", "counts", "superseded", "pending", "unsealed", "not_newest",
    "checkpoint", "labels", "signed", "failed_blocks"}``. ``counts`` has one entry per status;
    ``superseded`` names each such block with its stored and newest hash and leaf index;
    ``failed_blocks`` maps each block whose own proofs fail to its failure."""
    failures: list[str] = []
    failed_blocks: dict = {}
    blocks = [b for b in pkg.get("blocks") or [] if isinstance(b, dict) and b.get("type") in SEALED_BLOCK_TYPES]
    counts = {s: 0 for s in SEAL_STATUSES}
    superseded, pending, unsealed, not_newest = [], [], [], []
    for blk in blocks:
        raw_seal = blk.get("seal")
        seal: dict = raw_seal if isinstance(raw_seal, dict) else {}
        status = _claimed_status(seal)
        if isinstance(status, str) and status in counts:
            counts[status] += 1
        if status == "pending":
            pending.append({"block_id": blk.get("block_id"), "reason": seal.get("reason")})
        elif status == "unsealed":
            unsealed.append({"block_id": blk.get("block_id"), "reason": seal.get("reason")})
    raw_section = pkg.get("seal")
    section: dict = raw_section if isinstance(raw_section, dict) else {}
    cp = section.get("checkpoint")
    labels: list[str] = []
    signed = False
    if isinstance(cp, dict):
        try:
            if (pkg.get("schema") == SCHEMA_V3) != ("map_root" in cp):
                raise ValueError("a v3 package cites a v2 checkpoint, a v2 package a v1 one")
            body = sealing.checkpoint_body_of(cp)
            sig = bytes.fromhex(cp["signature"])
        except (KeyError, TypeError, ValueError) as exc:
            failures.append(f"checkpoint malformed: {exc}")
        else:
            if cp["key_id"] not in trusted:
                failures.append(f"checkpoint key id {cp['key_id']} is not a trusted key "
                                "(pin the deployment's public key with --trusted-key)")
            elif not trusted.verify(cp["key_id"], body, sig):
                failures.append(f"checkpoint signature does not verify with trusted key {cp['key_id']} "
                                "(the checkpoint was changed, or not signed by that key)")
            else:
                signed = True
            if cp.get("kind") == "backfill":
                labels.append(BACKFILL_LABEL)
            if cp.get("store") == "local":
                labels.append(LOCAL_STORE_WARNING)
    elif counts["sealed"] or counts["superseded"]:
        failures.append("blocks are marked sealed but the package carries no checkpoint (missing checkpoint)")

    def included(tenant, doc_type, doc_id, doc_sha256, leaf_index, proof_hex) -> bool:
        if not isinstance(cp, dict):
            return False
        try:
            leaf = sealing.leaf_hash(sealing.doc_leaf_input(tenant, doc_type, doc_id, doc_sha256))
            proof = sealing.proof_from_hex(proof_hex)
            root = bytes.fromhex(cp["root_hash"])
        except (TypeError, ValueError, KeyError):
            return False
        return sealing.verify_inclusion(leaf_index, cp["tree_size"], leaf, proof, root)

    def failed(bid, problem: str) -> None:
        failed_blocks[bid] = f"block {bid!r}: {problem}"
        failures.append(failed_blocks[bid])

    for blk in blocks:
        raw_seal = blk.get("seal")
        seal = raw_seal if isinstance(raw_seal, dict) else {}
        status = _claimed_status(seal)
        if status not in ("sealed", "superseded") or not isinstance(cp, dict):
            continue
        bid = blk.get("block_id")
        if not included(cp.get("tenant_id"), seal.get("doc_type"), seal.get("doc_id"), seal.get("doc_sha256"),
                        seal.get("leaf_index"), seal.get("inclusion_proof")):
            failed(bid, f"inclusion proof of leaf {seal.get('leaf_index')} does not match the checkpoint root "
                        f"(tree_size {cp.get('tree_size')}): the content, its leaf or the proof was changed")
            continue
        newest = seal.get("newest") or {}
        if status == "superseded" and not included(cp.get("tenant_id"), seal.get("doc_type"), seal.get("doc_id"),
                                                   newest.get("doc_sha256"), newest.get("leaf_index"),
                                                   newest.get("inclusion_proof")):
            failed(bid, f"inclusion proof of the newer version (leaf {newest.get('leaf_index')}) does not match "
                        "the checkpoint root")
            continue
        if pkg.get("schema") != SCHEMA_V3:
            if status == "sealed":
                not_newest.append({"block_id": bid, "reason": V2_NOT_NEWEST})
        else:
            problem, unproven = _check_map(sealing, cp, seal, status, newest)
            if problem is not None:
                failed(bid, problem)
                continue
            if unproven is not None:
                not_newest.append({"block_id": bid, "reason": unproven})
        if status == "superseded":
            superseded.append({"block_id": bid, "doc_sha256": seal.get("doc_sha256"),
                               "leaf_index": seal.get("leaf_index"), "newest_doc_sha256": newest.get("doc_sha256"),
                               "newest_leaf_index": newest.get("leaf_index")})
    return {"failures": failures, "counts": counts, "superseded": superseded, "pending": pending,
            "unsealed": unsealed, "not_newest": not_newest, "signed": signed,
            "checkpoint": cp if isinstance(cp, dict) else None, "labels": labels, "failed_blocks": failed_blocks}


def _claimed_status(seal: dict):
    """The status a block's proofs have to bear out: for one WS-3 could not confirm, `sealed`,
    or `superseded` when it names a newer version."""
    status = seal.get("status")
    if isinstance(status, str) and status in UNCONFIRMED:
        return "superseded" if "newest" in seal else "sealed"
    return status


def seal_counts(pkg: dict) -> dict[str, int]:
    """How many alert and event blocks the package states in each seal status. A block without
    a seal (a v1 package has none) counts as ``unsealed``: nothing in the package proves it."""
    stated = [_as_dict(b.get("seal")).get("status") for b in pkg.get("blocks") or []
              if isinstance(b, dict) and b.get("type") in SEALED_BLOCK_TYPES]
    return dict(Counter(s if isinstance(s, str) and s in SEAL_STATUSES else "unsealed" for s in stated))


def _check_map(sealing, cp: dict, seal: dict, status: str, newest: dict) -> tuple[str | None, str | None]:
    """(failure, not-newest reason) for a v3 block's map lookup against the signed map."""
    try:
        key = sealing.map_key(cp["tenant_id"], seal["doc_type"], seal["doc_id"])
        lk = sealing.map_lookup_from_wire(seal.get("map_lookup"))
        root = bytes.fromhex(cp["map_root"])
    except (KeyError, TypeError, ValueError) as exc:
        return f"map lookup malformed ({exc})", None
    if not sealing.verify_map_lookup(key, lk["siblings"], lk["found"], lk["other"], root):
        return ("map lookup proof does not match the signed map root: the lookup or the document's name was "
                "changed"), None
    found, leaf, map_from = lk["found"], seal.get("leaf_index"), cp["map_from"]
    if status == "sealed":
        if found is not None and found[0] == leaf:
            if found[1] != seal.get("doc_sha256"):
                return f"the signed map names another hash for leaf {leaf}", None
            if leaf >= map_from:
                return None, None
            return None, (f"leaf {leaf} is below map_from {map_from}: a newer version could sit in a leaf "
                          "WS-10 holds no input for")
        elif found is not None and found[0] > leaf:
            return (f"stated sealed, but WS-10's signed map names a newer version of this document (leaf "
                    f"{found[0]}, {found[1][:16]}...): the block was superseded"), None
        elif leaf >= map_from:
            return (f"leaf {leaf} is at or above map_from {map_from}, but the signed map "
                    f"{'names an older leaf' if found is not None else 'has no entry'} for this document"), None
        return None, (f"leaf {leaf} is below map_from {map_from} and the signed map has no newer entry: the "
                      "newest version is not proven")
    n_li, n_sh = newest.get("leaf_index"), newest.get("doc_sha256")
    if found is None:
        if not (isinstance(n_li, int) and n_li < map_from):
            return (f"the signed map has no entry for this document, but the stated newer version (leaf {n_li}) "
                    f"is at or above map_from {map_from}"), None
        return None, None
    if found != (n_li, n_sh):
        return (f"the signed map names leaf {found[0]} as the newest version, not the stated newer version (leaf "
                f"{n_li})"), None
    return None, None


def to_reporting_payload(pkg: dict) -> dict:
    """Map a built evidence package onto contracts/reporting.md's REQUEST
    payload (keys: alert, triage, events, requested_at) so the reporting seam
    can consume the package directly.

    NOTE: the package is the provenance-linked source that multiple views
    render from — analyst timeline, incident report, regulatory draft,
    customer communication, management summary, postmortem; no view is built
    here, this function only produces the reporting request.

    Mapping rules:
      - 'alert' is the package's primary member alert (chronological first,
        pkg['primary_alert_id']) full document as packaged — the reporting
        seam is alert-scoped (POST /alerts/{alert_id}/report).
      - 'events' is that alert's contributing normalized events, resolved
        from the package's event blocks via the provenance join
        (alert.event_ids -> event_id / siem.ingest_id), in chain order. This
        fills contracts/reporting.md's explicitly open follow-up ("events is
        currently always []") from an immutable, hash-verified artifact.
      - 'triage' is reporting.py's default open-pipeline triage state (the
        package carries no triage doc).
      - 'requested_at' is the package's build time in seconds (float).

    Call verify_evidence_package(pkg) first; this function does not
    re-verify. Fail-open: an empty alert dict if the package has no alerts.
    """
    blocks = pkg.get("blocks") or []
    target_id = pkg.get("primary_alert_id")
    alert: dict = {}
    for blk in blocks:
        if isinstance(blk, dict) and blk.get("type") == "alert":
            content = blk.get("content") or {}
            if target_id is None or content.get("alert_id") == target_id:
                alert = dict(content)
                break
    wanted = {str(e) for e in (alert.get("event_ids") or [])}
    events = []
    for blk in blocks:
        if not isinstance(blk, dict) or blk.get("type") != "event":
            continue
        ev = blk.get("content") or {}
        siem_value = ev.get("siem")
        siem: dict = siem_value if isinstance(siem_value, dict) else {}
        ev_id = ev.get("event_id")
        ingest_id = siem.get("ingest_id")
        if (ev_id is not None and str(ev_id) in wanted) \
                or (ingest_id is not None and str(ingest_id) in wanted):
            events.append(dict(ev))
    triage = {"status": "new", "note": "", "updated_at": None}
    return {
        "alert": alert,
        "triage": triage,
        "events": events,
        "requested_at": float(pkg.get("built_at_ms", 0)) / 1000.0,
    }