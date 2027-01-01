"""WS-3 routing: map a bus document to (index_name, doc_id).

Index selection (Contract E):
  * OCSF events  -> events-{sector}-{YYYY.MM.DD}   sector in {bank,dc,common}
                    (siem.sector 'datacenter' maps to the 'dc' index family)
  * alerts       -> alerts-{YYYY.MM.DD}
  * incidents    -> incidents-{YYYY.MM.DD}   (WS-8 correlation, 2026-08-18; day = `incident_day`)
  * incident members -> incident-members-{YYYY.MM.DD}  (one record per alert that left an
    incident's member list, 2026-12-24; day = `incident_day`, the same for every delivery)
  * incident graphs -> incident-graphs-{YYYY.MM.DD}, entities -> entities-{YYYY.MM.DD}
    (S7b: day = `incident_day` / first-seen, so an age-based retention policy can apply). These two
    and incidents are one-document-per-id records: the day here is only where a NEW id goes;
    canonical.py keeps an existing record where it already lives.
Which day (C17, one rule for every family whose day comes from a sender's date: ``_day_index``; not for
an `incident_day`, which WS-8 takes from the incident id): the document's own date if it
lies within WS3_INDEX_PAST_DAYS (default 7) days before and one day after a reference time,
else the day of that reference. The date comes from whoever sent the log, and each new date
costs an index, so without a limit one sender could fill the cluster's shard limit and stop
storage for everybody. Only the index is chosen here; the document keeps its own ``time``.
  * event: the reference is WS-1's receipt time (``siem.received_ms``), which travels with the
    message, so a redelivery days later gets the same index. WS-3's own clock would not do: the
    normalized and the scored copy of one event could land on two sides of midnight.
  * every other family carries no receipt time: the reference is WS-3's clock. That is safe
    because these records are written where their id already is (canonical.py).
Two copies of one record can still be measured differently (its sender repeats it and it gets a
second receipt time; two versions of an alert). Where the day could differ, the router returns a
``canonical.LookupIndex`` and the id is looked up before it is written: every alert, and an
event outside the window or less than _EDGE_MS inside it.
Doc id (idempotency, Contract B at-least-once):
  * events -> siem.ingest_id
  * alerts -> alert_id
  * incident members -> sha256 of (tenant, incident_id, alert_id)
  * incidents -> incident_id (deterministic, see correlator.py -- a
    growing incident keeps its doc id, and canonical.py its index, so WS-3's
    existing OCC/CAS path updates one document rather than duplicating)

M4 multi-tenancy (combined roadmap): a non-"default" tenant_id
(envelope v1's `siem.tenant`, threaded onto alerts by WS-4's make_alert) gets
its OWN index per family/day, inserted right after the family/prefix so
`template_for()` still recognizes it and a tenant-scoped wildcard query
(`events-common-acme-*`, `alerts-acme-*`) is possible:

  * events -> events-{family}-{tenant}-{YYYY.MM.DD}   (tenant != "default")
  * alerts -> alerts-{tenant}-{YYYY.MM.DD}             (tenant != "default")

The "default" tenant (every deployment that has never set TENANT_ID, i.e. all
of them before v0.5) keeps the EXACT pre-M4 naming -- zero migration, zero
behavior change for a single-tenant deployment. This is the storage-layer
half of the M4 isolation gate; the read/query half (an API scoping its
OpenSearch query to the caller's own tenant) is M4.2/M4.3, RBAC + API.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from datetime import datetime, timezone

from canonical import LookupIndex
from shared.envelope import valid_tenant_id
from shared.log import get_logger

_SECTOR_TO_FAMILY = {"bank": "bank", "datacenter": "dc", "common": "common"}
DEFAULT_TENANT = "default"
_EARLIEST_MS = 946_684_800_000  # 2000-01-01
_DAY_MS = 86_400_000
_FUTURE_SKEW_MS = _DAY_MS
#: Days before the reference time a document is still filed under its own date (C17). An import
#: of older logs can raise it up to _MAX_PAST_DAYS (the longest retention, events-bank).
_PAST_DAYS_ENV = "WS3_INDEX_PAST_DAYS"
_DEFAULT_PAST_DAYS = 7
_MAX_PAST_DAYS = 400
#: An event this close to the window's edge is looked up too: a copy repeated a little earlier or
#: later may lie on the other side. Six hours is a judgement, not a measurement: it covers a sender
#: that retries through an outage of a few hours, and it stays below 10 h, from where a device with
#: a wrong time zone (up to 14 h ahead) would cost a lookup for every log.
_EDGE_MS = 6 * 3_600_000
_warned_past_days: set[str] = set()


def _date_suffix(epoch_ms) -> str:
    if epoch_ms:
        try:
            dt = datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc)
        except (OSError, OverflowError, TypeError, ValueError) as exc:
            # A corrupted/out-of-range doc['time'] (huge/negative epoch, or a
            # non-numeric value from a damaged replay) raises OSError/TypeError
            # here, not ValueError -- but every caller only catches ValueError
            # for the "unroutable, dead-letter this one, keep the batch going"
            # path. Normalize to that same exception type so a single poison
            # message can't abort an entire multi-message batch drain.
            raise ValueError(f"invalid doc time {epoch_ms!r}: {exc}") from exc
    else:
        dt = datetime.now(tz=timezone.utc)
    return dt.strftime("%Y.%m.%d")


def _plausible_ms(value) -> int | None:
    """``value`` as epoch milliseconds if it can be a real event time, else None.
    A bucket name must not come from a placeholder or a far-future value."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    latest = _now_ms() + _FUTURE_SKEW_MS
    return int(value) if _EARLIEST_MS <= value <= latest else None  # NaN fails both comparisons


def _now_ms() -> int:
    return int(datetime.now(tz=timezone.utc).timestamp() * 1000)


def _past_days() -> int:
    raw = os.environ.get(_PAST_DAYS_ENV, "").strip()
    if not raw:
        return _DEFAULT_PAST_DAYS
    if raw.isascii() and raw.isdigit() and len(raw) <= 4 and 1 <= int(raw) <= _MAX_PAST_DAYS:
        return int(raw)
    if raw not in _warned_past_days and len(_warned_past_days) < 10:
        _warned_past_days.add(raw)
        get_logger("ws3-indexer").warn(f"{_PAST_DAYS_ENV} is not a whole number from 1 to {_MAX_PAST_DAYS}; "
                                       f"using {_DEFAULT_PAST_DAYS}", value=raw[:20])
    return _DEFAULT_PAST_DAYS


def _day_index(base: str, own_ms, received_ms=None) -> str:
    """``{base}-{day}``: THE limit on how many daily indices a sender's dates can open (C17,
    module docstring), as a :class:`canonical.LookupIndex` unless the date is well inside the
    window. Raises ValueError for a date that is not a number at all (a contract breach)."""
    if own_ms and (not isinstance(own_ms, (int, float))
                   or isinstance(own_ms, float) and not math.isfinite(own_ms)):
        raise ValueError(f"invalid doc time of type {type(own_ms).__name__}: {str(own_ms)[:40]!r}")
    reference = _plausible_ms(received_ms) or _now_ms()
    first, last = reference - _past_days() * _DAY_MS, reference + _FUTURE_SKEW_MS
    if not own_ms or not first <= own_ms <= last:
        return LookupIndex(f"{base}-{_date_suffix(reference)}")
    index = f"{base}-{_date_suffix(own_ms)}"
    return index if first + _EDGE_MS <= own_ms <= last - _EDGE_MS else LookupIndex(index)


def _incident_index(base: str, doc: dict, first_ms) -> str:
    """The index of a new incident or graph. ``incident_day`` counts as it is, without the window:
    WS-8 takes it from the incident id, not from a sender, and moving it would give two messages of
    one incident different days. Without a usable one, ``first_ms`` comes from the alerts, so the
    limit of :func:`_day_index` applies."""
    day = _plausible_ms(doc.get("incident_day"))
    return f"{base}-{_date_suffix(day)}" if day else _day_index(base, first_ms)


def _graph_first_ms(doc: dict) -> int | None:
    """Oldest plausible edge ``ts_ms`` of an incident.graph payload (it carries no
    first_seen of its own). Only ``ts_ms``: ADR-011 keeps the evidence-interval
    fields opaque to WS-3."""
    edges = doc.get("edges")
    times = [_plausible_ms(e.get("ts_ms")) for e in (edges if isinstance(edges, list) else [])
             if isinstance(e, dict)]
    return min((t for t in times if t is not None), default=None)


def is_member_record(doc) -> bool:
    """An `incident.members` payload: the only shape with both ids. It must be told apart
    from an incident, whose document it would otherwise replace."""
    return isinstance(doc, dict) and "incident_id" in doc and "alert_id" in doc and "nodes" not in doc


def _route_member_record(doc: dict) -> tuple[str, str, str]:
    incident_id, alert_id, day = doc["incident_id"], doc["alert_id"], doc.get("incident_day")
    for name, value in (("incident_id", incident_id), ("alert_id", alert_id)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"incident member record: {name} must be a non-empty string")
    if isinstance(day, bool) or not isinstance(day, int) or day < 0:
        raise ValueError(f"incident member record: incident_day must be epoch milliseconds, got {day!r}")
    tenant = _validated_tenant(doc.get("tenant_id") or DEFAULT_TENANT)
    base = "incident-members" if tenant == DEFAULT_TENANT else f"incident-members-{tenant}"
    key = json.dumps([tenant, incident_id, alert_id], separators=(",", ":"))
    return f"{base}-{_date_suffix(day or 1)}", hashlib.sha256(key.encode()).hexdigest(), tenant


def _validated_tenant(tenant: str) -> str:
    """Reject (never normalize) a tenant that isn't safe to embed in an
    index name. F3 (adversarial repo-wide bug hunt, 2026-07-16): an
    uppercase or otherwise malformed tenant_id (e.g. "Acme", "ACME Corp")
    used to flow straight into f"alerts-{tenant}-..." unchecked, producing
    an OpenSearch-INVALID index name -- OpenSearchStore.index() treats
    that 4xx as permanent, so the write is never retried and the document
    is eventually dead-lettered. That tenant's events/alerts would
    silently receive ZERO detections, an MSP data-loss footgun. Rejecting
    (not lowercasing) is deliberate: "Acme" and "ACME" both normalizing to
    "acme" would silently MERGE two different customers' data into one
    tenant's index, the exact cross-tenant isolation bug this mechanism
    exists to prevent (see valid_tenant_id's docstring)."""
    if tenant != DEFAULT_TENANT and not valid_tenant_id(tenant):
        raise ValueError(
            f"invalid tenant_id {tenant!r}: must be lowercase alphanumeric/hyphen, "
            f"1-63 chars, no leading/trailing hyphen")
    return tenant


def claimed_tenant(doc) -> object:
    """The raw tenant value :func:`route_with_tenant` builds the index from, before
    its default and validation (None when absent). Same shape dispatch."""
    if not isinstance(doc, dict):
        return None
    if ("incident_id" in doc or "alert_id" in doc
            or ("entity_id" in doc and "entity_type" in doc)):
        return doc.get("tenant_id")
    siem = doc.get("siem")
    return siem.get("tenant") if isinstance(siem, dict) else None


def route(doc: dict) -> tuple[str, str]:
    """Return (index_name, doc_id) for a document. Raises ValueError if unroutable.
    See :func:`route_with_tenant`, which also returns the tenant the index was chosen for."""
    index, doc_id, _tenant = route_with_tenant(doc)
    return index, doc_id


def route_with_tenant(doc: dict) -> tuple[str, str, str]:
    """Return (index_name, doc_id, tenant) for a document. Raises ValueError if unroutable.
    The tenant is the validated one the index name was built from (ADR-013 WP-3 seals
    each document under it).

    Review-fix (2026-09-04): dispatch is structural key-sniffing, not an
    explicit type discriminator (contrast contracts/ocsf-event.schema.json's
    class_uid/type_uid, used elsewhere in this codebase) -- flagged in
    review as fragile: a future document shape could collide with an
    existing branch with no exception raised, just a silent misroute. This
    was NOT changed to a discriminator field: every producer (WS-8's
    incident.graph, WS-9's entity.updates) is on the FROZEN bus contract
    (contracts/bus-topics.md) and stamping a new required field onto it is a
    cross-repo, cross-workstream migration this review-fix pass is not
    scoped to make safely. Instead, the branch order below IS the contract
    -- made explicit and locked down by test_router.py's
    test_shape_dispatch_order_is_collision_free(), which proves every
    current shape routes correctly AND that the specific near-future shape
    review flagged (a flattened single graph node -- entity_id+entity_type
    with no nodes/incident_id) is routed as an entity BY DESIGN, not by
    accident: a lone entity_id+entity_type pair genuinely IS entity-shaped
    regardless of what larger message it came from. Any future branch
    addition must extend that test, not just this function.
    """
    # incident.members? First: it carries an incident_id, so the incident branch below
    # would write it over the incident document.
    if is_member_record(doc):
        return _route_member_record(doc)

    # incident.graph? (WP-3-A/ADR-010, Phase 5 2026-09-04) -- checked BEFORE
    # the "incident_id" branch below since this payload also carries
    # incident_id; "nodes" is unique to the graph shape (an incidents
    # summary doc has member_alert_ids, never nodes). Each republish carries
    # the FULL current graph, not a delta: a single canonical doc per
    # incident_id. S7b: day-bucketed when first stored (canonical.py keeps
    # it there afterwards), by incident_day like its incident (below); by
    # its oldest edge, inside the window of _day_index, if an older WS-8
    # sent it without one.
    if "nodes" in doc and "incident_id" in doc:
        tenant = _validated_tenant(doc.get("tenant_id") or DEFAULT_TENANT)
        base = "incident-graphs" if tenant == DEFAULT_TENANT else f"incident-graphs-{tenant}"
        return _incident_index(base, doc, _graph_first_ms(doc)), str(doc["incident_id"]), tenant

    # entity.updates? (WP-2-B, WS-9, Phase 5 2026-09-04) -- entity_id +
    # entity_type together are unique to this shape. Same as incident.graph
    # above: one canonical doc per entity_id (WS-9 already merges before
    # republishing), day-bucketed by first_seen_ms when first stored.
    if "entity_id" in doc and "entity_type" in doc:
        tenant = _validated_tenant(doc.get("tenant_id") or DEFAULT_TENANT)
        base = "entities" if tenant == DEFAULT_TENANT else f"entities-{tenant}"
        return _day_index(base, _plausible_ms(doc.get("first_seen_ms"))), str(doc["entity_id"]), tenant

    # incident? (WS-8 correlation, 2026-08-18) -- checked before "alert_id"
    # since an incident document has no alert_id of its own, only a list
    # of member_alert_ids; the two shapes never collide.
    if "incident_id" in doc:
        tenant = _validated_tenant(doc.get("tenant_id") or DEFAULT_TENANT)
        base = "incidents" if tenant == DEFAULT_TENANT else f"incidents-{tenant}"
        # incident_day: an incident re-emits under the SAME incident_id as
        # it grows (idempotent update, not a new doc), so every message must
        # name the same day. WS-8 derives this one from the id alone. A late
        # alert can lower first_seen, so an index chosen by that forks the
        # incident when two WS-3 replicas store two of its messages within
        # one refresh (neither search finds the other's write).
        # canonical.py still looks the id up: incidents stored before
        # incident_day existed (2027-01-01), and those near retention.
        # first_seen, inside the window of _day_index: an older WS-8 sends
        # no incident_day.
        return _incident_index(base, doc, doc.get("first_seen")), str(doc["incident_id"]), tenant

    # alert?
    if "alert_id" in doc:
        tenant = _validated_tenant(doc.get("tenant_id") or DEFAULT_TENANT)
        base = "alerts" if tenant == DEFAULT_TENANT else f"alerts-{tenant}"
        return LookupIndex(_day_index(base, doc.get("time"))), str(doc["alert_id"]), tenant

    # OCSF event
    siem = doc.get("siem") or {}
    sector = siem.get("sector")
    family = _SECTOR_TO_FAMILY.get(sector) if isinstance(sector, str) else None
    if family is None:
        raise ValueError(f"unroutable document: sector={sector!r}")
    doc_id = siem.get("ingest_id")
    if not doc_id:
        raise ValueError("event missing siem.ingest_id (needed for idempotency)")
    tenant = _validated_tenant(siem.get("tenant") or DEFAULT_TENANT)
    base = f"events-{family}" if tenant == DEFAULT_TENANT else f"events-{family}-{tenant}"
    return _day_index(base, doc.get("time"), siem.get("received_ms")), str(doc_id), tenant


def template_for(index_name: str) -> str:
    """Logical index-template name (Contract E) for an index name."""
    if index_name.startswith("events-bank-"):
        return "events-bank"
    if index_name.startswith("events-dc-"):
        return "events-dc"
    if index_name.startswith("events-common-"):
        return "events-common"
    if index_name.startswith("alerts-"):
        return "alerts"
    if index_name.startswith("incidents-"):
        return "incidents"
    if index_name.startswith("incident-members-"):
        return "incident-members"
    if index_name.startswith("incident-graphs"):
        return "incident-graphs"
    if index_name.startswith("entities"):
        return "entities"
    # ADR-013 WP-3: the sealer's checkpoints and receipts (seal.py names these indices)
    if index_name.startswith("seal-checkpoints-"):
        return "seal-checkpoints"
    if index_name.startswith("seal-receipts-"):
        return "seal-receipts"
    return "unknown"
