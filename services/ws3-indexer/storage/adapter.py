"""StorageAdapter interface (WS-3 Indexer).

The indexer is decoupled from any concrete search backend through this small
interface. Two implementations ship in this package:

* :class:`storage.memory.MemoryStore` -- process-local, used by the contract
  tests so they run with zero infrastructure.
* :class:`storage.opensearch.OpenSearchStore` -- a thin skeleton that builds the
  correct OpenSearch bulk/index requests against ``OPENSEARCH_URL``. It is not
  exercised by the offline tests.

Idempotency
-----------
Delivery on the bus is *at-least-once* (Contract B), so the same document may be
handed to :meth:`StorageAdapter.index` more than once. Implementations MUST be
idempotent on ``doc_id``: indexing the same ``(index, doc_id)`` twice results in
exactly one stored document. ``doc_id`` is the event ``siem.ingest_id`` or the
``alert_id`` -- the router supplies it.
"""
from __future__ import annotations

import abc


class StorageAdapter(abc.ABC):
    """Abstract document sink keyed by ``(index, doc_id)``."""

    @abc.abstractmethod
    def ensure_template(self, name: str, template: dict) -> None:
        """Register an index template / ILM choice (Contract E).

        Called once per logical index family at startup. The in-memory store
        records it; the OpenSearch store PUTs it to ``_index_template``.
        """

    def ensure_index(self, index: str) -> None:
        """Create ``index`` up front if it does not exist yet (idempotent).

        Startup-time warm-up so a request path never pays the backend's
        index-creation cost inside a tight proxy timeout. Default is a no-op:
        every write still creates its index lazily, so an adapter without this
        hook only loses the warm-up, never correctness.
        """

    @abc.abstractmethod
    def index(self, index: str, doc_id: str, document: dict) -> bool:
        """Store ``document`` under ``(index, doc_id)``.

        :returns: ``True`` if this call actually wrote a new document,
            ``False`` if it was suppressed as a duplicate (idempotency).
        """

    @abc.abstractmethod
    def count(self, index: str) -> int:
        """Number of distinct documents currently stored in ``index``."""

    @abc.abstractmethod
    def find_alert(self, alert_id: str) -> tuple[str, dict] | None:
        """Locate an alert doc by ``alert_id`` across indices.

        Returns ``(index, doc)`` or ``None``. The triage API holds only an
        ``alert_id``, not the daily index the alert landed in, so it needs a
        cross-index lookup. The default :meth:`find_alert_versioned` builds on
        this, so every adapter must provide it.
        """

    @abc.abstractmethod
    def find_events(self, event_ids) -> list[dict]:
        """Bulk cross-index lookup of normalized-event docs by id (Phase 5,
        2026-09-04) -- the ``event_id``/``siem.ingest_id`` values an alert's
        own ``event_ids`` field carries. Events are date-and-family-bucketed
        (``events-{family}-{tenant}-{date}``) with no single index name the
        caller can derive, unlike the flat ``entities``/``incident-graphs``
        indices -- a bulk sibling of :meth:`find_alert`'s cross-index scan,
        not a per-id loop (evidence-package assembly needs every member
        alert's events in one call). Missing ids are silently omitted, never
        an error -- same "best-effort provenance join" contract
        ``evidence_package.py``'s own ``_dedupe_events``/unresolved-id
        accounting already expects.
        """

    @abc.abstractmethod
    def find_entity(self, entity_id: str) -> tuple[str, dict] | None:
        """Locate an entity doc across the ``entities*`` indices: day buckets
        (S7b) and the older flat ``entities``/``entities-{tenant}`` ones
        (Phase 5, 2026-09-04); ``canonical.preferred_index`` decides between copies.
        Cross-index for the same reason :meth:`find_alert` is: a
        `GET /entities/{id}` caller only has the id, not which tenant it
        belongs to -- the route tenant-gates the result AFTER fetching,
        same pattern as every other single-doc GET route in this file.
        """

    @abc.abstractmethod
    def find_incident_graph(self, incident_id: str) -> tuple[str, dict] | None:
        """Locate an incident.graph doc across the ``incident-graphs*`` indices:
        day buckets (S7b) and the older flat ones (Phase 5, 2026-09-04). Same cross-index-then-tenant-gate shape as
        :meth:`find_entity` above.
        """

    def locate_canonical(self, family: str, doc_ids: list[str]) -> dict[str, str]:
        """Where each of ``doc_ids`` is stored in ``family`` (``"entities"`` or
        ``"incident-graphs"``): ``{doc_id: index}`` with the copy
        ``canonical.preferred_index`` picks, ids stored nowhere left out. WS-3's
        batch path places a whole batch with one call per family (S7b follow-up F2).
        Raises if any lookup fails, so a batch never acts on a partial answer. This
        default asks ``find_entity`` / ``find_incident_graph`` per id; the
        OpenSearch store overrides it with one search."""
        find = self.find_entity if family == "entities" else self.find_incident_graph
        out: dict[str, str] = {}
        for doc_id in dict.fromkeys(doc_ids):
            found = find(doc_id)
            if found is not None:
                out[doc_id] = found[0]
        return out

    @abc.abstractmethod
    def find_incident(self, incident_id: str) -> tuple[str, dict] | None:
        """Locate an incident doc by ``incident_id`` across ``incidents*``
        indices (Phase 5, 2026-09-04). Mirrors :meth:`find_alert` exactly --
        an incident re-emits under the same id as it grows (router.py), day-
        bucketed like alerts, so the caller (a `GET /incidents/{id}/...`
        route, or evidence-package assembly) needs the same cross-index
        lookup ``list_incidents`` doesn't provide.
        """

    def find_member_records(self, tenant_id: str, *, incident_ids: list[str] | None = None,
                            alert_ids: list[str] | None = None, exclude: list[str] = (),  # type: ignore[assignment]
                            limit: int) -> list[tuple[str, str]]:
        """``(incident_id, alert_id)`` of the ``incident.members`` records of exactly
        ``tenant_id``, newest alert first: those of ``incident_ids``, or those that
        name one of ``alert_ids``, without the incidents in ``exclude``. Read by
        ``related_incidents.py``; the same rules as :meth:`find_incidents_by_alerts`."""
        raise NotImplementedError

    def has_unrecorded_incident(self, tenant_id: str, first_ms: int, last_ms: int, *, exclude: list[str]) -> bool:
        """Whether an incident of ``tenant_id`` whose time overlaps the given one lost
        alerts without a certain record: ``members_left`` without ``members_recorded``,
        or ``truncated`` from a WS-8 before these fields."""
        raise NotImplementedError

    def find_incidents_by_alerts(self, tenant_id: str, alert_ids: list[str], *, incident_ids: list[str] = (),  # type: ignore[assignment]
                                 exclude: list[str], limit: int) -> list[dict]:
        """Newest-first incident documents of exactly ``tenant_id`` that hold at
        least one of ``alert_ids`` in ``member_alert_ids`` or are one of
        ``incident_ids``, without the incident ids in ``exclude``. Read by ``related_incidents.py``. The tenant is part
        of the query, never a filter on the result: with it on the result,
        another tenant's incidents would use up ``limit``. Not abstract, so an
        older adapter still loads; the route then answers 501."""
        raise NotImplementedError

    @abc.abstractmethod
    def find_report(self, alert_id: str) -> dict | None:
        """Locate a report doc (``report_id == f"{alert_id}:report"``) across
        all daily ``reports-*`` indices. Mirrors :meth:`find_alert`'s lookup
        shape. ``triage_api.py``'s report-GET route calls this unconditionally,
        so every adapter must provide it -- there is no legacy-adapter default
        the way CAS below has one, since a report-less adapter can't degrade
        to a sane fallback."""

    # -- optimistic concurrency (C1 triage read-modify-write) ---------------
    #
    # The triage API mutates an EXISTING alert doc (find -> merge -> write).
    # An in-process lock serializes that within one replica, but two replicas
    # against a shared backend can interleave and silently lose one update.
    # These two hooks close that: ``find_alert_versioned`` returns an opaque
    # ``version`` token alongside the doc, and ``index_cas`` only writes if the
    # doc is still at that version (compare-and-swap), returning ``False`` on
    # a lost race so the caller can re-read and retry.
    #
    # Default implementations degrade to the unversioned behavior (version
    # ``None`` == unconditional write) so a third-party adapter that predates
    # this contract still works -- with the old single-replica guarantee only.

    def find_alert_versioned(self, alert_id: str):
        """Return ``(index, doc, version)`` or ``None`` if not found.

        ``version`` is an opaque token to pass to :meth:`index_cas`; ``None``
        means this adapter cannot version the read (CAS degrades to a plain
        write)."""
        found = self.find_alert(alert_id)
        if found is None:
            return None
        index, doc = found
        return index, doc, None

    # -- live-stack race fix (2026-08-28): read-your-own-write for a KNOWN
    # (index, doc_id) --------------------------------------------------------
    #
    # find_alert_versioned's cross-index _search (OpenSearchStore) is bounded
    # by the cluster's refresh_interval (default 1s) -- fine for the triage
    # API, which only has an alert_id and genuinely needs the cross-index
    # lookup, but WRONG for a caller that already knows the exact index (the
    # bus consumer, via route()): a stateful rule that re-fires on every
    # event past its threshold (engine.py's `count >= self.threshold`, not
    # `==`) can emit several `alerts` messages sharing one deterministic
    # alert_id within the same burst, arriving faster than refresh_interval.
    # Each subsequent message's find_alert_versioned then reads a STALE
    # version (search hasn't caught up to the write this same process just
    # made), so its index_cas conditional write loses to the REAL current
    # state every time -- live-caught 2026-08-28 via fengarde_bench_live.py:
    # 4/10 latency bursts never produced a visible alert within 120s, 586
    # "exhausted 5 CAS retries" errors across 19 alert_ids in one run.
    #
    # get_versioned() reads by exact (index, doc_id) instead of cross-index
    # search -- OpenSearchStore's override uses a direct GET, which is
    # immediately consistent (bypasses the search/refresh layer entirely),
    # closing the race for both same-process rapid succession AND a genuine
    # concurrent cross-process writer (the triage API thread).
    def get_versioned(self, index: str, doc_id: str):
        """Return ``(doc, version)`` for ``(index, doc_id)`` exactly, or
        ``None`` if absent at that index. Default degrades to
        :meth:`find_alert_versioned` filtered by index (works, but inherits
        whatever consistency characteristics that adapter's cross-index
        lookup has -- third-party adapters get the old behavior, never
        worse; see :meth:`OpenSearchStore.get_versioned` for the real fix)."""
        found = self.find_alert_versioned(doc_id)
        if found is None or found[0] != index:
            return None
        return found[1], found[2]

    def index_cas(self, index: str, doc_id: str, document: dict, version) -> bool:
        """Write ``document`` only if ``(index, doc_id)`` is still at
        ``version``. Returns ``True`` on success, ``False`` on a version
        conflict (someone else wrote in between -- re-read and retry).
        ``version=None`` writes unconditionally (legacy adapters)."""
        self.index(index, doc_id, document)
        return True

    # -- bulk alert lookup (review-fix, 2026-09-04) -------------------------
    #
    # _build_incident_evidence (triage_api.py) used to call find_alert() once
    # per member alert id -- an N+1 that costs one full cross-index search
    # request per alert on every GET /incidents/{id}/evidence and POST
    # /incidents/{id}/report. find_events (above) already proved the bulk
    # shape for the sibling lookup; this gives alerts the same one. Default
    # degrades to the old per-id find_alert() loop for a third-party adapter
    # that predates this method -- same "old behavior, never worse" contract
    # as index_cas/get_versioned above; MemoryStore/OpenSearchStore override
    # with a real single-pass/bulk lookup.

    def find_alerts(self, alert_ids, *, tenant_id: str | None = None) -> list[dict]:
        """Bulk cross-index lookup of alert docs by id. Missing ids are
        silently omitted -- same contract as :meth:`find_events`.

        With `tenant_id`, only docs of that tenant (a doc without one belongs
        to "default"). The same id can exist in several tenants; this default
        sees only the copy find_alert() returns, the built-in backends filter
        before they pick one copy per id."""
        out: list[dict] = []
        for alert_id in alert_ids:
            found = self.find_alert(alert_id)
            if found is not None and tenant_id in (None, found[1].get("tenant_id") or "default"):
                out.append(found[1])
        return out

    # -- create-only write (P1-4 remainder: normalized/scored double-index) --
    #
    # WS-3 consumes BOTH `normalized.events` and `scored.events`, and the
    # runner gives each topic its OWN worker thread -- so the two writes for
    # one logical event race with no ordering guarantee between them. Both
    # route to the SAME (index, doc_id) (router.py derives the id from
    # `siem.ingest_id`, which WS-4 passes through unchanged), and `index()`
    # is a full-document replace. When the normalized write lands LAST it
    # overwrites the scored copy, silently dropping `siem.score` -- the
    # event stays indexed but loses its detection score.
    #
    # Fix: the normalized-events path writes create-only, so it can never
    # clobber a scored doc. Race-free at the storage layer (no check-then-
    # act): whichever order the two threads run in, the result converges to
    # the scored document.
    #
    # Default degrades to a plain write for third-party adapters that predate
    # this contract -- same convention as `index_cas` above (they keep the
    # old last-writer-wins behavior, which is what they have today anyway).

    def index_if_absent(self, index: str, doc_id: str, document: dict) -> bool:
        """Write ``document`` only if ``(index, doc_id)`` does not exist yet.

        :returns: ``True`` if this call wrote the document, ``False`` if one
            was already present and this write was therefore suppressed.
        """
        return self.index(index, doc_id, document)

    # -- ADR-013 WP-4: what the evidence package cites from WS-10 ------------
    #
    # Not abstract: an adapter without them returns nothing, so every block of
    # its packages reads "unsealed" (stated in the package), never a false seal.

    SEAL_RECEIPTS_MAX = 10_000

    def find_seal_receipts(self, tenant_id: str, doc_ids) -> list[dict]:
        """Every stored ``seal-receipts`` document of ``tenant_id`` whose
        ``doc_id`` is in ``doc_ids`` (any doc_type, any day index), at most
        :attr:`SEAL_RECEIPTS_MAX`. Copies of one receipt stored on two days
        may both come back; the caller dedupes on the fields."""
        return []

    def find_doc_receipts(self, tenant_id: str, doc_type: str, doc_id: str, *, sha256: str | None = None,
                          below: int | None = None, limit: int = 100) -> list[dict]:
        """The stored ``seal-receipts`` of one document (``leaf_kind`` doc),
        newest leaf first: only those with ``sha256`` when given, only leaves
        below ``below`` when given (the next page), at most ``limit``
        (ADR-013 Amendment 1: one query per document, so no cap across a
        package; review finding F5)."""
        return []

    def find_receipts_below(self, tenant_id: str, below: int, limit: int = 500) -> list[dict]:
        """The stored ``seal-receipts`` of ``tenant_id`` with a leaf index below
        ``below``, newest leaf first, at most ``limit`` (the catch-up command's
        pages)."""
        return []

    def find_seal_checkpoints(self, tenant_id: str, limit: int = 20) -> list[dict]:
        """The stored ``seal-checkpoints`` documents of ``tenant_id`` with the
        largest ``tree_size`` first, at most ``limit`` (a fork at one size
        stores two: both come back)."""
        return []

    # -- M4.3 versioned REST API: bounded list/browse -----------------------
    #
    # The triage API (v0.3+) can only look an alert up by exact id. M4.3 adds
    # GET /api/v1/alerts and /api/v1/events so an operator or MSP integration
    # can browse without a live OpenSearch Dashboards session. Both are
    # deliberately NOT free-text search (that needs a real query DSL against
    # a live cluster, unverified in this repo's zero-infra test path) --
    # bounded, filtered listing only, newest first.

    @abc.abstractmethod
    def list_alerts(self, *, tenant_id: str | None = None,
                     status: str | None = None, limit: int = 50,
                     actor: str | None = None, src_ip: str | None = None) -> list[dict]:
        """Newest-first alert documents, optionally filtered by
        ``tenant_id`` (exact match on the alert's own ``tenant_id`` field)
        and/or ``triage.status`` (documents with no triage default to
        ``"new"``). ``tenant_id=None`` means "every tenant" -- callers
        enforcing RBAC must pass the caller's own tenant, never trust a
        client-supplied ``None``. ``limit`` is the caller's responsibility
        to clamp to a sane bound before calling. ``actor``/``src_ip`` are
        optional manual-correlation filters (Design-C) -- exact match on the
        alert's contributing-event actor username / source IP, when given."""

    @abc.abstractmethod
    def list_incidents(self, *, tenant_id: str | None = None,
                        entity_type: str | None = None, entity_value: str | None = None,
                        limit: int = 50) -> list[dict]:
        """Newest-first (by ``last_seen``) correlated-incident documents
        (WS-8, 2026-08-18), optionally filtered by ``tenant_id`` and/or an
        exact ``entity_type``/``entity_value`` match. Same "not free-text
        search" and "caller clamps limit" notes as :meth:`list_alerts`."""

    @abc.abstractmethod
    def list_events(self, *, family: str | None = None, tenant_id: str | None = None,
                     limit: int = 50) -> list[dict]:
        """Newest-first normalized-event documents, optionally filtered by
        index ``family`` (``bank``/``dc``/``common``) and/or ``tenant_id``.
        Same "not free-text search" and "caller clamps limit" notes as
        :meth:`list_alerts` apply."""

    # WP-6.2: the dashboard's three fixed reads (formerly inline OpenSearch
    # queries in nginx). Not abstract: an adapter that lacks it just 501s the
    # /dashboard/* routes instead of breaking every other subclass.
    DASHBOARD_KINDS = {"alerts": 50, "events": 100, "ai-triage": 200}

    def dashboard_hits(self, kind: str, *, tenant_id: str | None = None,
                       gte_ms: int = 0) -> list[dict]:
        """Newest-first documents for the console feed ``kind``:
        ``alerts`` (rule alerts, i.e. with ``rule_title``, ``time >= gte_ms``,
        50), ``events`` (``time >= gte_ms``, 100) or ``ai-triage`` (alert docs
        whose ``alert_id`` starts ``ai-``, 200). ``tenant_id=None`` = every
        tenant; callers enforcing RBAC must pass the session's own tenant."""
        raise NotImplementedError
