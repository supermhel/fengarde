"""In-memory StorageAdapter (default, test-friendly).

Stores documents in a nested dict keyed by ``index -> doc_id -> document``.
Re-indexing the same ``(index, doc_id)`` overwrites the slot but never grows the
count, which is exactly the idempotency guarantee the bus relies on.
"""
from __future__ import annotations

import threading

from canonical import preferred_index

from .adapter import StorageAdapter


class MemoryStore(StorageAdapter):
    def __init__(self) -> None:
        # index name -> {doc_id: document}
        self._indices: dict[str, dict[str, dict]] = {}
        # (index, doc_id) -> monotonically increasing write version, backing
        # the optimistic-concurrency hooks (find_alert_versioned/index_cas).
        self._versions: dict[tuple[str, str], int] = {}
        # template name -> template body (for inspection / assertions)
        self.templates: dict[str, dict] = {}
        # H3 (2026-07-29 audit): guards _indices/_versions across index()
        # and index_cas() -- triage_api.py's threaded HTTP server calls both
        # concurrently, and index_cas's check-then-write was previously
        # unsynchronized, so two concurrent CAS writes on the same version
        # could both pass the version check and both report True while one
        # silently overwrote the other. A plain index() interleaving between
        # a CAS's check and write would cause the same lost-update shape, so
        # both methods share this one lock rather than just index_cas.
        self._lock = threading.Lock()

    def ensure_template(self, name: str, template: dict) -> None:
        self.templates[name] = template

    def ensure_index(self, index: str) -> None:
        with self._lock:
            self._indices.setdefault(index, {})

    def index(self, index: str, doc_id: str, document: dict) -> bool:
        with self._lock:
            return self._index_locked(index, doc_id, document)

    def _index_locked(self, index: str, doc_id: str, document: dict) -> bool:
        bucket = self._indices.setdefault(index, {})
        is_new = doc_id not in bucket
        bucket[doc_id] = document
        self._versions[(index, doc_id)] = self._versions.get((index, doc_id), 0) + 1
        return is_new

    def index_if_absent(self, index: str, doc_id: str, document: dict) -> bool:
        """Create-only write (see StorageAdapter.index_if_absent).

        The existence check and the write happen under the SAME lock hold --
        a check-then-act split here would reintroduce exactly the race this
        method exists to close.
        """
        with self._lock:
            if doc_id in self._indices.get(index, {}):
                return False
            return self._index_locked(index, doc_id, document)

    def count(self, index: str) -> int:
        with self._lock:
            return len(self._indices.get(index, {}))

    # -- test/inspection helpers -------------------------------------------
    def indices(self) -> list[str]:
        """Names of every index that has received at least one document."""
        with self._lock:
            return [name for name, docs in self._indices.items() if docs]

    def get(self, index: str, doc_id: str) -> dict | None:
        with self._lock:
            return self._indices.get(index, {}).get(doc_id)

    def all_docs(self, index: str) -> list[dict]:
        with self._lock:
            return list(self._indices.get(index, {}).values())

    # -- ADR-013 WP-4: seal receipts and checkpoints ---------------------------
    def find_seal_receipts(self, tenant_id: str, doc_ids) -> list[dict]:
        wanted = {str(d) for d in doc_ids}
        out: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if not index.startswith("seal-receipts-"):
                    continue
                out += [dict(d) for d in bucket.values()
                        if d.get("tenant_id") == tenant_id and d.get("doc_id") in wanted]
        out.sort(key=lambda d: d.get("leaf_index", 0))
        return out[:self.SEAL_RECEIPTS_MAX]

    def _receipts(self, tenant_id: str, keep) -> list[dict]:
        out: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if index.startswith("seal-receipts-"):
                    out += [dict(d) for d in bucket.values() if d.get("tenant_id") == tenant_id and keep(d)]
        out.sort(key=lambda d: d.get("leaf_index", 0) if isinstance(d.get("leaf_index"), int) else -1, reverse=True)
        return out

    def find_doc_receipts(self, tenant_id: str, doc_type: str, doc_id: str, *, sha256: str | None = None,
                          below: int | None = None, limit: int = 100) -> list[dict]:
        def keep(d):
            li = d.get("leaf_index")
            return (d.get("leaf_kind") == "doc" and d.get("doc_type") == doc_type and d.get("doc_id") == doc_id
                    and (sha256 is None or d.get("sha256") == sha256)
                    and (below is None or (isinstance(li, int) and li < below)))
        return self._receipts(tenant_id, keep)[:max(1, int(limit))]

    def find_receipts_below(self, tenant_id: str, below: int, limit: int = 500) -> list[dict]:
        def keep(d):
            li = d.get("leaf_index")
            return isinstance(li, int) and not isinstance(li, bool) and li < below
        return self._receipts(tenant_id, keep)[:max(1, int(limit))]

    def find_seal_checkpoints(self, tenant_id: str, limit: int = 20) -> list[dict]:
        out: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if index.startswith("seal-checkpoints-"):
                    out += [dict(d) for d in bucket.values() if d.get("tenant_id") == tenant_id]
        out.sort(key=lambda d: d.get("tree_size", 0), reverse=True)
        return out[:limit]

    # -- C1 triage: cross-index lookup by alert_id --------------------------
    def find_alert(self, alert_id: str) -> tuple[str, dict] | None:
        """Locate an alert doc by id across all daily alerts-* indices (the
        client only has alert_id, not which day's index it landed in).
        Returns (index_name, document) or None if not found.

        H3 follow-up: every read here runs under ``self._lock`` -- the same
        lock ``index()``/``index_cas()`` hold -- because a write concurrent
        with this iteration (a new index key via ``setdefault``, or a new
        doc_id key in a bucket) raises ``RuntimeError: dictionary changed
        size during iteration`` in CPython. This is the DEFAULT storage
        backend and is genuinely shared across threads (one bus-consumer
        thread per topic, the triage HTTP server, the webhook dispatcher),
        so this isn't a hypothetical race."""
        with self._lock:
            for index in self._indices:
                if not index.startswith("alerts-"):
                    continue
                doc = self._indices[index].get(alert_id)
                if doc is not None:
                    return index, doc
            return None

    def find_alerts(self, alert_ids, *, tenant_id: str | None = None) -> list[dict]:
        """Bulk cross-index lookup by id across all alerts-* indices
        (review-fix, 2026-09-04) -- single locked pass instead of one
        find_alert() call (and one lock acquisition) per id. Same lock
        discipline and missing-id contract as find_events.

        Review-fix (2026-09-04, round 2): dedup by id -- an alert_id CAN
        legitimately exist in two daily buckets (the same cross-index
        write race find_alert's own docstring and OpenSearchStore's
        FIX #12 document), and this used to append every matching copy,
        regressing from the old per-id `find_alert()` loop it replaced
        (which always returns at most one doc per id). Keeps the FIRST
        copy encountered per id, in the same `self._indices` iteration
        order `find_alert()` itself scans in -- same "first match wins"
        contract, just batched. `tenant_id` filters before the dedup."""
        wanted = set(alert_ids)
        if not wanted:
            return []
        seen: set[str] = set()
        found: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if not index.startswith("alerts-"):
                    continue
                for doc_id, doc in bucket.items():
                    if doc_id in wanted and doc_id not in seen \
                            and tenant_id in (None, doc.get("tenant_id") or "default"):
                        seen.add(doc_id)
                        found.append(doc)
        return found

    def find_events(self, event_ids) -> list[dict]:
        """Bulk cross-index lookup by id across all events-* indices
        (Phase 5, 2026-09-04). Same lock discipline as find_alert."""
        wanted = set(event_ids)
        if not wanted:
            return []
        found: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if not index.startswith("events"):
                    continue
                for doc_id, doc in bucket.items():
                    if doc_id in wanted:
                        found.append(doc)
        return found

    def find_entity(self, entity_id: str) -> tuple[str, dict] | None:
        """Cross-index lookup across entities(-tenant) (Phase 5, 2026-09-04)."""
        return self._find_canonical("entities", entity_id)

    def find_incident_graph(self, incident_id: str) -> tuple[str, dict] | None:
        """Cross-index lookup across incident-graphs(-tenant) (Phase 5,
        2026-09-04)."""
        return self._find_canonical("incident-graphs", incident_id)

    def _find_canonical(self, family: str, doc_id: str) -> tuple[str, dict] | None:
        with self._lock:
            hits = [i for i, docs in self._indices.items()
                    if (i == family or i.startswith(family + "-")) and docs.get(doc_id) is not None]
            if not hits:
                return None
            index = preferred_index(hits)
            return index, self._indices[index][doc_id]

    def find_incident(self, incident_id: str) -> tuple[str, dict] | None:
        """Locate an incident doc by id across all daily incidents(-tenant)-*
        indices -- same shape and same lock discipline as find_alert above
        (Phase 5, 2026-09-04). "incidents-" (with the trailing hyphen) never
        collides with the separate, non-date-suffixed "incident-graphs"
        index added in this same pass -- "incident-graphs" has no 's' before
        its hyphen."""
        with self._lock:
            for index in self._indices:
                if not index.startswith("incidents-"):
                    continue
                doc = self._indices[index].get(incident_id)
                if doc is not None:
                    return index, doc
            return None

    def _family(self, prefix: str, tenant_id: str) -> list[dict]:
        with self._lock:
            return [d for index, bucket in self._indices.items() if index.startswith(prefix)
                    for d in bucket.values() if d.get("tenant_id") == tenant_id]

    def find_member_records(self, tenant_id: str, *, incident_ids=None, alert_ids=None, exclude=(),
                            limit: int) -> list[tuple[str, str]]:
        field, wanted = ("incident_id", set(incident_ids)) if incident_ids is not None else ("alert_id", set(alert_ids))
        docs = [d for d in self._family("incident-members-", tenant_id)
                if d.get(field) in wanted and d.get("incident_id") not in set(exclude)]
        docs.sort(key=lambda d: d.get("alert_time") or 0, reverse=True)
        return [(d["incident_id"], d["alert_id"]) for d in docs[:limit]]

    def has_unrecorded_incident(self, tenant_id: str, first_ms: int, last_ms: int, *, exclude: list[str]) -> bool:
        return any(d.get("incident_id") not in set(exclude)
                   and (d.get("first_seen") or 0) <= last_ms and (d.get("last_seen") or 0) >= first_ms
                   and d.get("members_recorded") is not True and (d.get("members_left") or d.get("truncated"))
                   for d in self._family("incidents-", tenant_id))

    def find_incidents_by_alerts(self, tenant_id: str, alert_ids: list[str], *, incident_ids=(),
                                 exclude: list[str], limit: int) -> list[dict]:
        wanted, named, skip = set(alert_ids), set(incident_ids), set(exclude)
        with self._lock:
            docs = [d for index, bucket in self._indices.items() if index.startswith("incidents-")
                    for d in bucket.values()
                    if d.get("tenant_id") == tenant_id and d.get("incident_id") not in skip
                    and (d.get("incident_id") in named or not wanted.isdisjoint(d.get("member_alert_ids") or ()))]
        docs.sort(key=lambda d: str(d.get("incident_id")))
        docs.sort(key=lambda d: d.get("last_seen") or 0, reverse=True)
        return docs[:limit]

    # -- v0.4 Track R: cross-index lookup by report_id -----------------------
    def find_report(self, alert_id: str) -> dict | None:
        """Locate a report doc (report_id == f"{alert_id}:report") across all
        daily reports-* indices. Mirrors find_alert's lookup shape.

        Gap-hunt finding (R4-#4): the report_id is deterministic, but the
        daily index rolls over -- regenerating a report on a later day lands
        in a newer daily index while yesterday's copy still exists. This
        method used to return the FIRST (oldest, by insertion order) matching
        doc. It now returns the NEWEST by ``generated_at``, matching
        OpenSearchStore.find_report (which sorts generated_at desc) -- so a
        day-1 report regenerated on day 2 resolves to the day-2 copy, not a
        stale one."""
        report_id = f"{alert_id}:report"
        best: dict | None = None
        best_generated = -1
        with self._lock:
            for index in self._indices:
                if not index.startswith("reports-"):
                    continue
                doc = self._indices[index].get(report_id)
                if doc is None:
                    continue
                generated = doc.get("generated_at") or 0
                if best is None or generated >= best_generated:
                    best = doc
                    best_generated = generated
        return best

    # -- optimistic concurrency (mirrors OpenSearchStore's seq_no CAS) ------
    def find_alert_versioned(self, alert_id: str):
        found = self.find_alert(alert_id)
        if found is None:
            return None
        index, doc = found
        return index, doc, self._versions.get((index, alert_id), 0)

    def get_versioned(self, index: str, doc_id: str):
        """Exact-(index, doc_id) read -- see StorageAdapter's docstring for
        the live-stack race this closes on OpenSearchStore. MemoryStore's
        dict-backed reads are already immediately consistent (no
        refresh-interval concept to lag behind), so this is the same data
        find_alert_versioned would return, just addressed directly instead
        of scanned for -- same lock discipline as `get()`."""
        with self._lock:
            doc = self._indices.get(index, {}).get(doc_id)
            if doc is None:
                return None
            return doc, self._versions.get((index, doc_id), 0)

    def index_cas(self, index: str, doc_id: str, document: dict, version) -> bool:
        with self._lock:
            if version is None:  # legacy unconditional write
                self._index_locked(index, doc_id, document)
                return True
            if self._versions.get((index, doc_id), 0) != version:
                return False  # someone else wrote in between -> caller retries
            self._index_locked(index, doc_id, document)
            return True

    # -- M4.3 versioned REST API: bounded list/browse -----------------------
    def list_alerts(self, *, tenant_id: str | None = None,
                     status: str | None = None, limit: int = 50,
                     actor: str | None = None, src_ip: str | None = None) -> list[dict]:
        # Design-C (2026-07-29 audit): actor/src_ip let an analyst manually
        # pull every alert for one actor/source IP across time -- see
        # opensearch.py's list_alerts for the full rationale (the safe scoped
        # improvement in place of a full cross-alert correlation engine).
        docs: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if not index.startswith("alerts"):
                    continue
                docs.extend(bucket.values())
        if tenant_id is not None:
            docs = [d for d in docs if (d.get("tenant_id") or "default") == tenant_id]
        if status is not None:
            docs = [d for d in docs if (d.get("triage") or {}).get("status", "new") == status]
        if actor is not None:
            docs = [d for d in docs if (d.get("actor") or {}).get("user", {}).get("name") == actor]
        if src_ip is not None:
            docs = [d for d in docs if (d.get("src_endpoint") or {}).get("ip") == src_ip]
        docs.sort(key=lambda d: d.get("time") or 0, reverse=True)
        return docs[:limit]

    def list_incidents(self, *, tenant_id: str | None = None,
                        entity_type: str | None = None, entity_value: str | None = None,
                        limit: int = 50) -> list[dict]:
        docs: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if not index.startswith("incidents"):
                    continue
                docs.extend(bucket.values())
        if tenant_id is not None:
            docs = [d for d in docs if (d.get("tenant_id") or "default") == tenant_id]
        if entity_type is not None:
            docs = [d for d in docs if d.get("entity_type") == entity_type]
        if entity_value is not None:
            docs = [d for d in docs if d.get("entity_value") == entity_value]
        docs.sort(key=lambda d: d.get("last_seen") or 0, reverse=True)
        return docs[:limit]

    def list_events(self, *, family: str | None = None, tenant_id: str | None = None,
                     limit: int = 50) -> list[dict]:
        docs: list[dict] = []
        with self._lock:
            for index, bucket in self._indices.items():
                if not index.startswith("events"):
                    continue
                if family is not None and f"events-{family}" not in index:
                    continue
                docs.extend(bucket.values())
        if tenant_id is not None:
            docs = [d for d in docs if ((d.get("siem") or {}).get("tenant") or "default") == tenant_id]
        docs.sort(key=lambda d: d.get("time") or 0, reverse=True)
        return docs[:limit]

    def dashboard_hits(self, kind: str, *, tenant_id: str | None = None,
                       gte_ms: int = 0) -> list[dict]:
        prefix = "events" if kind == "events" else "alerts"
        with self._lock:
            docs = [d for i, b in self._indices.items() if i.startswith(prefix)
                    for d in b.values()]
        if kind == "events":
            docs = [d for d in docs if (d.get("time") or 0) >= gte_ms]
        elif kind == "alerts":
            docs = [d for d in docs
                    if d.get("rule_title") is not None and (d.get("time") or 0) >= gte_ms]
        else:
            docs = [d for d in docs if str(d.get("alert_id", "")).startswith("ai-")]
        if tenant_id is not None:
            def tenant(d):
                t = (d.get("siem") or {}).get("tenant") if kind == "events" else d.get("tenant_id")
                return t or "default"
            docs = [d for d in docs if tenant(d) == tenant_id]
        docs.sort(key=lambda d: d.get("time") or 0, reverse=True)
        return docs[:self.DASHBOARD_KINDS[kind]]
