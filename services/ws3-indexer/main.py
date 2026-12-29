"""WS-3 Indexer entrypoint.

Consume normalized.events / scored.events / alerts / ai.results, route each
document to the right index (Contract E), and store it idempotently. Storage
backend is swappable: MemoryStore (default) or OpenSearchStore (BUS-prod).
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))

from router import claimed_tenant, is_member_record, route, route_with_tenant  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
from storage.opensearch import SERVER_WAITED  # noqa: E402
from storage.outage import ItemRejected, judge, judging  # noqa: E402
from canonical import canonical_base, dated_base, found_at, place, place_many  # noqa: E402
import seal  # noqa: E402
from shared.authz import require_auth_or_die  # noqa: E402
from shared.tenant_gate import UNTENANTED, TenantGate  # noqa: E402
from shared.tenant_allowlist import TenantListError  # noqa: E402

# ORDER IS LOAD-BEARING for the batch run() path below: `normalized.events`
# MUST stay ahead of `scored.events`. Both carry the same logical event and
# route to the same (index, doc_id), and run() drains them sequentially in
# this order -- so the scored copy (the one carrying `siem.score`) lands
# last and wins. Reordering these two silently strips the score off every
# event the batch path indexes. The live daemon does NOT rely on this: its
# per-topic threads have no ordering guarantee, which is why the
# normalized-events worker writes create-only instead (normalized_handler).
TOPICS = ["normalized.events", "scored.events", "alerts", "ai.results", "incidents",
          # Phase 5 (2026-09-04): the analyst read path. Both topics existed
          # on the bus since Phase 2/3 (WS-9, WS-8) with WS-3 only reaper-
          # trimming them (see _ALL_BUS_TOPICS below) -- no consumer, no
          # storage, no read route. entity.updates/incident.graph are
          # "current state" documents (each republish carries the full
          # latest snapshot, not a delta): one document per id, overwritten
          # in place (last write wins), day-bucketed by first-seen when first
          # stored (S7b; canonical.py keeps it in that index).
          "entity.updates", "incident.graph"]
#: One create-only record per alert that left an incident's member list (WS-8, 2026-12-24).
MEMBER_TOPIC = "incident.members"
#: Topics on which a message replaces the document an earlier one wrote.
REPLACING_TOPICS = ("alerts", "incidents", "entity.updates", "incident.graph")


def make_store():
    if os.getenv("STORAGE_BACKEND", "memory").lower() == "opensearch":
        from storage.opensearch import OpenSearchStore
        return OpenSearchStore()
    return MemoryStore()


def _judged(results: list) -> list:
    return [exc if exc is None else judge(exc) for exc in results]


class BatchIndexHandler:
    """Daemon handler for ONE topic. Callable per payload (``handler(payload)``,
    the original one-write-per-message path, kept for MemoryStore and as the
    kill switch) and, when the store supports ``bulk_write``, batch-capable via
    :meth:`handle_batch` so ``shared.runner`` hands it a whole read pass and
    the batch goes out as ONE ``/_bulk`` request.

    Semantics are the per-document ones, item by item:

    * ``create_only`` (``normalized.events``): bulk ``create``; a per-item 409
      means "already stored" and is a SUCCESS (never clobbers the scored copy).
    * everything else: bulk ``index`` (idempotent upsert on the deterministic id).
    * alerts (``alert_id``, not create-only) must read-modify-write to preserve
      analyst ``triage``, which a blind bulk upsert would clobber. With a store
      that has ``mget_versioned`` the batch does that in bulk (see
      :meth:`_plan_alerts`: one ``_mget``, one conditional bulk write, per-item
      409 -> the per-document CAS path); otherwise every alert takes
      :func:`_index_alert_preserving_triage`.
    * unroutable docs are dropped (success), as in the single path.

    Result contract for the runner: a list parallel to the input, ``None`` =
    written/suppressed (ack), an Exception = leave unacked (redelivery). Items
    that fail with 429/5xx are retried in-process a bounded number of times
    (``WS3_BULK_RETRIES``) before being reported failed, so a transient
    OpenSearch back-pressure blip does not wait out the 60 s claim window. A
    whole-request failure fails every item that was in that request. A failure
    that means "OpenSearch did not take it" is reported as DependencyUnavailable
    (storage/outage.py): the message waits on the bus and is tried again. Ordering:
    bulk applies items in order, so two writes to one id inside a batch land
    in message order, same as sequential PUTs.
    """

    _RETRYABLE = frozenset({429, 500, 502, 503, 504})

    def __init__(self, store, *, create_only: bool = False,
                 batch_max: int | None = None, retries: int | None = None,
                 backoff_s: float = 0.2, leaves: "seal.LeafPublisher | None" = None):
        self.store = store
        self.create_only = create_only
        # ADR-013 WP-3: when set, every event/alert message gets its seal.leaves
        # message after its write and before its ack (seal.py, "Leaves out").
        self.leaves = leaves
        self.batch_max = batch_max if batch_max is not None else int(
            os.getenv("WS3_BULK_MAX", "500"))
        self.retries = retries if retries is not None else int(
            os.getenv("WS3_BULK_RETRIES", "3"))
        self.backoff_s = backoff_s
        self.stats = {"bulk_requests": 0, "bulk_docs": 0, "conflicts_409": 0,
                      "retried_items": 0, "failed_items": 0,
                      "cas_conflicts": 0}

    def __call__(self, payload: dict) -> None:
        try:
            with judging():
                written = index_doc(self.store, payload, create_only=self.create_only, strict=True)
        except ValueError:
            return  # unroutable doc -> drop, matches run()
        if self.leaves is not None and written is not NOT_WRITTEN:
            self.leaves.publish(payload)  # raises -> unacked -> redelivered

    def handle_batch(self, payloads: list) -> list:
        results: list = [None] * len(payloads)
        # pending item: [positions, op, index, doc_id, doc, version, original payload]
        pending: list = []
        alerts: dict = {}     # (index, doc_id) -> [positions, last payload]
        fallback: list = []   # (positions, index, doc_id, payload) -> per-doc CAS path
        alerts_bulk = callable(getattr(self.store, "mget_versioned", None))
        # (index family without the day bucket, doc_id) whose placement lookup failed
        # in this batch. Every LATER message for that id fails too: writing it now
        # would let the failed (older) message, once redelivered, overwrite the newer
        # version. Keyed without the bucket because two versions of one id can propose
        # different day buckets (their first-seen times differ).
        lookup_failed: dict = {}
        routed: list = []  # (position, payload, proposed index, doc_id)
        for i, payload in enumerate(payloads):
            try:
                index, doc_id = route(payload)
            except ValueError:
                continue  # unroutable -> drop (success)
            routed.append((i, payload, index, doc_id))
        # One placement lookup per family for the whole batch (S7b follow-up F2).
        placed = place_many(self.store, [(index, doc_id) for _, _, index, doc_id in routed])
        for (i, payload, proposed, doc_id), index in zip(routed, placed):
            id_key = (canonical_base(proposed) or proposed, doc_id)
            if id_key in lookup_failed:
                results[i] = lookup_failed[id_key]
                continue
            if isinstance(index, Exception):  # lookup failed: leave this message unacked
                results[i] = lookup_failed[id_key] = index
                continue
            if not self.create_only and "alert_id" in payload:
                if alerts_bulk:
                    g = alerts.setdefault((index, doc_id), [[], None])
                    g[0].append(i)
                    g[1] = payload
                else:
                    fallback.append(([i], index, doc_id, payload))
                continue
            pending.append([[i], "create" if self.create_only else "index",
                            index, doc_id, payload, None, payload])
        pending = self._coalesce(pending)
        if alerts:
            self._plan_alerts(alerts, pending, fallback, results)
        # Each write group (positions, payload actually written): coalescing and
        # the alert plan write ONE payload per (index, doc_id); _flush may move a
        # group to the CAS fallback (same positions list, same payload).
        groups: dict = {id(item[0]): (item[0], item[6]) for item in pending}
        self._flush(pending, results, fallback)
        not_written: set = set()
        for positions, index, doc_id, payload in fallback:
            groups[id(positions)] = (positions, payload)
            try:
                if _index_alert_preserving_triage(self.store, index, doc_id, payload,
                                                  strict=True) is NOT_WRITTEN:
                    not_written.add(id(positions))
            except Exception as exc:  # noqa: BLE001 - per-item failure -> unacked
                for pos in positions:
                    results[pos] = exc
        results = _judged(results)      # before the leaves: a publish that fails is not OpenSearch's
        if self.leaves is not None:
            self._publish_leaves(self.leaves, list(groups.values()), not_written, results)
        return results

    @staticmethod
    def _publish_leaves(leaves: "seal.LeafPublisher", groups: list, not_written: set,
                        results: list) -> None:
        """ADR-013 WP-3: one leaf per write group about to be acked, for the
        payload that group wrote (never for a coalesced earlier version that was
        never stored), in message order. A group left unacked, or whose write was
        skipped (:data:`NOT_WRITTEN`), gets none. The first failed publish leaves
        that group and every later one unacked (the bus is down: no point in
        trying 500 more); their redelivery rewrites idempotently and publishes
        the same leaf again (WS-10 dedupes on the leaf hash)."""
        failed: Exception | None = None
        for positions, payload in sorted(groups, key=lambda g: max(g[0])):
            if id(positions) in not_written or any(results[p] is not None for p in positions):
                continue
            if failed is None:
                try:
                    leaves.publish(payload)
                    continue
                except Exception as exc:  # noqa: BLE001 - bus down -> unacked
                    failed = exc
            for pos in positions:
                results[pos] = failed

    @staticmethod
    def _coalesce(pending: list) -> list:
        """One item per (index, doc_id) per batch. "Current state" topics
        (incidents, entity.updates, incident.graph) can carry several versions of
        one id in a read pass; sending them separately lets an in-process retry of
        an EARLIER version land after a later one succeeded and overwrite it. The
        last payload wins for an upsert (the end state sequential writes reach);
        create-only keeps the first (later creates would only 409). All their
        messages share the one outcome."""
        merged: dict = {}
        for item in pending:
            key = (item[2], item[3])
            prev = merged.get(key)
            if prev is None:
                merged[key] = item
                continue
            prev[0].extend(item[0])
            if item[1] == "index":
                prev[4], prev[6] = item[4], item[6]
        return list(merged.values())

    def _plan_alerts(self, alerts: dict, pending: list, fallback: list, results: list) -> None:
        """Alerts need read-modify-write (keep the analyst's ``triage``), but one
        burst re-emits the SAME alert_id for every event past a threshold. So:
        collapse repeats inside the batch to the last payload (the end state a
        sequential pass would reach), read all current versions with ONE
        ``_mget``, and write the known ones as ONE conditional bulk (``if_seq_no``
        / ``if_primary_term``; a stale version = per-item 409 -> per-document CAS
        retry). Alert ids never seen before take the per-document path, which
        also runs the cross-index routing-drift check."""
        try:
            existing = self.store.mget_versioned(list(alerts))
        except Exception as exc:  # noqa: BLE001 - whole read failed -> unacked
            for positions, _payload in alerts.values():
                for pos in positions:
                    results[pos] = exc
            return
        for key, (positions, payload) in alerts.items():
            found = existing.get(key)
            if found is None or found[1] is None:
                fallback.append((positions, key[0], key[1], payload))
                continue
            current, version = found
            merged = dict(payload)
            if current.get("triage") is not None:
                merged["triage"] = current["triage"]
            pending.append([positions, "index", key[0], key[1], merged, version, payload])

    def _flush(self, pending: list, results: list, fallback: list) -> None:
        attempt = 0
        while pending:
            try:
                outcomes = self.store.bulk_write(
                    [(op, index, doc_id, doc, version)
                     for _p, op, index, doc_id, doc, version, _orig in pending])
                self.stats["bulk_requests"] += 1
                self.stats["bulk_docs"] += len(pending)
            except Exception as exc:  # noqa: BLE001 - whole request failed
                outcomes = [{"status": 503, "error_type": f"request_failed:{type(exc).__name__}",
                             "exc": exc}] * len(pending)
            retry: list = []
            for item, out in zip(pending, outcomes):
                positions, op, index, doc_id, doc, version, orig = item
                status = out["status"]
                if status < 300 or (status == 409 and op == "create"):
                    if status == 409:
                        self.stats["conflicts_409"] += 1
                    continue
                if status == 409 and version is not None:
                    # stale CAS version: someone (analyst triage / another
                    # writer) got in between -> per-document read-merge-retry.
                    # Hand over the ORIGINAL payload: `doc` carries the triage we
                    # read earlier, which would resurrect a triage the analyst
                    # has since cleared.
                    self.stats["cas_conflicts"] += 1
                    fallback.append((positions, index, doc_id, orig))
                    continue
                if status in self._RETRYABLE and attempt < self.retries and out.get("error_type") not in SERVER_WAITED:
                    retry.append(item)
                    continue
                self.stats["failed_items"] += 1
                err = out.get("exc") or ItemRejected(status, out.get("error_type"))
                for pos in positions:
                    results[pos] = err
            pending = retry
            if pending:
                self.stats["retried_items"] += len(pending)
                time.sleep(self.backoff_s * (2 ** attempt))
                attempt += 1


class SealIndexHandler(BatchIndexHandler):
    """``seal.checkpoints`` / ``seal.receipts`` (ADR-013 WP-3): shape-check each
    message (seal.py), then store its documents create-only in the tenant's
    ``seal-*`` index. A redelivery 409s (success); an invalid message is dropped,
    counted and logged by the failing field's name. Batch results follow
    :class:`BatchIndexHandler`'s contract (a receipt message is acked only when
    every one of its documents is stored)."""

    def __init__(self, store, topic: str, *, clock=None, **kw):
        if topic not in seal.SEAL_TOPICS:
            raise ValueError(f"not a seal topic: {topic}")
        super().__init__(store, create_only=True, **kw)
        self.topic = topic
        self.clock = clock or seal._now_ms
        self.stats.update({"seal_docs": 0, "seal_invalid": 0})
        # Documents per /_bulk request (WS3_BULK_MAX). A receipts message can
        # carry up to RECEIPT_MAX_LEAVES documents, so the receipts consumer also
        # reads fewer messages per pass: a backlog never builds a request past
        # OpenSearch's body limit, nor holds 500 x 1000 documents in memory.
        self.docs_per_request = max(1, self.batch_max)
        if topic == seal.RECEIPT_TOPIC:
            self.batch_max = max(1, self.batch_max // 100)

    def _expand(self, payload) -> list:
        try:
            if self.topic == seal.CHECKPOINT_TOPIC:
                return [seal.checkpoint_doc(payload)]
            return seal.receipt_docs(payload, self.clock())
        except seal.InvalidSeal as exc:
            self.stats["seal_invalid"] += 1
            from shared.log import get_logger  # noqa: E402
            get_logger("ws3-indexer").warn("seal message dropped: failed the shape check",
                                           topic=self.topic, reason=str(exc))
            return []

    def __call__(self, payload: dict) -> None:
        for index, doc_id, doc in self._expand(payload):
            with judging():
                self.store.index_if_absent(index, doc_id, doc)
            self.stats["seal_docs"] += 1

    def handle_batch(self, payloads: list) -> list:
        results: list = [None] * len(payloads)
        pending: list = []
        for i, payload in enumerate(payloads):
            for index, doc_id, doc in self._expand(payload):
                pending.append([[i], "create", index, doc_id, doc, None, doc])
        pending = self._coalesce(pending)
        self.stats["seal_docs"] += len(pending)
        step = self.docs_per_request
        for k in range(0, len(pending), step):  # create-only: no CAS fallback
            self._flush(pending[k:k + step], results, [])
        return _judged(results)


class MemberIndexHandler(BatchIndexHandler):
    """``incident.members``: create-only, one document per (tenant, incident, alert), so a
    redelivery changes nothing. A message of another shape raises and ends in the dead
    letters: routed by its fields it could replace an incident, and dropped it would be a
    member lost without a trace."""

    def __init__(self, store, **kw):
        super().__init__(store, create_only=True, **kw)

    @staticmethod
    def _refusal(payload) -> "ValueError | None":
        if not is_member_record(payload):
            return ValueError("incident.members: not a member record (incident_id and alert_id)")
        try:
            route(payload)
        except ValueError as exc:
            return exc
        return None

    def __call__(self, payload: dict) -> None:
        refusal = self._refusal(payload)
        if refusal is not None:
            raise refusal
        super().__call__(payload)

    def handle_batch(self, payloads: list) -> list:
        results: list = [self._refusal(p) for p in payloads]
        good = [i for i, refusal in enumerate(results) if refusal is None]
        for i, outcome in zip(good, super().handle_batch([payloads[i] for i in good])):
            results[i] = outcome
        return results


# Topics whose documents are sealed (ADR-013 WP-3: events and alerts).
SEALED_TOPICS = ("normalized.events", "scored.events", "alerts", "ai.results")


class TenantGatedHandler:
    """``inner`` behind the tenant allow-list (shared/tenant_gate.py): a message of
    an unlisted tenant is dead-lettered before anything is stored or published."""

    def __init__(self, inner, gate: TenantGate, bus, topic: str, group: str, tenant_of=claimed_tenant):
        self.inner, self.gate, self.bus = inner, gate, bus
        self.topic, self.group, self.tenant_of = topic, group, tenant_of

    def _admit(self, payload):
        return self.gate.admit(self.bus, self.topic, self.group, payload, self.tenant_of)

    def __call__(self, payload) -> None:
        admitted = self._admit(payload)
        if admitted is not None:
            self.inner(admitted)


class TenantGatedBatchHandler(TenantGatedHandler):
    @property
    def batch_max(self):
        return self.inner.batch_max

    def handle_batch(self, payloads: list) -> list:
        results: list = [None] * len(payloads)
        positions, admitted = [], []
        for i, payload in enumerate(payloads):
            try:
                kept = self._admit(payload)
            except Exception as exc:  # noqa: BLE001 - dead-letter write failed -> unacked
                results[i] = exc
                continue
            if kept is not None:
                positions.append(i)
                admitted.append(kept)
        if admitted:
            try:
                outcomes = self.inner.handle_batch(admitted)
                if len(outcomes) != len(admitted):
                    raise RuntimeError(f"handle_batch returned {len(outcomes)} results for {len(admitted)}")
            except Exception as exc:  # noqa: BLE001 - the refused ones are dealt with: fail only the rest
                outcomes = [exc] * len(admitted)
            for i, outcome in zip(positions, outcomes):
                results[i] = outcome
        return results


def _gated(handler, gate: TenantGate, bus_factory, topic: str, group: str, tenant_of=claimed_tenant):
    cls = TenantGatedBatchHandler if hasattr(handler, "handle_batch") else TenantGatedHandler
    return cls(handler, gate, bus_factory(), topic, group, tenant_of)


def _ai_result_tenant(result):
    """WS-5's ``ai.results`` carry no tenant (contracts/bus-topics.md): without any
    tenant field the message goes on as before, with one it is judged."""
    if isinstance(result, dict) and "tenant_id" not in result:
        siem = result.get("siem")
        if not (isinstance(siem, dict) and "tenant" in siem):
            return UNTENANTED
    return claimed_tenant(result)


_TOPIC_TENANT = {"ai.results": _ai_result_tenant}   # every other topic: claimed_tenant


def _webhook_tenant(alert):
    """As webhooks._matches reads it, whatever else the payload looks like."""
    return alert.get("tenant_id") if isinstance(alert, dict) else None


def build_handlers(store, group: str = "cg-index", *, leaves: "seal.LeafPublisher | None" = None,
                   gate: TenantGate | None = None, bus_factory=None) -> dict:
    """Per-topic ``{topic: (group, handler)}`` map for the live daemon.

    Extracted from ``main()`` so the topic->handler wiring is testable on its
    own: which topics get the create-only handler is a correctness property
    (see :func:`index_doc`), not an implementation detail, and before this was
    a dict comprehension buried inside ``main()`` no test could reach. A
    regression here -- pointing `normalized.events` at the plain handler --
    silently reintroduces the score-stripping double-index race, so it gets a
    test (`test_double_index_order.py::test_normalized_topic_is_wired_create_only`).

    Every handler is a :class:`BatchIndexHandler`; ``shared.runner`` uses its
    ``handle_batch`` (one ``/_bulk`` per read pass) only when the store has
    ``bulk_write``. ``WS3_BULK=0`` is the kill switch: it wraps each handler
    in a plain per-document callable, which has no ``handle_batch`` and so
    keeps the pre-bulk behavior. ``WS3_BULK_MAX`` (default 500) bounds a batch.

    ``gate`` (``main()`` always passes one) puts the handlers of ``TOPICS`` and ``MEMBER_TOPIC`` behind
    the tenant allow-list; ``bus_factory`` then makes each handler's dead-letter
    bus. The ``seal.*`` topics are not gated: a tenant taken off the list keeps
    the receipts and checkpoints of what was already sealed.
    """
    bulk = os.getenv("WS3_BULK", "1").lower() not in ("0", "false", "no") \
        and callable(getattr(store, "bulk_write", None))
    out: dict = {}
    for t in TOPICS:
        h = BatchIndexHandler(store, create_only=(t == "normalized.events"),
                              leaves=leaves if t in SEALED_TOPICS else None)
        if not bulk:
            h = _single_only(h)
        out[t] = (group, h)
    members = MemberIndexHandler(store)
    out[MEMBER_TOPIC] = (group, members if bulk else _single_only(members))
    for t in seal.SEAL_TOPICS:  # ADR-013 WP-3: index what WS-10 publishes
        h = SealIndexHandler(store, t)
        if not bulk:
            h = _single_only(h)
        out[t] = (group, h)
    if gate is not None:
        for t in (*TOPICS, MEMBER_TOPIC):  # not seal.SEAL_TOPICS, see above
            g, h = out[t]
            out[t] = (g, _gated(h, gate, bus_factory, t, g, _TOPIC_TENANT.get(t, claimed_tenant)))
    for t in REPLACING_TOPICS:
        out[t][1].record_of = record_of     # read by the runner, whatever wraps the handler
    return out


def _single_only(h: "BatchIndexHandler"):
    """Per-document-only view of ``h`` (no ``handle_batch``), for the
    ``WS3_BULK=0`` kill switch and stores without ``bulk_write``."""
    def handler(payload: dict) -> None:
        h(payload)
    return handler


def record_of(payload) -> "tuple[str, str] | None":
    """The document a message of :data:`REPLACING_TOPICS` replaces, for the runner
    (shared/record_versions.py): an older version that had to wait must not
    overwrite a newer one. Without the index name: its day can differ between two
    versions of one document."""
    try:
        _index, doc_id, tenant = route_with_tenant(payload)
    except (ValueError, TypeError, AttributeError):
        return None
    return tenant, doc_id


_ALERT_CAS_MAX_RETRIES = 5


class _NotWritten:
    """Falsy write outcome: nothing was stored for this payload (its id
    is in another tenant's index with other content, or CAS retries exhausted outside strict
    mode). Counts as a duplicate, like False, but gets no seal leaf (ADR-013
    WP-3: never seal a version that was not stored)."""

    __slots__ = ()

    def __bool__(self) -> bool:
        return False

    def __repr__(self) -> str:
        return "NOT_WRITTEN"


NOT_WRITTEN = _NotWritten()


class AlertCasExhausted(RuntimeError):
    """The alert's compare-and-swap lost every retry: the write did NOT land.
    Raised only in ``strict`` mode (the daemon), so the message stays unacked and
    is redelivered, then dead-lettered at the redelivery cap, instead of being
    acked as if written."""


def _index_alert_preserving_triage(store, index: str, doc_id: str, doc: dict,
                                   strict: bool = False) -> "bool | _NotWritten":
    """`alerts`-topic write for an alert_id that may already be indexed.

    Same failure SHAPE as the normalized/scored siem.score clobber (P1-4),
    a different pair of writers/field: bus delivery is at-least-once, so a
    stale `alerts` message (WS-4's original payload, never carrying `triage`)
    can be redelivered -- e.g. after this worker is killed mid-batch and
    restarted -- and land AFTER an analyst has since set `triage` via
    triage_api.py's independent index_cas-based read-modify-write. A plain
    index() there is a full-document replace and silently erases it; the
    alert stays indexed so nothing looks broken.

    CAS retry loop (mirrors triage_api.py's own _route_triage): read the
    current doc's `triage`, carry it into the incoming payload, write with
    index_cas so a concurrent triage update racing this same write loses
    cleanly (retry) rather than silently.

    Live-stack race fix (2026-08-28): reads by exact `(index, doc_id)` via
    `get_versioned()`, not the cross-index `find_alert_versioned()` this
    used to call. `find_alert_versioned`'s search is bounded by OpenSearch's
    refresh_interval (default 1s); a stateful rule fires on every event once
    past its threshold (`count >= threshold`, not `==`), so one burst can
    emit several `alerts` messages sharing ONE deterministic alert_id
    within milliseconds -- each one's search-based read saw stale (already-
    superseded) state and lost every CAS retry to the write THIS SAME
    process had just made. Live-caught via `fengarde_bench_live.py`: 4/10
    latency bursts never produced a visible alert within 120s, 586
    "exhausted 5 CAS retries" errors in one run. `get_versioned` is a direct
    GET on OpenSearch (immediately consistent, no refresh lag) -- this
    process's own prior write in this same loop is visible to the very next
    iteration.
    """
    for attempt in range(_ALERT_CAS_MAX_RETRIES):
        existing = store.get_versioned(index, doc_id)
        if existing is None:
            # Not found where place() said. It may still be stored under another
            # day: the placement lookup went on without a missing shard and the
            # shard is back, or the 300 s memory outlived a change. Only pay for
            # the cross-index search on this (rare) miss path, never on the hot
            # repeat-write path above, which get_versioned resolves at once.
            drift = store.find_alert_versioned(doc_id)
            if drift is not None and drift[0] != index:
                if dated_base(drift[0]) != dated_base(index):
                    # Another tenant's index: never followed, never written to.
                    from shared.log import get_logger  # noqa: E402
                    get_logger("ws3-indexer").warn(
                        f"alert {doc_id} already indexed under {drift[0]}, not in "
                        f"the family of {index} -- skipping write")
                    # ADR-013 WP-3: a version that was not stored gets no leaf.
                    same = seal.sealed_view(drift[1]) == seal.sealed_view(doc)
                    return False if same else NOT_WRITTEN
                # Update it where it is, and send later versions there too.
                index = drift[0]
                found_at(store, index, doc_id)
                existing = store.get_versioned(index, doc_id)
        if existing is None:
            # Brand-new alert_id: a CREATE. Route it through index_cas with
            # version=None -- BOTH backends treat that as an unconditional
            # write (byte-identical to the plain store.index() this used to
            # call), but every alerts write now goes through the CAS path, so
            # a concurrent writer landing between this read and the write is
            # resolved deterministically instead of only the update path
            # being guarded. (Gap-hunt finding R2-#23.)
            return store.index_cas(index, doc_id, doc, None)
        existing_doc, version = existing
        # Carry any existing `triage` into the incoming payload. When the
        # stored doc has no triage yet there is nothing to preserve -- but we
        # STILL write conditionally on `version`: an analyst triage write that
        # lands between our read and this write bumps the version, our
        # index_cas returns False, and the retry loop re-reads the fresh doc
        # and carries that triage. The plain store.index() this branch used
        # to call would silently destroy it. (Gap-hunt finding R2-#19.)
        merged = dict(doc)
        existing_triage = existing_doc.get("triage")
        if existing_triage is not None:
            merged["triage"] = existing_triage
        if store.index_cas(index, doc_id, merged, version):
            return False
        if attempt < _ALERT_CAS_MAX_RETRIES - 1:
            time.sleep(0.05 * (2 ** attempt))
    # Retries exhausted under sustained CAS contention: no-write rather than a
    # destructive overwrite, but this is a DISTINCT failure from "an update
    # succeeded" -- both used to return False and land in run()'s same
    # `duplicates` bucket, making a genuinely lost write indistinguishable
    # from a benign redelivery (review finding, 2026-08-27). Log it loudly;
    # callers still get False (fail-safe: no-write, never a clobber).
    from shared.log import get_logger  # noqa: E402
    get_logger("ws3-indexer").error(
        f"alert {doc_id} in {index}: exhausted {_ALERT_CAS_MAX_RETRIES} CAS "
        f"retries under contention -- this write did NOT land (no-write, not "
        f"a clobber, but distinct from a benign duplicate)")
    if strict:
        raise AlertCasExhausted(f"alert {doc_id} in {index}: CAS retries exhausted")
    return NOT_WRITTEN


def index_doc(store, doc: dict, *, create_only: bool = False,
              strict: bool = False) -> "bool | _NotWritten":
    """Route ``doc`` and write it.

    ``create_only=True`` writes only when nothing is stored under that id yet
    (see StorageAdapter.index_if_absent). Used for `normalized.events`, whose
    write must never overwrite the scored copy of the same event -- both
    topics route to the same (index, doc_id) and run on independent worker
    threads, so without this the later-arriving normalized write silently
    strips `siem.score` off an already-scored document.

    An alert doc (``alert_id`` present) never uses create_only -- a
    redelivered alert must still be able to create the doc on first arrival
    -- but does go through :func:`_index_alert_preserving_triage` so a stale
    redelivery can't clobber a `triage` field a completely different writer
    (the triage API) has since set.
    """
    index, doc_id = route(doc)
    index = place(store, index, doc_id)
    if create_only:
        return store.index_if_absent(index, doc_id, doc)
    if "alert_id" in doc:
        return _index_alert_preserving_triage(store, index, doc_id, doc, strict=strict)
    return store.index(index, doc_id, doc)


def run(bus, store, *, leaves: "seal.LeafPublisher | bool | None" = None,
        gate: TenantGate | None = None) -> dict:
    """Drain every topic and index every message.

    P1-4 (2026-07-21 audit): when the store supports batch indexing
    (OpenSearchStore.bulk_index -- MemoryStore does not), each topic's
    messages are routed then indexed in ONE /_bulk request instead of one
    HTTP PUT per doc. Safe here specifically because this is the batch/
    tooling path (tools/integration_e2e.py, demo_e2e.py, tests) -- it drains
    a topic fully before returning and has no per-message ack tied to a live
    Redis PEL to preserve (unlike the daemon's handler(), which still
    indexes one doc per call -- see storage/opensearch.py's module
    docstring for why that path is NOT batched this pass).
    """
    stats = {"indexed": 0, "duplicates": 0, "unroutable": 0, "seal_docs": 0, "seal_invalid": 0}
    # ADR-013 WP-3, same rule as the daemon: a leaf after each event/alert write.
    # None = WS3_SEAL_LEAVES (default on); False = off; or a LeafPublisher.
    if leaves is None:
        leaves = seal.leaves_enabled()
    publisher: "seal.LeafPublisher | None"
    if leaves is True:
        publisher = seal.LeafPublisher(bus)
    elif leaves is False:
        publisher = None
    else:
        publisher = leaves
    bulk_index = getattr(store, "bulk_index", None)
    for topic in TOPICS:
        msgs = list(bus.consume(topic, group="cg-index"))
        if gate is not None:
            kept = []
            for msg in msgs:
                admitted = gate.admit(bus, topic, "cg-index", msg.payload,
                                      _TOPIC_TENANT.get(topic, claimed_tenant))
                if admitted is not None:
                    msg.payload = admitted
                    kept.append(msg)
            msgs = kept
        if not msgs:
            continue
        sealed = publisher if topic in SEALED_TOPICS else None
        if bulk_index is None:
            for msg in msgs:
                try:
                    created = index_doc(store, msg.payload)
                except ValueError:
                    stats["unroutable"] += 1
                    continue
                stats["indexed" if created else "duplicates"] += 1
                if sealed is not None and created is not NOT_WRITTEN:
                    sealed.publish(msg.payload)
            continue

        items = []
        for msg in msgs:
            try:
                routed_index, doc_id = route(msg.payload)
            except ValueError:
                stats["unroutable"] += 1
                continue
            routed_index = place(store, routed_index, doc_id)
            payload = msg.payload
            # Gap-hunt finding (2026-08-23): the batch bulk_index path used
            # to bypass _index_alert_preserving_triage entirely, sending
            # alert docs straight to _bulk where any stale redelivery would
            # clobber a triage field an analyst had just set (same race class
            # as the per-message handler above -- this is the batch/tooling
            # path this function's own docstring describes, not the daemon's
            # live handler() path; review finding, 2026-08-27, corrects the
            # prior wording here which mislabeled it "live-production").
            if "alert_id" in payload:
                created = _index_alert_preserving_triage(
                    store, routed_index, doc_id, payload)
                stats["indexed" if created else "duplicates"] += 1
                if sealed is not None and created is not NOT_WRITTEN:
                    sealed.publish(payload)
            else:
                items.append((routed_index, doc_id, payload))
        if not items:
            continue
        result = bulk_index(items)
        for (_i, _d, payload), r in zip(items, result["results"]):
            stats["indexed" if r["created"] else "duplicates"] += 1
            if sealed is not None and r.get("ok", True):
                sealed.publish(payload)  # a rejected item is not sealed
        # A per-item /_bulk failure (e.g. a mapping conflict on one doc) is
        # NOT an "unroutable" document -- it routed fine, OpenSearch itself
        # rejected the write. Distinct failure class; not silently folded
        # into either existing counter.
        if result["errors"]:
            stats["bulk_errors"] = stats.get("bulk_errors", 0) + len(result["errors"])
    for msg in bus.consume(MEMBER_TOPIC, group="cg-index"):
        payload = msg.payload if gate is None else gate.admit(bus, MEMBER_TOPIC, "cg-index", msg.payload, claimed_tenant)
        if payload is None:
            continue
        if not is_member_record(payload):
            stats["unroutable"] += 1
            continue
        try:
            created = index_doc(store, payload, create_only=True)
        except ValueError:
            stats["unroutable"] += 1
            continue
        stats["indexed" if created else "duplicates"] += 1
    # ADR-013 WP-3: index what WS-10 published (checkpoints, receipts).
    for topic in seal.SEAL_TOPICS:
        handler = SealIndexHandler(store, topic)
        for msg in bus.consume(topic, group="cg-index"):
            handler(msg.payload)
        stats["seal_docs"] += handler.stats["seal_docs"]
        stats["seal_invalid"] += handler.stats["seal_invalid"]
    return stats


# P0-5 (2026-07-21 audit): the full bus-topics.md topic list, reaped from here
# regardless of which of these WS-3 itself consumes -- trim_acked() queries
# Redis's XINFO GROUPS/XPENDING directly (a global view of every consumer
# group on a stream, not just the caller's own), so correctness only needs
# ONE service to run the reaper, not one per producer/consumer. WS-3 is the
# most terminal/always-running service, so it owns this. `.deadletter`
# siblings are excluded by start_stream_reaper itself.
#
# entity.updates/incident.graph (2026-09-02 review): added after WP-2's
# entity-plane work (WS-8/WS-9) started producing onto these two topics
# without this list being updated -- the reaper never trimmed either stream,
# an unbounded-growth vector in the live Redis stack identical to the one
# this whole list exists to prevent. Phase 5 (2026-09-04): both are now ALSO
# real `TOPICS` entries above (indexed via GET /entities/{id} and
# GET /incidents/{id}/graph) -- this list stays because the reaper's job
# (bound the RAW STREAM length) is orthogonal to whether a queryable
# document exists; a consumer group ack doesn't trim the stream itself.
#
# seal.* (ADR-013 WP-3): seal.leaves is consumed by WS-10 (cg-seal), the other
# two by WS-3 itself; all three are trimmed here once every group has acked.
_ALL_BUS_TOPICS = ["raw.events", "normalized.events", "scored.events",
                   "ai.requests", "ai.results", "alerts", "assets.updates",
                   "incidents", "entity.updates", "incident.graph", "incident.members",
                   "seal.leaves", "seal.checkpoints", "seal.receipts"]


def main():
    # FIX 6: refuse to boot default-open when FENGARDE_REQUIRE_AUTH=1 but the
    # configured auth surface is incomplete (see shared/authz.py). No-op
    # unless FENGARDE_REQUIRE_AUTH is set to 1/true/yes.
    require_auth_or_die("ws3-indexer")

    # Daemon (T0): one worker thread PER topic (the runner handles the 4-topic
    # fan-in that a single blocking loop would starve). run() above stays the batch
    # path used by tests / the e2e harness. The store is shared across the 4 topic
    # threads; MemoryStore is dict-based (fine for dev), OpenSearchStore is the real
    # backend in compose.
    import threading  # noqa: E402

    from shared.bus import Bus  # noqa: E402
    from shared.log import get_logger  # noqa: E402
    from shared.runner import serve, start_stream_reaper  # noqa: E402
    import triage_api  # noqa: E402
    import webhooks  # noqa: E402

    # Before anything starts: an unusable configured tenant list refuses the start.
    try:
        gate = TenantGate("ws3-indexer")
    except TenantListError as exc:
        get_logger("ws3-indexer").error("the tenant allow-list is not usable; not starting", error=str(exc))
        sys.exit(2)

    store = make_store()

    # C1 (v0.3): the triage API runs on its OWN port/thread, alongside the bus
    # consumer loop -- mirrors how WS-1 runs its UDP listener alongside the
    # runner's health thread (a second independent network listener, not
    # routed through the runner, which only owns bus consume loops + /health).
    # WP-3.2: RBAC store + first-admin bootstrap run HERE on the main thread,
    # so a prod failure (stale/unwritable first-boot file) exits the process
    # instead of dying silently in the daemon thread while /health stays green.
    users_db = triage_api.init_rbac()
    triage_thread = threading.Thread(
        target=triage_api.serve,
        args=(store,),
        kwargs={"port": int(os.getenv("TRIAGE_PORT", "8013")), "users_db": users_db},
        daemon=True,
    )
    triage_thread.start()

    # M4.4: outbound webhooks are opt-in (contracts/webhooks/*.yml). No
    # configs -> no thread started at all, zero behavior change. When
    # present, dispatch runs under its OWN consumer group (cg-webhook) on
    # the SAME `alerts` topic WS-3 already indexes under cg-index -- two
    # independent Streams readers, so a slow/down webhook receiver can never
    # delay or duplicate indexing (webhooks.py's module docstring).
    webhook_configs = webhooks.load_webhook_configs()
    if webhook_configs:
        def dispatch(payload: dict) -> None:
            webhooks.dispatch_alert(webhook_configs, payload)

        webhook_handler = _gated(dispatch, gate, Bus, "alerts", "cg-webhook", _webhook_tenant)

        webhook_thread = threading.Thread(
            target=serve,
            args=({"alerts": ("cg-webhook", webhook_handler)},),
            # install_signal_handlers=False: signal.signal() only works on
            # the main thread: the primary serve() call below (main thread)
            # already owns SIGTERM/SIGINT for the whole process.
            kwargs={"health_port": None, "service_name": "ws3-webhooks",
                    "install_signal_handlers": False},
            daemon=True,
        )
        webhook_thread.start()

    # P0-5: reap acked-by-every-group stream entries so Redis memory doesn't
    # grow unboundedly forever (live-proven: raw.events XLEN stayed frozen
    # after a full drain with nothing ever calling XTRIM). Interval is
    # deliberately coarser than the depth watchdog's -- trimming is cheap but
    # not free (XINFO GROUPS + XPENDING per group per topic).
    log = get_logger("ws3-indexer")
    shutdown = threading.Event()
    reap_interval = float(os.getenv("STREAM_REAP_INTERVAL_S", "300"))
    reaper = start_stream_reaper(Bus(), log, shutdown, _ALL_BUS_TOPICS,
                                 interval_s=reap_interval,
                                 also_expected={"alerts": ("cg-webhook",)} if webhook_configs else None)

    # ADR-013 WP-3: seal.leaves for every event/alert write (WS3_SEAL_LEAVES=0 = off).
    leaves = seal.LeafPublisher(Bus(), log=log) if seal.leaves_enabled() else None
    log.info("evidence sealing: seal.leaves " + ("on" if leaves else "OFF (WS3_SEAL_LEAVES=0)"))
    handlers = build_handlers(store, leaves=leaves, gate=gate, bus_factory=Bus)
    try:
        def bulk_metrics() -> dict:
            inner = {t: getattr(h, "inner", h) for t, (_g, h) in handlers.items()}
            out = {"bulk": {t: dict(h.stats) for t, h in inner.items()
                            if isinstance(h, BatchIndexHandler)}, **gate.metrics()}
            if leaves is not None:
                out["seal"] = dict(leaves.stats)
            return out

        serve(handlers, health_port=int(os.getenv("PORT", "8003")),
              service_name="ws3-indexer", shutdown=shutdown,
              metrics_provider=bulk_metrics)
    finally:
        shutdown.set()
        if reaper is not None:
            reaper.join(timeout=5)


if __name__ == "__main__":
    main()
