"""P2.6 opt-in LIVE OpenSearch integration lane.

``test_opensearch_retry.py`` proves the retry/backoff/permanent-vs-transient
logic against a FAKE transport (no network). This file drives the real HTTP
wire format against a REAL OpenSearch cluster -- the exact surface the fake
transport cannot prove: that the request actually round-trips, that an
explicit ``_id`` PUT really is an idempotent upsert (not a duplicate), and
that OpenSearch's optimistic-concurrency 409 really fires on a stale
``if_seq_no``/``if_primary_term`` write. None of this runs in the default
zero-infra gate (``run_all_tests.sh`` / ``make test``); it is SKIPPED cleanly
here unless ``OPENSEARCH_URL`` is set and the cluster is reachable, and is
invoked separately via ``make test-live`` (see Makefile / README) with a real
OpenSearch container up (``make up`` or a redis+opensearch-only compose).

Run: OPENSEARCH_URL=http://localhost:9200 python services/ws3-indexer/storage/test_opensearch_live.py
"""
from __future__ import annotations

import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # for `storage`

from storage.opensearch import OpenSearchStore  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _reachable(url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/", timeout=2):
            return True
    except Exception:
        return False


def _test_index_is_idempotent_upsert(store: OpenSearchStore, index: str):
    doc_id = f"live-{uuid.uuid4()}"
    doc = {"n": 1, "msg": "first"}
    created = store.index(index, doc_id, doc)
    check(created is True, f"first index() of a new doc should report created=True, got {created}")
    # P1-4 (2026-07-21 audit): count() hits _count, which only sees REFRESHED
    # segments (OpenSearch's default refresh_interval is ~1s) -- this check
    # had no settle wait at all before the persistent-connection rewrite
    # made the round-trip fast enough to reliably race it. Explicit refresh,
    # same pattern already used later in this file.
    store._request("POST", f"/{index}/_refresh")
    check(store.count(index) >= 1, "count() should see the just-indexed doc")

    # Re-index the SAME id with different content: must UPDATE in place, not
    # duplicate -- this is the entire idempotency contract StorageAdapter
    # documents, and the fake-transport test can only assert the wire format,
    # not that OpenSearch itself honors it.
    doc2 = {"n": 2, "msg": "second"}
    store.index(index, doc_id, doc2)
    got = store._request("GET", f"/{index}/_doc/{doc_id}")
    check(got.get("_source", {}).get("n") == 2,
          f"re-index of the same _id must update in place, got {got}")


def _test_index_if_absent_create_only(store: OpenSearchStore, index: str):
    """P1-4 remainder: create-only write must not clobber an existing doc.

    `index_if_absent` sends `op_type=create`, and its whole contract depends
    on OpenSearch answering an existing id with a 409 that the method then
    treats as SUCCESS-but-suppressed rather than an error. The zero-infra
    test (`test_double_index_order.py`) proves the ORDERING behavior on
    MemoryStore, where "already exists" is a dict lookup -- only a real
    cluster proves the 409 branch itself, which is the half that would break
    silently in production if OpenSearch's response shape ever differed from
    what the code assumes.
    """
    doc_id = f"live-create-{uuid.uuid4()}"

    created = store.index_if_absent(index, doc_id, {"n": 1, "who": "first"})
    check(created is True,
          f"index_if_absent on a fresh id should report True, got {created}")

    # Second create-only write to the SAME id: OpenSearch answers 409, which
    # the method must swallow and report as False -- NOT raise, and NOT
    # overwrite.
    suppressed = store.index_if_absent(index, doc_id, {"n": 2, "who": "second"})
    check(suppressed is False,
          f"index_if_absent on an existing id should report False (suppressed), "
          f"got {suppressed}")

    got = store._request("GET", f"/{index}/_doc/{doc_id}")
    check(got.get("_source", {}).get("who") == "first",
          f"create-only write must NOT overwrite the existing document, got {got}")

    # And the ordering property the fix actually exists for: a plain index()
    # (the scored-events path) still upgrades the doc, and a LATER create-only
    # write (the late normalized-events path) can no longer strip it back.
    store.index(index, doc_id, {"n": 3, "who": "scored", "score": 70})
    store.index_if_absent(index, doc_id, {"n": 4, "who": "late-normalized"})
    got2 = store._request("GET", f"/{index}/_doc/{doc_id}")
    src = got2.get("_source", {})
    check(src.get("score") == 70 and src.get("who") == "scored",
          f"a late create-only write must not clobber the scored document, got {got2}")


def _test_cas_conflict_on_stale_version(store: OpenSearchStore, index: str = "alerts-livetest"):
    alert_id = f"live-alert-{uuid.uuid4()}"
    store.index(index, alert_id, {"alert_id": alert_id, "status": "open"})
    time.sleep(0.2)  # let the refresh-on-read window settle (default 1s refresh_interval)
    store._request("POST", f"/{index}/_refresh")

    found = store.find_alert_versioned(alert_id)
    check(found is not None, "find_alert_versioned should locate the just-indexed alert")
    if found is None:
        return
    idx, doc, version = found
    check(version is not None, "a live cluster must return (_seq_no, _primary_term)")

    # A write using the correct (now-current) version succeeds.
    ok = store.index_cas(idx, alert_id, {"alert_id": alert_id, "status": "closed"}, version)
    check(ok is True, "CAS write at the correct version should succeed")

    # Reusing the SAME (now-stale) version must be rejected with a 409 -> False.
    stale_ok = store.index_cas(idx, alert_id, {"alert_id": alert_id, "status": "reopened"}, version)
    check(stale_ok is False, "CAS write reusing a stale version must be rejected (409 -> False)")


def _load_json(path: Path) -> dict:
    import json
    return json.loads(path.read_text(encoding="utf-8"))


_ROOT = HERE.parents[2]  # repo root (parents: ws3-indexer, services, root)
_MAPPINGS = _ROOT / "contracts" / "opensearch-mappings"


def _put_ism_policy(store: OpenSearchStore, name: str, body: dict) -> None:
    """Idempotent ISM policy install: create-PUT, or update-PUT with the
    stored _seq_no/_primary_term when it already exists (ISM's required
    update handshake) -- same flow infra/provision.sh runs with curl."""
    try:
        store._request("PUT", f"/_plugins/_ism/policies/{name}", body)
    except urllib.error.HTTPError as exc:
        if exc.code not in (409, 400):
            raise
        meta = store._request("GET", f"/_plugins/_ism/policies/{name}")
        seq, prim = meta.get("_seq_no"), meta.get("_primary_term")
        store._request(
            "PUT",
            f"/_plugins/_ism/policies/{name}?if_seq_no={seq}&if_primary_term={prim}",
            body)


def _test_ism_policies_install_and_attach(store: OpenSearchStore):
    """The M4.6 gap-closer: prove the ism-*.json bodies are ACCEPTED by a real
    OpenSearch ISM plugin (schema-valid), round-trip on GET, and that the
    ism_template block really auto-attaches the policy to a new index matching
    its pattern -- the exact thing the old Elasticsearch-syntax file could
    never do."""
    policies = sorted(_MAPPINGS.glob("ism-*.json"))
    # Design-A (2026-07-29 audit): was 4 -- events-common's policy was renamed
    # events-30d -> events-common-90d (retention raised so alert evidence
    # outlives the 30-day gap it used to have), and reports-365d was added
    # (reports-* previously had no ISM policy at all). WS-8 (2026-08-18)
    # added incidents-365d -- 5 -> 6. S7b added incident-graphs-365d and entities-365d -- 6 -> 8.
    # ADR-013 WP-3 added seal-400d (seal-checkpoints-*, seal-receipts-*) -- 8 -> 9.
    # incident-members-365d (2026-12-24) -- 9 -> 10.
    check(len(policies) == 10, f"expected 10 ism-*.json policy files, found {len(policies)}")
    for path in policies:
        name = path.stem.removeprefix("ism-")
        _put_ism_policy(store, name, _load_json(path))
        got = store._request("GET", f"/_plugins/_ism/policies/{name}")
        states = got.get("policy", {}).get("states", [])
        check(any(s.get("name") == "delete" for s in states),
              f"policy {name} must round-trip with its delete state, got {got.get('policy', {}).keys()}")

    # ism_template attach check: create a fresh index matching events-common-*
    # and confirm ISM marks it managed by the events-common-90d policy.
    idx = f"events-common-livetest-{uuid.uuid4().hex[:8]}"
    store._request("PUT", f"/{idx}", {})
    try:
        attached = None
        for _ in range(20):  # attach is asynchronous; poll up to ~10s
            explain = store._request("GET", f"/_plugins/_ism/explain/{idx}")
            info = explain.get(idx, {}) or {}
            attached = (info.get("index.plugins.index_state_management.policy_id")
                        or info.get("policy_id"))
            if attached:
                break
            time.sleep(0.5)
        check(attached == "events-common-90d",
              f"new index {idx} must auto-attach policy events-common-90d via ism_template, got {attached!r}")
    finally:
        try:
            store._request("DELETE", f"/{idx}")
        except Exception:
            pass


def _test_ism_incidents_policy_attach(store: OpenSearchStore):
    """WS-8 correlation (2026-08-18): the incidents-365d policy attaches to
    a fresh incidents-* index via ism_template, same as every other family
    -- separate from _test_ism_policies_install_and_attach's own attach
    check (which only exercises events-common-*) so a regression here can't
    hide behind that one passing. Live-verified manually against a real
    incident document produced end-to-end through the WS-8 pipeline before
    this test was written (see docs/design/adr/007-cross-alert-correlation-
    separate-service.md for the design); this codifies that as a repeatable check."""
    idx = f"incidents-livetest-{uuid.uuid4().hex[:8]}"
    store._request("PUT", f"/{idx}", {})
    try:
        attached = None
        for _ in range(20):
            explain = store._request("GET", f"/_plugins/_ism/explain/{idx}")
            info = explain.get(idx, {}) or {}
            attached = (info.get("index.plugins.index_state_management.policy_id")
                        or info.get("policy_id"))
            if attached:
                break
            time.sleep(0.5)
        check(attached == "incidents-365d",
              f"new index {idx} must auto-attach policy incidents-365d via ism_template, got {attached!r}")
    finally:
        try:
            store._request("DELETE", f"/{idx}")
        except Exception:
            pass


def _policy_of(store: OpenSearchStore, index: str):
    explain = store._request("GET", f"/_plugins/_ism/explain/{index}")
    info = explain.get(index, {}) or {}
    return info.get("index.plugins.index_state_management.policy_id") or info.get("policy_id")


def _test_ism_record_buckets_attach(store: OpenSearchStore):
    """S7b: the two-dot patterns attach to day buckets (default and tenant) and
    never to the older flat indices, which hold live records."""
    tag = uuid.uuid4().hex[:8]
    flat = [f"entities-livetest{tag}", f"incident-graphs-livetest{tag}"]
    bucketed = {f"entities-livetest{tag}-2026.01.02": "entities-365d",
                f"incident-graphs-livetest{tag}-2026.01.02": "incident-graphs-365d"}
    made: list = []
    try:
        for idx in [*flat, *bucketed]:  # flat first: by the time a bucket is attached, they had their turn
            store._request("PUT", f"/{idx}", {})
            made.append(idx)
        for idx, want in bucketed.items():
            attached = None
            for _ in range(20):
                attached = _policy_of(store, idx)
                if attached:
                    break
                time.sleep(0.5)
            check(attached == want, f"{idx} must auto-attach {want}, got {attached!r}")
        for idx in flat:
            check(_policy_of(store, idx) is None, f"flat index {idx} must stay unmanaged, got {_policy_of(store, idx)!r}")
        # The index templates use the same two-dot patterns (review of #293, finding 4): a day bucket
        # takes the template's dynamic:false mapping, a flat tenant index created later does not.
        for idx in [*flat, *bucketed]:
            dyn = store._request("GET", f"/{idx}/_mapping").get(idx, {}).get("mappings", {}).get("dynamic")
            if idx in bucketed:
                check(dyn == "false", f"day bucket {idx} must take its index template (dynamic false), got {dyn!r}")
            else:
                check(dyn != "false", f"flat index {idx} must not take the day-bucket template, got dynamic {dyn!r}")
    finally:
        for idx in made:
            try:
                store._request("DELETE", f"/{idx}")
            except Exception:
                pass


def _test_incident_that_moves_keeps_its_document(store: OpenSearchStore):
    """Roadmap E34: a late alert moves an incident's first_seen to an earlier day. The batch path finds the stored
    document (one terms search) and updates it there; the look-up by id returns that one."""
    import canonical
    import main as ws3
    from router import route

    tenant = f"livetest{uuid.uuid4().hex[:8]}"
    now = int(time.time() * 1000)
    iid = f"{tenant}:actor:mallory:1"

    def incident(first: int, marker: str) -> dict:
        return {"incident_id": iid, "tenant_id": tenant, "entity_type": "actor", "entity_value": "mallory",
                "first_seen": first, "last_seen": now, "member_alert_ids": ["a"], "severity": 1, "marker": marker}

    first, late = incident(now - 2 * 86_400_000, "first"), incident(now - 3 * 86_400_000, "late")
    # The incident's graph has the same _id, here in a later index: no search for the incident may find it.
    graph = {"version": 2, "incident_id": iid, "tenant_id": tenant, "nodes": [], "edges": [{"ts_ms": now}]}
    names = {str(route(d)[0]) for d in (first, late, graph)}
    try:
        check(ws3.BatchIndexHandler(store).handle_batch([graph]) == [None], "batch write of a graph")
        store._request("POST", f"/incident-graphs-{tenant}-*/_refresh")
        for doc in (first, late):
            canonical._LOCATORS.clear()  # as after a restart: only the cluster knows where the record is
            check(ws3.BatchIndexHandler(store).handle_batch([doc]) == [None], "batch write of an incident")
            store._request("POST", f"/incidents-{tenant}-*/_refresh")
        hits = store._request("POST", f"/incidents-{tenant}-*/_search", {"query": {"term": {"_id": iid}}})["hits"]["hits"]
        check(len(names) == 3 and [(h["_index"], h["_source"]["marker"]) for h in hits] == [(route(first)[0], "late")],
              f"one incident must be one document, updated in its first index: {hits}")
        found = store.find_incident(iid)
        check(found is not None and found[1]["marker"] == "late", f"the look-up by id returns {found}")
    finally:
        for name in names:
            try:
                store._request("DELETE", f"/{name}")
            except urllib.error.HTTPError:
                pass


def _test_two_replicas_store_one_incident(store: OpenSearchStore, other: OpenSearchStore):
    """Two WS-3 replicas each store one message of a new incident before a search can find the other's write. WS-8's
    `incident_day` sends both to one index; the days of first_seen and of the edges differ."""
    import main as ws3
    from router import route

    now = int(time.time() * 1000)
    tenant = f"livetest{uuid.uuid4().hex[:8]}"
    iid = f"{tenant}:actor:mallory:1"
    names = set()
    try:
        for replica, first, marker in ((store, now - 2 * 86_400_000, "first"), (other, now - 3 * 86_400_000, "late")):
            same = {"incident_id": iid, "tenant_id": tenant, "incident_day": now // 86_400_000 * 86_400_000, "marker": marker}
            docs = [{**same, "entity_type": "actor", "entity_value": "mallory", "first_seen": first, "last_seen": now,
                     "member_alert_ids": ["a"], "severity": 1},
                    {**same, "version": 2, "nodes": [], "edges": [{"ts_ms": first}]}]
            names |= {str(route(d)[0]) for d in docs}
            check(ws3.BatchIndexHandler(replica).handle_batch(docs) == [None, None], "batch write of two replicas")
        for family in ("incidents", "incident-graphs"):
            store._request("POST", f"/{family}-{tenant}-*/_refresh")
            hits = store._request("POST", f"/{family}-{tenant}-*/_search", {"query": {"term": {"_id": iid}}})["hits"]["hits"]
            check([h["_source"]["marker"] for h in hits] == ["late"], f"{family}: not one document with the last state: {hits}")
    finally:
        for name in names:
            try:
                store._request("DELETE", f"/{name}")
            except urllib.error.HTTPError:
                pass


def _test_one_record_across_buckets(store: OpenSearchStore):
    """S7b: the id lookup across day buckets on a real cluster: a later version
    lands where the record is, and a record near retention moves to today."""
    import canonical
    import main as ws3
    from router import route

    tenant = f"livetest{uuid.uuid4().hex[:8]}"
    now = int(time.time() * 1000)
    day_ms = 86_400_000

    def entity(eid: str, first: int, marker: str) -> dict:
        return {"entity_id": eid, "entity_type": "actor", "tenant_id": tenant, "entity_value": "admin",
                "first_seen_ms": first, "last_seen_ms": now, "attributes": {}, "marker": marker}

    made: set = set()

    def put(doc: dict) -> None:
        canonical._LOCATORS.clear()  # as after a restart: only the cluster knows where the record is
        ws3.index_doc(store, doc)
        made.add(route(doc)[0])
        store._request("POST", f"/entities-{tenant}-*/_refresh")

    try:
        eid = f"live-{uuid.uuid4()}"
        first_bucket = route(entity(eid, now - 10 * day_ms, "a"))[0]
        put(entity(eid, now - 10 * day_ms, "a"))
        put(entity(eid, now - 2 * day_ms, "b"))
        found = store.find_entity(eid)
        check(found is not None and found[0] == first_bucket and found[1].get("marker") == "b",
              f"a later version must update the record in {first_bucket}, got {found}")
        hits = store._request("POST", f"/entities-{tenant}-*/_search", {"query": {"term": {"_id": eid}}})
        check(len(hits.get("hits", {}).get("hits", [])) == 1, f"one id must be one document, got {hits.get('hits')}")

        old = f"live-old-{uuid.uuid4()}"
        aged = entity(old, now - (canonical.REHOME_AFTER_DAYS + 5) * day_ms, "old")
        old_bucket = route(aged)[0]
        put(aged)
        put({**aged, "marker": "moved"})
        today_bucket = route(entity(old, now, "x"))[0]
        made.add(today_bucket)
        store._request("POST", f"/entities-{tenant}-*/_refresh")
        found = store.find_entity(old)
        check(found is not None and found[0] == today_bucket and found[1].get("marker") == "moved",
              f"a record in {old_bucket} must move to {today_bucket}, got {found}")

        # S7b follow-up F2: the batch placement lookup (one terms search) gives the same
        # answer as the per-id lookup, including the newest of two copies.
        located = store.locate_canonical("entities", [eid, old, f"live-absent-{uuid.uuid4()}"])
        check(located == {eid: first_bucket, old: today_bucket},
              f"locate_canonical must match find_entity ({first_bucket}, {today_bucket}), got {located}")
        canonical._LOCATORS.clear()
        fresh = f"live-batch-{uuid.uuid4()}"
        results = ws3.BatchIndexHandler(store).handle_batch(
            [entity(eid, now - 1 * day_ms, "c"), entity(fresh, now - 3 * day_ms, "n")])
        made.add(route(entity(fresh, now - 3 * day_ms, "n"))[0])
        store._request("POST", f"/entities-{tenant}-*/_refresh")
        check(results == [None, None], f"batch placement on a real cluster, got {results}")
        found = store.find_entity(eid)
        check(found is not None and found[0] == first_bucket and found[1].get("marker") == "c",
              f"the batch path updates the record where it is ({first_bucket}), got {found}")

        # S7b follow-up F5: a new bucket takes the entities template (one shard, strict
        # top-level ids), not a guessed dynamic mapping.
        settings = store._request("GET", f"/{first_bucket}/_settings").get(first_bucket, {})
        shards = settings.get("settings", {}).get("index", {}).get("number_of_shards")
        check(shards == "1", f"{first_bucket} must come from the entities template (1 shard), got {shards}")
        mapping = store._request("GET", f"/{first_bucket}/_mapping").get(first_bucket, {})
        props = mapping.get("mappings", {}).get("properties", {})
        check(props.get("entity_id", {}).get("type") == "keyword" and props.get("first_seen_ms", {}).get("type") == "date",
              f"{first_bucket} must carry the template mapping, got {props.get('entity_id')} {props.get('first_seen_ms')}")
    finally:
        for idx in made:
            try:
                store._request("DELETE", f"/{idx}")
            except Exception:
                pass


def _test_late_event_sent_again(store: OpenSearchStore):
    """C17: a record stored under its own date and sent again when that date has left the
    router's window is updated where it is (one terms search), not stored a second time."""
    import main as ws3
    from router import route

    tenant = f"livetest{uuid.uuid4().hex[:8]}"
    now = int(time.time() * 1000)
    day_ms = 86_400_000
    eid = f"live-{uuid.uuid4()}"

    def event(received: int, marker: str) -> dict:
        return {"time": now - 12 * day_ms, "class_uid": 3002, "message": marker,
                "siem": {"sector": "common", "tenant": tenant, "ingest_id": eid, "received_ms": received}}

    first, again = event(now - 10 * day_ms, "first"), event(now, "again")
    made = {route(first)[0], route(again)[0]}
    check(len(made) == 2, f"the two receipts must propose two indices, got {made}")
    try:
        ws3.index_doc(store, first)
        store._request("POST", f"/events-common-{tenant}-*/_refresh")
        results = ws3.BatchIndexHandler(store).handle_batch([again])
        check(results == [None], f"batch write of the repeated record, got {results}")
        store._request("POST", f"/events-common-{tenant}-*/_refresh")
        hits = store._request("POST", f"/events-common-{tenant}-*/_search",
                              {"query": {"term": {"_id": eid}}})["hits"]["hits"]
        check([(h["_index"], h["_source"].get("message")) for h in hits] == [(route(first)[0], "again")],
              f"one document, updated in its first index, got {hits}")
    finally:
        for name in made:
            try:
                store._request("DELETE", f"/{name}")
            except urllib.error.HTTPError:
                pass


def _test_triaged_copy_counts_first(store: OpenSearchStore):
    """Two copies of one alert, as after a missing shard: the older one closed by an analyst, the newer
    one untouched. Look-ups by id and the next version go to the closed one."""
    import canonical
    import main as ws3
    from router import route

    tenant = f"livetest{uuid.uuid4().hex[:8]}"
    now = int(time.time() * 1000)
    aid = f"live-{uuid.uuid4()}"
    closed = {"status": "closed", "note": "", "updated_at": now}

    def alert(t: int, title: str, triage: dict) -> dict:
        return {"alert_id": aid, "time": t, "tenant_id": tenant, "rule_title": title, "triage": triage}

    first, second = alert(now - 3 * 86_400_000, "v1", closed), alert(now, "v2", {"status": "new"})
    old, new = str(route(first)[0]), str(route(second)[0])
    try:
        store.index(old, aid, first)
        store.index(new, aid, second)
        store._request("POST", f"/alerts-{tenant}-*/_refresh")
        by_id, versioned = store.find_alert(aid), store.find_alert_versioned(aid)
        check(by_id is not None and by_id[0] == old and versioned is not None and versioned[0] == old,
              f"by id: the closed copy in {old}, got {by_id}")
        check([a["triage"] for a in store.find_alerts([aid])] == [closed], "find_alerts: the closed copy")
        check(store.locate_dated(f"alerts-{tenant}", [aid]) == {aid: old}, "placement: the closed copy")
        canonical._LOCATORS.clear()
        results = ws3.BatchIndexHandler(store).handle_batch([alert(now, "v3", {"status": "new"})])
        got = store.get_versioned(old, aid)
        check(results == [None] and got is not None and got[0]["rule_title"] == "v3" and got[0]["triage"] == closed,
              f"the next version updates the closed copy and keeps its triage: {results} {got}")
    finally:
        for name in (old, new):
            try:
                store._request("DELETE", f"/{name}")
            except urllib.error.HTTPError:
                pass


def _test_alerts_twice_finds_all(store: OpenSearchStore):
    """The operator's list of alerts stored twice is complete with many alerts in a daily index, where
    a `terms` aggregation with `min_doc_count: 2` misses some without an error."""
    import alerts_twice

    base = f"alerts-livetest{uuid.uuid4().hex[:8]}"
    old, new = f"{base}-2026.01.01", f"{base}-2026.01.02"
    many, copies = 20_000, 20
    # the copies are spread over all ids in sort order, so a cut-off at either end does not find them all
    twice = [f"{i * (many // copies) + 500:06d}-{base}" for i in range(copies)]

    def write(index: str, ids: list[str], triage: dict) -> None:
        for at in range(0, len(ids), 5000):
            got = store.bulk_index([(index, i, {"alert_id": i, "time": 1_767_225_600_000, "triage": triage})
                                    for i in ids[at:at + 5000]])
            check(not got["errors"], f"writing the alerts: {got['errors'][:2]}")
    try:
        write(old, [f"{i:06d}-{base}" for i in range(many)], {"status": "new"})
        closed = {"status": "closed", "note": "", "updated_at": 5}
        write(new, [*(f"{i:06d}-{base}x" for i in range(many)), *twice[1:]], {"status": "new"})
        write(new, twice[:1], closed)
        store._request("POST", f"/{base}-*/_refresh")
        naive = store._request("POST", f"/{base}-*/_search", {"size": 0, "aggs": {"twice": {
            "terms": {"field": "alert_id", "min_doc_count": 2, "size": 1000}}}})["aggregations"]["twice"]["buckets"]
        check(len(naive) < copies, f"the set is large enough for the plain query to miss some, it found {len(naive)}")
        began = time.monotonic()
        found = {a["alert_id"]: a for a in alerts_twice.stored_twice(store) if a["indices"] == base}
        print(f"  alerts stored twice: {len(found)} of {copies} found among {2 * many + copies} alerts in "
              f"{time.monotonic() - began:.1f} s; the plain query: {len(naive)}")
        check(sorted(found) == twice, f"every alert stored twice is listed, and nothing else: {sorted(found)}")
        check(all([c["index"] for c in a["copies"]] == [old, new] for a in found.values()), "both copies are named")
        check({a["used"] for a in found.values()} == {new} and found[twice[0]]["copies"][1]["status"] == "closed",
              "the copy that WS-3 uses is named")
    finally:
        for name in (old, new):
            try:
                store._request("DELETE", f"/{name}")
            except urllib.error.HTTPError:
                pass


def _test_migrate_live(store: OpenSearchStore):
    """Run the real tools/migrate_opensearch.py plan/apply cycle against the
    live cluster -- the standing 'wire-format tested only' caveat closer:
    real 2.13 accepts the template PUTs, GET /_index_template returns the
    shape the parser expects, mapping_version round-trips, and a second
    plan() reports zero drift."""
    sys.path.insert(0, str(_ROOT / "tools"))
    sys.path.insert(0, str(_ROOT / "services"))
    import migrate_opensearch as mig

    steps = mig.plan(store)
    applied = mig.apply(store, steps)
    # After apply, every template must be installed at its file version.
    steps2 = mig.plan(store)
    check(all(s["action"] == "skip" for s in steps2),
          f"second plan() after apply must report zero drift, got {steps2}")
    check(all(s["installed_version"] == s["desired_version"] for s in steps2),
          f"mapping_version must round-trip through the live cluster, got {steps2}")
    print(f"  migrate live: applied={applied or '(already current)'}")


def _test_permanent_error_not_retried(store: OpenSearchStore):
    # A malformed document ID / index name combination that OpenSearch's URL
    # rules will reject outright should raise immediately (not silently swallow).
    try:
        store._request("GET", "/_this_path_does_not_exist_at_all")
        check(False, "expected an HTTPError for a nonexistent path")
    except urllib.error.HTTPError as exc:
        check(400 <= exc.code < 500, f"expected a 4xx, got {exc.code}")


def _test_bulk_index_round_trips(store: OpenSearchStore, index: str = "events-bulktest"):
    """P1-4 (2026-07-21 audit): the real /_bulk NDJSON path against a live
    cluster -- the fake-transport unit test (test_opensearch_retry.py) can
    only prove the request is CONSTRUCTED correctly, not that OpenSearch
    actually indexes every item and reports per-item status the way
    bulk_index()'s result-parsing expects."""
    n = 25
    items = [(index, f"bulk-{uuid.uuid4()}", {"n": i, "msg": f"bulk item {i}"})
            for i in range(n)]
    result = store.bulk_index(items)
    check(result["indexed"] == n,
          f"bulk_index should report all {n} items indexed, got {result}")
    check(result["errors"] == [], f"no items should error, got {result['errors']}")

    store._request("POST", f"/{index}/_refresh")
    check(store.count(index) >= n,
          f"count() should see all {n} bulk-indexed docs, got {store.count(index)}")

    check(store.bulk_index([]) == {"indexed": 0, "errors": []},
          "bulk_index([]) must be a safe zero-op, not an HTTP call")

    # Persistent-connection reuse (the other half of P1-4): the same
    # connection object must survive across an index() call, a bulk_index()
    # call, and a count() call -- i.e. it's genuinely being reused, not
    # silently reconnecting every time (which would still pass functionally
    # but defeat the point of this fix). 2026-08-19: the connection moved
    # from a single shared `store._conn` to a thread-local `store._local.conn`
    # (see storage/opensearch.py's FIX note -- a shared connection isn't
    # safe under real concurrent request/response cycles from multiple
    # threads); this test still runs single-threaded, so "reused within the
    # calling thread" is exactly what `_local.conn` identity proves.
    conn_before = store._local.conn
    store.index(index, f"single-{uuid.uuid4()}", {"n": 999})
    check(store._local.conn is conn_before,
          "the HTTP connection must be REUSED across calls, not reopened each time")


def main() -> None:
    url = os.getenv("OPENSEARCH_URL", "http://localhost:9200")
    if not _reachable(url):
        print(f"[SKIP] test_opensearch_live: OpenSearch not reachable at {url} "
              "(set OPENSEARCH_URL and bring up a real cluster to run this lane)")
        if os.environ.get("FENGARDE_E2E_STRICT") == "1":   # R4-122: a CI lane must not pass by skipping
            raise SystemExit(1)
        return

    store = OpenSearchStore(url=url)
    index = "events-livetest"
    _test_index_is_idempotent_upsert(store, index)
    _test_index_if_absent_create_only(store, index)
    _test_cas_conflict_on_stale_version(store)
    store._request("DELETE", "/alerts-livetest")    # older than the templates: `alert_id` would be no keyword there
    _test_permanent_error_not_retried(store)
    _test_migrate_live(store)
    _test_ism_policies_install_and_attach(store)
    _test_ism_incidents_policy_attach(store)
    _test_incident_that_moves_keeps_its_document(store)
    _test_two_replicas_store_one_incident(store, OpenSearchStore(url=url))
    _test_ism_record_buckets_attach(store)
    _test_one_record_across_buckets(store)
    _test_late_event_sent_again(store)
    _test_triaged_copy_counts_first(store)
    _test_alerts_twice_finds_all(store)
    _test_bulk_index_round_trips(store)

    if FAILS:
        print(f"\n[FAIL] opensearch live: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("\n[OK] opensearch live integration PASS")


if __name__ == "__main__":
    main()
