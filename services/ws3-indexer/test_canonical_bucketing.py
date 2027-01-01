"""S7b: entities, incident graphs and incidents are day-bucketed by first-seen time, and one id
stays ONE document wherever it already lives.

Zero-infra (MemoryStore, memory bus).  Run: python test_canonical_bucketing.py
"""
from __future__ import annotations

import importlib.util
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import canonical  # noqa: E402
import main as ws3  # noqa: E402
import router  # noqa: E402
from canonical import canonical_base, preferred_index  # noqa: E402
from router import route  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402

from shared.bus import Bus  # noqa: E402

NOW = datetime.now(tz=timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)


class _FrozenDatetime(datetime):
    """``datetime`` whose ``now()`` is NOW, so a run that crosses midnight UTC still sees
    one "today" in the router's fallback bucket, canonical's rehome check and here."""

    @classmethod
    def now(cls, tz=None):
        return NOW if tz is not None else NOW.replace(tzinfo=None)


def ms(days_ago: int) -> int:
    return int((NOW - timedelta(days=days_ago)).timestamp() * 1000)


def day(days_ago: int) -> str:
    return (NOW - timedelta(days=days_ago)).strftime("%Y.%m.%d")


# recent on purpose: inside the router's window (test_index_window.py), and a record in a
# bucket near retention is moved (test_rehome)
DAY1, DAY2 = ms(6), ms(3)
D1, D2 = day(6), day(3)
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def entity(first, last=None, tenant="default", eid="e1", **extra):
    return {"entity_id": eid, "entity_type": "actor", "tenant_id": tenant, "entity_value": "admin",
            "first_seen_ms": first, "last_seen_ms": last or first, "attributes": {}, **extra}


def graph(*ts, tenant="default", iid="i1", **extra):
    return {"version": 2, "incident_id": iid, "tenant_id": tenant, "nodes": [],
            "edges": [{"ts_ms": t} for t in ts], **extra}


def incident(first, tenant="default", iid="n1", **extra):
    return {"incident_id": iid, "tenant_id": tenant, "entity_type": "ip", "entity_value": "203.0.113.5",
            "first_seen": first, "last_seen": first, "member_alert_ids": ["a"], **extra}


ALL = ((entity, "e1", "entities"), (graph, "i1", "incident-graphs"), (incident, "n1", "incidents"))


def where(store, doc_id):
    return sorted(i for i, docs in store._indices.items() if doc_id in docs)


def test_router_buckets():
    check(route(entity(DAY1))[0] == f"entities-{D1}", f"entity bucket {route(entity(DAY1))}")
    check(route(entity(DAY1, tenant="acme"))[0] == f"entities-acme-{D1}", "tenant entity bucket")
    check(route(graph(DAY2, DAY1))[0] == f"incident-graphs-{D1}", "graph bucket is the OLDEST edge")
    check(route(graph(DAY1, tenant="acme"))[0] == f"incident-graphs-acme-{D1}", "tenant graph bucket")
    today = route({"entity_id": "x", "entity_type": "ip"})[0]
    check(canonical_base(today) == "entities" and today != "entities", f"no time -> today's bucket, got {today}")
    for bad in (None, 0, -5, "soon", True, float("nan"), float("inf"), 2 ** 47, 12):
        got = route(entity(bad) if bad is not None else {"entity_id": "x", "entity_type": "ip"})[0]
        check(got == today, f"implausible first_seen_ms {bad!r} must fall back to today, got {got}")
    check(route(graph())[0].startswith("incident-graphs-"), "a graph without edges still gets a bucket")
    odd = {"incident_id": "i", "nodes": [], "edges": ["junk", {"ts_ms": None}, {"ts_ms": DAY1}]}
    check(route(odd)[0] == f"incident-graphs-{D1}", "malformed edges are skipped")
    check(canonical_base("entities") == "entities" and canonical_base("entities-acme") == "entities-acme"
          and canonical_base(f"entities-acme-{D1}") == "entities-acme"
          and canonical_base(f"incident-graphs-{D1}") == "incident-graphs"
          and canonical_base(f"incidents-acme-{D1}") == "incidents-acme", "canonical_base")
    for other in ("alerts-2025.06.15", "events-dc-2025.06.15", "reports-2025.06.15"):
        check(canonical_base(other) is None, f"{other} is not a canonical record index")
    check(preferred_index(["entities", f"entities-{D1}", f"entities-{D2}"]) == f"entities-{D2}",
          "newest bucket wins over older buckets and the flat index")


def test_one_document_per_id():
    for make, doc_id, family in ALL:
        store = MemoryStore()
        ws3.index_doc(store, make(DAY1))
        ws3.index_doc(store, make(DAY2, marker="later"))  # producer restarted: later first-seen
        check(where(store, doc_id) == [f"{family}-{D1}"], f"{family}: stays in its first bucket, {where(store, doc_id)}")
        check(store._indices[f"{family}-{D1}"][doc_id].get("marker") == "later", f"{family}: newest content stored")
        # a fresh process (empty cache) finds it by lookup, not from memory
        canonical._LOCATORS.clear()
        ws3.index_doc(store, make(DAY2 + 86_400_000))
        check(where(store, doc_id) == [f"{family}-{D1}"], f"{family}: found again after restart, {where(store, doc_id)}")
        # the bucket is deleted by retention: the next update recreates the record
        del store._indices[f"{family}-{D1}"]
        canonical._LOCATORS.clear()
        ws3.index_doc(store, make(DAY1))
        check(where(store, doc_id) == [f"{family}-{D1}"], f"{family}: recreated after retention")


def test_legacy_flat_and_tenants():
    store = MemoryStore()
    store.index("entities", "e1", entity(DAY1))  # written before S7b
    ws3.index_doc(store, entity(DAY2, marker="new"))
    check(where(store, "e1") == ["entities"], f"a record in the flat index is updated there, {where(store, 'e1')}")
    check(store.find_entity("e1")[1].get("marker") == "new", "and reads see the update")
    store = MemoryStore()
    ws3.index_doc(store, entity(DAY1, tenant="acme"))
    ws3.index_doc(store, entity(DAY2, tenant="globex"))  # same id on purpose: must not follow it across tenants
    check(where(store, "e1") == [f"entities-acme-{D1}", f"entities-globex-{D2}"],
          f"an id is never followed into another tenant's indices, {where(store, 'e1')}")
    store = MemoryStore()
    ws3.index_doc(store, entity(DAY1, tenant="acme"))
    ws3.index_doc(store, entity(DAY2))
    check(where(store, "e1") == [f"entities-{D2}", f"entities-acme-{D1}"], "default is not acme")


class BulkStore(MemoryStore):
    """MemoryStore with the bulk write the daemon's batch path needs."""

    def bulk_write(self, items):
        for _op, index, doc_id, doc, _version in items:
            self.index(index, doc_id, doc)
        return [{"status": 200} for _ in items]


def test_batch_and_run_paths():
    store = BulkStore()
    h = ws3.BatchIndexHandler(store)
    results = h.handle_batch([entity(DAY1), entity(DAY2, marker="b"), graph(DAY1), graph(DAY2)])
    check(results == [None] * 4, f"batch results {results}")
    check(where(store, "e1") == [f"entities-{D1}"] and where(store, "i1") == [f"incident-graphs-{D1}"],
          f"two versions of a new id in one batch make one document: {where(store, 'e1')} {where(store, 'i1')}")
    check(store._indices[f"entities-{D1}"]["e1"].get("marker") == "b", "the last version wins")

    class Flaky(BulkStore):
        def find_entity(self, entity_id):
            raise OSError("search backend away")

    store = Flaky()
    h = ws3.BatchIndexHandler(store)
    results = h.handle_batch([entity(DAY1), graph(DAY1)])
    check(isinstance(results[0], OSError) and results[1] is None,
          f"a failed lookup fails only its own message (it is redelivered): {results}")
    check(where(store, "e1") == [], "and nothing is written for it")

    # Review F1: the lookup for v1 fails, v2 of the SAME id follows in the batch (another
    # first-seen, so another proposed bucket). Writing v2 now would let the redelivered v1
    # overwrite it. v2 must fail too, and the redelivery must end on v2.
    class FailsOnce(BulkStore):
        calls = 0

        def find_entity(self, entity_id):
            FailsOnce.calls += 1
            if FailsOnce.calls == 1:
                raise OSError("search backend away")
            return super().find_entity(entity_id)

    canonical._LOCATORS.clear()
    store = FailsOnce()
    h = ws3.BatchIndexHandler(store)
    v1, v2 = entity(DAY1, marker="v1"), entity(DAY2, marker="v2")
    results = h.handle_batch([v1, v2, graph(DAY1)])
    check(isinstance(results[0], OSError) and results[1] is results[0] and results[2] is None,
          f"a failed lookup fails every later message of the same id in the batch: {results}")
    check(where(store, "e1") == [], f"and neither version is written: {where(store, 'e1')}")
    results = h.handle_batch([v1, v2])  # redelivery, in order
    check(results == [None, None], f"redelivery succeeds: {results}")
    check(store.find_entity("e1")[1].get("marker") == "v2", "and the newer version is what stays stored")

    bus = Bus()
    store = MemoryStore()
    bus.produce("entity.updates", key="e1", payload=entity(DAY1))
    bus.produce("entity.updates", key="e1", payload=entity(DAY2))
    ws3.run(bus, store)
    check(where(store, "e1") == [f"entities-{D1}"], f"run() path: {where(store, 'e1')}")


@mock.patch.dict(os.environ, {"WS3_INDEX_PAST_DAYS": "400"})
def test_rehome():
    """With the widest window: the move out of an expiring bucket does not depend on it."""
    limit = canonical.REHOME_AFTER_DAYS
    for make, doc_id, family in ALL:
        old, young = f"{family}-{day(limit + 1)}", f"{family}-{day(limit)}"
        store = MemoryStore()
        store.index(young, doc_id, make(ms(limit)))
        ws3.index_doc(store, make(ms(limit), marker="u"))
        check(where(store, doc_id) == [young], f"{family}: not yet near retention, stays, {where(store, doc_id)}")
        canonical._LOCATORS.clear()
        store = MemoryStore()
        store.index(old, doc_id, make(ms(limit + 1)))
        ws3.index_doc(store, make(ms(limit + 1), marker="moved"))
        now_bucket = f"{family}-{day(0)}"
        check(where(store, doc_id) == sorted([old, now_bucket]),
              f"{family}: a record updated near retention is written into today's bucket, {where(store, doc_id)}")
        find = getattr(store, canonical.CANONICAL_FINDERS[family])
        got = find(doc_id)
        check(got[0] == now_bucket and got[1].get("marker") == "moved", f"{family}: reads follow the new copy, {got}")
        ws3.index_doc(store, make(ms(limit + 1), marker="again"))
        check(store._indices[now_bucket][doc_id].get("marker") == "again", f"{family}: later updates stay there")
        del store._indices[old]  # retention
        check(find(doc_id)[0] == now_bucket, f"{family}: the live record survives the delete")
        # Review F3: a NEW id whose first-seen is already past the limit (a backfill) must not
        # be created in a bucket retention is about to delete.
        canonical._LOCATORS.clear()
        store = MemoryStore()
        ws3.index_doc(store, make(ms(limit + 1), marker="backfill"))
        check(where(store, doc_id) == [now_bucket], f"{family}: an old new id goes to today's bucket, {where(store, doc_id)}")
        canonical._LOCATORS.clear()
        store = MemoryStore()
        ws3.index_doc(store, make(ms(limit)))
        check(where(store, doc_id) == [young], f"{family}: a new id inside the limit keeps its bucket, {where(store, doc_id)}")
    store = MemoryStore()  # the flat index has no policy, nothing to escape from
    store.index("entities", "e1", entity(ms(900)))
    ws3.index_doc(store, entity(ms(900), marker="u"))
    check(where(store, "e1") == ["entities"], f"flat index is not rehomed, {where(store, 'e1')}")
    check(not canonical._expiring("entities-2020.13.99", NOW.date()), "an impossible date is left alone")


def test_cache():
    clock = [0.0]
    loc = canonical.CanonicalLocator(cap=2, ttl_s=10, now_fn=lambda: clock[0])

    class Blind(MemoryStore):  # nothing searchable yet (refresh delay)
        def find_entity(self, entity_id):
            return None

    s = Blind()
    check(loc.place(s, f"entities-{D1}", "a") == f"entities-{D1}", "first placement")
    check(loc.place(s, f"entities-{D2}", "a") == f"entities-{D1}", "cached while not yet searchable")
    loc.place(s, f"entities-{D1}", "b")
    loc.place(s, f"entities-{D1}", "c")
    check(len(loc._cache) == 2, f"cache is bounded, {len(loc._cache)}")
    # two replicas raced and each wrote its own bucket: after the TTL both follow the copy reads prefer
    real = MemoryStore()
    one = canonical.CanonicalLocator(ttl_s=10, now_fn=lambda: clock[0])
    check(one.place(real, f"entities-{D1}", "r") == f"entities-{D1}", "replica one")
    real.index(f"entities-{D1}", "r", entity(DAY1, eid="r"))
    real.index(f"entities-{D2}", "r", entity(DAY2, eid="r"))
    check(one.place(real, f"entities-{D1}", "r") == f"entities-{D1}", "still cached")
    clock[0] = 11.0
    check(one.place(real, f"entities-{D1}", "r") == f"entities-{D2}", "converges after the TTL")
    check(real.find_entity("r")[0] == f"entities-{D2}", "which is the copy reads return")
    check(canonical.place(real, "alerts-2025.06.15", "r") == "alerts-2025.06.15", "other families untouched")


def test_source_time_spread():
    """S7b follow-up F6, as documented in docs/guides/sizing.md: the bucket keeps the source's
    first-seen day inside the router's window, so a replay of the last week makes a bucket per
    day; first-seen times before it (a backfill) collapse into today's bucket."""
    canonical._LOCATORS.clear()
    limit = router._DEFAULT_PAST_DAYS
    store = BulkStore()
    recent = [entity(ms(d), eid=f"r{d}") for d in range(1, 6)]
    old = [entity(ms(limit + d), eid=f"o{d}") for d in range(1, 6)]
    results = ws3.BatchIndexHandler(store).handle_batch(recent + old + [graph(ms(3), iid="g3"), graph(ms(4), iid="g4")])
    check(results == [None] * 12, f"spread batch results {results}")
    buckets = sorted(i for i in store._indices if i.startswith("entities"))
    check(buckets == sorted([f"entities-{day(d)}" for d in range(1, 6)] + [f"entities-{day(0)}"]),
          f"one bucket per recent source day, every backfilled id in today's: {buckets}")
    check(sorted(store._indices[f"entities-{day(0)}"]) == [f"o{d}" for d in range(1, 6)],
          "the backfilled ids are the ones in today's bucket")
    check(sorted(i for i in store._indices if i.startswith("incident-graphs")) ==
          [f"incident-graphs-{day(4)}", f"incident-graphs-{day(3)}"], "graphs follow their oldest edge's day")


def test_incident_whose_first_seen_moves():
    """Roadmap E34, with WS-8's real handler: a late alert moves an incident's first_seen to an earlier day. It stays
    one document, with the newest content, on the per-document path, the batch path and run()."""
    ws8 = _ws8()
    for path in ("one", "batch", "run"):
        canonical._LOCATORS.clear()
        bus, store = Bus(), BulkStore()
        correlate = ws8.make_handler(bus, ws8.Correlator(now_fn=lambda: (DAY2 + 1000) / 1000))
        batch = ws3.BatchIndexHandler(store)
        for aid, tactic, at in (("a1", "TA0043", DAY2), ("a2", "TA0006", DAY2 + 1), ("late", "TA0008", DAY1),
                                ("a1", "TA0043", DAY2), ("a4", "TA0006", DAY2 + 2)):
            correlate({"alert_id": aid, "tenant_id": "acme", "time": at, "score": 5, "mitre": {"tactic": tactic},
                       "actor": {"user": {"name": "mallory"}}})
            if path == "run":
                ws3.run(bus, store, leaves=False)
                continue
            incidents = [m.payload for m in bus.consume("incidents", group="cg-index")]
            if path == "batch":
                check(not any(batch.handle_batch(incidents)), "the batch path failed")
            for doc in incidents if path == "one" else ():
                ws3.index_doc(store, doc)
                canonical._LOCATORS.clear()                 # WS-3 restarts: it must find the document again
        docs = [(i, doc) for i, docs in store._indices.items() if i.startswith("incidents-") for doc in docs.values()]
        check([i for i, _doc in docs] == [f"incidents-acme-{D2}"], f"{path}: one incident stored in {[i for i, _ in docs]}")
        found = store.find_incident(docs[0][1]["incident_id"])
        check(found[1]["member_count"] == 4 and found[1]["first_seen"] == DAY1, f"{path}: not the newest content: {found}")


def _ws8():
    ws8_dir = HERE.parent / "ws8-correlation"
    if str(ws8_dir) not in sys.path:
        sys.path.append(str(ws8_dir))
    spec = importlib.util.spec_from_file_location("ws8_main_for_ws3", ws8_dir / "main.py")
    ws8 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws8)
    return ws8


class SearchLag(BulkStore):
    """One WS-3 replica of several on one OpenSearch: writes are shared at once, a search finds a document only after
    the next refresh (a second by default)."""

    def __init__(self, shared: BulkStore, visible: BulkStore):
        super().__init__()
        self._indices, self._versions, self._visible = shared._indices, shared._versions, visible

    def find_incident(self, incident_id):
        return self._visible.find_incident(incident_id)

    def find_incident_graph(self, incident_id):
        return self._visible.find_incident_graph(incident_id)


def test_two_replicas_within_one_refresh():
    """Two WS-3 replicas each take one message of a new incident, and neither search sees the other's write. Both must
    choose the same day index, or the incident is stored twice and the look-up by id can return the older state."""
    ws8 = _ws8()
    #   the late alert is from an earlier day      the log itself arrives days late: the id is a creation time
    for case, times in (("late alert", (DAY2, DAY2 + 1, DAY1)), ("late log", (DAY1 + 2, DAY1 + 3, ms(12)))):
        for path in ("one", "batch"):
            canonical._LOCATORS.clear()
            bus, shared, nothing = Bus(), BulkStore(), BulkStore()
            correlate = ws8.make_handler(bus, ws8.Correlator(now_fn=lambda: (DAY2 + 1000) / 1000))
            for n, at in enumerate(times):
                correlate({"alert_id": f"a{n}", "tenant_id": "acme", "time": at, "score": 5, "event_ids": [f"e{n}"],
                           "mitre": {"tactic": ("TA0043", "TA0006", "TA0008")[n]},
                           "actor": {"user": {"name": "mallory"}}, "src_endpoint": {"ip": "203.0.113.5"}})
            for topic, family in (("incidents", "incidents-"), ("incident.graph", "incident-graphs-")):
                docs = [m.payload for m in bus.consume(topic, group="cg-index")]
                ids = {d["incident_id"] for d in docs}
                check(len(docs) == 2 * len(ids), f"{case}, {path}: {len(docs)} messages, {len(ids)} ids on {topic}")
                for iid in ids:
                    for doc in (d for d in docs if d["incident_id"] == iid):
                        replica = SearchLag(shared, nothing)        # each replica has a store and a cache of its own
                        if path == "batch":
                            check(ws3.BatchIndexHandler(replica).handle_batch([doc]) == [None], "the batch path failed")
                        else:
                            ws3.index_doc(replica, doc)
                    got = [i for i, found in shared._indices.items() if i.startswith(family) and iid in found]
                    check(len(got) == 1, f"{case}, {path}: {iid} is stored in {got}")
                    check(got and shared._indices[got[0]][iid] == docs[-1 if len(ids) == 1 else
                          max(n for n, d in enumerate(docs) if d["incident_id"] == iid)], f"{case}, {path}: not the last state")


def test_incident_stored_twice_before_the_upgrade():
    """An older WS-3 left two documents: reads and writes agree on one of them, and no third one appears."""
    store = BulkStore()
    store.index(f"incidents-{D2}", "n1", incident(DAY2, marker="older"))
    store.index(f"incidents-{D1}", "n1", incident(DAY1, marker="newer"))
    canonical._LOCATORS.clear()
    ws3.index_doc(store, incident(DAY1, marker="now"))
    check(where(store, "n1") == sorted([f"incidents-{D1}", f"incidents-{D2}"]), f"{where(store, 'n1')}")
    got = store.find_incident("n1")
    check(got[0] == f"incidents-{D2}" and got[1]["marker"] == "now", f"reads do not follow the updated copy: {got}")


def run() -> int:
    with mock.patch.object(router, "datetime", _FrozenDatetime), \
            mock.patch.object(canonical, "datetime", _FrozenDatetime):
        for t in (test_router_buckets, test_one_document_per_id, test_legacy_flat_and_tenants,
                  test_batch_and_run_paths, test_rehome, test_cache, test_source_time_spread,
                  test_incident_whose_first_seen_moves, test_two_replicas_within_one_refresh,
                  test_incident_stored_twice_before_the_upgrade):
            t()
    if FAILS:
        print(f"[FAIL] canonical bucketing: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("[OK] canonical bucketing: day buckets from first-seen, one document per id (restart, a late alert that "
          "moves an incident, two replicas within one refresh, legacy flat index, "
          "tenants, batch, run), lookup failure retries and fails later messages of the same id, move out of an "
          "expiring bucket (existing and backfilled new ids), bounded expiring cache, source-time spread (F6), pinned clock")
    return 0


if __name__ == "__main__":
    sys.exit(run())
