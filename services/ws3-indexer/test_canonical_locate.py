"""S7b follow-up F2: WS-3's batch path places a whole batch with ONE lookup per
family (``locate_canonical``), not one search per distinct id.

Zero-infra: MemoryStore for the batch path, a fake transport for the OpenSearch
wire format (same pattern as test_opensearch_list_default_filters.py).
Run: python services/ws3-indexer/test_canonical_locate.py
"""
from __future__ import annotations

import fnmatch
import io
import sys
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import canonical  # noqa: E402
import main as ws3  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
from storage.opensearch import OpenSearchStore  # noqa: E402

FAILS: list[str] = []
TODAY = datetime.now(tz=timezone.utc)
FIRST_MS = int(TODAY.timestamp() * 1000) - 3_600_000
BUCKET = datetime.fromtimestamp(FIRST_MS / 1000, tz=timezone.utc).strftime("%Y.%m.%d")
RECENT = (TODAY - timedelta(days=10)).strftime("%Y.%m.%d")  # stored, not near retention


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def entity(eid, **extra):
    return {"entity_id": eid, "entity_type": "host", "first_seen_ms": FIRST_MS,
            "last_seen_ms": FIRST_MS, **extra}


def graph(iid):
    return {"incident_id": iid, "nodes": [], "edges": [{"ts_ms": FIRST_MS}]}


class CountingStore(MemoryStore):
    """MemoryStore with bulk writes, counting placement lookups."""

    def __init__(self):
        super().__init__()
        self.locate_calls: list[tuple[str, int]] = []
        self.find_calls = 0

    def bulk_write(self, items):
        for _op, index, doc_id, doc, _version in items:
            self.index(index, doc_id, doc)
        return [{"status": 200} for _ in items]

    def locate_canonical(self, family, doc_ids):
        self.locate_calls.append((family, len(doc_ids)))
        return super().locate_canonical(family, doc_ids)

    def find_entity(self, entity_id):
        self.find_calls += 1
        return super().find_entity(entity_id)


def test_batch_makes_one_lookup_per_family():
    canonical._LOCATORS.clear()
    store = CountingStore()
    store.index(f"entities-{RECENT}", "e7", entity("e7", marker="old"))  # one id already stored
    batch = [entity(f"e{n}") for n in range(500)] + [graph("i1"), graph("i2")]
    results = ws3.BatchIndexHandler(store).handle_batch(batch)
    check(results == [None] * len(batch), f"batch results: {set(map(type, results))}")
    check(sorted(store.locate_calls) == [("entities", 500), ("incident-graphs", 2)],
          f"one placement lookup per family for the whole batch: {store.locate_calls}")
    check(store._indices[f"entities-{BUCKET}"].get("e1") is not None, "a new id goes to its first-seen bucket")
    check("e7" not in store._indices[f"entities-{BUCKET}"] and
          store._indices[f"entities-{RECENT}"]["e7"].get("marker") is None,
          "an id already stored stays where it is (and is updated there)")
    store.locate_calls.clear()
    ws3.BatchIndexHandler(store).handle_batch([entity("e1", marker="again"), entity("e2")])
    check(store.locate_calls == [], f"ids the cache knows need no lookup: {store.locate_calls}")


def test_failed_lookup_fails_the_family_only():
    canonical._LOCATORS.clear()

    class Down(CountingStore):
        def locate_canonical(self, family, doc_ids):
            if family == "entities":
                raise OSError("search backend away")
            return super().locate_canonical(family, doc_ids)

    store = Down()
    v1, v2 = entity("e1", marker="v1"), entity("e1", marker="v2")
    results = ws3.BatchIndexHandler(store).handle_batch([v1, entity("e2"), v2, graph("i1")])
    check(all(isinstance(r, OSError) for r in results[:3]) and results[3] is None,
          f"every entity in the batch fails (both versions of e1 together), the graph is written: {results}")
    check(not any(i.startswith("entities") for i in store._indices), "no entity is written")


def test_place_many_without_locate():
    canonical._LOCATORS.clear()

    class Bare:  # not a StorageAdapter: placed one id at a time
        def find_entity(self, entity_id):
            return (f"entities-{RECENT}", {}) if entity_id == "old" else None

    got = canonical.place_many(Bare(), [(f"entities-{BUCKET}", "old"), (f"entities-{BUCKET}", "new"),
                                        ("alerts-2025.06.15", "a")])
    check(got == [f"entities-{RECENT}", f"entities-{BUCKET}", "alerts-2025.06.15"], f"per-item fallback: {got}")
    check(canonical.place_many(Bare(), [("alerts-2025.06.15", "a")]) == ["alerts-2025.06.15"],
          "a batch with no canonical record needs no lookup")


class _Transport:
    def __init__(self, reply):
        self.reply = reply
        self.calls: list = []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        return self.reply(method, path, body)


def _store(reply):
    store = OpenSearchStore.__new__(OpenSearchStore)  # bypass __init__'s real HTTP setup
    store._request = _Transport(reply)
    return store


def test_opensearch_wire_format():
    ids = [f"e{n}" for n in range(1200)]

    def reply(_m, _p, body):
        terms = body["query"].get("terms", {}).get("_id", [])
        hits = []
        if "e3" in terms:  # two copies: the newest bucket wins, as for reads
            hits += [{"_id": "e3", "_index": "entities-2026.01.02"}, {"_id": "e3", "_index": "entities-2026.03.04"}]
        if "e700" in terms:
            hits += [{"_id": "e700", "_index": "entities-acme-2026.02.01"}]
        return {"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}

    store = _store(reply)
    got = store.locate_canonical("entities", ids + ["e3"])
    calls = store._request.calls
    check(len(calls) == 3, f"1200 ids -> 3 searches of at most {OpenSearchStore.LOCATE_CHUNK}: {len(calls)}")
    check(all(m == "POST" and p == "/entities*/_search" for m, p, _ in calls), f"paths: {[c[:2] for c in calls]}")
    first = calls[0][2]
    check(first["_source"] is False and first["track_total_hits"] is True, f"no _source, exact total: {first}")
    check(len(first["query"]["terms"]["_id"]) == 500 and first["size"] == 500 * OpenSearchStore.LOCATE_HITS_PER_ID,
          f"chunk and page size: {len(first['query']['terms']['_id'])} {first['size']}")
    check(got == {"e3": "entities-2026.03.04", "e700": "entities-acme-2026.02.01"}, f"located: {got}")

    store = _store(lambda _m, _p, b: {"hits": {"hits": []}})
    store.locate_canonical("incident-graphs", ["i1"])
    check(store._request.calls[0][1] == "/incident-graphs*/_search", "graphs search incident-graphs*")
    try:
        store.locate_canonical("alerts", ["a"])
        check(False, "a non-canonical family is refused")
    except ValueError:
        pass


def test_opensearch_incident_beside_its_graph():
    """Roadmap E34 on the OpenSearch store: an incident is found by both searches, and only the incident. Its graph has
    the same _id, in an index whose name begins the same way and here with a later day, so a search pattern that is too
    wide takes the graph's index for the incident's, or its document for the incident."""
    iid = "default:actor:mallory:20254"
    stored = {f"incidents-{RECENT}": {"incident_id": iid, "member_count": 2},
              f"incident-graphs-{BUCKET}": graph(iid),
              f"incident-members-{BUCKET}": {"incident_id": iid, "alert_id": "a1"}}

    def reply(_m, path, _b):
        pattern = path.split("/")[1]
        hits = [{"_id": iid, "_index": i, "_source": doc} for i, doc in stored.items() if fnmatch.fnmatchcase(i, pattern)]
        return {"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}

    try:
        got = _store(reply).locate_canonical("incidents", [iid])
    except ValueError as exc:
        got = exc
    check(got == {iid: f"incidents-{RECENT}"}, f"the batch search finds the incident, and nothing else: {got}")
    found = _store(reply).find_incident(iid)
    check(found == (f"incidents-{RECENT}", stored[f"incidents-{RECENT}"]), f"the search by id: {found}")
    found = _store(reply).find_incident_graph(iid)
    check(found == (f"incident-graphs-{BUCKET}", stored[f"incident-graphs-{BUCKET}"]), f"the graph's own search: {found}")
    for index, want in ((f"incidents-{BUCKET}", f"incidents-{RECENT}"),
                        (f"incident-graphs-{RECENT}", f"incident-graphs-{BUCKET}")):
        canonical._LOCATORS.clear()
        check(canonical.place_many(_store(reply), [(index, iid)]) == [want], f"{index}: the batch path writes elsewhere")
        canonical._LOCATORS.clear()
        check(canonical.place(_store(reply), index, iid) == want, f"{index}: the single path writes elsewhere")


def test_opensearch_truncated_page_falls_back():
    def reply(_m, _p, body):
        if "terms" in body["query"]:  # more copies than the page holds
            return {"hits": {"total": {"value": 99_999, "relation": "eq"},
                             "hits": [{"_id": "e1", "_index": "entities-2026.01.01"}]}}
        doc_id = body["query"]["term"]["_id"]
        return {"hits": {"hits": [{"_index": "entities-2026.05.05", "_source": {"entity_id": doc_id}}]}}

    store = _store(reply)
    got = store.locate_canonical("entities", ["e1", "e2"])
    check(got == {"e1": "entities-2026.05.05", "e2": "entities-2026.05.05"},
          f"a truncated page is never trusted, each id is looked up on its own: {got}")
    check(len(store._request.calls) == 3, f"1 terms search + 2 per-id: {len(store._request.calls)}")


def _http_error(code, body):
    return urllib.error.HTTPError("http://x/entities*/_search", code, "err", None, io.BytesIO(body))  # type: ignore[arg-type]


def test_opensearch_errors():
    def missing(_m, _p, _b):
        raise _http_error(404, b'{"error":{"type":"index_not_found_exception"}}')

    check(_store(missing).locate_canonical("entities", ["e1"]) == {}, "no index yet: nothing stored")

    def busy(_m, _p, _b):
        raise _http_error(503, b"busy")

    store = _store(busy)
    try:
        store.locate_canonical("entities", ["e1"])
        check(False, "a failed search raises (the batch leaves those messages unacked)")
    except urllib.error.HTTPError:
        pass
    check(len(store._request.calls) == 2, f"a 503 is tried twice before it fails: {len(store._request.calls)}")

    def bad(_m, _p, _b):
        raise _http_error(400, b"parse")

    store = _store(bad)
    try:
        store.locate_canonical("entities", ["e1"])
        check(False, "a 400 raises")
    except urllib.error.HTTPError:
        pass
    check(len(store._request.calls) == 1, f"a 400 is not retried: {len(store._request.calls)}")


def test_opensearch_transient_failure_retried_in_place():
    """Review of #293, finding 2: one 503 (or 429) on a chunk is retried once in place, so a blip does not
    fail every uncached message of the family, and earlier chunks' results are kept."""
    ids = [f"e{n}" for n in range(1200)]
    failed: list = []

    def reply(_m, _p, body):
        terms = body["query"]["terms"]["_id"]
        if "e600" in terms and not failed:  # the second chunk fails once
            failed.append(1)
            raise _http_error(503, b"busy")
        hits = [{"_id": d, "_index": "entities-2026.01.02"} for d in ("e3", "e600", "e1100") if d in terms]
        return {"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}

    store = _store(reply)
    got = store.locate_canonical("entities", ids)
    check(got == {d: "entities-2026.01.02" for d in ("e3", "e600", "e1100")}, f"every chunk located: {got}")
    check(len(store._request.calls) == 4, f"3 chunks + 1 retry: {len(store._request.calls)}")

    for code in (429, 502):
        seen: list = []

        def once(_m, _p, _b, code=code, seen=seen):
            if not seen:
                seen.append(1)
                raise _http_error(code, b"x")
            return {"hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}

        check(_store(once).locate_canonical("entities", ["e1"]) == {}, f"HTTP {code} is retried once")


def run() -> int:
    for t in (test_batch_makes_one_lookup_per_family, test_failed_lookup_fails_the_family_only,
              test_place_many_without_locate, test_opensearch_wire_format,
              test_opensearch_incident_beside_its_graph, test_opensearch_truncated_page_falls_back, test_opensearch_errors,
              test_opensearch_transient_failure_retried_in_place):
        t()
    if FAILS:
        print(f"[FAIL] canonical locate: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("[OK] canonical locate (S7b F2): one placement lookup per family per batch, cache hits skip it, a failed "
          "lookup fails its family only, OpenSearch: one terms search per 500 ids, no _source, truncated page falls "
          "back per id, an incident is never taken for its graph, "
          "missing index is empty, one transient 429/5xx is retried in place, other errors raise")
    return 0


if __name__ == "__main__":
    sys.exit(run())
