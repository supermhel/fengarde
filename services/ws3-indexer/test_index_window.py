"""C17: which day index a document goes into is limited in ONE place (``router._day_index``),
whatever date its sender put on it.

Proves, on the real write paths (single, batch, ``run()``):
  * many made-up dates end in a small, fixed number of indices, for every family
    (events, alerts, incidents, incident graphs, entities);
  * the same message delivered again days later, and the same record sent again with a new
    receipt time, stay ONE document;
  * nothing is lost and the sender's date is kept: an old event is found by its id and by its
    own time;
  * a late document's lookup never follows an id into another tenant or family.

Zero-infra (MemoryStore; a fake transport for the OpenSearch request).
Run: python services/ws3-indexer/test_index_window.py
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"
os.environ.pop("WS3_INDEX_PAST_DAYS", None)

import canonical  # noqa: E402
import main as ws3  # noqa: E402
import router  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
from storage.opensearch import OpenSearchStore  # noqa: E402

from shared.bus import Bus  # noqa: E402

DAY = 86_400_000
NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
NOW_MS = int(NOW.timestamp() * 1000)
PER_FAMILY = 9  # 7 days back, the day itself, 1 day ahead
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


@contextlib.contextmanager
def clock(days: float = 0):
    """WS-3's wall clock at NOW + ``days`` (router and canonical)."""
    at = NOW + timedelta(days=days)

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return at if tz is not None else at.replace(tzinfo=None)

    with mock.patch.object(router, "datetime", Frozen), mock.patch.object(canonical, "datetime", Frozen):
        yield


def day(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y.%m.%d")


def event(eid, t, received=NOW_MS, tenant="default", sector="common", **siem):
    e = {"time": t, "class_uid": 3002, "activity_id": 1,
         "siem": {"sector": sector, "ingest_id": eid, "tenant": tenant, **siem}}
    if received is not None:
        e["siem"]["received_ms"] = received
    return e


def alert(aid, t, tenant="default", **extra):
    return {"alert_id": aid, "time": t, "rule_title": "r", "tenant_id": tenant, "triage": {"status": "new"}, **extra}


def incident(iid, first, tenant="default", **extra):
    return {"incident_id": iid, "tenant_id": tenant, "entity_type": "ip", "entity_value": "203.0.113.5",
            "first_seen": first, "last_seen": NOW_MS, "member_alert_ids": ["a"], **extra}


def graph(iid, ts):
    return {"version": 2, "incident_id": iid, "tenant_id": "default", "nodes": [], "edges": [{"ts_ms": ts}]}


def entity(eid, first):
    return {"entity_id": eid, "entity_type": "ip", "tenant_id": "default", "entity_value": "x",
            "first_seen_ms": first, "last_seen_ms": first}


class BulkStore(MemoryStore):
    """MemoryStore with the daemon's bulk write (create-only and conditional writes included)."""

    def __init__(self):
        super().__init__()
        self.lookups: list = []

    def locate_dated(self, base, doc_ids):
        self.lookups.append((base, len(doc_ids)))
        return super().locate_dated(base, doc_ids)

    def mget_versioned(self, keys):
        got = {k: self.get_versioned(*k) for k in keys}
        return {k: v for k, v in got.items() if v is not None}

    def bulk_write(self, items):
        out = []
        for op, index, doc_id, doc, version in items:
            if version is not None:
                out.append({"status": 200 if self.index_cas(index, doc_id, doc, version) else 409})
            elif op == "create":
                out.append({"status": 201 if self.index_if_absent(index, doc_id, doc) else 409})
            else:
                self.index(index, doc_id, doc)
                out.append({"status": 200})
        return out


def one_by_one(store, docs, create_only=False):
    for d in docs:
        ws3.index_doc(store, copy.deepcopy(d), create_only=create_only)


def in_batches(store, docs, create_only=False):
    h = ws3.BatchIndexHandler(store, create_only=create_only)
    results = h.handle_batch([copy.deepcopy(d) for d in docs])
    check(results == [None] * len(docs), f"batch: every message is acked, got {set(map(repr, results))}")


def names(store, prefix):
    return sorted(i for i in store.indices() if i.startswith(prefix))


def where(store, doc_id):
    return sorted(i for i, docs in store._indices.items() if doc_id in docs)


MADE_UP = [NOW_MS - n * DAY for n in range(0, 9000, 3)] + [NOW_MS + n * DAY for n in range(1, 3000, 3)]


def test_made_up_dates_make_few_indices():
    families = {
        "events-common-": lambda n, t: event(f"e{n}", t),
        "events-bank-": lambda n, t: event(f"b{n}", t, sector="bank"),
        "events-dc-acme-": lambda n, t: event(f"d{n}", t, sector="datacenter", tenant="acme"),
        "alerts-": lambda n, t: alert(f"a{n}", t),
        "incidents-": lambda n, t: incident(f"i{n}", t),
        "incident-graphs-": lambda n, t: graph(f"g{n}", t),
        "entities-": lambda n, t: entity(f"u{n}", t),
    }
    for write in (one_by_one, in_batches):
        for prefix, make in families.items():
            canonical._LOCATORS.clear()
            store = BulkStore()
            with clock():
                write(store, [make(n, t) for n, t in enumerate(MADE_UP)])
            got = names(store, "")
            check(len(got) <= PER_FAMILY and all(i.startswith(prefix) for i in got),
                  f"{write.__name__} {prefix}: {len(MADE_UP)} made-up dates -> {len(got)} indices, at most {PER_FAMILY}")
            check(sum(store.count(i) for i in got) == len(MADE_UP), f"{write.__name__} {prefix}: nothing is lost")


def test_bound_over_several_days_of_receipt():
    """At most N + 8 indices per family after N days of receipt, and all nine days are usable."""
    store = BulkStore()
    for d in range(4):
        r = NOW_MS + d * DAY
        with clock(d):
            in_batches(store, [event(f"e{d}-{n}", r + n * DAY // 2, received=r) for n in range(-60, 60)])
    check(names(store, "events-") == [f"events-common-{day(NOW_MS + n * DAY)}" for n in range(-7, 5)],
          f"4 days of receipt -> 12 indices: {names(store, 'events-')}")


def test_window_edges():
    for t, own in ((NOW_MS - 7 * DAY, True), (NOW_MS - 7 * DAY - 1, False),
                   (NOW_MS + DAY, True), (NOW_MS + DAY + 1, False)):
        for made in (event("e", t), alert("a", t), incident("i", t), graph("g", t), entity("u", t)):
            with clock():
                got = router.route(made)[0]
            check(got.endswith(day(t) if own else day(NOW_MS)), f"{t - NOW_MS} ms from the reference: {got}")


def test_redelivery_days_later_same_index():
    """The same message again, whatever WS-3's clock says: same index, one document."""
    cases = {"recent": NOW_MS - 2 * DAY, "edge": NOW_MS - 7 * DAY, "old": NOW_MS - 90 * DAY, "future": NOW_MS + 40 * DAY}
    for label, t in cases.items():
        for write in (one_by_one, in_batches):
            store = BulkStore()
            for later in (0, 0.6, 3, 10, 60):
                with clock(later):
                    write(store, [event("e1", t)], create_only=True)
                    write(store, [event("e1", t, score=70)])
            check(len(where(store, "e1")) == 1, f"event {label} {write.__name__}: one document, {where(store, 'e1')}")
            check(store.find_events(["e1"])[0]["siem"].get("score") == 70, f"event {label}: the scored copy is kept")
            if label == "future":
                continue  # an alert has no receipt time: see test_alert_that_turns_recent
            for make, i in ((alert, "a1"), (incident, "i1"), (graph, "g1"), (entity, "u1")):
                canonical._LOCATORS.clear()
                store = BulkStore()
                for later in (0, 0.6, 3, 10, 60):
                    canonical._LOCATORS.clear()  # a restarted indexer
                    with clock(later):
                        write(store, [make(i, t)])
                check(len(where(store, i)) == 1,
                      f"{make.__name__} {label} {write.__name__}: one document, {where(store, i)}")


def test_record_sent_again_days_later():
    """A sender repeats a batch under its idempotency key: same id, NEW receipt time."""
    for label, t in (("recent", NOW_MS - 2 * DAY), ("old", NOW_MS - 90 * DAY)):
        for write in (one_by_one, in_batches):
            store = BulkStore()
            for later in (0, 1, 10):
                with clock(later):
                    write(store, [event("e1", t, received=NOW_MS + later * DAY)], create_only=True)
                    write(store, [event("e1", t, received=NOW_MS + later * DAY, score=1)])
            check(len(where(store, "e1")) == 1, f"{label} {write.__name__}: one document, {where(store, 'e1')}")
    with clock(10):  # run(), the batch/tooling path
        store, bus = BulkStore(), Bus()
        store.index(f"events-common-{day(NOW_MS - 2 * DAY)}", "e1", event("e1", NOW_MS - 2 * DAY))
        bus.produce("scored.events", key="k", payload=event("e1", NOW_MS - 2 * DAY, received=NOW_MS + 10 * DAY))
        ws3.run(bus, store, leaves=False)
        check(len(where(store, "e1")) == 1, f"run(): one document, {where(store, 'e1')}")


def test_old_events_are_kept_and_found():
    old = event("old", NOW_MS - 90 * DAY, clock_skew_ms=-90 * DAY)
    store = MemoryStore()
    with clock():
        one_by_one(store, [old, event("new", NOW_MS)])
    check(where(store, "old") == [f"events-common-{day(NOW_MS)}"], f"filed under the day of receipt: {where(store, 'old')}")
    got = store.find_events(["old"])
    check(got == [old], "the stored event is what arrived: the sender's date is not rewritten")
    check([e["siem"]["ingest_id"] for e in store.dashboard_hits("events", gte_ms=NOW_MS - 91 * DAY)] == ["new", "old"],
          "a search back to its own date finds it, sorted by its own date")
    check([e["siem"]["ingest_id"] for e in store.dashboard_hits("events", gte_ms=NOW_MS - DAY)] == ["new"],
          "a search of the day of receipt does not: `time` stays the sender's date")


def test_unusable_dates():
    with clock():
        today = f"events-common-{day(NOW_MS)}"
        for t in (None, 0, 1, -1, 2 ** 60, 1e300, 10 ** 400):  # no date, or one no calendar can name
            check(router.route(event("e", t))[0] == today, f"time={t!r}: filed under the day of receipt, not refused")
        for t in ("soon", [1], float("nan"), float("inf")):
            try:
                router.route(event("e", t))
                check(False, f"time={t!r} breaks the contract and is refused")
            except ValueError:
                pass
        # no usable receipt time (a message from an older WS-2, or another producer): WS-3's own clock is used
        for r in (None, 0, "x", True, NOW_MS + 90 * DAY):
            check(router.route(event("e", NOW_MS - 400 * DAY, received=r))[0] == today, f"received_ms={r!r}: today")
            check(router.route(event("e", NOW_MS - DAY, received=r))[0] == f"events-common-{day(NOW_MS - DAY)}",
                  f"received_ms={r!r}: a recent date is kept")


def test_growing_alert_and_incident_across_midnight():
    """A device with a wrong clock: later versions of the record land in the stored one."""
    for write in (one_by_one, in_batches):
        canonical._LOCATORS.clear()
        store = BulkStore()
        with clock():
            write(store, [alert("a1", NOW_MS - 900 * DAY, n=1), incident("i1", NOW_MS - 900 * DAY, n=1)])
            index = where(store, "a1")[0]
            store.index(index, "a1", {**store.get(index, "a1"), "triage": {"status": "closed"}})
        canonical._LOCATORS.clear()
        with clock(1):
            write(store, [alert("a1", NOW_MS - 900 * DAY, n=2), incident("i1", NOW_MS - 900 * DAY - 5, n=2)])
        check(len(where(store, "a1")) == 1 and store.find_alert("a1")[1].get("n") == 2
              and store.find_alert("a1")[1]["triage"] == {"status": "closed"},
              f"{write.__name__}: the alert is updated where it is, triage kept: {where(store, 'a1')}")
        check(len(where(store, "i1")) == 1 and store.find_incident("i1")[1].get("n") == 2,
              f"{write.__name__}: so is the incident: {where(store, 'i1')}")


def test_alert_that_turns_recent():
    """An alert dated ahead is stored under today; when its date has come the drift check in
    main.py still finds the stored copy, so there is never a second one."""
    store = BulkStore()
    for later in (0, 40):
        with clock(later):
            one_by_one(store, [alert("a1", NOW_MS + 40 * DAY)])
    check(len(where(store, "a1")) == 1, f"one document: {where(store, 'a1')}")


def test_lookup_only_for_late_documents_and_never_across_tenants():
    store = BulkStore()
    with clock():
        in_batches(store, [event(f"e{n}", NOW_MS - n * 1000) for n in range(50)] + [alert("a", NOW_MS)])
        check(store.lookups == [], f"no lookup for a document filed by its own date: {store.lookups}")
        in_batches(store, [event(f"o{n}", NOW_MS - 50 * DAY) for n in range(50)])
        check(store.lookups == [("events-common", 50)], f"one lookup per batch and family: {store.lookups}")
    store = BulkStore()
    with clock():
        for tenant in ("acme", "acme-x", "default"):
            in_batches(store, [event("same", NOW_MS - DAY, tenant=tenant)])
        in_batches(store, [event("same", NOW_MS - DAY, sector="bank")])
    with clock(30):
        late = NOW_MS + 30 * DAY
        in_batches(store, [event("same", NOW_MS - DAY, received=late, tenant="acme", v=2)])
        in_batches(store, [event("same", NOW_MS - DAY, received=late, tenant="globex", v=3)])
    d = day(NOW_MS - DAY)
    check(where(store, "same") == sorted([f"events-common-{d}", f"events-common-acme-{d}", f"events-common-acme-x-{d}",
                                          f"events-bank-{d}", f"events-common-globex-{day(late)}"]),
          f"an id is only followed inside its own tenant and family: {where(store, 'same')}")
    check(store.get(f"events-common-acme-{d}", "same")["siem"].get("v") == 2, "acme's own copy was updated")


def test_failed_lookup_leaves_the_late_message_unacked():
    class Down(BulkStore):
        def locate_dated(self, base, doc_ids):
            raise OSError("search backend away")

    store = Down()
    with clock():
        results = ws3.BatchIndexHandler(store).handle_batch([event("old", NOW_MS - 50 * DAY), event("new", NOW_MS)])
    check(isinstance(results[0], OSError) and results[1] is None, f"only the late one waits for redelivery: {results}")
    check(where(store, "old") == [] and len(where(store, "new")) == 1, "and it is not written meanwhile")


def test_setting():
    t = NOW_MS - 90 * DAY
    for value, own in (("100", True), (" 90 ", True), ("89", False), ("", False), ("0", False), ("-5", False),
                       ("401", False), ("9" * 5000, False), ("many", False)):
        with mock.patch.dict(os.environ, {"WS3_INDEX_PAST_DAYS": value}), clock():
            for made in (event("e", t), alert("a", t), incident("i", t)):
                got = router.route(made)[0]
                check(got.endswith(day(t) if own else day(NOW_MS)), f"WS3_INDEX_PAST_DAYS={value[:9]!r}: {got}")


def test_opensearch_request():
    calls: list = []

    def reply(method, path, body=None):
        calls.append((method, path, body))
        ids = body["query"]["terms"]["_id"]
        hits = [{"_id": "e1", "_index": i} for i in (
            "events-common-2026.10.01", "events-common-2026.11.01", "events-common-acme-2026.12.01",
            "events-common-legacy")] if "e1" in ids else []
        return {"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}

    store = OpenSearchStore.__new__(OpenSearchStore)  # bypass __init__'s real HTTP setup
    store._request = reply  # type: ignore[method-assign,assignment]
    got = store.locate_dated("events-common", [f"e{n}" for n in range(600)] + ["e1"])
    check(got == {"e1": "events-common-2026.11.01"}, f"the newest copy of this tenant and family: {got}")
    check([(m, p) for m, p, _ in calls] == [("POST", "/events-common-*/_search")] * 2, f"requests: {calls[0][:2]}")
    check(calls[0][2]["_source"] is False and len(calls[0][2]["query"]["terms"]["_id"]) == 500, "500 ids, no _source")


def _load_ws2():
    path = SERVICES / "ws2-normalization" / "main.py"
    spec = importlib.util.spec_from_file_location("ws2_main_under_test", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_source_through_ws2():
    """The real WS-2 on its own sample of every source, dated by the sender: whatever date the
    record carries, the event brings WS-1's receipt time and lands inside the window."""
    ws2 = _load_ws2()
    samples = json.loads((SERVICES / "ws2-normalization" / "mocks" / "raw_samples.json").read_text(encoding="utf-8"))
    store, seen = MemoryStore(), set()
    with clock():
        for n, s in enumerate(samples["samples"]):
            s = copy.deepcopy(s)
            s["meta"] = {**(s.get("meta") or {}), "received_at": NOW_MS // 1000, "ingest_id": f"s{n}"}
            e, errors = ws2.normalize_one(s)
            check(e is not None and not errors, f"{s['source_type']}: sample normalizes, {errors}")
            if e is None:
                continue
            seen.add(s["source_type"])
            check(e["siem"].get("received_ms") == NOW_MS, f"{s['source_type']}: WS-2 stamps the receipt time")
            ws3.index_doc(store, e)
    allowed = {day(NOW_MS + n * DAY) for n in range(-7, 2)}
    check(all(i.rsplit("-", 1)[1] in allowed for i in store.indices()), f"indices: {store.indices()}")
    check(sum(store.count(i) for i in store.indices()) == len(samples["samples"]), "every sample is stored")
    check(len(seen) >= 8, f"sources covered: {sorted(seen)}")


def main() -> int:
    for name, t in list(globals().items()):
        if name.startswith("test_"):
            canonical._LOCATORS.clear()
            t()
    if FAILS:
        print(f"[FAIL] index window: {len(FAILS)} problem(s)")
        for f in FAILS[:40]:
            print("  -", f)
        return 1
    print("[OK] index window: made-up dates -> at most 9 indices per family (N + 8 after N days), redelivery and a "
          "re-sent record days later stay one document, old events kept with their own date and found by it, "
          "late lookups stay in their tenant, setting, OpenSearch request, every WS-2 sample source")
    return 0


if __name__ == "__main__":
    sys.exit(main())
