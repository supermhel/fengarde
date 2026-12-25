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
import io
import json
import os
import sys
import urllib.error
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
from storage.opensearch import OpenSearchStore, PartialAnswer  # noqa: E402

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


class LaggyStore(BulkStore):
    """As OpenSearch: a search sees what was refreshed, a read or write by id sees everything."""

    def __init__(self):
        super().__init__()
        self.searchable: dict = {}

    def refresh(self):
        self.searchable = {i: dict(docs) for i, docs in self._indices.items()}

    def _search(self, fn, *args):
        live, self._indices = self._indices, self.searchable
        try:
            return fn(*args)
        finally:
            self._indices = live

    def locate_dated(self, base, doc_ids):
        return self._search(super().locate_dated, base, doc_ids)

    def find_alert_versioned(self, doc_id):
        return self._search(super().find_alert_versioned, doc_id)

    def find_entity(self, doc_id):
        return self._search(super().find_entity, doc_id)

    def find_incident_graph(self, doc_id):
        return self._search(super().find_incident_graph, doc_id)

    def find_incident(self, doc_id):
        return self._search(super().find_incident, doc_id)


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


def test_receipt_time_is_the_reference():
    """The router alone, without any lookup: whenever a late event is delivered again, the
    receipt time in the message picks the same index. WS-3's own clock would not."""
    for t in (NOW_MS - 90 * DAY, NOW_MS + 40 * DAY, None):
        for later in (0, 0.6, 3, 10, 60):
            with clock(later):
                got = router.route(event("e", t))[0]
            check(got == f"events-common-{day(NOW_MS)}", f"time={t}, delivered {later} days later: {got}")
    with clock(60):  # a date inside the window at receipt keeps its own day, too
        got = router.route(event("e", NOW_MS - 7 * DAY))[0]
        check(got == f"events-common-{day(NOW_MS - 7 * DAY)}", f"in-window event delivered 60 days later: {got}")


def test_repeat_at_the_edge_of_the_window():
    """Two copies of one record on two sides of the window's edge: one document, in either order,
    in one batch, in two, or one by one, also before a search can see the first copy."""
    old, ahead = NOW_MS - 7 * DAY, NOW_MS + DAY
    pairs = {  # (copy inside the window, copy outside it)
        "event, old": (event("x", old), event("x", old, received=NOW_MS + 30_000)),
        "event, ahead": (event("x", ahead), event("x", ahead, received=NOW_MS - 30_000)),
        "event, old, days apart": (event("x", old - DAY, received=NOW_MS - 6 * DAY), event("x", old - DAY)),
    }
    for make in (alert, incident, graph, entity):
        pairs[f"{make.__name__}, old"] = (make("x", old), make("x", old - 1))
        if make is not graph and make is not entity:  # those two ignore a date that far ahead
            pairs[f"{make.__name__}, ahead"] = (make("x", ahead), make("x", ahead + 1))
    for label, pair in pairs.items():
        for order in (pair, pair[::-1]):
            for create_only in ((True, False) if label.startswith("event") else (False,)):
                for how in ("one batch", "two batches", "one by one"):
                    if "days apart" in label and how != "one batch" and order != pair:
                        continue  # a late copy first and one well inside the window later: INTERFACE.md, "Which day"
                    canonical._LOCATORS.clear()
                    store = LaggyStore()
                    with clock():
                        if how == "one batch":
                            in_batches(store, order, create_only)
                        elif how == "two batches":
                            for d in order:
                                in_batches(store, [d], create_only)
                                if "days apart" in label:
                                    store.refresh()
                        else:
                            for d in order:
                                one_by_one(store, [d], create_only)
                                if "days apart" in label:
                                    store.refresh()
                    first = "inside" if order == pair else "outside"
                    check(len(where(store, "x")) == 1,
                          f"{label}, {first} first, {how}, create_only={create_only}: {where(store, 'x')}")


def test_margin_covers_hours_of_retries():
    """A sender that keeps retrying for five hours: the copies are on two sides of the edge, and
    the one stored first is the one outside the window. The margin (6 h) must cover that."""
    late = 5 * 3_600_000
    old, ahead = NOW_MS - 7 * DAY + late - 60_000, NOW_MS + DAY + 60_000
    for label, first, second in (
            ("old, first copy failed and is written after the repeat",
             event("x", old, received=NOW_MS + late), event("x", old)),
            ("ahead, repeated when its date is inside",
             event("x", ahead), event("x", ahead, received=NOW_MS + late))):
        for write in (one_by_one, in_batches):
            store = LaggyStore()
            with clock(late / DAY):
                write(store, [first])
                store.refresh()
                canonical._LOCATORS.clear()  # by search alone, as after a restart
                write(store, [second])
            check(len(where(store, "x")) == 1, f"{label}, {write.__name__}: {where(store, 'x')}")


def test_cache_of_alerts_and_late_events_is_bounded():
    """Its size: a flood of late events must not grow it for ever. Its age: another process may
    have stored the id elsewhere, so after the expiry the store is asked again."""
    store = LaggyStore()
    dated = canonical._locators(store).dated
    check((dated._cap, dated._ttl_s) == (canonical.CACHE_CAP, canonical.CACHE_TTL_S) == (50_000, 300.0),
          f"limits in use: {dated._cap} ids, {dated._ttl_s} s")
    dated._cap, now = 10, [0.0]
    dated._now = lambda: now[0]
    with clock():
        for write in (one_by_one, in_batches):
            write(store, [event(f"{write.__name__}{n}", NOW_MS - 50 * DAY) for n in range(40)])
            check(len(dated._cache) == 10, f"{write.__name__}: at most 10 ids kept, got {len(dated._cache)}")
        in_batches(store, [alert("a1", NOW_MS, n=1)])
        today, other = where(store, "a1")[0], f"alerts-{day(NOW_MS + DAY)}"
        store._indices[other] = {"a1": store._indices[today].pop("a1")}
        store.refresh()
        for at, expect in ((299.0, today), (301.0, other)):
            now[0] = at
            got = canonical.place_many(store, [(router.route(alert("a1", NOW_MS))[0], "a1")])
            check(got == [expect], f"after {at} s: {got}, expected {expect}")


def test_repeat_over_midnight():
    """12:00 plus half a day is midnight UTC; the search has not seen the first copy yet."""
    mid, old = NOW_MS + DAY // 2, NOW_MS - 90 * DAY
    cases = {
        "late event repeated by its sender": (event("x", old, received=mid - 1000), event("x", old, received=mid)),
        "event without a receipt time, normalized then scored":
            (event("x", old, received=None), event("x", old, received=None, score=7)),
        "late alert": (alert("x", old, n=1), alert("x", old, n=2)),
    }
    for label, (a, b) in cases.items():
        for write in (one_by_one, in_batches):
            canonical._LOCATORS.clear()
            store = LaggyStore()
            with clock(0.49999):
                write(store, [a], create_only="alert_id" not in a)
            with clock(0.50001):
                write(store, [b])
            check(len(where(store, "x")) == 1, f"{label}, {write.__name__}: {where(store, 'x')}")
    # two repeats from two days of receipt in one batch: the first decides
    store = LaggyStore()
    with clock(0.6):
        in_batches(store, [event("x", old, received=mid - 1000), event("x", old, received=mid)])
    check(where(store, "x") == [f"events-common-{day(mid - 1000)}"], f"one batch over midnight: {where(store, 'x')}")


def test_one_alert_with_many_dates():
    """The events behind one alert id can carry nine usable dates: still one alert, holding the
    last version and the analyst's triage, found by search (after a restart) or not."""
    versions = [alert("a1", NOW_MS - k * DAY, n=k) for k in range(-1, 8)]
    for write in (one_by_one, in_batches):
        for how in ("one batch", "separate", "restart"):
            canonical._LOCATORS.clear()
            store = LaggyStore()
            with clock():
                write(store, versions[:1])
                index = where(store, "a1")[0]
                store.index(index, "a1", {**store.get(index, "a1"), "triage": {"status": "closed"}})
                if how == "one batch":
                    write(store, versions[1:])
                for v in versions[1:] if how != "one batch" else ():
                    if how == "restart":
                        canonical._LOCATORS.clear()
                        store.refresh()
                    write(store, [v])
            kept = store.get(index, "a1")
            check(where(store, "a1") == [index] and kept.get("n") == 7 and kept["triage"] == {"status": "closed"},
                  f"{write.__name__}, {how}: {where(store, 'a1')} {kept}")


def test_old_alert_stays_in_its_index():
    """Unlike an entity, an alert is not moved out of an index close to its retention: the
    analyst's triage is on the stored copy."""
    index = f"alerts-{day(NOW_MS - 340 * DAY)}"
    for write in (one_by_one, in_batches):
        store = BulkStore()
        store.index(index, "a1", alert("a1", NOW_MS - 340 * DAY, triage={"status": "closed"}))
        with clock():
            write(store, [alert("a1", NOW_MS - 340 * DAY, n=2)])
        kept = store.get(index, "a1")
        check(where(store, "a1") == [index] and kept.get("n") == 2 and kept["triage"] == {"status": "closed"},
              f"{write.__name__}: {where(store, 'a1')} {kept}")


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
    """An alert dated ahead is stored under today; when its date has come the lookup
    finds the stored copy and updates it, so there is never a second one."""
    store = BulkStore()
    for later in (0, 40):
        with clock(later):
            one_by_one(store, [alert("a1", NOW_MS + 40 * DAY, n=later)])
    check(len(where(store, "a1")) == 1, f"one document: {where(store, 'a1')}")
    check(store.find_alert("a1")[1]["n"] == 40, "and the later version is stored, not skipped")


CLOSED = {"status": "closed", "note": "false positive", "updated_at": NOW_MS}


class ShardAway(BulkStore):
    """The state after two minutes without a shard: searches go on without the index ``away``. The
    shard comes back by itself after the placement lookup if ``returns`` is set."""

    def __init__(self, away, returns=False):
        super().__init__()
        self.away, self.returns = away, returns

    def _without(self, fn, *args):
        held = self._indices.pop(self.away, None) if self.away else None
        try:
            return fn(*args)
        finally:
            if held is not None:
                self._indices = {self.away: held, **self._indices}

    def locate_dated(self, base, doc_ids):
        found = self._without(super().locate_dated, base, doc_ids)
        if self.returns:
            self.away = None
        return found

    def find_alert_versioned(self, doc_id):
        return self._without(super().find_alert_versioned, doc_id)


def forget_places(store):
    """The 300 s memory is over (or WS-3 was restarted)."""
    canonical._locators(store).dated = canonical.DatedLocator()


def test_shard_returns_between_lookup_and_write():
    """The placement lookup went on without the shard, the write finds the alert on it: every version is
    written there, the triage stays, each has its leaf, and no wrong index stays in the memory."""
    old = f"alerts-{day(NOW_MS - 3 * DAY)}"
    for batch in (True, False):
        store, bus = ShardAway(old, returns=True), Bus()
        store.index(old, "a1", alert("a1", NOW_MS - 3 * DAY, n=1, triage=CLOSED))
        h = ws3.BatchIndexHandler(store, leaves=ws3.seal.LeafPublisher(bus))
        with clock():
            for n in (2, 3):
                doc = alert("a1", NOW_MS, n=n)
                if batch:
                    check(h.handle_batch([doc]) == [None], f"version {n} is acked")
                else:
                    h(doc)
                got = store.get(old, "a1")
                check(where(store, "a1") == [old] and got["n"] == n and got["triage"] == CLOSED,
                      f"batch={batch}: version {n} is stored where the alert is: {where(store, 'a1')}, {got}")
            check(canonical.place(store, router.route(alert("a1", NOW_MS))[0], "a1") == old,
                  f"batch={batch}: the memory names the right index")
        leaves = list(bus.consume(ws3.seal.LEAF_TOPIC, group="t"))
        check(len(leaves) == 2, f"batch={batch}: a leaf for each stored version, got {len(leaves)}")


def test_closed_alert_stays_closed_after_a_missing_shard():
    """The shard is away for the write too: a second copy without the triage appears. Once the shard is
    back, look-ups by id and later versions go to the copy the analyst closed."""
    old, new = f"alerts-{day(NOW_MS - 3 * DAY)}", f"alerts-{day(NOW_MS)}"
    for write in (one_by_one, in_batches):
        store = ShardAway(old)
        store.index(old, "a1", alert("a1", NOW_MS - 3 * DAY, n=1, triage=CLOSED))
        with clock():
            write(store, [alert("a1", NOW_MS, n=2)])
            check(where(store, "a1") == [old, new], f"two copies, as documented: {where(store, 'a1')}")
            store._indices = {new: store._indices[new], old: store._indices[old]}   # whichever comes first
            store.away = None
            check(store.find_alert("a1")[0] == old and store.find_alert_versioned("a1")[0] == old
                  and [a["triage"] for a in store.find_alerts(["a1"])] == [CLOSED],
                  f"{write.__name__}: the closed copy is found, {store.find_alert('a1')}")
            forget_places(store)
            write(store, [alert("a1", NOW_MS, n=3)])
            got = store.get(old, "a1")
            check(got["n"] == 3 and got["triage"] == CLOSED, f"{write.__name__}: later versions go there: {got}")
    copies: dict = {"alerts-2026.12.01": alert("a", 1, triage={"status": "new", "updated_at": 5}),
                    "alerts-2026.12.02": alert("a", 2, triage={"status": "closed", "updated_at": 6}),
                    "alerts-2026.12.03": alert("a", 3)}
    check(canonical.preferred_copy(copies) == "alerts-2026.12.02", "both triaged: the one triaged last")
    for odd in (None, "closed", {"updated_at": True}, {"updated_at": "9"}, {"updated_at": None}):
        check(canonical.triaged_ms({"triage": odd}) == -1, f"not a triage: {odd!r}")


def test_opensearch_prefers_the_triaged_copy():
    """The same on the OpenSearch requests: the sort of the look-ups by id, and the placement lookup."""
    asked: list = []

    def reply(_method, _path, body=None):
        asked.append(body)
        hits = [{"_id": "a1", "_index": "alerts-2026.12.20", "_source": {"triage": {"updated_at": 5}}},
                {"_id": "a1", "_index": "alerts-2026.12.23", "_source": {}},
                {"_id": "a2", "_index": "alerts-2026.12.20", "_source": {}},
                {"_id": "a2", "_index": "alerts-2026.12.23"}]
        return {"hits": {"total": {"value": 4, "relation": "eq"}, "hits": hits}}

    store = OpenSearchStore.__new__(OpenSearchStore)
    store._request = reply  # type: ignore[method-assign,assignment]
    check(store.locate_dated("alerts", ["a1", "a2"]) == {"a1": "alerts-2026.12.20", "a2": "alerts-2026.12.23"},
          "placement: the triaged copy, else the newest")
    check(asked[0]["_source"] == ["triage.updated_at"], f"only that field is fetched: {asked[0]['_source']}")
    asked.clear()
    store.find_alert("a1"), store.find_alert_versioned("a1"), store.find_alerts(["a1"])
    check([[next(iter(s)) for s in b["sort"]] for b in asked] == [["triage.updated_at", "time"]] * 3
          and all(s[k]["order"] == "desc" and s[k]["unmapped_type"] == "long" for b in asked for s in b["sort"] for k in s),
          f"by id: triaged last first, then newest: {[b['sort'] for b in asked]}")


def test_lookup_only_for_late_documents_and_never_across_tenants():
    store = BulkStore()
    with clock():
        normal = [NOW_MS - n * 1000 for n in range(50)] + [NOW_MS + 14 * 3_600_000, NOW_MS - 6 * DAY]
        in_batches(store, [event(f"e{n}", t) for n, t in enumerate(normal)])
        one_by_one(store, [event(f"f{n}", t) for n, t in enumerate(normal)])
        check(store.lookups == [], f"no lookup for an event filed by its own date: {store.lookups}")
        in_batches(store, [alert(f"a{n % 5}", NOW_MS) for n in range(50)])
        in_batches(store, [alert(f"a{n % 5}", NOW_MS) for n in range(50)])
        check(len(store.lookups) == 1 and store.lookups[0][0] == "alerts",
              f"alerts: one lookup for ids not seen lately, none for repeats: {store.lookups}")
        store.lookups.clear()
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
    for doc in (event("old", NOW_MS - 50 * DAY), alert("a", NOW_MS)):
        try:
            with clock():
                one_by_one(store, [doc])
            check(False, "one by one: the failed lookup reaches the caller")
        except OSError:
            pass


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


def test_opensearch_lookup_edge_cases():
    asked: list = []

    def crowded(_method, _path, body=None):
        ids = body["query"]["terms"]["_id"]
        asked.append(len(ids))
        if len(ids) > 2:  # more copies than one page shows, and the page hides one of them
            return {"hits": {"total": {"value": 9_999, "relation": "eq"},
                             "hits": [{"_id": "e0", "_index": "alerts-2026.01.01"}]}}
        hits = [{"_id": i, "_index": f"alerts-2026.12.0{int(i[1:]) + 1}"} for i in ids]
        return {"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}

    store = OpenSearchStore.__new__(OpenSearchStore)
    store._request = crowded  # type: ignore[method-assign,assignment]
    got = store.locate_dated("alerts", [f"e{n}" for n in range(8)])
    check(got == {f"e{n}": f"alerts-2026.12.0{n + 1}" for n in range(8)}, f"a cut page is asked again in halves: {got}")
    check(sorted(asked) == [2, 2, 2, 2, 4, 4, 8], f"halved until it fits: {asked}")

    def missing(_method, _path, _body=None):
        raise urllib.error.HTTPError("http://x", 404, "err", None,  # type: ignore[arg-type]
                                     io.BytesIO(b'{"error":{"type":"index_not_found_exception"}}'))

    store._request = missing  # type: ignore[method-assign,assignment]
    check(store.locate_dated("alerts", ["e1"]) == {}, "no index of the family yet: stored nowhere")


def test_partial_answers():
    """OpenSearch answers a search with HTTP 200 although a shard did not: the id may be on that
    shard. The lookup fails (the message waits) until a complete answer comes; if partial ones keep
    coming for two minutes (a shard lost for good), WS-3 goes on without that shard."""
    ok = {"total": 3, "successful": 3, "skipped": 0, "failed": 0}
    hits = {"total": {"value": 1, "relation": "eq"}, "hits": [{"_id": "e1", "_index": "alerts-2026.12.01"}]}
    partial = {"failed shard": {"_shards": {**ok, "failed": 1}},  # each sign on its own
               "shard without a copy": {"_shards": {**ok, "successful": 2}},
               "timed out": {"_shards": ok, "timed_out": True}}
    lookups = {"locate_dated": "alerts", "locate_canonical": "incidents"}
    for label, answer in partial.items():
        for method, family in lookups.items():
            store, now, replies, calls = OpenSearchStore.__new__(OpenSearchStore), [1000.0], [], []

            def request(_method, path, _body=None, calls=calls, replies=replies):
                calls.append(path)
                return {"hits": hits, **replies[min(len(calls), len(replies)) - 1]}

            def ask(*answers, calls=calls, replies=replies, store=store, method=method, family=family):
                calls.clear()
                replies[:] = answers
                try:
                    return getattr(store, method)(family, ["e1", "e2"])
                except Exception as exc:  # noqa: BLE001
                    return type(exc)

            store._request = request  # type: ignore[method-assign,assignment]
            store._clock = lambda now=now: now[0]  # type: ignore[method-assign,assignment]
            what, found = f"{label}, {method}", {"e1": "alerts-2026.12.01"}
            check(ask(answer, {"_shards": ok}) == found and len(calls) == 2, f"{what}: asked again at once, {calls}")
            for wait in (0, 60, 119):
                now[0] = 1000.0 + wait
                check(ask(answer) is PartialAnswer and len(calls) == 2, f"{what}: fails after {wait} s, {calls}")
            now[0] = 1121.0
            check(ask(answer) == found and len(calls) == 2, f"{what}: goes on after two minutes, {calls}")
            check(ask(answer, {"_shards": ok}) == found and len(calls) == 2, f"{what}: but asks again first, {calls}")
            now[0] = 1240.0
            check(ask({"_shards": ok}) == found and ask(answer) == found, f"{what}: a complete answer ends nothing")
            now[0] = 1360.0
            check(ask(answer) is PartialAnswer, f"{what}: a new wait after two minutes without a partial answer")
            now[0] = 1360.0 + 119
            check(ask({"_shards": ok}) == found and ask(answer) is PartialAnswer, f"{what}: which is as long")
            now[0] = 1360.0 + 120
            check(ask({"_shards": ok}) == found and ask(answer) == found,
                  f"{what}: complete answers in between do not prolong it")
    # through the daemon's batch path: nothing is written, the message stays unacked
    store = OpenSearchStore.__new__(OpenSearchStore)
    store._request = lambda *_a: {"hits": {"hits": []}, **partial["failed shard"]}  # type: ignore[method-assign,assignment]
    with clock():
        got = canonical.place_many(store, [(router.route(alert("a1", NOW_MS))[0], "a1"), ("events-common-2026.12.23", "e")])
    check(isinstance(got[0], PartialAnswer) and got[1] == "events-common-2026.12.23", f"only the alert waits: {got}")
    check(isinstance(got[0], TimeoutError), "a kind of 'no answer in time', which is what it is to whoever judges it")


def test_partial_answers_do_not_use_up_the_deliveries():
    """One alert through the real batch handler, tried again every 60 s, five times: how often a runner that
    counts each try as a delivery would. The real runner lets it wait and counts nothing
    (test_store_outage.py). ``shards(t)``: what OpenSearch answers t seconds in."""
    def deliver(shards, first=0, other_alerts=False):
        """When the alert is stored (None = not in five tries) and how each delivery ended."""
        canonical._LOCATORS.clear()
        now, log = [float(first)], []

        class Store(OpenSearchStore):
            def __init__(self):
                self._clock = lambda: now[0]  # type: ignore[method-assign,assignment]
                self.timeout = 10.0

            def _request(self, method, path, body=None):
                answer = shards(now[0])
                if answer == "down":
                    raise ConnectionRefusedError("down")
                return {"_shards": {"total": 90, "successful": 89 if answer == "partial" else 90, "failed": 0},
                        "hits": {"total": {"value": 0}, "hits": []}}

            def mget_versioned(self, keys):
                return {}

            def bulk_write(self, ops):
                return [{"status": 201} for _ in ops]

        handler = ws3.BatchIndexHandler(Store(), retries=0)

        def send(aid):
            with clock():
                return handler.handle_batch([alert(aid, NOW_MS)])[0]

        for n in range(5):
            now[0] = first + 60.0 * n
            result = send("a1")
            log.append(type(result).__name__ if result else "stored")
            if result is None:
                return now[0] - first, log
            if other_alerts:
                now[0] += 30
                check(send(f"other{n}") is None, f"the other alert is stored, {log}")
        return None, log

    # a shard that answers now and then: partial for this alert each time, complete for others in between
    at, log = deliver(lambda t: "partial" if t % 60 == 0 else "complete", other_alerts=True)
    check(at == 120, f"complete answers for other alerts do not prolong the wait: {at}, {log}")
    at, log = deliver(lambda t: "partial")
    check(at == 120, f"a shard lost for good: {at}, {log}")
    at, log = deliver(lambda t: "partial" if t < 60 else "complete")
    check(at == 60, f"a short outage: stored with a complete answer, {at}, {log}")

    # each outage gets its own wait, also when no complete answer was seen in between
    for between, gap in (("complete", 3600), ("down", 240)):
        store, now = OpenSearchStore.__new__(OpenSearchStore), [0.0]
        store._clock = lambda now=now: now[0]  # type: ignore[method-assign,assignment]
        store._request = lambda *_a, now=now, between=between, gap=gap: {  # type: ignore[method-assign,assignment]
            "_shards": {"total": 2, "successful": 2 if between == "complete" and 60 < now[0] < gap else 1},
            "hits": {"hits": []}}
        waits = []
        for now[0] in (0, 60, *((100,) if between == "complete" else ()), gap, gap + 60, gap + 120):
            try:
                store.locate_dated("alerts", ["a1"])
                waits.append("ok")
            except PartialAnswer:
                waits.append("waits")
        check(waits[-3:] == ["waits", "waits", "ok"], f"{between} for {gap} s, then partial again: {waits}")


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
