"""Where a one-document-per-id record (entity, incident graph, incident) is written, and
where an alert or an event goes whose day may differ between two copies (:class:`LookupIndex`).

``router.route()`` proposes a day bucket from the record's own first-seen time.
That time is not stable enough to BE the location: WS-9 forgets an entity after
a silent horizon or a restart and then reports a later ``first_seen_ms``, a late
older alert can move it earlier, and an incident graph's oldest edge can change
the same way (so can an incident's ``first_seen``). Writing every version to the proposed
bucket would leave several documents under one id.

So a record stays where it already is: look the id up first (including the flat
``entities`` / ``incident-graphs`` indices written before S7b), and use the
proposed bucket only for an id that is stored nowhere. One exception: retention
deletes a whole bucket, so a record that is updated while its bucket is older than
``REHOME_AFTER_DAYS`` is written into today's bucket instead, and so is a new id
whose proposed bucket is already that old (a backfill). Reads prefer the
newest bucket; the old copy expires with its index. A bounded cache covers the
search backend's refresh delay (a document written milliseconds ago is not yet
searchable); it expires so that indexer replicas which raced on a new id converge
on the same copy, the one reads prefer.

Ids are unique across tenants by construction (WS-9 hashes the tenant into
``entity_id``, WS-8 prefixes ``incident_id`` with it), so the cross-tenant lookup
by id finds this tenant's record.

Alerts and late events (C17): an event dated outside the router's window is filed under a
reference day instead of its own. Another copy of it may already be stored under its own date
(it arrived while that date was still inside the window) or under an earlier reference day
(the sender repeated it); versions of one alert can differ in their date. The router marks
these with :class:`LookupIndex`, also when the date is close to the window's edge, and
``place`` keeps the id where it already is, in the same tenant and family. The cache covers
the time until a search sees a new document. An event well inside the window, the normal
case, costs no lookup.

No local imports: the storage backends use this module too.
"""
from __future__ import annotations

import re
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Mapping
from datetime import date, datetime, timezone

# Must stay below the min_index_age of ism-entities-365d / ism-incident-graphs-365d /
# ism-incidents-365d
# (tools/test_ism_coverage.py checks it).
REHOME_AFTER_DAYS = 330
CACHE_CAP = 50_000
CACHE_TTL_S = 300.0
_DATE_SUFFIX_RE = re.compile(r"-(\d{4}\.\d{2}\.\d{2})$")
# family -> the store method that finds one record by id
CANONICAL_FINDERS = {"entities": "find_entity", "incident-graphs": "find_incident_graph",
                     "incidents": "find_incident"}
_CANONICAL_FAMILIES = tuple(CANONICAL_FINDERS)


class LookupIndex(str):
    """The router's proposal for an alert or event that may already be stored on another day:
    ``place`` looks the id up first. A plain index name in every other respect."""

    __slots__ = ()


def dated_base(index_name: str) -> str:
    """An index name without its day suffix: tenant and family, for every family."""
    return _DATE_SUFFIX_RE.sub("", index_name)


def canonical_base(index_name: str) -> str | None:
    """For an entity, incident-graph or incident index, its name without the day bucket
    (``entities-acme-2026.01.02`` and the pre-S7b flat ``entities-acme`` both give
    ``entities-acme``). None for every other index."""
    if not index_name.startswith(_CANONICAL_FAMILIES):
        return None
    return _DATE_SUFFIX_RE.sub("", index_name)


def _family(base: str) -> str:
    """``entities``, ``incident-graphs`` or ``incidents`` for a canonical base (tenant part dropped)."""
    return next(f for f in _CANONICAL_FAMILIES if base.startswith(f))


def preferred_index(names: "list[str]") -> str:
    """Which copy counts if one id exists in several indices: the newest day
    bucket, and any bucket before the pre-S7b flat index. Reads and writes use the
    same choice."""
    def key(name: str) -> tuple[str, str]:
        m = _DATE_SUFFIX_RE.search(name)
        return (m.group(1) if m else "", name)
    return max(names, key=key)


def triaged_ms(alert: object) -> int:
    """When an analyst last triaged this alert (``triage.updated_at``, set by the triage API only;
    WS-4 sends every alert with ``triage: {"status": "new"}``). -1 for never."""
    triage = alert.get("triage") if isinstance(alert, dict) else None
    at = triage.get("updated_at") if isinstance(triage, dict) else None
    return at if isinstance(at, int) and not isinstance(at, bool) else -1


def preferred_copy(copies: "Mapping[str, object]") -> str:
    """:func:`preferred_index` for alerts and events, ``{index: document}``: an alert's copy that an
    analyst triaged (the latest, if several) counts before one that nobody touched. A second copy can
    exist after a shard was missing (INTERFACE.md, "Which day")."""
    latest = max(map(triaged_ms, copies.values()))
    return preferred_index([i for i, doc in copies.items() if latest < 0 or triaged_ms(doc) == latest])


def _today() -> date:
    return datetime.now(tz=timezone.utc).date()


def _expiring(index_name: str, today: date) -> bool:
    """True for a day bucket close enough to retention that a live record must
    leave it. The flat pre-S7b indices have no policy and never expire."""
    m = _DATE_SUFFIX_RE.search(index_name)
    if m is None:
        return False
    try:
        day = datetime.strptime(m.group(1), "%Y.%m.%d").date()
    except ValueError:
        return False
    return (today - day).days > REHOME_AFTER_DAYS


class CanonicalLocator:
    def __init__(self, *, cap: int = CACHE_CAP, ttl_s: float = CACHE_TTL_S, now_fn=time.monotonic,
                 today_fn=_today) -> None:
        self._today = today_fn
        self._cap = cap
        self._ttl_s = ttl_s
        self._now = now_fn
        self._cache: OrderedDict[tuple[str, str], tuple[str, float]] = OrderedDict()
        self._lock = threading.Lock()

    def place(self, store, index: str, doc_id: str) -> str:
        """The index to write ``doc_id`` into; ``index`` is the router's proposal.
        Anything that is not a canonical record is returned unchanged. A failing
        lookup raises, so the message is retried instead of forking the record."""
        base = canonical_base(index)
        if base is None:
            return index
        key = (base, doc_id)
        now = self._now()
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None and hit[1] > now:
                self._cache.move_to_end(key)
                return hit[0]
        found = getattr(store, CANONICAL_FINDERS[_family(base)])(doc_id)
        return self._settle(key, index, found[0] if found is not None else None, now)

    # What DatedLocator does differently: the key of an index, the lookup, the way out of an old bucket.
    def _base(self, index: str) -> str | None:
        return canonical_base(index)

    def _group(self, base: str) -> str:
        return _family(base)

    def _locate(self, store, group: str, doc_ids: "list[str]") -> "dict[str, str]":
        return store.locate_canonical(group, doc_ids)

    def _live(self, base: str, index: str) -> str:
        """Existing record in an expiring bucket, or a NEW id whose first-seen time is
        already that old (a backfill): either way, today's bucket."""
        return f"{base}-{self._today():%Y.%m.%d}" if _expiring(index, self._today()) else index

    def place_many(self, store, items: "list[tuple[str, str]]") -> list:
        """``place`` for a whole batch: one ``store.locate_canonical`` call per
        family for the ids the cache does not know (S7b follow-up F2), instead of
        one lookup per id. Returns one entry per item: the index, or the exception
        of its family's lookup. A failed lookup fails EVERY uncached item of that
        family, so two versions of one id always fail together (review F1)."""
        out: list = [None] * len(items)
        now = self._now()
        misses: dict[str, list[int]] = {}
        for n, (index, doc_id) in enumerate(items):
            base = self._base(index)
            if base is None:
                out[n] = index
                continue
            with self._lock:
                hit = self._cache.get((base, doc_id))
                if hit is not None and hit[1] > now:
                    self._cache.move_to_end((base, doc_id))
                    out[n] = hit[0]
                    continue
            misses.setdefault(self._group(base), []).append(n)
        for family, positions in misses.items():
            try:
                located = self._locate(store, family, [items[n][1] for n in positions])
            except Exception as exc:  # noqa: BLE001 - the caller leaves these unacked
                for n in positions:
                    out[n] = exc
                continue
            for n in positions:
                index, doc_id = items[n]
                # The first version of an id settles it; later versions in the batch
                # get the same index from the cache inside _settle.
                out[n] = self._settle((self._base(index) or index, doc_id), index,
                                      located.get(doc_id), now)
        return out

    def _settle(self, key: tuple[str, str], index: str, found_index: str | None, now: float) -> str:
        base = key[0]
        # Never follow an id into another tenant's family of indices.
        chosen = found_index if found_index is not None and self._base(found_index) == base else index
        chosen = self._live(base, chosen)
        with self._lock:
            current = self._cache.get(key)
            if current is not None and current[1] > now:
                return current[0]  # another worker thread (or version) placed it meanwhile
            self._cache[key] = (chosen, now + self._ttl_s)
            self._cache.move_to_end(key)
            while len(self._cache) > self._cap:
                self._cache.popitem(last=False)
        return chosen


class DatedLocator(CanonicalLocator):
    """The same for alerts and events (:class:`LookupIndex`), in a cache of their own so that
    a flood of late events cannot push entities out of theirs. Keyed by tenant and family
    (``events-common-acme``). An old one stays in its index: an alert holds the analyst's triage."""

    def _base(self, index: str) -> str | None:
        return dated_base(index)

    def _group(self, base: str) -> str:
        return base

    def _locate(self, store, group: str, doc_ids: "list[str]") -> "dict[str, str]":
        locate = getattr(store, "locate_dated", None)  # absent: not a StorageAdapter
        return locate(group, doc_ids) if callable(locate) else {}

    def _live(self, base: str, index: str) -> str:
        return index

    def found_at(self, index: str, doc_id: str) -> None:
        """The writer found ``doc_id`` in ``index``, not where ``place`` said: remember that instead."""
        key = (dated_base(index), doc_id)
        with self._lock:
            self._cache[key] = (index, self._now() + self._ttl_s)
            self._cache.move_to_end(key)
            while len(self._cache) > self._cap:
                self._cache.popitem(last=False)


class _Locators:
    def __init__(self) -> None:
        self.canonical = CanonicalLocator()
        self.dated = DatedLocator()


_LOCATORS: "weakref.WeakKeyDictionary[object, _Locators]" = weakref.WeakKeyDictionary()
_LOCATORS_LOCK = threading.Lock()


def _locators(store) -> _Locators:
    """One set of locators (one cache each) per store instance, shared by all worker threads."""
    with _LOCATORS_LOCK:
        found = _LOCATORS.get(store)
        if found is None:
            found = _LOCATORS[store] = _Locators()
        return found


def locator_for(store) -> CanonicalLocator:
    return _locators(store).canonical


def place(store, index: str, doc_id: str) -> str:
    if canonical_base(index) is not None:
        return locator_for(store).place(store, index, doc_id)
    if isinstance(index, LookupIndex):
        placed = _locators(store).dated.place_many(store, [(index, doc_id)])[0]
        if isinstance(placed, Exception):
            raise placed
        return placed
    return index


def found_at(store, index: str, doc_id: str) -> None:
    """Correct the memory of where an alert is; see DatedLocator.found_at."""
    _locators(store).dated.found_at(index, doc_id)


def place_many(store, items: "list[tuple[str, str]]") -> list:
    """``place`` for a batch of (proposed index, doc_id); see CanonicalLocator.place_many.
    A store without ``locate_canonical`` (not a StorageAdapter) is placed per item. Alerts and
    late events take one lookup per tenant and family; a failed one fails only them."""
    placed = _place_canonical(store, items)
    marked = {(dated_base(index), doc_id) for index, doc_id in items
              if isinstance(index, LookupIndex) and canonical_base(index) is None}
    if marked:
        # With every other copy of such an id in this batch: the store cannot know of that one yet.
        positions = [n for n, (index, doc_id) in enumerate(items) if (dated_base(index), doc_id) in marked]
        for n, index in zip(positions, _locators(store).dated.place_many(store, [items[n] for n in positions])):
            placed[n] = index
    return placed


def _place_canonical(store, items: "list[tuple[str, str]]") -> list:
    if not any(canonical_base(index) is not None for index, _ in items):
        return [index for index, _ in items]
    if not callable(getattr(store, "locate_canonical", None)):
        out: list = []
        for index, doc_id in items:
            try:
                out.append(place(store, index, doc_id))
            except Exception as exc:  # noqa: BLE001 - same contract as place_many
                out.append(exc)
        return out
    return locator_for(store).place_many(store, items)
