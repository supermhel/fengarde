"""Where a one-document-per-id record (entity, incident graph, incident) is written, and
where a document goes whose own date the router did not use (:class:`LateIndex`, below).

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

Late documents (C17): an event or alert dated outside the router's window is filed under a
reference day instead. The same id may already be stored under its own date (it arrived
before, while that date was still inside the window) or under an earlier reference day (the
sender repeated it). ``place`` looks for that copy, in the same tenant and family, and
returns its index. Documents filed under their own date, the normal case, cost no lookup.

No local imports: the storage backends use this module too.
"""
from __future__ import annotations

import re
import threading
import time
import weakref
from collections import OrderedDict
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


class LateIndex(str):
    """An index name whose day is the router's reference day, because the document's own date
    is missing or outside the window. A plain index name in every other respect."""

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
            base = canonical_base(index)
            if base is None:
                out[n] = index
                continue
            with self._lock:
                hit = self._cache.get((base, doc_id))
                if hit is not None and hit[1] > now:
                    self._cache.move_to_end((base, doc_id))
                    out[n] = hit[0]
                    continue
            misses.setdefault(_family(base), []).append(n)
        for family, positions in misses.items():
            try:
                located = store.locate_canonical(family, [items[n][1] for n in positions])
            except Exception as exc:  # noqa: BLE001 - the caller leaves these unacked
                for n in positions:
                    out[n] = exc
                continue
            for n in positions:
                index, doc_id = items[n]
                # The first version of an id settles it; later versions in the batch
                # get the same index from the cache inside _settle.
                out[n] = self._settle((canonical_base(index) or index, doc_id), index,
                                      located.get(doc_id), now)
        return out

    def _settle(self, key: tuple[str, str], index: str, found_index: str | None, now: float) -> str:
        base = key[0]
        # Never follow an id into another tenant's family of indices.
        chosen = found_index if found_index is not None and canonical_base(found_index) == base else index
        # Existing record in an expiring bucket, or a NEW id whose first-seen time is
        # already that old (a backfill): either way, today's bucket.
        if _expiring(chosen, self._today()):
            chosen = f"{base}-{self._today():%Y.%m.%d}"
        with self._lock:
            current = self._cache.get(key)
            if current is not None and current[1] > now:
                return current[0]  # another worker thread (or version) placed it meanwhile
            self._cache[key] = (chosen, now + self._ttl_s)
            self._cache.move_to_end(key)
            while len(self._cache) > self._cap:
                self._cache.popitem(last=False)
        return chosen


_LOCATORS: "weakref.WeakKeyDictionary[object, CanonicalLocator]" = weakref.WeakKeyDictionary()
_LOCATORS_LOCK = threading.Lock()


def locator_for(store) -> CanonicalLocator:
    """One locator (one cache) per store instance, shared by all worker threads."""
    with _LOCATORS_LOCK:
        found = _LOCATORS.get(store)
        if found is None:
            found = _LOCATORS[store] = CanonicalLocator()
        return found


def _locate_late(store, base: str, doc_ids: "list[str]") -> "dict[str, str]":
    """Where late documents of one tenant and family are already stored. No cache: the router
    gives both copies of one event the same index, so an event does not depend on the refresh
    delay of a search. A late ALERT does: two versions of it written within that delay (1 s by
    default) on the two sides of midnight UTC are stored twice."""
    locate = getattr(store, "locate_dated", None)
    return dict(locate(base, doc_ids)) if callable(locate) else {}


def place(store, index: str, doc_id: str) -> str:
    if canonical_base(index) is not None:
        return locator_for(store).place(store, index, doc_id)
    if isinstance(index, LateIndex):
        return _locate_late(store, dated_base(index), [doc_id]).get(doc_id, index)
    return index


def place_many(store, items: "list[tuple[str, str]]") -> list:
    """``place`` for a batch of (proposed index, doc_id); see CanonicalLocator.place_many.
    A store without ``locate_canonical`` (not a StorageAdapter) is placed per item. Late
    documents take one lookup per tenant and family; a failed one fails only them."""
    late: dict[str, list[int]] = {}
    for n, (index, _) in enumerate(items):
        if isinstance(index, LateIndex) and canonical_base(index) is None:
            late.setdefault(dated_base(index), []).append(n)
    placed = _place_canonical(store, items)
    for base, positions in late.items():
        try:
            located = _locate_late(store, base, [items[n][1] for n in positions])
        except Exception as exc:  # noqa: BLE001 - the caller leaves these unacked
            for n in positions:
                placed[n] = exc
            continue
        for n in positions:  # an id stored nowhere: its first version in the batch decides
            placed[n] = located.setdefault(items[n][1], items[n][0])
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
