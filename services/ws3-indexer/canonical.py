"""Where a one-document-per-id record (entity, incident graph) is written.

``router.route()`` proposes a day bucket from the record's own first-seen time.
That time is not stable enough to BE the location: WS-9 forgets an entity after
a silent horizon or a restart and then reports a later ``first_seen_ms``, a late
older alert can move it earlier, and an incident graph's oldest edge can change
the same way. Writing every version to the proposed bucket would leave several
documents under one id.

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

No local imports: the storage backends use this module too.
"""
from __future__ import annotations

import re
import threading
import time
import weakref
from collections import OrderedDict
from datetime import date, datetime, timezone

# Must stay below the min_index_age of ism-entities-365d / ism-incident-graphs-365d
# (tools/test_ism_coverage.py checks it).
REHOME_AFTER_DAYS = 330
CACHE_CAP = 50_000
CACHE_TTL_S = 300.0
_DATE_SUFFIX_RE = re.compile(r"-(\d{4}\.\d{2}\.\d{2})$")
_CANONICAL_FAMILIES = ("incident-graphs", "entities")


def canonical_base(index_name: str) -> str | None:
    """For an entity or incident-graph index, its name without the day bucket
    (``entities-acme-2026.01.02`` and the pre-S7b flat ``entities-acme`` both give
    ``entities-acme``). None for every other index."""
    if not index_name.startswith(_CANONICAL_FAMILIES):
        return None
    return _DATE_SUFFIX_RE.sub("", index_name)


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
        find = store.find_entity if base.startswith("entities") else store.find_incident_graph
        found = find(doc_id)
        # Never follow an id into another tenant's family of indices.
        chosen = found[0] if found is not None and canonical_base(found[0]) == base else index
        # Existing record in an expiring bucket, or a NEW id whose first-seen time is
        # already that old (a backfill): either way, today's bucket.
        if _expiring(chosen, self._today()):
            chosen = f"{base}-{self._today():%Y.%m.%d}"
        with self._lock:
            current = self._cache.get(key)
            if current is not None and current[1] > now:
                return current[0]  # another worker thread placed it meanwhile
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


def place(store, index: str, doc_id: str) -> str:
    if canonical_base(index) is None:
        return index
    return locator_for(store).place(store, index, doc_id)
