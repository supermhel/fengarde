"""The incidents related to one incident, worked out when somebody opens it.

Owner decision 2026-12-25 ("show, don't store"), option 1 of
docs/design/proposals/2026-10-01-ws8-campaign-view.md: nothing is written, no
topic and no index mapping changes. ``GET /incidents/{id}`` returns what
:func:`related` returns next to the stored incident.

RULE
    Two incidents are related when they share at least one member alert, directly
    or over a chain of such incidents (``shared.campaigns.link_campaigns``, the
    same function the evaluation harness uses). Sharing only an address or a
    user is not enough. "Related" says nothing about cause and changes no
    severity.

ALL MEMBERS, NOT ONLY THE LISTED ONES
    An incident lists its newest 200 alerts of the last 24 hours. WS-8 records
    every alert that leaves (``incident.members``), so the members of an incident
    are its list plus those records, and both are searched, on both sides.

HOW IT READS
    It does not load the tenant's incidents. It asks the store for incidents of
    the SAME tenant that hold one of the known member alerts, then does the same
    for the new ones, until nothing new comes. The cost follows the number of
    related incidents and their alerts, not the number of stored incidents.

TENANT
    The tenant is part of every store query, so an incident of another tenant is
    never read: neither its id nor a count can appear, and it cannot use up a
    limit either. ``link_campaigns`` then checks the tenant a second time. An
    incident without a tenant has no related incidents.

LIMITS, AND THE ANSWER SAYS WHEN ONE CUTS
    ``related_incidents_cut`` lists why the list may be incomplete:

    - ``max_incidents``: more than :data:`MAX_RELATED` are related. The nearest
      ones are kept, and within one step the newest.
    - ``max_searches``: a very long chain needed more than :data:`MAX_SEARCHES`
      store queries.
    - ``max_alerts``: the incidents have more alerts than are looked at.
    - ``max_time``: the time for one answer was used up, or too many people asked
      at the same moment (:data:`MAX_PARALLEL`).
    - ``member_list_cut``: the opened or a related incident lost alerts, and it is
      not certain that each has a record (``members_recorded``; an incident of a
      WS-8 before the records: ``truncated``).
    - ``member_list_aged``: such an old incident spans more than the correlation
      horizon, so it has probably lost its oldest alerts (:func:`_aged`).
    - ``unrecorded_incidents``: another incident of the same tenant and period lost
      alerts without a certain record. If one of them was shared, the link is not found.

    Still not visible: an incident from before the records that lost alerts by age
    only, seen from the other side; and a record that never reached the store
    (contracts/bus-topics.md, "Incident members").
"""
from __future__ import annotations

import threading
import time

from shared.campaigns import link_campaigns, prefer_version

MAX_RELATED = 100
MAX_SEARCHES = 80
MAX_ALERTS = 25000
ALERTS_PER_SEARCH = 3000   # an alert sits in at most three tracks: the records of one search stay below RECORDS_PER_SEARCH
RECORDS_PER_SEARCH = 9999  # OpenSearch gives at most 10,000 hits; the last one shows that there were more
SHARED_ALERTS_SHOWN = 20
MAX_SECONDS = 3.0          # nginx waits 15 s; a search that has begun is not stopped
MAX_PARALLEL = 4           # answers worked out at the same time; the store also serves the pipeline

_FIELDS = ("incident_id", "entity_type", "entity_value", "first_seen", "last_seen", "tactics", "severity",
           "member_count")
_SLOTS = threading.BoundedSemaphore(MAX_PARALLEL)


class _Stop(Exception):
    """A limit ends the search; what was found so far is the answer."""


def _alerts(incident: dict) -> set[str]:
    ids = incident.get("member_alert_ids")
    return {a for a in ids if isinstance(a, str) and a} if isinstance(ids, list) else set()


def _aged(incident: dict) -> bool:
    """True when ``incident`` spans more than the correlation horizon.

    WS-8's horizon is a setting of WS-8, but the incident id carries it: the id
    ends in ``first_seen // horizon``. That gives the horizon to within a few
    seconds for 24 h; the lower end is taken, so an error only warns too early."""
    first, last = incident.get("first_seen"), incident.get("last_seen")
    bucket = str(incident.get("incident_id")).rpartition(":")[2]
    if not isinstance(first, int) or not isinstance(last, int) or not (bucket.isascii() and bucket.isdigit()):
        return False
    return int(bucket) > 0 and last - first > first // (int(bucket) + 1)


def _lost(incident: dict) -> set[str]:
    """Why alerts of this incident may be missing from its list and from the records."""
    left = incident.get("members_left")
    if isinstance(left, bool):          # a WS-8 that records what leaves
        return {"member_list_cut"} if left and incident.get("members_recorded") is not True else set()
    return ({"member_list_cut"} if incident.get("truncated") else set()) | ({"member_list_aged"} if _aged(incident) else set())


class _Search:
    def __init__(self, store, incident: dict, tenant: str, deadline: float) -> None:
        self.store, self.tenant, self.deadline = store, tenant, deadline
        self.docs: dict[str, dict] = {incident["incident_id"]: incident}
        self.members: dict[str, set[str]] = {incident["incident_id"]: _alerts(incident)}
        self.cut: set[str] = set()
        self.searches = 0

    def _ask(self, fn, *a, **k):
        if self.searches == MAX_SEARCHES:
            self.cut.add("max_searches")
            raise _Stop
        if time.monotonic() > self.deadline:
            self.cut.add("max_time")
            raise _Stop
        self.searches += 1
        return fn(self.tenant, *a, **k)

    def _records(self, **by) -> list[tuple[str, str]]:
        pairs = self._ask(self.store.find_member_records, limit=RECORDS_PER_SEARCH + 1, **by)
        if len(pairs) > RECORDS_PER_SEARCH:
            self.cut.add("max_alerts")
        return pairs

    def _add(self, hits: list[dict], by_record: dict[str, set[str]], found: set[str]) -> None:
        for hit in hits:
            iid = hit.get("incident_id")
            if not isinstance(iid, str) or not iid:
                continue
            if iid in found:                      # a second stored version of the same incident
                self.docs[iid] = prefer_version(self.docs[iid], hit)
            elif len(self.docs) > MAX_RELATED:
                self.cut.add("max_incidents")
                raise _Stop
            else:
                self.docs[iid] = hit
                self.members[iid] = set()
                found.add(iid)
            self.members[iid] |= _alerts(self.docs[iid]) | by_record.get(iid, set())

    def run(self) -> None:
        asked: set[str] = set()
        level = set(self.docs)
        while level:
            # a document without the field is from before the records and has none
            left = sorted(i for i in level if self.docs[i].get("members_left") is True)
            if left:
                for iid, aid in self._records(incident_ids=left):
                    if iid in level:
                        self.members[iid].add(aid)
            frontier = sorted(set().union(*(self.members[i] for i in level)) - asked)
            if len(asked) + len(frontier) > MAX_ALERTS:
                self.cut.add("max_alerts")
                frontier = frontier[:MAX_ALERTS - len(asked)]
            asked.update(frontier)
            level = set()
            for start in range(0, len(frontier), ALERTS_PER_SEARCH):
                chunk = frontier[start:start + ALERTS_PER_SEARCH]
                by_record: dict[str, set[str]] = {}
                for iid, aid in self._records(alert_ids=chunk, exclude=sorted(self.docs)):
                    by_record.setdefault(iid, set()).add(aid)
                while True:
                    # one more than there is room for: that one shows that the limit cut something
                    room = MAX_RELATED + 1 - len(self.docs)
                    hits = self._ask(self.store.find_incidents_by_alerts, chunk, incident_ids=sorted(by_record),
                                     exclude=sorted(self.docs), limit=room + 1)
                    self._add(hits, by_record, level)
                    if len(hits) <= room:
                        break   # the store had no more for this chunk

    def unrecorded_nearby(self, incident: dict) -> None:
        first, last = incident.get("first_seen"), incident.get("last_seen")
        if isinstance(first, int) and isinstance(last, int) and self._ask(
                self.store.has_unrecorded_incident, first, last, exclude=sorted(self.docs)):
            self.cut.add("unrecorded_incidents")


def related(store, incident: dict) -> dict:
    """The computed fields for ``incident`` (a stored document, not changed)::

        {"related_incidents": [{<_FIELDS>, "link": "direct" | "chain",
                                "via_incident_id": str,          # only for "chain"
                                "shared_alert_ids": [...],       # with the opened incident, or with "via"
                                "shared_alert_count": int}, ...],
         "related_incidents_cut": [reason, ...]}

    Nearest first, then newest. ``shared_alert_ids`` shows at most
    :data:`SHARED_ALERTS_SHOWN`; the count is the full number that was seen.
    """
    root, tenant = incident.get("incident_id"), incident.get("tenant_id")
    if not isinstance(root, str) or not root or not isinstance(tenant, str) or not tenant.strip():
        return {"related_incidents": [], "related_incidents_cut": []}
    deadline = time.monotonic() + MAX_SECONDS
    if not _SLOTS.acquire(timeout=MAX_SECONDS):
        return {"related_incidents": [], "related_incidents_cut": ["max_time"]}
    try:
        search = _Search(store, incident, tenant, deadline)
        try:
            search.run()
            search.unrecorded_nearby(incident)
        except _Stop:
            pass
        return _answer(search, root, tenant)
    finally:
        _SLOTS.release()


def _answer(search: _Search, root: str, tenant: str) -> dict:
    docs, cut, members = search.docs, search.cut, search.members
    whole = [{**d, "member_alert_ids": sorted(members[i])} for i, d in docs.items()]
    group = next((c["incident_ids"] for c in link_campaigns(whole)
                  if c["tenant_id"] == tenant and root in c["incident_ids"]), [root])
    for i in group:
        cut |= _lost(docs[i])

    holders: dict[str, list[str]] = {}      # alert -> the incidents that hold it
    for iid in group:
        for alert in members[iid]:
            holders.setdefault(alert, []).append(iid)
    out: list[dict] = []
    level, left = [root], set(group) - {root}
    while level and left:
        via: dict[str, str] = {}
        for near in level:
            for iid in {i for alert in members[near] for i in holders[alert]} & left:
                via.setdefault(iid, near)
        level = sorted(sorted(via), key=lambda i: docs[i].get("last_seen") or 0, reverse=True)
        for iid in level:
            shared = sorted(members[via[iid]] & members[iid])
            item = {k: docs[iid][k] for k in _FIELDS if k in docs[iid]}
            item["link"] = "direct" if via[iid] == root else "chain"
            if via[iid] != root:
                item["via_incident_id"] = via[iid]
            item["shared_alert_ids"] = shared[:SHARED_ALERTS_SHOWN]
            item["shared_alert_count"] = len(shared)
            out.append(item)
        left -= set(level)
    return {"related_incidents": out, "related_incidents_cut": sorted(cut)}
