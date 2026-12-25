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

HOW IT READS
    It does not load the tenant's incidents. It asks the store for incidents of
    the SAME tenant that hold one of the known member alerts, then does the same
    for the new ones, until nothing new comes. The cost follows the number of
    related incidents, not the number of stored ones.

TENANT
    The tenant is part of every store query, so an incident of another tenant is
    never read: neither its id nor a count can appear, and it cannot use up a
    limit either. ``link_campaigns`` then checks the tenant a second time. An
    incident without a tenant has no related incidents.

LIMITS, AND THE ANSWER SAYS WHEN ONE CUTS
    ``related_incidents_cut`` lists why the list may be incomplete; empty means
    that no limit cut anything:

    - ``max_incidents``: more than :data:`MAX_RELATED` are related. The nearest
      ones are kept, and within one step the newest.
    - ``max_searches``: a very long chain needed more than :data:`MAX_SEARCHES`
      store queries.
    - ``member_list_cut``: WS-8 cut the member list of the opened or of a related
      incident (``truncated``), so a shared alert may be missing from it.
    - ``member_list_aged``: the opened or a related incident spans more than the
      correlation horizon, so WS-8 has probably dropped its oldest alerts and a
      shared one may be among them. Worked out from the stored incident without a
      search (:func:`_aged`). A guess in both directions: old logs read in one go
      span days without any loss, and a device clock that stands still hides one.

    Not visible: the other side of the same gap. When ANOTHER incident dropped the
    alert that it shared with this one, it no longer lists it, no search finds it,
    and nothing in the incidents read here shows that it exists.
"""
from __future__ import annotations

from shared.campaigns import link_campaigns, prefer_version

MAX_RELATED = 100
MAX_SEARCHES = 20
ALERTS_PER_SEARCH = 5000   # OpenSearch takes 65,536 terms; one full chain of 200-member incidents stays below
SHARED_ALERTS_SHOWN = 20

_FIELDS = ("incident_id", "entity_type", "entity_value", "first_seen", "last_seen", "tactics", "severity",
           "member_count")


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


def _collect(store, incident: dict, tenant: str) -> tuple[dict[str, dict], set[str]]:
    """(incidents by id, the opened one included; why the search stopped early)."""
    root = incident["incident_id"]
    docs: dict[str, dict] = {root: incident}
    cut: set[str] = set()
    asked: set[str] = set()
    frontier = sorted(_alerts(incident))
    searches = 0
    while frontier:
        found: set[str] = set()
        for start in range(0, len(frontier), ALERTS_PER_SEARCH):
            chunk = frontier[start:start + ALERTS_PER_SEARCH]
            while True:
                if searches == MAX_SEARCHES:
                    cut.add("max_searches")
                    return docs, cut
                searches += 1
                room = MAX_RELATED + 1 - len(docs)
                # one more than there is room for: that one shows that the limit cut something
                hits = store.find_incidents_by_alerts(tenant, chunk, exclude=sorted(docs), limit=room + 1)
                for hit in hits:
                    iid = hit.get("incident_id")
                    if not isinstance(iid, str) or not iid:
                        continue
                    if iid in found:   # a second stored version of the same incident
                        docs[iid] = prefer_version(docs[iid], hit)
                    elif len(docs) > MAX_RELATED:
                        cut.add("max_incidents")
                        return docs, cut
                    else:
                        docs[iid] = hit
                        found.add(iid)
                if len(hits) <= room:
                    break   # the store had no more for this chunk
        asked.update(frontier)
        frontier = sorted({a for iid in found for a in _alerts(docs[iid])} - asked)
    return docs, cut


def related(store, incident: dict) -> dict:
    """The computed fields for ``incident`` (a stored document, not changed)::

        {"related_incidents": [{<_FIELDS>, "link": "direct" | "chain",
                                "via_incident_id": str,          # only for "chain"
                                "shared_alert_ids": [...],       # with the opened incident, or with "via"
                                "shared_alert_count": int}, ...],
         "related_incidents_cut": [reason, ...]}

    Nearest first, then newest. ``shared_alert_ids`` shows at most
    :data:`SHARED_ALERTS_SHOWN`; the count is the full number.
    """
    root, tenant = incident.get("incident_id"), incident.get("tenant_id")
    if not isinstance(root, str) or not root or not isinstance(tenant, str) or not tenant.strip():
        return {"related_incidents": [], "related_incidents_cut": []}
    docs, cut = _collect(store, incident, tenant)
    group = next((c["incident_ids"] for c in link_campaigns(docs.values())
                  if c["tenant_id"] == tenant and root in c["incident_ids"]), [root])
    if any(docs[i].get("truncated") for i in group):
        cut.add("member_list_cut")
    if any(_aged(docs[i]) for i in group):
        cut.add("member_list_aged")

    members = {i: _alerts(docs[i]) for i in group}
    out: list[dict] = []
    level, left = [root], set(group) - {root}
    while level and left:
        via: dict[str, str] = {}
        for near in level:
            for iid in left:
                if iid not in via and members[near] & members[iid]:
                    via[iid] = near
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
