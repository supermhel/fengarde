"""Read-side annotation of ADR-012 ``links`` for GET /incidents/{id}/graph.

WS-8's ``incident.graph`` link (``services/ws8-correlation/INTERFACE.md``)
names its two endpoints by event id and carries basis, order, times and the
weaker scope trust, but not WHICH hashed key joined them. The console's link
detail panel (ADR-012 WP 9) shows those keys, so this module looks them up on
the incident's member alerts (each alert carries ``causal_keys``,
``{ns, role, h, scope_trust}``, written by WS-4) and adds them to the
RESPONSE. Nothing here changes a bus payload or a stored document; the graph
doc in the store stays exactly what WS-8 emitted.

Additive fields on each link (only when the graph has links):

- ``from_alert_ids`` / ``to_alert_ids``: member alerts whose provenance event
  id (WS-8's rule: the first ``event_ids`` element, else the alert id) equals
  the link's endpoint.
- ``keys``: the hashed keys of the link's namespace that BOTH endpoints hold
  with the roles WS-8 links on (``process_tree``: from ``self`` -> to ``parent``;
  ``same_process``: ``self`` on both sides;
  ``flow``/``agent``: ``self`` or ``member`` on both sides), as
  ``{ns, h, from_role, to_role, from_trust, to_trust}``. ``h`` is already the
  16-hex sha256 prefix WS-4 wrote; no raw key value exists on the alert.

An empty ``keys`` list means the member alerts were not found (aged out,
member cap) or hold no matching key; the link itself is WS-8's and is shown
as emitted. A ``process_reconstructed`` link (ADR-012 S13) has no key by
design: its evidence is the alerts' ``lineage`` (``hops``, ``grade``), so
its ``keys`` is always empty and says nothing about missing alerts. This annotation never invents, upgrades or drops a link.
"""
from __future__ import annotations

import copy

# One copy of WS-8's provenance rule for ws3 (also used by the NIS2 timeline, roadmap S10).
from evidence_kind import provenance_event_id  # noqa: F401  (re-exported: test_graph_links uses it)

# Same map as services/ws8-correlation/correlator.py::_KEY_BASIS (ws3 cannot
# import ws8). "logon" has no basis: logon keys never produce a link.
BASIS_NS = {"process_tree": "proc", "network_flow": "flow", "agent_session": "agent", "same_process": "proc"}
_EITHER = ("self", "member")
_FROM_ROLES = {"process_tree": ("self",), "network_flow": _EITHER, "agent_session": _EITHER, "same_process": ("self",)}
_TO_ROLES = {"process_tree": ("parent",), "network_flow": _EITHER, "agent_session": _EITHER, "same_process": ("self",)}
_TRUST = ("observed", "asserted", "declared")


def _alert_keys(alert: dict, ns: str):
    for k in alert.get("causal_keys") or ():
        if not isinstance(k, dict) or k.get("ns") != ns:
            continue
        h, role = k.get("h"), k.get("role")
        if not isinstance(h, str) or not h or not isinstance(role, str):
            continue
        trust = k.get("scope_trust")
        yield h, role, (trust if trust in _TRUST else "asserted")


def _shared_keys(from_alerts: list, to_alerts: list, basis: str) -> list:
    ns = BASIS_NS[basis]
    froms: dict = {}
    for a in from_alerts:
        for h, role, trust in _alert_keys(a, ns):
            if role in _FROM_ROLES[basis]:
                froms.setdefault(h, (role, trust))
    out = {}
    for a in to_alerts:
        for h, role, trust in _alert_keys(a, ns):
            if role in _TO_ROLES[basis] and h in froms and h not in out:
                fr, ft = froms[h]
                out[h] = {"ns": ns, "h": h, "from_role": fr, "to_role": role,
                          "from_trust": ft, "to_trust": trust}
    return [out[h] for h in sorted(out)]


def annotate_links(graph: dict, alerts: list) -> dict:
    """Return a COPY of ``graph`` whose links carry the matching keys and
    alert ids. A graph without links is returned unchanged (same object)."""
    links = graph.get("links")
    if not isinstance(links, list) or not links:
        return graph
    by_event: dict = {}
    for a in alerts or ():
        if not isinstance(a, dict):
            continue
        pid = provenance_event_id(a)
        if pid is not None:
            by_event.setdefault(pid, []).append(a)
    out = copy.deepcopy(graph)
    for lk in out["links"]:
        if not isinstance(lk, dict):
            continue
        fa = by_event.get(str(lk.get("from_event_id")), [])
        ta = by_event.get(str(lk.get("to_event_id")), [])
        lk["from_alert_ids"] = sorted(str(a.get("alert_id")) for a in fa if a.get("alert_id"))
        lk["to_alert_ids"] = sorted(str(a.get("alert_id")) for a in ta if a.get("alert_id"))
        basis = str(lk.get("basis"))
        lk["keys"] = _shared_keys(fa, ta, basis) if basis in BASIS_NS else []
    return out
