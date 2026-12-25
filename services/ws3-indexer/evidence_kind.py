"""What an incident-graph edge or link is, in ADR-012's fixed vocabulary (server side).

Mirrors the console's ``services/ws7-dashboard/app/src/lib/evidence.ts`` (ADR-012 WP 9) so the NIS2 incident draft
(``nis2_template.render_incident_report``) and the console never disagree. Owner-ratified 2026-12-01:

- every ENTITY edge (``incident.graph.edges``) is ``entity-linked``; typed kinds (``caused_by``, ``invoked``,
  ``authenticated_as``, ``wrote_to``, ``changed``) come from MITRE tactic labels and are labels, not evidence;
- a LINK (``incident.graph.links``) is ``causal`` only when its basis is ``process_tree`` or ``network_flow``, its
  scope trust is ``observed`` and its order is ``forward`` (a tie, ``concurrent``, keeps causal eligibility only on
  the directed ``process_tree`` basis);
- ``asserted`` (or any unknown) trust caps at ``key-linked``; ``agent_session`` is never causal and always reads
  "declared by the agent"; ``logon_session`` or an unknown basis is ``entity-linked``; unknown values fail closed;
- ADR-012 S13: a ``process_reconstructed`` link is ``reconstructed``, a terminal tier below ``key-linked``: FENGARDE
  rebuilt it from host, process id and start time, so it is never causal at any trust or order;
- ADR-012 amendment 2026-12-25: a ``same_process`` link says the same program raised both alerts. It is
  ``key-linked`` at most, never causal, at any trust or order.

Pure functions, stdlib only.
"""
from __future__ import annotations

ENTITY_LINKED = "entity-linked"
TIME_ORDERED = "time-ordered"
KEY_LINKED = "key-linked"
CAUSAL = "causal"
RECONSTRUCTED = "reconstructed"
#: ADR-012 S13 basis. Deliberately not in BASES: it is never a key basis.
RECONSTRUCTED_BASIS = "process_reconstructed"

#: Deliberately not in BASES: it never reads causal.
SAME_PROCESS_BASIS = "same_process"

BASES = ("process_tree", "network_flow", "agent_session")
_DIRECTED = frozenset({"process_tree"})
#: WS-8 typed edge kinds, all derived from MITRE tactic/technique labels (correlator.py::_typed_kind).
TACTIC_KINDS = frozenset({"caused_by", "invoked", "authenticated_as", "wrote_to", "changed"})


def edge_verdict(edge: dict) -> dict:
    reasons = ["entityEdge"] + (["tacticLabel"] if edge.get("kind") in TACTIC_KINDS else [])
    return {"kind": ENTITY_LINKED, "declared": False, "reasons": reasons}


def link_verdict(link: dict) -> dict:
    basis, trust, order = link.get("basis"), link.get("trust"), link.get("order")
    if basis == RECONSTRUCTED_BASIS:
        reasons = ["reconstructedByFengarde"]
        if link.get("grade") != "lifetime_tracked":
            reasons.append("lifetimeUntracked")  # unknown grades fail closed too
        return {"kind": RECONSTRUCTED, "declared": False, "reasons": reasons}
    if basis == SAME_PROCESS_BASIS:
        reasons = ["sameProgram"]
        if trust == "declared":
            reasons.append("scopeNotObserved")
        elif trust != "observed":
            reasons.append("scopeAsserted")
        if order not in ("forward", "concurrent"):
            reasons.append("orderConflict" if order == "conflict" else "orderUnknown")
        return {"kind": KEY_LINKED, "declared": trust == "declared", "reasons": reasons}
    if basis == "logon_session":
        return {"kind": ENTITY_LINKED, "declared": False, "reasons": ["logonNoBootEpoch"]}
    if basis not in BASES:
        return {"kind": ENTITY_LINKED, "declared": False, "reasons": ["noAcceptedKey"]}
    reasons = []
    agent = basis == "agent_session"
    if agent:
        reasons.append("declaredByAgent")
    elif trust == "declared":
        reasons.append("scopeNotObserved")
    elif trust != "observed":
        reasons.append("scopeAsserted")
    if order == "conflict":
        reasons.append("orderConflict")
    elif order == "concurrent":
        if basis not in _DIRECTED:
            reasons.append("orderConcurrent")
    elif order != "forward":
        reasons.append("orderUnknown")
    return {"kind": KEY_LINKED if reasons else CAUSAL, "declared": agent or trust == "declared", "reasons": reasons}


def provenance_event_id(alert: dict) -> str | None:
    """WS-8's ``_provenance_event_id``: the event id a link endpoint names (first ``event_ids`` element, else the
    alert id). Mirrored, not imported (ws3 ships without ws8)."""
    ev = alert.get("event_ids")
    if isinstance(ev, (list, tuple)) and ev and isinstance(ev[0], (str, int)) and str(ev[0]):
        return str(ev[0])
    if isinstance(ev, str) and ev:
        return ev
    aid = alert.get("alert_id")
    return str(aid) if aid else None
