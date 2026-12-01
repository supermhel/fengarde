"""Roadmap S10: the incident NIS2 draft never says "causal" unless a link is causal by ADR-012.

Covers nis2_template.render_incident_report's timeline (was "Causal timeline" / "Kausaler Ablauf") and
evidence_kind (the server-side copy of the console's ADR-012 rules, owner-ratified 2026-12-01: agent_session never
causal; a tie keeps causal eligibility only on process_tree). Zero infra.

  * Property over every basis x trust x order combination, DE and EN: the words causal/kausal appear in the draft
    iff at least one link's verdict is causal, and then only on that link's line and its gloss.
  * The named negatives: asserted scope, declared agent key, conflict order, concurrent network_flow, unknown values,
    logon_session; and the positives: observed forward process_tree / network_flow, observed concurrent process_tree.
  * Every member alert appears in the timeline (an alert with no edge or link gets its own line).
  * evidence_kind.link_verdict matches the console's evidence.ts cases row for row.

Run: python services/ws3-indexer/test_nis2_timeline_kinds.py
"""
from __future__ import annotations

import itertools
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import evidence_kind  # noqa: E402
import nis2_template  # noqa: E402

FAILS: list[str] = []
CAUSAL_WORD = re.compile(r"causal|kausal", re.IGNORECASE)


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _alert(aid, ev, t, title):
    return {"alert_id": aid, "event_ids": [ev], "time": t, "rule_title": title, "level": "high"}


ALERTS = [_alert("a-1", "ev-1", 1_750_000_000_000, "Parent rule"),
          _alert("a-2", "ev-2", 1_750_000_060_000, "Child rule"),
          _alert("a-3", "ev-3", 1_750_000_120_000, "Lonely rule")]
NODES = [{"entity_id": "n1", "entity_type": "actor", "entity_value": "alice", "label": "actor:alice"},
         {"entity_id": "n2", "entity_type": "device", "entity_value": "plc-1", "label": "device:plc-1"}]


def _link(basis, trust="observed", order="forward"):
    return {"from_event_id": "ev-1", "to_event_id": "ev-2", "basis": basis, "order": order,
            "from_ts_ms": 1_750_000_000_000, "to_ts_ms": 1_750_000_060_000, "trust": trust}


def _pkg(edges=(), links=None, graph=True):
    blocks = [{"type": "incident", "content": {"incident_id": "inc-1", "entity_type": "actor", "entity_value": "alice",
                                               "first_seen": 1_750_000_000_000, "severity": 70}}]
    blocks += [{"type": "alert", "content": a} for a in ALERTS]
    if graph:
        g = {"version": 2, "incident_id": "inc-1", "nodes": NODES, "edges": list(edges), "tactic_sources": []}
        if links is not None:
            g["links"] = list(links)
        blocks.append({"type": "graph", "content": g})
    return {"incident_id": "inc-1", "package_id": "pkg-1", "blocks": blocks, "chain": {"block_count": len(blocks)}}


def _bodies(pkg):
    return {lg: nis2_template.render_incident_report(pkg, True, lang=lg) for lg in ("en", "de")}


EDGE = {"from": "n1", "to": "n2", "kind": "used_device", "event_id": "ev-1", "ts_ms": 1_750_000_000_000}
TACTIC_EDGE = {"from": "n1", "to": "n2", "kind": "caused_by", "event_id": "ev-2", "ts_ms": 1_750_000_060_000}


def test_property_causal_word_iff_causal_link():
    bases = ["process_tree", "network_flow", "agent_session", "logon_session", "pid_only"]
    trusts = ["observed", "asserted", "declared", "bogus"]
    orders = ["forward", "concurrent", "conflict", "unordered", "bogus"]
    n = 0
    for basis, trust, order in itertools.product(bases, trusts, orders):
        lk = _link(basis, trust, order)
        is_causal = evidence_kind.link_verdict(lk)["kind"] == "causal"
        for lg, body in _bodies(_pkg([EDGE, TACTIC_EDGE], [lk])).items():
            n += 1
            hits = [ln for ln in body.splitlines() if CAUSAL_WORD.search(ln)]
            if is_causal:
                check(len(hits) == 2 and any(ln.startswith("- causal:") for ln in hits)
                      and any("— causal (" in ln for ln in hits),
                      f"{basis}/{trust}/{order} {lg}: a causal link must be named on its line and in its gloss only: {hits}")
            else:
                check(not hits, f"{basis}/{trust}/{order} {lg}: draft says causal without a causal link: {hits}")
    check(n == 5 * 4 * 5 * 2, f"property ran {n} drafts")


def test_named_cases():
    def kind_line(body):
        return next(ln for ln in body.splitlines() if "Parent rule → Child rule" in ln)
    cases = [
        (_link("process_tree", "asserted"), "key-linked", False),
        (_link("agent_session", "declared"), "key-linked", True),
        (_link("agent_session", "observed"), "key-linked", True),
        (_link("process_tree", "observed", "conflict"), "key-linked", False),
        (_link("network_flow", "observed", "concurrent"), "key-linked", False),
        (_link("process_tree", "observed", "unordered"), "key-linked", False),
        (_link("logon_session"), "entity-linked", False),
        (_link("process_tree"), "causal", False),
        (_link("network_flow"), "causal", False),
        (_link("process_tree", "observed", "concurrent"), "causal", False),
    ]
    for lk, want, declared in cases:
        for lg, body in _bodies(_pkg([], [lk])).items():
            line = kind_line(body)
            check(f"— {want} (" in line, f"{lk['basis']}/{lk['trust']}/{lk['order']} {lg}: want {want}: {line}")
            word = "declared by the agent" if lg == "en" else "vom Agenten deklariert"
            check((word in line) == declared, f"{lk['basis']}/{lk['trust']} {lg}: declared marker wrong: {line}")


def test_heading_entity_edges_and_every_alert_listed():
    for lg, body in _bodies(_pkg([EDGE, TACTIC_EDGE], [])).items():
        check(not CAUSAL_WORD.search(body), f"{lg}: entity edges only, yet the draft says causal")
        check(("## Timeline of the incident" if lg == "en" else "## Zeitlicher Ablauf") in body, f"{lg}: heading")
        check("— entity-linked (`used_device`, actor:alice → device:plc-1): Parent rule" in body, f"{lg}: edge line")
        mitre = "MITRE label" if lg == "en" else "MITRE-Label"
        check(f"— entity-linked (`caused_by`, {mitre}, actor:alice → device:plc-1): Child rule" in body,
              f"{lg}: a tactic-derived kind must be marked as a label")
        lonely = "no graph link" if lg == "en" else "keine Verknüpfung im Graphen"
        check(f"— {lonely}: Lonely rule (high)" in body, f"{lg}: an alert with no edge or link must still be listed")
        for a in ALERTS:
            check(a["rule_title"] in body, f"{lg}: member alert {a['alert_id']} missing from the timeline")
        check("key-linked:" not in body, f"{lg}: no gloss for a kind the draft does not use")
    # order is by event time across edges, links and lone alerts
    body = _bodies(_pkg([EDGE], [_link("process_tree", "asserted")]))["en"]
    tl = [ln for ln in body.splitlines() if ln.startswith("- **")]
    check([("Parent rule" in tl[0]), ("Parent rule → Child rule" in tl[1]), ("Lonely rule" in tl[2])] == [True] * 3,
          f"timeline not in event-time order: {tl}")


def test_no_graph_falls_back_to_alerts_without_kinds():
    for lg, body in _bodies(_pkg(graph=False)).items():
        tl = [ln for ln in body.splitlines() if ln.startswith("- **")]
        check(len(tl) == 3 and all(("no graph link" if lg == "en" else "keine Verknüpfung") in ln for ln in tl),
              f"{lg}: no graph -> every alert, no kind: {tl}")
        check(not CAUSAL_WORD.search(body), f"{lg}: no graph, yet the draft says causal")


def test_link_verdict_matches_console_cases():
    # the same rows as services/ws7-dashboard/app/src/lib/evidence.test.ts
    lv = evidence_kind.link_verdict
    rows = [
        (_link("process_tree"), ("causal", False, [])),
        (_link("process_tree", "observed", "concurrent"), ("causal", False, [])),
        (_link("network_flow", "observed", "concurrent"), ("key-linked", False, ["orderConcurrent"])),
        (_link("process_tree", "asserted"), ("key-linked", False, ["scopeAsserted"])),
        (_link("process_tree", "declared"), ("key-linked", True, ["scopeNotObserved"])),
        (_link("process_tree", "trusted-by-me"), ("key-linked", False, ["scopeAsserted"])),
        (_link("process_tree", "observed", "backwards?"), ("key-linked", False, ["orderUnknown"])),
        (_link("process_tree", "observed", "conflict"), ("key-linked", False, ["orderConflict"])),
        (_link("agent_session", "declared"), ("key-linked", True, ["declaredByAgent"])),
        (_link("process_tree", "asserted", "conflict"), ("key-linked", False, ["scopeAsserted", "orderConflict"])),
        (_link("logon_session"), ("entity-linked", False, ["logonNoBootEpoch"])),
        (_link("pid_only"), ("entity-linked", False, ["noAcceptedKey"])),
    ]
    for lk, (kind, declared, reasons) in rows:
        v = lv(lk)
        check((v["kind"], v["declared"], v["reasons"]) == (kind, declared, reasons),
              f"{lk['basis']}/{lk['trust']}/{lk['order']}: {v} != {(kind, declared, reasons)}")
    check(evidence_kind.edge_verdict({"kind": "caused_by"})["reasons"] == ["entityEdge", "tacticLabel"], "tactic edge")
    check(evidence_kind.edge_verdict({"kind": "used_ip"}) == {"kind": "entity-linked", "declared": False,
                                                              "reasons": ["entityEdge"]}, "plain edge")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    if FAILS:
        print(f"[FAIL] nis2 timeline kinds ({len(FAILS)}):")
        for f in FAILS[:30]:
            print("  -", f)
        sys.exit(1)
    print(f"[OK] nis2 timeline kinds: {len(tests)} tests; no draft says causal unless a link is causal by ADR-012 "
          "(200 drafts over every basis x trust x order, DE+EN); every member alert listed")
