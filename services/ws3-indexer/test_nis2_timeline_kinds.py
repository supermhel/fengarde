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
    bases = ["process_tree", "network_flow", "agent_session", "logon_session", "pid_only", "same_process"]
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
    check(n == 6 * 4 * 5 * 2, f"property ran {n} drafts")


def test_same_process_is_named_as_the_same_program():
    lk = _link("same_process")
    check(evidence_kind.link_verdict(lk) == {"kind": "key-linked", "declared": False, "reasons": ["sameProgram"]},
          "same_process is key-linked even observed and forward")
    want = {"en": ("same program", "does not say that one alert caused the other"),
            "de": ("gleiches Programm", "nicht, dass ein Alarm den anderen verursacht hat")}
    for lg, body in _bodies(_pkg([EDGE], [lk])).items():
        name, gloss = want[lg]
        line = next(ln for ln in body.splitlines() if "Parent rule ↔ Child rule" in ln)
        check("key-linked (" + name in line, f"{lg}: the line names the basis, with no arrow: {line}")
        check(gloss in body and not any(ln.startswith("- key-linked:") for ln in body.splitlines()),
              f"{lg}: its own gloss, not the key-linked one")
        check(not CAUSAL_WORD.search(body), f"{lg}: never says causal")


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


def test_timeline_sorted_by_event_time_from_out_of_order_input():
    """Review of #226: the sort was untested (removing it survived). Edges, links and alerts arrive out of order;
    the rendered lines must follow event time, and an item without a time goes last."""
    alerts = [_alert("a-9", "ev-9", 1_750_000_900_000, "Late lonely rule"),
              _alert("a-1", "ev-1", 1_750_000_000_000, "Parent rule"),
              _alert("a-2", "ev-2", 1_750_000_060_000, "Child rule"),
              {"alert_id": "a-0", "event_ids": ["ev-0"], "rule_title": "Untimed rule", "level": "low"}]
    late_edge = dict(EDGE, event_id="ev-2", ts_ms=1_750_000_500_000, kind="seen_at_ip")
    early_edge = dict(EDGE, event_id="ev-1", ts_ms=1_750_000_000_000)
    link = _link("process_tree", "asserted")  # from_ts 1_750_000_000_000 -> after the early edge (stable, same ms)
    link = dict(link, from_ts_ms=1_750_000_030_000)
    pkg = _pkg()
    pkg["blocks"] = [b for b in pkg["blocks"] if b["type"] not in ("alert", "graph")]
    pkg["blocks"] += [{"type": "alert", "content": a} for a in alerts]
    pkg["blocks"].append({"type": "graph", "content": {"version": 2, "incident_id": "inc-1", "nodes": NODES,
                                                       "edges": [late_edge, early_edge], "links": [link]}})
    for lg, body in _bodies(pkg).items():
        tl = [ln for ln in body.splitlines() if ln.startswith("- **")]
        order = [next((m for m in ("`used_device`", "Parent rule → Child rule", "`seen_at_ip`", "Late lonely rule",
                                   "Untimed rule") if m in ln), ln) for ln in tl]
        check(order == ["`used_device`", "Parent rule → Child rule", "`seen_at_ip`", "Late lonely rule", "Untimed rule"],
              f"{lg}: timeline must follow event time, untimed last: {order}")


def test_key_linked_gloss_names_every_shortfall():
    """Review of #226: the key-linked gloss must cover every reason a key link falls short (scope, open order,
    conflict order, declared key)."""
    for lg, words in (("en", ("not observed", "open", "conflict", "declared by the agent")),
                      ("de", ("nicht beobachtet", "offen", "conflict", "vom Agenten deklariert"))):
        gloss = nis2_template._INCIDENT_LABELS[lg]["gloss"]["key-linked"]
        for w in words:
            check(w in gloss, f"{lg}: key-linked gloss misses {w!r}: {gloss}")
        causal = nis2_template._INCIDENT_LABELS[lg]["gloss"]["causal"]
        check(("every hop keyed" if lg == "en" else "jeder Schritt über einen Schlüssel verknüpft") in causal,
              f"{lg}: causal gloss must name the hop condition: {causal}")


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
        (dict(_link("process_reconstructed"), grade="lifetime_tracked"),
         ("reconstructed", False, ["reconstructedByFengarde"])),
        (dict(_link("process_reconstructed", "asserted", "conflict"), grade="lifetime_untracked"),
         ("reconstructed", False, ["reconstructedByFengarde", "lifetimeUntracked"])),
        (dict(_link("process_reconstructed"), grade="trust-me"),
         ("reconstructed", False, ["reconstructedByFengarde", "lifetimeUntracked"])),
    ]
    for lk, (kind, declared, reasons) in rows:
        v = lv(lk)
        check((v["kind"], v["declared"], v["reasons"]) == (kind, declared, reasons),
              f"{lk['basis']}/{lk['trust']}/{lk['order']}: {v} != {(kind, declared, reasons)}")
    check(evidence_kind.edge_verdict({"kind": "caused_by"})["reasons"] == ["entityEdge", "tacticLabel"], "tactic edge")
    check(evidence_kind.edge_verdict({"kind": "used_ip"}) == {"kind": "entity-linked", "declared": False,
                                                              "reasons": ["entityEdge"]}, "plain edge")


def test_reconstructed_links_never_claim_causal():
    """ADR-012 S13: a process_reconstructed link reads ``reconstructed`` / ``rekonstruiert`` with its grade and
    "via N unalerted processes"; over every trust x order x grade the only causal words in the draft are the
    negations the proposal allows ("not causal evidence" / "kein kausaler Nachweis")."""
    allowed = {"en": "not causal evidence", "de": "kein kausaler Nachweis"}
    n = 0
    for trust, order, grade in itertools.product(["observed", "asserted", "bogus"],
                                                 ["forward", "concurrent", "conflict", "unordered"],
                                                 ["lifetime_tracked", "lifetime_untracked", "bogus", None]):
        lk = dict(_link("process_reconstructed", trust, order), hops=2, grade=grade)
        v = evidence_kind.link_verdict(lk)
        check(v["kind"] == "reconstructed" and not v["declared"], f"{trust}/{order}/{grade}: verdict {v}")
        check(("lifetimeUntracked" in v["reasons"]) == (grade != "lifetime_tracked"),
              f"{grade}: untracked reason iff the grade is not lifetime_tracked: {v}")
        for lg, body in _bodies(_pkg([], [lk])).items():
            n += 1
            for ln in body.splitlines():
                if CAUSAL_WORD.search(ln):
                    check(allowed[lg] in ln and len(CAUSAL_WORD.findall(ln)) == 1,
                          f"{trust}/{order}/{grade} {lg}: a causal word outside the allowed negation: {ln}")
            line = next(ln for ln in body.splitlines() if "Parent rule → Child rule" in ln)
            name = "reconstructed" if lg == "en" else "rekonstruiert"
            via = "via 1 unalerted process" if lg == "en" else "über 1 Prozess ohne Alarm"
            tracked = ("parent lifetime tracked" if lg == "en" else "Lebensdauer des Elternprozesses verfolgt")
            check(f"— {name} (" in line and via in line, f"{lg}: kind name and hops on the line: {line}")
            check((tracked in line) == (grade == "lifetime_tracked"), f"{lg}/{grade}: grade sub-line: {line}")
            check(allowed[lg] in body, f"{lg}: the reconstructed gloss is printed")
    check(n == 3 * 4 * 4 * 2, f"ran {n} drafts")
    one_hop = dict(_link("process_reconstructed"), hops=1, grade="lifetime_tracked")
    body = _bodies(_pkg([], [one_hop]))["en"]
    check("unalerted" not in body, "a 1-hop link names no unalerted process")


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
