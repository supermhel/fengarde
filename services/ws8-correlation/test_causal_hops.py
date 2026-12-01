"""ADR-012 s.1 condition 3 (the HOP condition) on ws8's REAL behaviour (roadmap B3).

"A path of links is causal only if every hop is a key link satisfying (1) and (2). No hop may be an entity edge
or a tactic label. Maximum path length 8."

ws8 emits single-hop ``links[]`` only; ``correlator.causal_path_label`` is the one function that labels a path
over an incident graph. Everything below runs alerts through a REAL Correlator and labels paths over the graph it
emits; nothing re-implements the link logic.

  1. MIXED PATH  A -proc-> B ~entity/tactic~ C ~entity~ D -flow- E on one actor. B and C are tied ONLY by entity
                 edges (shared device, shared ip) whose kind is a tactic-derived label (``caused_by``) and by
                 tactic labels (``tactic_sources``); the graph shows those relations (non-vacuity). ws8 emits
                 exactly A -> B and D - E; no path through B ~ C or C ~ D is ever ``causal``; the two keyed
                 single hops are.
  2. ORDER/TRUST a directed link walked backwards is not a hop; a symmetric link walked backwards goes back in
                 time (``key-linked``); an asserted hop, a conflict hop and an unordered hop are ``key-linked``; of
                 parallel links on one pair the strongest carries the hop.
  2b. PER BASIS  a tie (``concurrent``) keeps causal eligibility only on the directed ``process_tree``; on
                 ``network_flow`` / ``agent_session`` it is ``key-linked``. ``declared`` trust is never causal, and
                 an ``agent_session`` hop is never causal (key-linked, labelled declared; owner amendment 2026-12-01).
  3. PATH CAP    a keyed, ordered, observed process chain of 9 hops: the first 8 hops are ``causal``, all 9 are
                 ``key-linked`` (CAUSAL_PATH_MAX_HOPS = 8, the ADR's number).
  4. MUTATIONS   each property above must go red when its rule is removed from ws8:
                 (m1) the every-hop-keyed predicate ``_path_hops_keyed`` weakened to "any hop keyed";
                 (m2) the link logic ``_causal_link_candidates`` also linking members that share only the entity
                      track (no key): the "transitive through an entity edge" regression;
                 (m3) the path cap removed; (m4) ties accepted on every basis; (m5) declared / agent_session
                      accepted as causal.

Run: python services/ws8-correlation/test_causal_hops.py
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import correlator as C  # noqa: E402
from test_contract import _new_correlator  # noqa: E402
from test_incident_graph_v2 import _alert  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def K(ns, h, role="self", trust="observed"):
    return {"ns": ns, "role": role, "h": h, "scope_trust": trust}


def _a(aid, tactic, keys, t, **kw):
    a = _alert(aid, tactic=tactic, actor="ann", time_ms=t, event_ids=[f"ev-{aid}"], **kw)
    if keys is not None:
        a["causal_keys"] = keys
    return a


def _graph(alerts):
    c = _new_correlator()
    incs = []
    for a in alerts:
        incs = c.ingest_alert(a) or incs
    inc = next(i for i in incs if i["entity_type"] == "actor")
    return c.incident_graph(inc["incident_id"])


def mixed_graph():
    """A -proc-> B, B ~ C share only device plc-1 (C's edge is the tactic-derived ``caused_by``) and ip 10.9.9.9,
    C ~ D share only ip 10.9.9.9, D -flow- E."""
    return _graph([
        _a("A", "TA0002", [K("proc", "a" * 16)], 1_000),
        _a("B", "TA0003", [K("proc", "a" * 16, role="parent")], 2_000, hostname="plc-1", ip="10.9.9.9"),
        _a("C", "TA0106", None, 3_000, hostname="plc-1", ip="10.9.9.9", technique="T0855",
           unmapped={"ot": {"anomaly_type": "unauthorized_write"}}),
        _a("D", "TA0011", [K("flow", "f" * 16)], 4_000, ip="10.9.9.9"),
        _a("E", "TA0010", [K("flow", "f" * 16)], 5_000),
    ])


def chain_graph(n=10):
    """A keyed, ordered, observed process chain p0 -> p1 -> ... -> p{n-1}."""
    alerts = []
    for i in range(n):
        keys = [K("proc", f"{i:016x}")]
        if i:
            keys.append(K("proc", f"{i - 1:016x}", role="parent"))
        alerts.append(_a(f"p{i}", "TA0002" if i % 2 else "TA0003", keys, 10_000 + 1_000 * i))
    return _graph(alerts)


def _pairs(g):
    return {(lk["from_event_id"], lk["to_event_id"], lk["basis"]) for lk in g["links"]}


def mixed_problems() -> list:
    """The mixed-path negatives on the current ws8; returns the failed claims (empty = all hold)."""
    out = []
    g = mixed_graph()
    lab = lambda *p: C.causal_path_label(g, [f"ev-{x}" for x in p])["label"]  # noqa: E731
    # non-vacuity: the graph really relates B and C (and C and D) by entity edges and tactic labels
    edges = g["edges"]
    if not any(e["kind"] == "caused_by" for e in edges):
        out.append("no tactic-derived caused_by edge in the graph (the negative would be vacuous)")
    if not any(e["evidence_count"] >= 2 and e["kind"] in ("used_ip", "authenticated_as", "invoked") for e in edges):
        out.append("no entity edge evidenced by two members (shared ip) in the graph")
    tsrc = g["tactic_sources"]
    if not ("B" in sum(tsrc.values(), []) and "C" in sum(tsrc.values(), [])):
        out.append("B and C are not both tactic-labelled")
    # the link layer: exactly the two keyed hops
    if _pairs(g) != {("ev-A", "ev-B", "process_tree"), ("ev-D", "ev-E", "network_flow")}:
        out.append(f"links are not exactly A->B and D-E: {sorted(_pairs(g))}")
    # the path layer
    for p in (("A", "B", "C", "D", "E"), ("B", "C"), ("C", "D"), ("A", "B", "C"), ("C", "D", "E"),
              ("B", "C", "D"), ("A", "C"), ("B", "D")):
        if lab(*p) == "causal":
            out.append(f"path {'-'.join(p)} through an entity edge / tactic label is labelled causal")
        if lab(*p) != "entity-linked":
            out.append(f"path {'-'.join(p)} is {lab(*p)!r}, expected 'entity-linked'")
    if lab("A", "B") != "causal" or lab("D", "E") != "causal":
        out.append(f"the keyed single hops are not causal: A-B {lab('A', 'B')!r}, D-E {lab('D', 'E')!r}")
    return out


def order_trust_problems() -> list:
    out = []
    g = mixed_graph()
    lab = lambda *p: C.causal_path_label(g, [f"ev-{x}" for x in p])  # noqa: E731
    if lab("B", "A")["label"] != "entity-linked":
        out.append(f"a process_tree link walked child -> parent carries a hop: {lab('B', 'A')}")
    if lab("E", "D")["label"] != "key-linked":
        out.append(f"a symmetric link walked back in time is not key-linked: {lab('E', 'D')}")
    if lab("A")["label"] is not None:
        out.append("a single event is labelled as a path")
    # asserted / conflict / unordered hops, on the real link payload with one field changed
    for field, value in (("trust", "asserted"), ("order", "conflict"), ("order", "unordered")):
        g2 = dict(g, links=[dict(lk, **{field: value}) if lk["basis"] == "process_tree" else lk for lk in g["links"]])
        r = C.causal_path_label(g2, ["ev-A", "ev-B"])
        if r["label"] != "key-linked":
            out.append(f"an {field}={value} hop is {r['label']!r}, expected key-linked")
    g3 = dict(g, links=[dict(lk, trust="declared") if lk["basis"] == "network_flow" else lk for lk in g["links"]])
    r3 = C.causal_path_label(g3, ["ev-D", "ev-E"])
    if r3["label"] != "key-linked":
        out.append(f"a declared hop on network_flow must be key-linked (declared counts on agent_session only): {r3}")
    # parallel links on one pair: the strongest carries the hop, whatever the sort order
    weak = dict(g["links"][1], trust="asserted")
    g4 = dict(g, links=[weak] + g["links"])
    if C.causal_path_label(g4, ["ev-A", "ev-B"])["label"] != "causal":
        out.append("an asserted parallel link sorted first hides the observed link on the same pair")
    return out


def basis_rule_problems() -> list:
    """Real Correlator graphs: ties and declared trust, per basis (ADR-012 s.1 + the vocabulary line)."""
    out = []
    # a tie on each basis (both events at the same millisecond)
    tie = _graph([
        _a("P1", "TA0002", [K("proc", "1" * 16)], 7_000),
        _a("P2", "TA0003", [K("proc", "1" * 16, role="parent")], 7_000),
        _a("F1", "TA0011", [K("flow", "2" * 16)], 8_000),
        _a("F2", "TA0010", [K("flow", "2" * 16)], 8_000),
        _a("G1", "TA0001", [K("agent", "3" * 16, trust="declared")], 9_000),
        _a("G2", "TA0004", [K("agent", "3" * 16, trust="declared")], 9_000),
    ])
    orders = {lk["basis"]: lk["order"] for lk in tie["links"]}
    if orders != {"process_tree": "concurrent", "network_flow": "concurrent", "agent_session": "concurrent"}:
        out.append(f"tie fixture: expected one concurrent link per basis, got {orders}")
    lab = lambda *p: C.causal_path_label(tie, [f"ev-{x}" for x in p])  # noqa: E731
    if lab("P1", "P2")["label"] != "causal":
        out.append(f"a tie on process_tree (directed) must stay causal-eligible: {lab('P1', 'P2')}")
    fpair = [(l_["from_event_id"], l_["to_event_id"]) for l_ in tie["links"] if l_["basis"] == "network_flow"][0]
    r = C.causal_path_label(tie, list(fpair))
    if r["label"] != "key-linked":
        out.append(f"a tie on network_flow (symmetric) must be key-linked: {r}")
    gpair = [(l_["from_event_id"], l_["to_event_id"]) for l_ in tie["links"] if l_["basis"] == "agent_session"][0]
    r = C.causal_path_label(tie, list(gpair))
    if r["label"] != "key-linked":
        out.append(f"a tie on agent_session (symmetric) must be key-linked: {r}")
    # declared trust is never causal; agent_session is never causal (owner-ratified ADR-012 amendment 2026-12-01)
    dec = _graph([
        _a("H1", "TA0001", [K("agent", "4" * 16, trust="declared")], 10_000),
        _a("H2", "TA0004", [K("agent", "4" * 16, trust="declared")], 11_000),
        _a("Q1", "TA0002", [K("proc", "5" * 16, trust="declared")], 12_000),
        _a("Q2", "TA0003", [K("proc", "5" * 16, role="parent", trust="declared")], 13_000),
    ])
    r = C.causal_path_label(dec, ["ev-H1", "ev-H2"])
    if (r["label"], r["trust"]) != ("key-linked", "declared"):
        out.append(f"a declared agent_session hop must be key-linked, labelled declared: {r}")
    obs_agent = dict(dec, links=[dict(lk, trust="observed") if lk["basis"] == "agent_session" else lk
                                 for lk in dec["links"]])
    r = C.causal_path_label(obs_agent, ["ev-H1", "ev-H2"])
    if r["label"] != "key-linked":
        out.append(f"an agent_session hop is never causal, even if a payload says observed: {r}")
    r = C.causal_path_label(dec, ["ev-Q1", "ev-Q2"])
    if r["label"] != "key-linked":
        out.append(f"a declared process_tree hop must be key-linked (declared counts on agent_session only): {r}")
    return out


def cap_problems() -> list:
    out = []
    g = chain_graph(10)
    ids = [f"ev-p{i}" for i in range(10)]
    if len(g["links"]) != 9 or not all(lk["order"] == "forward" and lk["trust"] == "observed" for lk in g["links"]):
        out.append(f"chain fixture: expected 9 forward observed links, got {len(g['links'])}")
    r8, r9 = C.causal_path_label(g, ids[:9]), C.causal_path_label(g, ids)
    if (r8["hops"], r8["label"]) != (8, "causal"):
        out.append(f"an 8-hop keyed chain must be causal: {r8}")
    if (r9["hops"], r9["label"]) != (9, "key-linked"):
        out.append(f"a 9-hop keyed chain must be capped at key-linked: {r9}")
    return out


def test_properties_hold():
    for name, fn in (("mixed", mixed_problems), ("order/trust", order_trust_problems), ("cap", cap_problems),
                     ("basis rules", basis_rule_problems)):
        for p in fn():
            check(False, f"{name}: {p}")
    check(C.CAUSAL_PATH_MAX_HOPS == 8, "the path cap is the ADR's 8")


def test_mutation_any_hop():
    real = C._path_hops_keyed
    C._path_hops_keyed = lambda carried: any(lk is not None for lk in carried)  # MUTANT m1
    try:
        probs = mixed_problems()
    finally:
        C._path_hops_keyed = real
    check(any("labelled causal" in p for p in probs),
          f"m1: weakening every-hop to any-hop must make a mixed path causal; got {probs}")
    check(C._path_hops_keyed is real and not mixed_problems(), "m1: the real predicate is restored and holds")


def test_mutation_entity_bridge():
    real = C._causal_link_candidates

    def bridged(side, foreign=frozenset()):  # MUTANT m2: the track itself becomes a link group
        cands, suppressed = real(side, foreign)
        have = {frozenset((lk["from_event_id"], lk["to_event_id"])) for lk in cands}
        mids = sorted(side, key=lambda m: (side[m].get("time") or 0, m))
        for a, b in zip(mids, mids[1:]):
            fe, te = str(side[a].get("event_id")), str(side[b].get("event_id"))
            if frozenset((fe, te)) not in have:
                cands.append({"from_event_id": fe, "to_event_id": te, "basis": "network_flow",
                              "order": C._link_order(side[a].get("time"), side[b].get("time")),
                              "from_ts_ms": side[a].get("time"), "to_ts_ms": side[b].get("time"),
                              "trust": "observed"})
        return cands, suppressed
    C._causal_link_candidates = bridged
    try:
        probs = mixed_problems()
    finally:
        C._causal_link_candidates = real
    check(any(p.startswith("links are not exactly") for p in probs),
          f"m2: an entity-bridging linker must break the link-layer negative; got {probs}")
    check(any("labelled causal" in p for p in probs),
          f"m2: ... and must make a path through the entity edge causal; got {probs}")
    check(C._causal_link_candidates is real and not mixed_problems(), "m2: the real link logic is restored")


def test_mutation_no_cap():
    real = C.CAUSAL_PATH_MAX_HOPS
    C.CAUSAL_PATH_MAX_HOPS = 10 ** 6  # MUTANT m3
    try:
        probs = cap_problems()
    finally:
        C.CAUSAL_PATH_MAX_HOPS = real
    check(any("capped" in p for p in probs), f"m3: removing the cap must break the cap test; got {probs}")
    check(C.CAUSAL_PATH_MAX_HOPS == 8 and not cap_problems(), "m3: the real cap is restored")


def test_mutation_basis_rules():
    real_o, real_t = C._hop_order_ok, C._hop_trust_ok
    C._hop_order_ok = lambda basis, order: order in ("forward", "concurrent")  # MUTANT m4: a tie is ok on any basis
    try:
        p4 = basis_rule_problems()
    finally:
        C._hop_order_ok = real_o
    check(any("network_flow (symmetric)" in p for p in p4), f"m4: ties on any basis must break the tie test; got {p4}")
    C._hop_trust_ok = lambda basis, trust: trust in ("observed", "declared")  # MUTANT m5: declared / agent ok
    try:
        p5 = basis_rule_problems() + order_trust_problems()
    finally:
        C._hop_trust_ok = real_t
    check(any("declared process_tree" in p for p in p5) and any("declared hop on network_flow" in p for p in p5)
          and any("agent_session hop" in p for p in p5),
          f"m5: declared on any basis must break the declared tests; got {p5}")
    check(C._hop_order_ok is real_o and C._hop_trust_ok is real_t and not basis_rule_problems(),
          "m4/m5: the real rules are restored")


def main() -> int:
    for t in (test_properties_hold, test_mutation_any_hop, test_mutation_entity_bridge, test_mutation_no_cap,
              test_mutation_basis_rules):
        t()
    if FAILS:
        for f in FAILS:
            print(f"[FAIL] {f}")
        print(f"FAILED: {len(FAILS)} check(s)")
        return 1
    print("[OK] ADR-012 hop condition: mixed entity/tactic paths never causal, 8-hop cap, "
          "each rule mutation-tested against the real ws8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
