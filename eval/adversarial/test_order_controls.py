"""Acceptance test for the reversed-order METRIC CONTROL (eval/adversarial/order_controls.py).

Standalone (NOT pytest), same style as test_scenario_harness.py: ``[OK]``/``[FAIL]``
lines, exit 0 only when every check passes. Run:

    python eval/adversarial/test_order_controls.py

The finding this guards (measured 2026-10-02, seed 7, all three registered storylines):
a time-MIRRORED copy of the attack scores the same as the true chain on every legacy
join metric (tpr, chain_fidelity, false_correlation_rate, directional_discrimination,
incident_count, incident_membership_ok) and only the order metrics move. A metric that
claims to grade order must therefore be shown to say NO on the reversed chain and YES
on the true one -- and the legacy pair must be shown NOT to.

  (a) mirror_event_time / swap_adjacent_steps  pure, never mutate the input, do what
                                               they say, involution on the clock
  (b) per storyline, mirrored chain            order_concordance 0.0, causal_order_fidelity
                                               0.0, alert_order_ok False, forbidden order
                                               realised 1.0, WS-3 story order False ...
                                               while every LEGACY key EQUALS the identity
                                               run (the half that makes the finding)
  (c) per storyline, identity / shift_1h       the instrument says YES: concordance 1.0,
                                               and a pure replay offset moves nothing
  (d) graded intermediate                      swapping two adjacent steps lands strictly
                                               between 0 and 1, equal to an independent
                                               reference (a metric, not a coin flip)
  (e) the control can fail                     a mirror that moves nothing, a span past the
                                               correlator horizon, a pipeline whose incident
                                               count moved, a metric that cannot say no -- each
                                               is reported as a problem, never a silent pass
  (f) policy                                   the control is NOT in mutate_generic's product
                                               catalogue and never enters mutation_robustness
  (g) determinism                              two runs are byte-identical
  (h) Stage 1 wiring                           layer_a._cmp RECORDS causal_order_fidelity /
                                               causal_order_retained without changing `pass`;
                                               the row whitelist accepts them; scenario_matrix
                                               prints the control in a separate section, never
                                               pooled, and its self-check fails a broken control
  (i) timed-metric controls (ADR 011, WP-C)    mirror / swap / shift_1h applied to emitted edge intervals:
                                               directional_discrimination_timed mirror -> 0, swap -> drops,
                                               shift_1h -> unchanged; the self-check can fail; loosening the
                                               predicate to the weak form changes the graded result
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADVERSARIAL = Path(__file__).resolve().parent
TWIN = ROOT / "eval" / "twin"
SERVICES = ROOT / "services"
for _p in (str(ADVERSARIAL), str(TWIN), str(SERVICES)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import report  # noqa: E402,F401  (pre-seeds sys.modules['main']; must precede the harness imports)
import layer_a  # noqa: E402
import mutate_generic as mg  # noqa: E402
import order_controls as oc  # noqa: E402
import scenario_matrix  # noqa: E402
import scenario_registry as reg  # noqa: E402

SEED = 7
_FAILURES: list = []

#: Legacy values measured on the identity AND mirrored chain, 2026-10-02, seed 7. The
#: test asserts mirror == identity (the finding) and, separately, that identity still has
#: these numbers, so a drifting baseline is noticed rather than silently re-blessed.
LEGACY_EXPECT = {
    "ai_to_ot": {"tpr": 1.0, "chain_fidelity": 0.6, "false_correlation_rate": 1.0,
                 "directional_discrimination": 0.0, "incident_count": 2},
    "it_intrusion": {"tpr": 1.0, "chain_fidelity": 0.5, "false_correlation_rate": 1.0,
                     "directional_discrimination": 0.0, "incident_count": 3},
    "infra_takeover": {"tpr": 1.0, "chain_fidelity": 0.5, "false_correlation_rate": 1.0,
                       "directional_discrimination": 0.0, "incident_count": 1},
    # 2026-10-03: measured on the first run of the 4th storyline
    # 2026-10-20: incident_count 1 -> 2. win_office_spawns_shell now alerts at user_execution, and that alert plus the
    # beacon share the workstation (device:wks-ap-02), a second two-tactic (TA0002 + TA0011) entity track beside the
    # account's; measured, not tuned. Nothing else moved.
    "phishing_bec": {"tpr": 1.0, "chain_fidelity": 0.5, "false_correlation_rate": 1.0,
                     "directional_discrimination": 0.0, "incident_count": 2},
    # 2026-10-14: measured on the first run of the 5th storyline. Two entity tracks promote (the
    # shared OT address and the client account); the ADDRESS track carries every alert of the chain
    # (incident_membership_ok True), and the 2 incident count is those two tracks, exactly like
    # ai_to_ot. chain_fidelity 0.75 = 4 allowed joins - 1 forbidden join over 4 allowed pairs.
    "ot_opcua_sabotage": {"tpr": 1.0, "chain_fidelity": 0.75, "false_correlation_rate": 1.0,
                          "directional_discrimination": 0.0, "incident_count": 2},
    # 2026-10-14: measured on the first run of P1 storylines 6-9 (seed 7, not tuned). insider_exfil's
    # 0.2 is the first non-zero directional_discrimination: one allowed pair joins in one direction only.
    "ransomware": {"tpr": 1.0, "chain_fidelity": 0.5, "false_correlation_rate": 1.0,
                   "directional_discrimination": 0.0, "incident_count": 3},
    "insider_exfil": {"tpr": 1.0, "chain_fidelity": 0.4, "false_correlation_rate": 1.0,
                      "directional_discrimination": 0.2, "incident_count": 2},
    # 2026-12-25: incident_count 1 -> 2. The closing DeleteTrail now alerts, and it shares the attacker's address with
    # the impossible-travel alert: a second entity track beside the account's. Measured, not tuned; nothing else moved.
    "cloud_iam_abuse": {"tpr": 1.0, "chain_fidelity": 0.8333, "false_correlation_rate": 1.0,
                        "directional_discrimination": 0.0, "incident_count": 2},
    "supply_chain_ci": {"tpr": 1.0, "chain_fidelity": 0.6667, "false_correlation_rate": 1.0,
                        "directional_discrimination": 0.0, "incident_count": 2},

    # 2026-10-28: measured on the first run of storylines 10-11 (seed 7, not tuned). Both carry a GENUINE
    # entity-disjoint forbidden pair (a bystander no join reaches), so false_correlation_rate is 0.0 -- the
    # first storylines where it is. network_credential_abuse's 0.5 fidelity is the ASA-first class
    # (it_intrusion, ransomware): the sweep evidences only an address, so sweep -> spray has no actor edge.
    "win_credential_theft": {"tpr": 1.0, "chain_fidelity": 1.0, "false_correlation_rate": 0.0,
                             "directional_discrimination": 0.0, "incident_count": 3},
    # 2026-11-20: flow_* storylines (WP-D2), measured on the first run, seed 7, not tuned.
    # 2026-11-24 (wp/flow-chains): the flow_* storylines were rebuilt so that every flow step raises its own alert
    # (several distinct alerts per flow, trigger-level network_flow truth) and a fourth one was added. The legacy
    # numbers were RE-MEASURED on the new builders, seed 7, not tuned: tpr stays 1.0 and incident_count 2; the
    # chain_fidelity rises because far more steps now alert, and flow_suricata_c2_exfil's
    # directional_discrimination falls 0.1667 -> 0.0 (the order-blind reading of every other storyline).
    "flow_suricata_c2_exfil": {"tpr": 1.0, "chain_fidelity": 0.6667, "false_correlation_rate": 0.75,
                               "directional_discrimination": 0.0, "incident_count": 2},
    "flow_suricata_modbus_sabotage": {"tpr": 1.0, "chain_fidelity": 0.75, "false_correlation_rate": 0.75,
                                      "directional_discrimination": 0.0, "incident_count": 2},
    "flow_zeek_ot_pivot": {"tpr": 1.0, "chain_fidelity": 0.7143, "false_correlation_rate": 0.75,
                           "directional_discrimination": 0.0, "incident_count": 2},
    "flow_suricata_ci_runner_tunnels": {"tpr": 1.0, "chain_fidelity": 0.6667, "false_correlation_rate": 0.75,
                                        "directional_discrimination": 0.0, "incident_count": 2},
    "network_credential_abuse": {"tpr": 1.0, "chain_fidelity": 0.5, "false_correlation_rate": 0.0,
                                 "directional_discrimination": 0.0, "incident_count": 1},

    # 2026-11-19: measured on the first run of the five process-tree-keyed storylines (seed 7, not tuned).
    # Every one carries anti-causal forbidden pairs the actor track JOINS in both directions (that is what
    # ADR-011 F4 needs), so false_correlation_rate is 1.0 and directional_discrimination 0.0 -- the same
    # order-blind reading as it_intrusion / ransomware.
    # 2026-11-25: process-tree spawn-chain restructure of the five keyed storylines (longer chains, more alerts);
    # chain_fidelity re-measured at seed 7 (0.4/0.4/0.5/0.5/0.4 -> 0.7/0.7273/0.7/0.7273/0.7), not tuned.
    "endpoint_macro_c2": {"tpr": 1.0, "chain_fidelity": 0.7, "false_correlation_rate": 1.0,
                          "directional_discrimination": 0.0, "incident_count": 3},
    "excel_loader_domain_abuse": {"tpr": 1.0, "chain_fidelity": 0.7273, "false_correlation_rate": 1.0,
                                  "directional_discrimination": 0.0, "incident_count": 3},
    "pdf_exploit_lateral": {"tpr": 1.0, "chain_fidelity": 0.7, "false_correlation_rate": 1.0,
                            "directional_discrimination": 0.0, "incident_count": 4},
    "outlook_script_backdoor": {"tpr": 1.0, "chain_fidelity": 0.7273, "false_correlation_rate": 1.0,
                                "directional_discrimination": 0.0, "incident_count": 3},
    "reader_staged_loader": {"tpr": 1.0, "chain_fidelity": 0.7, "false_correlation_rate": 1.0,
                             "directional_discrimination": 0.0, "incident_count": 3},
}

#: Storylines with ONE alert-raising step: no alert order exists to grade, so the order checks would assert
#: None on BOTH runs. None today.
_SINGLE_ALERT: frozenset = frozenset()
#: The swap control exchanges two steps of which at most one raises an alert, so the ALERT order cannot change
#: (cloud_iam_abuse: account_discovery has no rule). The event-clock concordance must still drop.
_SWAP_KEEPS_ALERT_ORDER = frozenset({"cloud_iam_abuse"})
#: FINDING (2026-10-14, ransomware): a distinct-count burst alert carries the ACTOR of the event that
#: crosses the threshold. Mirrored, a different sprayed account crosses it, so the account track no
#: longer spans the chain and incident_membership_ok flips -- an explained order sensitivity of WHICH
#: entity an alert names, not of the join metrics. Only that key may differ.
_CROSSING_ACTOR = frozenset({"ransomware"})


def _mirror_displaced(sdef) -> list:
    """Steps whose expected rule still fires in the TIME-MIRRORED run, but at a CONTEXT step the oracle
    declares in ``step_dependencies`` (impossible travel is raised by whichever of the two logins sorts
    last, and mirrored the account's own earlier login is the last one)."""
    oracle = reg.load_oracle(sdef)
    deps = oracle.get("step_dependencies") or {}
    mirrored, _ = oc.mirror_event_time(sdef.build(SEED)[0])
    g = oc._grade(sdef, SEED, mirrored)
    out = []
    for step, needs in deps.items():
        exp = {r["rule_id"] for r in oracle["detection_points"][step].get("expected_rules") or []}
        at_step = any(a["step"] == step and a["rule_id"] in exp for a in g["fired"])
        at_dep = any(a["step"] in needs and a["rule_id"] in exp for a in g["fired"])
        if at_dep and not at_step:
            out.append(step)
    return sorted(out)


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    if not ok:
        _FAILURES.append(name)


def _first_times(payloads: list) -> dict:
    out: dict = {}
    for spec, p in payloads:
        t = mg.get_time(p)
        if t is not None:
            out[spec.label] = min(out.get(spec.label, t), t)
    return out


# --------------------------------------------------------------------------
def test_pure_helpers() -> None:
    sdef = reg.get("ai_to_ot")
    base = sdef.build(SEED)[0]
    frozen = copy.deepcopy(base)
    mirrored, changed = oc.mirror_event_time(base)
    _check("(a) mirror_event_time never mutates its input", base == frozen)
    ts = [mg.get_time(p) for _s, p in base if mg.get_time(p) is not None]
    lo, hi = min(ts), max(ts)
    mts = sorted(mg.get_time(p) for _s, p in mirrored if mg.get_time(p) is not None)
    _check("(a) mirror maps every timed event to lo+hi-t (same multiset of reflected times) and "
           "reports how many it changed",
           mts == sorted(lo + hi - t for t in ts) and changed > 0 and changed <= len(base),
           f"changed={changed}/{len(base)}")
    _check("(a) delivery follows the logs: the mirrored list is sorted by its new times",
           [mg.get_time(p) for _s, p in mirrored if mg.get_time(p) is not None]
           == sorted(mg.get_time(p) for _s, p in mirrored if mg.get_time(p) is not None))
    twice, _ = oc.mirror_event_time(mirrored)
    _check("(a) mirroring twice restores the original clock (involution)",
           sorted((s.label, mg.get_time(p)) for s, p in twice)
           == sorted((s.label, mg.get_time(p)) for s, p in base))
    empty, n = oc.mirror_event_time([])
    _check("(a) nothing to mirror -> (copy, 0), not a crash", empty == [] and n == 0)

    labels = [s.label for s in sdef.steps]
    a, b = labels[1], labels[2]
    before = _first_times(base)
    swapped, sc = oc.swap_adjacent_steps(base, a, b)
    after = _first_times(swapped)
    _check("(a) swap_adjacent_steps exchanges the two steps' start times, leaves the rest, never "
           "mutates its input",
           base == frozen and sc > 0 and after[a] == before[b] and after[b] == before[a]
           and all(after[s] == before[s] for s in before if s not in (a, b)),
           f"{a}:{before[a]}->{after[a]} {b}:{before[b]}->{after[b]}")
    nope, n0 = oc.swap_adjacent_steps(base, a, "no_such_step")
    _check("(a) swapping a step that does not exist changes nothing", n0 == 0 and nope == base)


def test_storylines() -> dict:
    tables = {}
    for sdef in reg.ALL:
        ctl = oc.run_order_controls(sdef, SEED)
        tables[sdef.name] = ctl
        r = ctl["rows"]
        ident, mir, sh = r["identity"], r["mirror"], r["shift_1h"]
        _check(f"(b) {sdef.name}: the mirror is a VALID control (moved events, span far below the horizon, "
               "incident count unchanged or declared)", ctl["mirror_valid"] is True, str(ctl["mirror_invalid_reason"]))
        if sdef.name in oc.MIRROR_INCIDENTS:
            _check(f"(b) {sdef.name}: its declared incident counts are measured, and explained by a displaced alert",
                   (ident["incident_count"], mir["incident_count"]) == oc.MIRROR_INCIDENTS[sdef.name]
                   and bool(_mirror_displaced(sdef)), str((ident["incident_count"], mir["incident_count"])))
        single = sdef.name in _SINGLE_ALERT
        no_ord = None if single else False
        _check(f"(b) {sdef.name}: mirrored chain -> order_concordance 0.0, causal_order_fidelity "
               f"{None if single else 0.0}, alert_order_ok {no_ord}, forbidden order realised 1.0, "
               f"temporal_discrimination {None if single else 0.0}, WS-3 story order {no_ord}",
               mir["order_concordance"] == 0.0
               and mir["causal_order_fidelity"] == (None if single else 0.0)
               and mir["alert_order_ok"] is no_ord and mir["forbidden_order_realised_rate"] == 1.0
               and (single or mir["temporal_discrimination"] == 0.0) and mir["story_order_ok"] is no_ord,
               str({k: mir[k] for k in oc.ORDER_KEYS}))
        diff = {k: (ident[k], mir[k]) for k in oc.LEGACY_KEYS if ident[k] != mir[k]}
        if sdef.name in _CROSSING_ACTOR:
            _check(f"(b) {sdef.name}: legacy metrics on the mirrored chain differ ONLY in incident_membership_ok "
                   "(the threshold-crossing event, and so the alert actor, changes under mirror)",
                   set(diff) == {"incident_membership_ok"}, f"differences: {diff}")
        elif not reg.load_oracle(sdef).get("step_dependencies"):
            _check(f"(b) {sdef.name}: LEGACY join metrics on the mirrored chain EQUAL the identity run "
                   "(tpr, chain_fidelity, FCR, directional_discrimination, incident_count, incident_membership_ok)",
                   not diff and ctl["legacy_equal_under_mirror"] is True, f"differences: {diff}")
        else:
            # FINDING (2026-10-03, phishing_bec): the legacy metrics are order-blind only while each
            # step's detection is independent of the ORDER of other steps. Impossible travel is raised by
            # the second country's login, so mirrored the alert moves to the account's own (context) step
            # and the dependent step reads as lost: tpr (and with it the graph) changes. The difference is
            # therefore REQUIRED to be explained by displacement, not waved through.
            displaced = _mirror_displaced(sdef)
            _check(f"(b) {sdef.name}: legacy metrics on the mirrored chain differ ONLY because a dependent "
                   "step's detection is displaced onto its context step (an explained difference, not an "
                   "order-sensitive metric)",
                   bool(diff) and bool(displaced) and ctl["legacy_equal_under_mirror"] is False,
                   f"displaced={displaced} differences={diff}")
        _check(f"(b) {sdef.name}: legacy identity values are the measured ones "
               f"{LEGACY_EXPECT[sdef.name]}",
               all(ident[k] == v for k, v in LEGACY_EXPECT[sdef.name].items()),
               str({k: ident[k] for k in LEGACY_EXPECT[sdef.name]}))
        yes = None if single else True
        _check(f"(c) {sdef.name}: identity says YES (concordance 1.0, alert_order_ok {yes}, forbidden "
               f"order realised 0.0, story order {yes})",
               ident["order_concordance"] == 1.0 and ident["alert_order_ok"] is yes
               and ident["forbidden_order_realised_rate"] == 0.0 and ident["story_order_ok"] is yes)
        _check(f"(c) {sdef.name}: positive control shift_1h (pure replay offset) moves no order metric",
               all(sh[k] == ident[k] for k in oc.ORDER_KEYS + ("forbidden_order_realised_rate",
                                                               "temporal_discrimination", "story_order_ok"))
               and sh["changed_events"] > 0, f"changed={sh['changed_events']}")
        _check(f"(c) {sdef.name}: controls_ok() reports no problem", oc.controls_ok(ctl) == [],
               str(oc.controls_ok(ctl)))
    return tables


def test_graded_swap(tables: dict) -> None:
    """Independent reference for the swap row: the fraction of graded allowed pairs whose
    FROM step still starts no later than its TO step, computed from the swapped payloads'
    own clocks (not from causal_order.py)."""
    for sdef in reg.ALL:
        ctl = tables[sdef.name]
        pair = ctl["swap_pair"]
        ident_grade = reg.grade(sdef, SEED)
        graded = [(r["from"], r["to"]) for r in ident_grade["causal_order"]["per_pair"] if r.get("graded")]
        swapped, _n = oc.swap_adjacent_steps(sdef.build(SEED)[0], *pair)
        first = _first_times(swapped)
        ok_pairs = sum(1 for f, t in graded if first[f] <= first[t])
        ref = round(ok_pairs / len(graded), 4)
        got = ctl["rows"]["swap"]["order_concordance"]
        _check(f"(d) {sdef.name}: swapping {pair[0]}/{pair[1]} gives a GRADED concordance strictly between "
               "0 and 1, equal to an independent reference",
               0.0 < got < 1.0 and got == ref
               and ctl["rows"]["swap"]["alert_order_ok"] is (None if sdef.name in _SINGLE_ALERT
                                                        else sdef.name in _SWAP_KEEPS_ALERT_ORDER),
               f"module={got} reference={ref} ({ok_pairs}/{len(graded)})")


def test_control_can_fail(tables: dict) -> None:
    # validity_reason: one branch each, plus the pass case.
    h = oc.HORIZON_MS
    _check("(e) validity_reason: nothing moved -> invalid",
           "no event" in (oc.validity_reason(0, 1000, 2, 2) or ""))
    _check("(e) validity_reason: span at the horizon -> invalid",
           "horizon" in (oc.validity_reason(5, h // 4, 2, 2) or "")
           and "horizon" in (oc.validity_reason(5, None, 2, 2) or ""))
    _check("(e) validity_reason: the pipeline's incident count moved -> invalid",
           "pipeline" in (oc.validity_reason(5, 1000, 2, 3) or ""))
    _check("(e) validity_reason: a sound mirror -> None", oc.validity_reason(5, 1000, 2, 2) is None)

    declared = dict(oc.MIRROR_INCIDENTS)
    try:
        oc.MIRROR_INCIDENTS.clear()
        oc.MIRROR_INCIDENTS["cloud_iam_abuse"] = (2, 0)
        _check("(e) other counts than the declared pair -> invalid",
               oc.run_order_controls(reg.get("cloud_iam_abuse"), SEED)["mirror_valid"] is False)
    finally:
        oc.MIRROR_INCIDENTS.update(declared)

    good = tables["ai_to_ot"]
    for label, tweak, needle in (
        ("an invalid mirror", lambda c: c.update(mirror_valid=False, mirror_invalid_reason="x"), "invalid"),
        ("a metric that cannot say yes", lambda c: c["rows"]["identity"].update(order_concordance=0.5),
         "cannot say yes"),
        ("a metric that cannot say no", lambda c: c["rows"]["mirror"].update(order_concordance=1.0),
         "cannot say no"),
        ("a mirror that still looks in order", lambda c: c["rows"]["mirror"].update(alert_order_ok=True),
         "alert_order_ok"),
        ("a positive control that moved a metric", lambda c: c["rows"]["shift_1h"].update(order_concordance=0.0),
         "shift_1h"),
    ):
        bad = copy.deepcopy(good)
        tweak(bad)
        problems = oc.controls_ok(bad)
        _check(f"(e) controls_ok flags {label}", any(needle in p for p in problems), str(problems))

    # End to end: if the mirror silently stops moving anything, the lane must FAIL, not pass.
    real_set_time = mg.set_time
    mg.set_time = lambda p, ts: False  # a broken set_time: the 'mirror' is the identity
    try:
        ctl = oc.run_order_controls(reg.get("ai_to_ot"), SEED)
    finally:
        mg.set_time = real_set_time
    problems = oc.controls_ok(ctl)
    _check("(e) a mirror that moves nothing is reported (mirror_valid False, problems non-empty), "
           "never a silent pass",
           ctl["mirror_valid"] is False and len(problems) >= 2, str(problems[:2]))


def test_policy_and_determinism(tables: dict) -> None:
    catalogue = {name for name in getattr(mg, "_STATIC", {})}
    _check("(f) the control is NOT in mutate_generic's product catalogue (it would say nothing about "
           "the product)",
           not any("mirror" in str(k) or "order_control" in str(k) for k in catalogue), str(sorted(map(str, catalogue))))
    src = Path(oc.__file__).read_text(encoding="utf-8")
    _check("(f) order_controls does not import layer_a (it cannot feed mutation_robustness)",
           "import layer_a" not in src and "from layer_a" not in src)
    again = {s.name: oc.run_order_controls(s, SEED) for s in reg.ALL}
    _check("(g) two runs give byte-identical control tables",
           json.dumps(again, sort_keys=True) == json.dumps(tables, sort_keys=True))
    _check("(g) no wall-clock field in the tables",
           "elapsed" not in json.dumps(tables) and "date" not in json.dumps(tables))


def test_stage1_wiring(tables: dict) -> None:
    base = reg.grade(reg.get("ai_to_ot"), SEED)
    same = layer_a._cmp("ax", "va", base, dict(base))
    _check("(h) _cmp on an unchanged grade: causal_order_retained True and pass True (the flag does not "
           "make a clean row fail)", same["causal_order_retained"] is True and same["pass"] is True,
           f"cof={same['causal_order_fidelity']}")
    worse = layer_a._cmp("ax", "va", base, dict(base, causal_order_fidelity=0.5))
    gone = layer_a._cmp("ax", "va", base, dict(base, causal_order_fidelity=None))
    _check("(h) a lower or vanished causal_order_fidelity flips causal_order_retained to False but NOT `pass` "
           "(Stage 1: recorded, not gating -- Stage 2 is owner-gated)",
           worse["causal_order_retained"] is False and gone["causal_order_retained"] is False
           and worse["pass"] is True and gone["pass"] is True)
    nobase = layer_a._cmp("ax", "va", dict(base, causal_order_fidelity=None),
                          dict(base, causal_order_fidelity=0.0))
    better = layer_a._cmp("ax", "va", dict(base, causal_order_fidelity=0.5), dict(base, causal_order_fidelity=1.0))
    _check("(h) nothing to lose when the baseline had no graded fidelity; an improvement is retained",
           nobase["causal_order_retained"] is True and better["causal_order_retained"] is True)
    _check("(h) the strict row-key whitelist accepts exactly the new keys (and still rejects strangers)",
           {"causal_order_fidelity", "causal_order_retained"} <= layer_a._ROW_KEYS
           and set(same) <= layer_a._ROW_KEYS and "wall_clock" not in layer_a._ROW_KEYS)
    _check("(h) layer_a's baseline-quality caveat still names directional_discrimination and now points at the "
           "order metrics",
           any("directional_discrimination" in c and "causal_order_fidelity" in c
               for c in layer_a._baseline_quality(base)["caveats"]))

    mc = scenario_matrix.run_metric_controls(SEED, ["ai_to_ot"])
    _check("(h) scenario_matrix.run_metric_controls returns the control table under its own key and run_all "
           "does not carry it (never pooled)",
           set(mc["scenarios"]) == {"ai_to_ot"} and mc["scenarios"]["ai_to_ot"]["mirror_valid"] is True
           and "metric_controls" not in scenario_matrix.run_all(SEED, ["ai_to_ot"]))
    good = {"scenarios": {}, "metric_controls": {"scenarios": {"ai_to_ot": tables["ai_to_ot"]}}}
    bad_ctl = copy.deepcopy(tables["ai_to_ot"])
    bad_ctl["rows"]["mirror"]["order_concordance"] = 1.0
    bad = {"scenarios": {}, "metric_controls": {"scenarios": {"ai_to_ot": bad_ctl}}}
    _check("(h) scenario_matrix._selfcheck passes a sound control and FAILS one that cannot say no",
           scenario_matrix._selfcheck(good) is True and scenario_matrix._selfcheck(bad) is False)


def _tedge(step, first, last, idx=0):
    return {"from": f"{step}-a{idx}", "to": f"{step}-b{idx}", "kind": "same_ip", "step": step,
            "first_ts_ms": first, "last_ts_ms": last, "evidence_count": 1, "timed_evidence_count": 1}


def _tsteps(edge):
    return {edge["step"]}


def _timed_fixture(n=6, width=100, gap=1000):
    graphs = [{"edges": [_tedge(f"s{i}", i * gap, i * gap + width) for i in range(n)]}]
    rels = [{"from": f"s{i}", "to": f"s{i + 1}", "allowed": True} for i in range(n - 1)]
    rels += [{"from": "s1", "to": "s0", "allowed": False}, {"from": "s2", "to": "s1", "allowed": False}]
    return graphs, rels


def test_timed_controls() -> None:
    """mirror / swap / shift_1h for directional_discrimination_timed (ADR 011, WP-C), on synthetic
    emitted-edge graphs: mirror -> ~0, swap -> drops, shift_1h -> unchanged; inputs never mutated."""
    k = "directional_discrimination_timed"
    graphs, rels = _timed_fixture()
    frozen = copy.deepcopy(graphs)
    ctl = oc.run_timed_controls(graphs, rels, _tsteps, storyline="syn")
    r = ctl["rows"]
    _check("(i) timed controls: identity says yes (1.0), mirror drives it to 0.0 with forbidden realised 1.0",
           r["identity"][k] == 1.0 and r["mirror"][k] == 0.0
           and r["mirror"]["forbidden_order_graph_realised_rate"] == 1.0
           and r["identity"]["forbidden_order_graph_realised_rate"] == 0.0, str({v: r[v][k] for v in r}))
    _check("(i) timed controls: swap drops the score strictly below identity but not to 0 (a graded "
           "intermediate, 0.8 on 5 allowed pairs)",
           ctl["swap_pair"] is not None and 0.0 < r["swap"][k] < r["identity"][k], str(r["swap"][k]))
    _check("(i) timed controls: shift_1h leaves score, counts and classes unchanged and moved every interval",
           r["shift_1h"][k] == r["identity"][k] and r["shift_1h"]["discriminating"] == r["identity"]["discriminating"]
           and r["shift_1h"]["n_gradable"] == r["identity"]["n_gradable"]
           and ctl["changed"]["shift_1h"] == 6 and ctl["changed"]["mirror"] > 0, str(ctl["changed"]))
    _check("(i) timed controls: the self-check passes a sound control", oc.timed_controls_ok(ctl) == [])
    _check("(i) timed controls: input graphs are never mutated", graphs == frozen)

    m, _ = oc.mirror_graph_times(graphs)
    mm, _ = oc.mirror_graph_times(m)
    _check("(i) mirror_graph_times is an involution on the clock and keeps first <= last",
           mm == graphs and all(e["first_ts_ms"] <= e["last_ts_ms"] for e in m[0]["edges"]))
    sw, ch = oc.swap_graph_steps(graphs, _tsteps, "s1", "s2")
    iv = {e["step"]: (e["first_ts_ms"], e["last_ts_ms"]) for e in sw[0]["edges"]}
    _check("(i) swap_graph_steps exchanges the two blocks' start times and nothing else",
           ch == 2 and iv["s1"] == (2000, 2100) and iv["s2"] == (1000, 1100) and iv["s0"] == (0, 100)
           and oc.swap_graph_steps(graphs, _tsteps, "s1", "nope")[1] == 0)
    sh, _ = oc.shift_graph_times(graphs)
    _check("(i) shift_graph_times moves every interval by exactly +1 h",
           all(a["first_ts_ms"] - b["first_ts_ms"] == 3600000 and a["last_ts_ms"] - b["last_ts_ms"] == 3600000
               for a, b in zip(sh[0]["edges"], graphs[0]["edges"])))

    # the control can fail: a metric blind to the clock is caught
    blind = copy.deepcopy(ctl)
    blind["rows"]["mirror"] = blind["rows"]["identity"]
    moved = copy.deepcopy(ctl)
    moved["rows"]["shift_1h"] = moved["rows"]["mirror"]
    noswap = copy.deepcopy(ctl)
    noswap["rows"]["swap"] = noswap["rows"]["identity"]
    _check("(i) timed_controls_ok FAILS a metric that cannot say no (mirror == identity), a shift that moves "
           "the metric, and a swap that does not drop it",
           len(oc.timed_controls_ok(blind)) >= 1 and len(oc.timed_controls_ok(moved)) >= 1
           and len(oc.timed_controls_ok(noswap)) >= 1)

    # mutation: loosening to the weak 'starts earlier' predicate changes the graded result on overlapping
    # evidence, so the strict predicate is load-bearing for the controls too
    co = oc.co
    ov = [{"edges": [_tedge("a", 0, 500), _tedge("b", 100, 600), _tedge("c", 700, 800)]}]
    ov_rels = [{"from": "a", "to": "b", "allowed": True}, {"from": "a", "to": "c", "allowed": True}]
    strict = oc.run_timed_controls(ov, ov_rels, _tsteps)
    real = co.edge_forward
    try:
        co.edge_forward = lambda f_first, f_last, t_first, t_last: f_first < t_first
        weak = oc.run_timed_controls(ov, ov_rels, _tsteps)
    finally:
        co.edge_forward = real
    _check("(i) mutation: with the weak 'evidence starts earlier' predicate the overlapping pair a->b "
           "counts as forward (score 1.0 vs strict 0.5) and the timed self-check no longer rejects a mirror "
           "that is not driven to 0",
           strict["rows"]["identity"][k] == 0.5 and weak["rows"]["identity"][k] == 1.0
           and strict["rows"]["mirror"][k] == 0.0 and weak["rows"]["identity"][k] != strict["rows"]["identity"][k])


def main() -> int:
    print("== FENGARDE adversarial: reversed-order metric control ==")
    test_pure_helpers()
    tables = test_storylines()
    test_graded_swap(tables)
    test_control_can_fail(tables)
    test_policy_and_determinism(tables)
    test_stage1_wiring(tables)
    test_timed_controls()
    print("-" * 60)
    if _FAILURES:
        print(f"[FAIL] {len(_FAILURES)} check(s) failed: {', '.join(_FAILURES)}")
        return 1
    print("[OK] all order-control checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
