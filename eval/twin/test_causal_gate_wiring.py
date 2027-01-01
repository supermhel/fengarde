"""causal gate wiring -- acceptance test for ADR-012 W3b (``report.grade_causal_links`` /
``report.causal_links_pooled`` / ``scenario_matrix.run_causal_links``). Standalone (NOT pytest):
``[OK]`` / ``[FAIL]`` lines, exit 0 only when every check passes. Run:

    python eval/twin/test_causal_gate_wiring.py

The grader, the controls and the gate are tested in ``test_causal_links.py`` / ``test_key_controls.py`` (W3a). This
file tests the WIRING: that the real storylines, the real parsers, the real ws4 detector and the real ws8 Correlator
reach the gate, and that the wiring can say no.

  (a) PIPELINE   the links ``report._grade_ws8`` would grade (its own Correlator) equal the links the key controls
                 grade (``key_controls.run_correlation``), so the pooled number is the pipeline's output
  (b) STORYLINE  one keyed storyline: graded, every truth link gradable and recovered, no unmapped link, controls
                 hold, the seed sweep has one row per seed; a no_keys storyline is excluded and reports coverage
  (c) POOLED     every registered storyline: the ADR-012 expectation (>= 40 gradable, >= 4 storylines, both bases
                 >= 15, <= 40 % per storyline) and the verdict the gate returns on it
  (d) NEGATIVES  one storyline alone is insufficient_n; an uncollapsed key_shuffle is a fail; a broken control
                 blocks the scenario_matrix lane (``_selfcheck``); the ADR thresholds are the ADR's numbers
  (f) ORDER      B3: mirror / swap / shift_1h hold on the real storylines at both scopes, and each goes red on a real
                 mutant (a ws8 ignoring time breaks mirror and swap; a frozen ws8 clock breaks shift_1h)
"""
from __future__ import annotations

import contextlib
import copy
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "eval" / "adversarial", ROOT / "eval" / "twin", ROOT / "services"):
    sys.path.insert(0, str(_p))

import report  # noqa: E402  (loads ws4 as 'main' first; see report.py)
import scenario_registry as reg  # noqa: E402
import causal_links as cl  # noqa: E402
import key_controls as kc  # noqa: E402

_FAILURES: list = []
KEYED = "endpoint_macro_c2"
UNKEYED = "it_intrusion"


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        _FAILURES.append(name)


def _quiet(fn, *a):
    """Run ``fn`` with its stdout swallowed: the lane self-check PRINTS its own [FAIL] lines on the negative cases."""
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a)


def _graded(name: str, **kw) -> dict:
    sdef = reg.get(name)
    return report.grade_causal_links(name, reg.run(sdef, 7), reg.load_oracle(sdef), **kw)


def test_pipeline_equivalence() -> None:
    sdef = reg.get(KEYED)
    result = reg.run(sdef, 7)
    oracle = reg.load_oracle(sdef)
    items = report._build_chain_alerts([e for e in result.events if e.parsed])
    alerts = [i["alert"] for i in items]
    # the Correlator exactly as report._grade_ws8 builds it (default allowlist, fixed now_fn)
    ws8 = report._ensure_ws8()
    now_ms = max((a.get("time") or 0) for a in alerts) + 3_600_000
    corr = ws8.Correlator(now_fn=lambda: now_ms / 1000.0)
    ids = set()
    for a in alerts:
        for inc in corr.ingest_alert(copy.deepcopy(a)):
            ids.add(inc["incident_id"])
    own = {(lk["from_event_id"], lk["to_event_id"], lk["basis"])
           for iid in ids for lk in (corr.incident_graph(iid) or {}).get("links") or []}
    ctl = {(lk["from_event_id"], lk["to_event_id"], lk["basis"]) for lk in kc.run_correlation(alerts)}
    _check("(a) the links report._grade_ws8's own Correlator emits equal the links the key controls grade",
           own == ctl and len(cl.graded_links([{"from_event_id": f, "to_event_id": t, "basis": b} for f, t, b in own]))
           == len(oracle["causal_links"]), f"{len(own)} vs {len(ctl)}")


def test_storyline() -> None:
    g = _graded(KEYED)
    b = g["baseline"]
    truth = len(reg.load_oracle(reg.get(KEYED))["causal_links"])
    _check("(b) a keyed storyline is graded with every truth link gradable and recovered, nothing unmapped",
           g["status"] == "graded" and b["n_gradable"] == b["matched"] == truth == b["n_predicted"]
           and b["unmapped"] == 0 and b["precision"]["value"] == 1.0 and b["recall"]["value"] == 1.0,
           str({k: b[k] for k in ("n_gradable", "matched", "n_predicted", "unmapped")}))
    _check("(b) its key_drop and key_collide controls hold on the real pipeline",
           g["key_drop"]["verdict"]["ok"] and all(c["ok"] for c in g["key_collide"].values() if c["applied"])
           and any(c["applied"] for c in g["key_collide"].values()))
    # W3c: the old text said key_forge could not run on a real storyline at all; it now runs at OBSERVED scope
    # (ws4's own key extraction supplies the raw material) and stays "not applied" at asserted scope.
    _check("(b) at asserted scope key_forge is recorded as NOT applied (its premise is the sender in the hash)",
           g["key_forge"]["applied"] is False and "observed scope" in g["key_forge"]["reason"])
    _check("(b) the seed sweep has one row per seed and includes the gate seed",
           [r["seed"] for r in g["key_shuffle_sweep"]] == list(report.CAUSAL_SHUFFLE_SWEEP)
           and report.CAUSAL_SHUFFLE_SEED in report.CAUSAL_SHUFFLE_SWEEP)
    row = next(r for r in g["key_shuffle_sweep"] if r["seed"] == report.CAUSAL_SHUFFLE_SEED)
    _check("(b) the gate-seed sweep row IS the graded key_shuffle (one control, not two)",
           (row["matched"], row["n_predicted"]) == (g["key_shuffle"]["matched"], g["key_shuffle"]["n_predicted"]))
    u = _graded(UNKEYED)
    # A link-less storyline may still carry keys ws8 cannot link (its Windows 4624 logon keys since the twin logon
    # fix): no_keys means "nothing to grade", so the check is on LINKABLE keys, not on every key.
    import keyed_coverage as kcov  # noqa: PLC0415
    u_win = kcov.pool({UNKEYED: u["keyed_coverage"]})
    _check("(b) a storyline with no oracle causal_links is no_keys: no baseline, coverage still reported, and none of "
           "its keyed alerts carries a key ws8 can link",
           u["status"] == "no_keys" and "baseline" not in u and u["coverage"]["n"] > 0
           and u_win["total"]["keyed_linkable"] == 0, f"{u['coverage']} {u_win['total']}")
    _check("(b) a link-less storyline is excluded from the pool, its alerts stay in the coverage denominator",
           report.causal_links_pooled({UNKEYED: u})["coverage_all_storylines"]["attack_alerts"] == u["coverage"]["n"])


def test_pooled() -> dict:
    import scenario_matrix as sm  # noqa: PLC0415
    section = sm.run_causal_links(7)
    pooled = section["pooled"]
    gate = pooled["gate"]
    p = gate["pooled"]
    n_keyed = sum(1 for s in reg.ALL if reg.load_oracle(s).get("causal_links"))
    _check("(c) every storyline whose oracle declares causal_links is graded, every other is no_keys",
           len(pooled["graded_storylines"]) == n_keyed and n_keyed >= 9
           and set(pooled["graded_storylines"]) | set(pooled["no_keys_storylines"]) == {s.name for s in reg.ALL}
           and not set(pooled["graded_storylines"]) & set(pooled["no_keys_storylines"]))
    print(f"      pooled: gradable {p['n_gradable']}, per basis "
          f"{ {b: v['gradable'] for b, v in sorted(p['per_basis'].items())} }, max share {gate['max_storyline_share']}, "
          f"precision {p['precision']['value']}, recall {p['recall']['value']}, direction "
          f"{p['direction_accuracy']['value']}, verdict {gate['verdict']}")
    _check("(c) the pool meets the ADR-012 minimum n (>= 40 gradable, >= 4 storylines, 2 bases >= 15, <= 40 % share)",
           p["n_gradable"] >= cl.MIN_GRADABLE_LINKS
           and sum(1 for c in p["per_storyline_gradable"].values() if c > 0) >= cl.MIN_STORYLINES
           and len(gate["claimable_bases"]) >= cl.MIN_BASES
           and (gate["max_storyline_share"] or 1.0) <= cl.MAX_STORYLINE_SHARE and not gate["reasons"], str(gate["reasons"]))
    _check("(c) the verdict is exactly causal_links.gate on the per-storyline baselines + key_shuffle results",
           gate["verdict"] == cl.gate([v["baseline"] for v in section["scenarios"].values() if v["status"] == "graded"],
                                      [v["key_shuffle"] for v in section["scenarios"].values()
                                       if v["status"] == "graded"])["verdict"])
    _check("(c) the verdict at the pre-registered shuffle seed is pass, with precision AND recall collapsing",
           gate["verdict"] == "pass" and gate["key_shuffle"]["ok"], str(gate["failures"]))
    sw = pooled["key_shuffle_sweep"]
    _check("(c) the seed sweep is informational, covers every seed, and cannot move the verdict",
           sw["informational"] and sw["of"] == len(report.CAUSAL_SHUFFLE_SWEEP) and 0 <= sw["collapsed"] <= sw["of"])
    print(f"      key_shuffle sweep: {sw['collapsed']}/{sw['of']} seeds collapse; worst precision "
          f"{sw['worst_precision']}, worst recall {sw['worst_recall']}")
    _check("(c) pooled controls hold and coverage over ALL storylines is below the keyed storylines' own",
           pooled["controls"]["key_drop_ok"] and pooled["controls"]["key_collide_ok"]
           and pooled["coverage_all_storylines"]["value"] < p["coverage"]["value"])
    return section


def test_negatives(section: dict) -> None:
    per = section["scenarios"]
    graded = {n: v for n, v in per.items() if v["status"] == "graded"}
    one = next(iter(graded))
    solo = report.causal_links_pooled({one: graded[one]})
    _check("(d) NEGATIVE: one storyline alone is insufficient_n, never a pass on thin data",
           solo["gate"]["verdict"] == "insufficient_n" and solo["gate"]["reasons"], str(solo["gate"]["reasons"]))
    empty = report.causal_links_pooled({n: v for n, v in per.items() if v["status"] == "no_keys"})
    _check("(d) NEGATIVE: with no keyed storyline at all the gate is insufficient_n (no division by zero, no pass)",
           empty["gate"]["verdict"] == "insufficient_n" and empty["graded_storylines"] == [])

    broken = copy.deepcopy(per)
    for v in broken.values():
        if v["status"] == "graded":
            v["key_shuffle"] = copy.deepcopy(v["baseline"])  # a 'shuffle' that changed nothing
    bad = report.causal_links_pooled(broken)
    _check("(d) NEGATIVE: a key_shuffle that does not collapse turns the verdict into a fail",
           bad["gate"]["verdict"] == "fail" and any("key_shuffle" in f for f in bad["gate"]["failures"]),
           str(bad["gate"]["failures"]))

    import scenario_matrix as sm  # noqa: PLC0415
    ok_result = {"causal_links": section, "scenarios": {}}
    _check("(d) the lane self-check accepts the measured section", sm._selfcheck(ok_result) is True)
    fail_section = copy.deepcopy(section)
    fail_section["pooled"] = bad
    _check("(d) NEGATIVE: a fail verdict blocks the lane", _quiet(sm._selfcheck, {"causal_links": fail_section, "scenarios": {}}) is False)
    ctl_section = copy.deepcopy(section)
    ctl_section["pooled"]["controls"]["key_drop_ok"] = False
    _check("(d) NEGATIVE: a key_drop that did not hold blocks the lane",
           _quiet(sm._selfcheck, {"causal_links": ctl_section, "scenarios": {}}) is False)
    thin = copy.deepcopy(section)
    thin["pooled"] = solo
    _check("(d) insufficient_n does NOT block the lane (the honest 'no claim'); the ratchet pins it instead",
           sm._selfcheck({"causal_links": thin, "scenarios": {}}) is True)

    _check("(d) the ADR-012 thresholds in force are the ADR's own numbers (40 / 4 / 2 / 15 / 0.40 / 0.25)",
           (cl.MIN_GRADABLE_LINKS, cl.MIN_STORYLINES, cl.MIN_BASES, cl.MIN_PER_BASIS, cl.MAX_STORYLINE_SHARE,
            cl.SHUFFLE_COLLAPSE_FRACTION) == (40, 4, 2, 15, 0.40, 0.25))
    _check("(d) the gate seed is the repo-wide twin seed 7", report.CAUSAL_SHUFFLE_SEED == 7)


def test_observed(section: dict) -> None:
    obs = section["observed"]
    op, ap = obs["pooled"], section["pooled"]
    og, ag = op["gate"], ap["gate"]
    P = og["pooled"]
    print(f"      OBSERVED: gradable {P['n_gradable']}, per basis "
          f"{ {b: v['gradable'] for b, v in sorted(P['per_basis'].items())} }, precision {P['precision']['value']}, "
          f"recall {P['recall']['value']}, direction {P['direction_accuracy']['value']}, verdict {og['verdict']}, "
          f"key_shuffle {og['key_shuffle']['metrics'] if og['key_shuffle'] else None}")
    _check("(e) the observed pass is the SAME gate: same thresholds, same storylines, same truth links",
           (cl.MIN_GRADABLE_LINKS, cl.MIN_STORYLINES, cl.MIN_BASES, cl.MIN_PER_BASIS, cl.MAX_STORYLINE_SHARE)
           == (40, 4, 2, 15, 0.40) and op["graded_storylines"] == ap["graded_storylines"]
           and P["n_gradable"] == ag["pooled"]["n_gradable"] and op["scope"] == "observed" and ap["scope"] == "asserted")
    _check("(e) the observed verdict is exactly causal_links.gate on the observed baselines + key_shuffle",
           og["verdict"] == cl.gate([v["baseline"] for v in obs["scenarios"].values() if v["status"] == "graded"],
                                    [v["key_shuffle"] for v in obs["scenarios"].values()
                                     if v["status"] == "graded"])["verdict"])
    t = op["trust"]
    _check("(e) scope_trust is REALLY observed: every graded key and every emitted link carries it (not just the env)",
           t["scope_verified"] and set(t["keys"]) == {"observed"} and set(t["links"]) == {"observed"}
           # the census counts every emitted link; same_process links are emitted but never graded
           and t["links"]["observed"] == P["n_predicted"]
           + sum(v["baseline"]["same_process_excluded"] for v in obs["scenarios"].values() if v["status"] == "graded"),
           str(t))
    at = ap["trust"]
    _check("(e) ... and the asserted pass is REALLY asserted on every key and link (the default stays as it was)",
           at["scope_verified"] and set(at["keys"]) == {"asserted"} and set(at["links"]) == {"asserted"}, str(at))
    _check("(e) the observed pass recovers exactly the links the asserted pass does (the sender in the hash costs none)",
           all(v["baseline"]["matched"] == section["scenarios"][n]["baseline"]["matched"]
               for n, v in obs["scenarios"].items() if v["status"] == "graded"))
    c = op["controls"]
    _check("(e) key_drop, key_collide and key_forge hold at observed scope on every keyed storyline",
           c["key_drop_ok"] and c["key_collide_ok"] and c["key_forge_ok"] and c["key_forge_applied"] == len(
               op["graded_storylines"]), str(c))
    forged = [v["key_forge"] for v in obs["scenarios"].values() if v["status"] == "graded"]
    _check("(e) key_forge produced forged events and ZERO links between a forged and a genuine event",
           all(f["applied"] and f["forged_events"] >= 3 and f["verdict"]["ok"] and f["verdict"]["hash_level_ok"]
               and not f["verdict"]["forged_vs_genuine"] for f in forged))

    # F1 (PR #214 review): the eval-side forgery uses the shared hash helper and cannot see whether ws4 binds the
    # sender, so the verdict also needs the EVENT-LEVEL forgery through the real ws4 key builder, with a same-sender
    # replay as the positive control.
    ev = [v["key_forge"]["event_level"] for v in obs["scenarios"].values() if v["status"] == "graded"]
    _check("(e) event-level key_forge through the REAL ws4: a different sender yields different keys and zero links "
           "to genuine events on every storyline",
           bool(ev) and all(e["ok"] and e["forged"]["keys_equal_to_genuine"] == 0 and e["forged"]["links_to_genuine"] == 0
                      and e["forged"]["events"] >= 1 for e in ev), str(ev[:1]))
    _check("(e) ... and the same-sender replay reproduces the genuine hashes EXACTLY and DOES link (positive control)",
           all(e["replay"]["keys_equal_to_genuine"] == e["replay"]["events"] >= 1 and e["replay"]["links_to_genuine"] > 0
               for e in ev))

    import key_controls  # noqa: PLC0415
    sdef = reg.get(KEYED)
    result = reg.run(sdef, 7)
    oracle = reg.load_oracle(sdef)
    orig = report._WS4_MOD.build_causal_keys

    def sender_blind_but_observed(event):
        """The F1 mutant: ws4 keeps labelling keys ``observed`` but leaves the sender out of the hash."""
        e = copy.deepcopy(event)
        (e.get("siem") or {}).pop("sender", None)
        keys = orig(e)
        for k in keys:
            if k.get("scope_trust") == "asserted":
                k["scope_trust"] = "observed"
        return keys

    report._WS4_MOD.build_causal_keys = sender_blind_but_observed
    try:
        mut = report.grade_causal_links(KEYED, result, oracle, scope="observed", sweep=(report.CAUSAL_SHUFFLE_SEED,))
        mut_per = {KEYED: mut}
        mut_pooled = report.causal_links_pooled(mut_per, scope="observed")
    finally:
        report._WS4_MOD.build_causal_keys = orig
    _check("(e) MUTATION: a ws4 that labels keys observed but hashes WITHOUT the sender is caught by the event-level "
           "key_forge (forged keys equal the genuine ones and link)",
           mut["status"] == "graded" and mut["key_forge"]["event_level"]["ok"] is False
           and mut["key_forge"]["event_level"]["forged"]["keys_equal_to_genuine"] > 0
           and mut["key_forge"]["event_level"]["forged"]["links_to_genuine"] > 0
           and mut["key_forge"]["verdict"]["ok"] is False, str(mut["key_forge"]["event_level"]))
    _check("(e) MUTATION: ... the labels alone would NOT have caught it (scope_verified stays True), so key_forge is "
           "what turns the pooled observed controls red",
           mut_pooled["trust"]["scope_verified"] is True and mut_pooled["controls"]["key_forge_ok"] is False)
    import scenario_matrix as sm_  # noqa: PLC0415
    red = copy.deepcopy(section)
    red["observed"]["pooled"] = mut_pooled
    _check("(e) MUTATION: ... the scenario_matrix lane self-check goes red",
           _quiet(sm_._selfcheck, {"causal_links": red, "scenarios": {}}) is False)
    import ratchet  # noqa: PLC0415
    import ratchet_measure  # noqa: PLC0415
    good_atoms = ratchet_measure.atoms_from_causal_links(section)
    bad_atoms = ratchet_measure.atoms_from_causal_links(red)
    reg_ids = {f.atom for f in ratchet.compare(good_atoms, bad_atoms, {"waivers": []}, today="2026-12-01").failures
               if f.kind == "REGRESSED"}
    _check("(e) MUTATION: ... and the ratchet atom causal/observed/controls/key_forge_ok regresses",
           "causal/observed/controls/key_forge_ok" in reg_ids, str(sorted(reg_ids)))
    _check("(e) the real ws4 is restored after the mutation (no leak into later checks)",
           report._WS4_MOD.build_causal_keys is orig)

    # F4 (S2): forge specs carry the trust ws4 gives the CURRENT sender identity
    parsed = [e for e in result.events if e.parsed]
    with report._ws1_direct(True):
        unset_specs = report._forge_specs(report._build_chain_alerts(report._with_sender_auth(parsed, False)))
    set_specs = report._forge_specs(report._build_chain_alerts(report._with_sender_auth(parsed, True)))
    _check("(e) S2: forge specs are asserted without an authenticated sender (even with FENGARDE_WS1_DIRECT=1) and "
           "observed with a per-sender token identity",
           unset_specs and "observed" not in {sp["trust"] for v in unset_specs.values() for sp in v}
           and "observed" in {sp["trust"] for v in set_specs.values() for sp in v})

    # F3: declared agent keys / agent_session links never decide scope_verified
    c = report._trust_census([{"causal_keys": [{"ns": "proc", "scope_trust": "observed"},
                                               {"ns": "agent", "scope_trust": "declared"}]}],
                             [{"basis": "process_tree", "trust": "observed"},
                              {"basis": "agent_session", "trust": "declared"}])
    _check("(e) the trust census counts agent keys and agent_session links apart from the scope check",
           c["keys"] == {"observed": 1} and c["agent_keys"] == {"declared": 1} and c["links"] == {"observed": 1}
           and c["agent_links"] == {"declared": 1})
    with_agent = copy.deepcopy(obs["scenarios"])
    first = next(k for k, v in with_agent.items() if v["status"] == "graded")
    with_agent[first]["trust_census"]["agent_keys"] = {"declared": 2}
    with_agent[first]["trust_census"]["agent_links"] = {"declared": 1}
    pooled_agent = report.causal_links_pooled(with_agent, scope="observed")
    _check("(e) a storyline with declared agent keys does not break scope_verified (and is reported)",
           pooled_agent["trust"]["scope_verified"] is True
           and pooled_agent["trust"]["agent_keys_declared"] == {"declared": 2})
    with_agent[first]["trust_census"]["keys"] = {"observed": 3, "declared": 1}
    _check("(e) NEGATIVE: a declared NON-agent key still breaks scope_verified",
           report.causal_links_pooled(with_agent, scope="observed")["trust"]["scope_verified"] is False)

    # The scorecard reads this count from the pooled block; without it the scorecard check stops with a KeyError.
    with_ungraded = copy.deepcopy(obs["scenarios"])
    for v in with_ungraded.values():
        if v["status"] == "graded":
            v["trust_census"]["ungraded_same_process_links"] = 0
    with_ungraded[first]["trust_census"]["ungraded_same_process_links"] = 3
    _check("(e) the pooled trust block sums the ungraded same_process links for the scorecard",
           report.causal_links_pooled(with_ungraded, scope="observed")["trust"].get("ungraded_same_process_links") == 3)

    nc = obs["negative_controls"]
    _check("(e) NEGATIVE: with FENGARDE_WS1_DIRECT=1, no authenticated sender, no siem.sender or one shared gateway ip "
           "nothing reads observed",
           nc["ok"] and set(nc["scenarios"]) == set(op["graded_storylines"])
           and all(v["no_auth"]["ok"] and v["no_sender"]["ok"] and v["gateway_shared_ip"]["ok"]
                   for v in nc["scenarios"].values()), str(nc["ok"]))
    flow = nc["scenarios"]["flow_zeek_ot_pivot"]
    # Its only keys left are the host-scoped logon keys of its Windows 4624 alerts (one per alert, asserted, never
    # linked); a flow key surviving without a sender would make n_keys exceed that count.
    import keyed_coverage as kcov  # noqa: PLC0415
    fwin = kcov.pool({"flow_zeek_ot_pivot": section["scenarios"]["flow_zeek_ot_pivot"]["keyed_coverage"]})
    n_logon = fwin["by_source"].get("windows_eventlog", {}).get("keyed", 0)
    _check("(e) a sensor storyline without siem.sender fails CLOSED (no flow key at all, only its asserted logon "
           "keys), it is not upgraded",
           flow["no_sender"]["n_keys"] == n_logon and set(flow["no_sender"]["keys"]) <= {"asserted"}
           and flow["no_sender"]["n_links"] == 0, f"{flow['no_sender']['keys']} vs {n_logon} logon")
    _check("(e) S2: behind one gateway with a per-sender token per host every key and link is observed and a forger "
           "with its own token joins NO genuine event, on every keyed storyline",
           all(v["gateway_authenticated"]["ok"] for v in nc["scenarios"].values()))

    # the lane self-check blocks a mislabelled or failing observed section
    import scenario_matrix as sm  # noqa: PLC0415
    base = {"causal_links": section, "scenarios": {}}
    _check("(e) the lane self-check accepts the measured observed section", sm._selfcheck(base) is True)
    for label, mutate in (
            ("scope not verified", lambda x: x["observed"]["pooled"]["trust"].__setitem__("scope_verified", False)),
            ("key_forge failing", lambda x: x["observed"]["pooled"]["controls"].__setitem__("key_forge_ok", False)),
            ("scope negatives failing", lambda x: x["observed"]["negative_controls"].__setitem__("ok", False)),
            ("asserted pass mislabelled", lambda x: x["pooled"]["trust"].__setitem__("scope_verified", False))):
        bad = copy.deepcopy(section)
        mutate(bad)
        _check(f"(e) NEGATIVE: observed section with {label} blocks the lane",
               _quiet(sm._selfcheck, {"causal_links": bad, "scenarios": {}}) is False)


def test_order_controls(section: dict) -> None:
    """B3: the ADR-012 s.3 ORDER controls (mirror / swap / shift_1h) on the real storylines, both scopes, and a
    mutant per control on the real pipeline."""
    import link_order_controls as loc  # noqa: PLC0415
    for scope, sec in (("asserted", section), ("observed", section["observed"])):
        oc = sec["pooled"]["order_controls"]
        d, c = oc["direction_accuracy"], oc["conflict"]
        print(f"      order controls ({scope}): direction "
              f"{ {k: (v['k'], v['n']) for k, v in d.items()} } conflict {c} swaps {oc['swap_applied']} "
              f"(directed {oc['swap_directed']})")
        _check(f"(f) {scope}: mirror keeps every key link (precision / recall unchanged) and direction collapses to 0",
               oc["mirror_ok"] and oc["precision"]["mirror"] == oc["precision"]["baseline"]
               and oc["recall"]["mirror"] == oc["recall"]["baseline"] and d["mirror"]["value"] == 0.0
               and d["mirror"]["n"] == d["baseline"]["n"], str(oc["failures"]))
        _check(f"(f) {scope}: under mirror every process_tree link is a conflict (none in the baseline)",
               c["baseline"] == 0 and c["mirror"] == sec["pooled"]["gate"]["pooled"]["per_basis"]["process_tree"]["gradable"])
        _check(f"(f) {scope}: swap drops direction accuracy and raises conflict, on >= 1 directed link",
               oc["swap_ok"] and oc["swap_directed"] >= 1 and d["swap"]["k"] < d["baseline"]["k"]
               and c["swap"] > c["baseline"], str(oc["failures"]))
        _check(f"(f) {scope}: shift_1h changes nothing (links and grades identical on every storyline)",
               oc["shift_1h_ok"] and d["shift_1h"] == d["baseline"] and c["shift_1h"] == c["baseline"])
        pt = oc["direction_by_basis"]["process_tree"]
        _check(f"(f) {scope}: per basis, the key-carried process_tree direction collapses under mirror and drops "
               "under swap; only storylines with process_tree truth links are order-testable",
               pt["mirror"]["k"] == 0 and pt["mirror"]["n"] == pt["baseline"]["n"] == pt["baseline"]["k"]
               and pt["swap"]["k"] < pt["baseline"]["k"] and len(oc["order_testable_storylines"]) == oc["swap_directed"]
               and oc["order_untestable_storylines"], str(oc["direction_by_basis"]))
        graded = [n for n, v in sec["scenarios"].items() if v["status"] == "graded"]
        _check(f"(f) {scope}: the order controls ran on every graded storyline",
               bool(graded) and all("order_controls" in sec["scenarios"][n] for n in graded))

    # MUTANT 1 (mirror, swap): a ws8 that never reads the times for a link's order
    ws8 = kc.ws8_module()
    real = ws8._link_order
    names = (KEYED, "flow_suricata_c2_exfil")
    ws8._link_order = lambda f, t: "forward"
    try:
        mut = {n: _graded(n, sweep=(report.CAUSAL_SHUFFLE_SEED,)) for n in names}
    finally:
        ws8._link_order = real
    mut_pooled = report.causal_links_pooled(mut)
    mc = mut_pooled["controls"]
    _check("(f) MUTATION ws8 ignoring time: mirror_ok and swap_ok go False on the real storylines (shift_1h stays ok)",
           mc["mirror_ok"] is False and mc["swap_ok"] is False and mc["shift_1h_ok"] is True, str(mc))
    import scenario_matrix as sm  # noqa: PLC0415
    red = copy.deepcopy(section)
    red["pooled"] = mut_pooled
    _check("(f) MUTATION ... the scenario_matrix lane self-check goes red",
           _quiet(sm._selfcheck, {"causal_links": red, "scenarios": {}}) is False)
    import ratchet  # noqa: PLC0415
    import ratchet_measure  # noqa: PLC0415
    ids = {f.atom for f in ratchet.compare(ratchet_measure.atoms_from_causal_links(section),
                                           ratchet_measure.atoms_from_causal_links(red), {"waivers": []},
                                           today="2026-12-01").failures if f.kind == "REGRESSED"}
    _check("(f) MUTATION ... and the ratchet atoms causal/controls/mirror_ok, swap_ok and the mirror conflict regress",
           {"causal/controls/mirror_ok", "causal/controls/swap_ok", "causal/order/mirror/conflict"} <= ids,
           str(sorted(a for a in ids if "order" in a or "controls" in a)))
    _check("(f) the real ws8 _link_order is restored", ws8._link_order is real)

    # MUTANT 2 (shift_1h): a ws8 whose processing clock does not move with the data
    sdef = reg.get(KEYED)
    result, oracle = reg.run(sdef, 7), reg.load_oracle(sdef)
    items_all = report._build_chain_alerts([e for e in result.events if e.parsed])
    steps = set(oracle["expected_sequence"])
    alerts = [i["alert"] for i in items_all]
    case = {"name": KEYED, "alerts": alerts, "items": [i for i in items_all if i["step"] in steps],
            "truth": oracle["causal_links"]}
    frozen = max(a["time"] for a in alerts if isinstance(a.get("time"), int))
    r = loc.run_order_controls(case, run=lambda al: kc.run_correlation(al, now_ms=frozen))
    _check("(f) MUTATION frozen ws8 clock: the baseline still grades, the shift_1h verdict goes red",
           r["baseline"]["recall"]["value"] == 1.0 and r["shift_verdict"]["ok"] is False, str(r["shift_verdict"]))


def test_keyed_coverage(section: dict) -> None:
    """B4: the keyed-coverage split on the real storylines adds up and is scope-independent."""
    import keyed_coverage as kcov  # noqa: PLC0415
    pa, po = section["pooled"], section["observed"]["pooled"]
    ka, ko = pa["keyed_coverage"], po["keyed_coverage"]
    cov = pa["coverage_all_storylines"]
    _check("(g) the coverage split adds up to the pooled coverage (by source, family, rule, unkeyed reasons)",
           pa["keyed_coverage_consistent"] and kcov.check_consistent(ka, cov["keyed_attack_alerts"],
                                                                     cov["attack_alerts"]) is None, str(ka["total"]))
    _check("(g) the split is identical at observed scope (the sender changes the hash, not whether a key exists)",
           ka["by_source"] == ko["by_source"] and ka["unkeyed"] == ko["unkeyed"])
    # mcp_agent since S12: the MCP session id is the agent_session producer id, scope declared by the agent
    _check("(g) keys come only from sources whose records carry an ADR-012 producer id",
           set(ka["sources_with_keys"]) <= {"sysmon", "suricata_eve", "zeek_json", "windows_eventlog", "mcp_agent"}
           and ka["sources_with_keys"], str(ka["sources_with_keys"]))
    _check("(g) windows_eventlog keys are logon keys only: keyed, never linkable (ws8 has no logon basis)",
           ka["by_source"].get("windows_eventlog", {}).get("keyed", 0) > 0
           and ka["by_source"]["windows_eventlog"].get("keyed_linkable", 0) == 0, str(ka["by_source"].get("windows_eventlog")))
    _check("(g) no unkeyed alert is a ws4 defect (key_not_on_alert == 0)", ka["unkeyed"]["key_not_on_alert"] == 0,
           str(ka["unkeyed"]))
    import scenario_matrix as sm  # noqa: PLC0415
    bad = copy.deepcopy(section)
    bad["pooled"]["keyed_coverage_consistent"] = False
    _check("(g) NEGATIVE: a split that does not add up blocks the lane",
           _quiet(sm._selfcheck, {"causal_links": bad, "scenarios": {}}) is False)


def main() -> int:
    test_pipeline_equivalence()
    test_storyline()
    section = test_pooled()
    test_negatives(section)
    test_observed(section)
    test_order_controls(section)
    test_keyed_coverage(section)
    print()
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("all causal gate wiring checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
