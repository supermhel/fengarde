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
           own == ctl and len(own) == len(oracle["causal_links"]), f"{len(own)} vs {len(ctl)}")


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
    _check("(b) a storyline with no oracle causal_links is no_keys: no baseline, coverage still reported",
           u["status"] == "no_keys" and "baseline" not in u and u["coverage"]["n"] > 0
           and u["coverage"]["k"] == 0, str(u["coverage"]))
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
           and t["links"]["observed"] == P["n_predicted"], str(t))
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
           all(f["applied"] and f["forged_events"] >= 3 and f["verdict"]["ok"] and not f["verdict"]["forged_vs_genuine"]
               for f in forged))

    # NON-VACUITY of the real-storyline key_forge: with a hash that ignores the sender and keys built WITHOUT the
    # sender (asserted), the same forgery DOES link, so the control can say no on these storylines.
    import key_controls  # noqa: PLC0415
    sdef = reg.get(KEYED)
    result = reg.run(sdef, 7)
    parsed = [e for e in result.events if e.parsed]
    with report._ws1_direct(False):
        items = report._build_chain_alerts(parsed)
        specs = report._forge_specs(items)
    alerts = [i["alert"] for i in items]
    blind = lambda tenant, ns, sender, scope, value: kc.ck.key_hash(tenant, ns, "", scope, value)  # noqa: E731
    f_alerts, f_info = key_controls.key_forge(alerts, specs, hash_fn=blind)
    verdict = key_controls.check_forge(key_controls.run_correlation(f_alerts), f_info)
    _check("(e) NEGATIVE: a key hash that ignores the sender lets the forgery link on a REAL storyline "
           "(key_forge can say no there)", f_info["applied"] and verdict["ok"] is False and verdict["forged_vs_genuine"],
           str(verdict))

    nc = obs["negative_controls"]
    _check("(e) NEGATIVE: with the flag unset, with no siem.sender and behind a one-ip proxy nothing reads observed",
           nc["ok"] and set(nc["scenarios"]) == set(op["graded_storylines"])
           and all(v["flag_unset"]["ok"] and v["no_sender"]["ok"] and v["proxy_flag_unset"]["ok"]
                   for v in nc["scenarios"].values()), str(nc["ok"]))
    sample = nc["scenarios"][KEYED]
    _check("(e) ... the flag-unset and proxy runs still LINK (at asserted trust), the no-sender Sysmon run too",
           sample["flag_unset"]["n_links"] > 0 and sample["proxy_flag_unset"]["n_links"] > 0
           and sample["no_sender"]["n_links"] > 0 and set(sample["no_sender"]["links"]) == {"asserted"})
    flow = nc["scenarios"]["flow_zeek_ot_pivot"]
    _check("(e) a sensor storyline without siem.sender fails CLOSED (no flow key at all), it is not upgraded",
           flow["no_sender"]["n_keys"] == 0 and flow["no_sender"]["n_links"] == 0)
    fp, fs = sample["proxy_flag_set"], sample["proxy_flag_unset"]
    _check("(e) LIMIT, recorded not graded: behind a proxy with the flag set WRONGLY, a forger on the same proxy ip "
           "joins genuine events at observed; with the flag unset the same replay is labelled asserted",
           fp["forge_via_proxy"]["forged_vs_genuine_links"] > 0 and set(fp["forge_via_proxy"]["trust"]) == {"observed"}
           and set(fs["forge_via_proxy"]["trust"]) <= {"asserted"} and fp["ok"] is None)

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


def main() -> int:
    test_pipeline_equivalence()
    test_storyline()
    section = test_pooled()
    test_negatives(section)
    test_observed(section)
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
