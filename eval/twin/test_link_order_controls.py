"""link_order_controls -- acceptance test for the three ADR-012 s.3 ORDER controls on causal links (B3).

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Run:

    python eval/twin/test_link_order_controls.py

Fixture: ONE hand-built storyline on one actor, keys built through the REAL ``shared.causal_keys.key_hash``: a
Sysmon-style process chain s0 -> s1 -> s2 -> s3 (each child's ``parent`` key equals its parent's ``self`` key; 3
directed truth links) and a flow pair s4 - s5 (one symmetric truth link), plus a keyless decoy. Every control
re-runs the REAL ws8 Correlator and re-grades with ``causal_links``.

  (a) BASELINE  all 4 links, precision = recall = direction accuracy = 1.0, no conflict.
  (b) mirror    links unchanged (precision / recall keep their exact (k, n)), direction accuracy 0.0, every
                process_tree link becomes ``conflict``; input not mutated.
  (c) swap      picks the first process_tree truth link; direction accuracy drops; conflict rises.
  (d) shift_1h  identical links and grades.
  (e) MUTANTS   each control can go red:
                  * a ws8 whose ``_link_order`` ignores the times (always ``forward``): mirror and swap both fail
                  * a HARNESS mutant (shift_1h is a positive control, so no product mutant can be expected to break
                    it): the processing clock frozen at the unshifted run's latest event; shift_1h fails, because the
                    shifted times are skew-future to it and lose their order
                  * an identity "mirror" (times not moved) and an identity "swap" are rejected by the checks
  (f) pooled    the per-storyline results pool; ``swap_ok`` needs a directed swap.
  (g) per basis direction accuracy per basis (process_tree 3/3 -> 0/3 under mirror); ``check_swap`` needs the
                swapped pair itself to flip; ``check_mirror`` needs a movable correct baseline; and the LIMIT is
                recorded: on a flow-only storyline a ws8 ignoring time still passes mirror and swap
                (``order_testable`` False), which is why only process_tree storylines can fail them.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

TWIN = Path(__file__).resolve().parent
if str(TWIN) not in sys.path:
    sys.path.insert(0, str(TWIN))

import causal_links as cl  # noqa: E402
import key_controls as kc  # noqa: E402
import link_order_controls as loc  # noqa: E402

_FAILURES: list = []
HOST = "host-1"
SENSOR = "sensor-1"


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    if not ok:
        _FAILURES.append(name)


def _guid(i: int) -> str:
    """A Sysmon-shaped ProcessGuid (the real canonicaliser drops anything that is not a GUID)."""
    return "{%08x-0000-4000-8000-%012x}" % (0xabc00000 + i, i)


def _proc(i: int, role: str) -> dict:
    return {"ns": "proc", "role": role, "scope": HOST, "value": _guid(i), "sender": "10.0.0.1"}


def _flow(value: str) -> dict:
    return {"ns": "flow", "role": "self", "scope": SENSOR, "value": value, "sender": "10.0.0.2"}


def make_case() -> dict:
    """s0..s3 a process chain (``_guid(i)`` is step i's own process), s4/s5 one flow, d0 a keyless decoy."""
    specs = {
        "s0": [_proc(0, "self")],
        "s1": [_proc(1, "self"), _proc(0, "parent")],
        "s2": [_proc(2, "self"), _proc(1, "parent")],
        "s3": [_proc(3, "self"), _proc(2, "parent")],
        "s4": [_flow("777")],
        "s5": [_flow("777")],
        "d0": [],
    }
    alerts, items = [], []
    for i, (step, sp) in enumerate(specs.items()):
        a = {"alert_id": f"al-{step}", "score": 10, "tenant_id": "default", "time": 10_000 + 60_000 * i,
             "mitre": {"tactic": "TA0001" if i % 2 == 0 else "TA0002"},
             "actor": {"user": {"name": "ann"}}, "event_ids": [f"ev-{step}"],
             "causal_keys": kc.make_keys("default", sp)}
        alerts.append(a)
        if step != "d0":
            items.append({"step": step, "alert": a})
    truth = [{"from": "s0", "to": "s1", "basis": "process_tree"},
             {"from": "s1", "to": "s2", "basis": "process_tree"},
             {"from": "s2", "to": "s3", "basis": "process_tree"},
             {"from": "s4", "to": "s5", "basis": "network_flow"}]
    return {"name": "order6", "alerts": alerts, "items": items, "truth": truth}


def test_baseline_and_controls(case: dict) -> dict:
    before = copy.deepcopy(case["alerts"])
    r = loc.run_order_controls(case)
    b = r["baseline"]
    _check("(a) baseline: 4 gradable links, precision = recall = direction accuracy = 1.0, no conflict",
           b["n_gradable"] == 4 and b["precision"]["value"] == b["recall"]["value"]
           == b["direction_accuracy"]["value"] == 1.0 and r["conflict_baseline"] == 0,
           f"{b['precision']} {b['recall']} {b['direction_accuracy']} conflict={r['conflict_baseline']}")
    m = r["mirror"]
    _check("(b) mirror: precision and recall keep their exact (k, n) (keys are time-free)",
           r["mirror_verdict"]["links_unchanged"])
    _check("(b) mirror: direction accuracy collapses to 0.0 (no tie, so nothing is immovable)",
           m["direction_accuracy"]["value"] == 0.0 and r["mirror_verdict"]["immovable_matched"] == 0,
           str(m["direction_accuracy"]))
    _check("(b) mirror: every process_tree link becomes conflict (3), the symmetric flow link never does",
           r["conflict_mirror"] == 3, str(r["conflict_mirror"]))
    _check("(b) mirror verdict ok", r["mirror_verdict"]["ok"] is True, str(r["mirror_verdict"]))
    _check("(b) the controls never mutate their input", case["alerts"] == before)
    s = r["swap_info"]
    _check("(c) swap picks the FIRST directed truth link (s0 -> s1) and moves both blocks",
           s["applied"] and tuple(s["steps"]) == ("s0", "s1") and s["basis"] == "process_tree", str(s))
    _check("(c) swap: direction accuracy drops and conflict rises",
           r["swap_verdict"]["ok"] is True and r["conflict_swap"] > r["conflict_baseline"]
           and r["swap"]["direction_accuracy"]["k"] < b["direction_accuracy"]["k"], str(r["swap_verdict"]))
    _check("(d) shift_1h: identical links (event pair, basis, order, trust) and identical grades",
           r["shift_verdict"]["ok"] is True, str(r["shift_verdict"]))
    _check("(d) shift_1h actually moved every timed alert",
           r["shift_info"]["changed"] == len(case["alerts"]), str(r["shift_info"]))
    _check("(a-d) run_order_controls is deterministic", loc.run_order_controls(case)["swap"] == r["swap"])
    return r


def test_mutants(case: dict) -> None:
    ws8 = kc.ws8_module()
    real = ws8._link_order
    ws8._link_order = lambda f, t: "forward"  # MUTANT: a ws8 that never reads the times for a link's order
    try:
        r = loc.run_order_controls(case)
    finally:
        ws8._link_order = real
    _check("(e) MUTANT ws8 ignoring time: the mirror verdict goes red (process_tree directions survive the mirror)",
           r["mirror_verdict"]["ok"] is False and r["mirror_verdict"]["direction_correct_after"] > 0,
           str(r["mirror_verdict"]))
    _check("(e) MUTANT ws8 ignoring time: the swap verdict goes red (no conflict appears)",
           r["swap_verdict"]["ok"] is False and r["conflict_swap"] == 0, str(r["swap_verdict"]))
    _check("(e) the real ws8 _link_order is restored", ws8._link_order is real)

    frozen = max(a["time"] for a in case["alerts"])

    def frozen_clock(alerts):  # MUTANT: ws8's processing clock pinned to the unshifted run's latest event
        return kc.run_correlation(alerts, now_ms=frozen)
    r2 = loc.run_order_controls(case, run=frozen_clock)
    _check("(e) MUTANT frozen clock: the baseline still grades 1.0 (times are in its past)",
           r2["baseline"]["direction_accuracy"]["value"] == 1.0, str(r2["baseline"]["direction_accuracy"]))
    _check("(e) MUTANT frozen clock: the shift_1h verdict goes red (shifted times read skew-future, order lost)",
           r2["shift_verdict"]["ok"] is False and not r2["shift_verdict"]["links_identical"], str(r2["shift_verdict"]))

    base = cl.grade_storyline(case["name"], kc.run_correlation(case["alerts"]), case["truth"], case["items"])
    _check("(e) an identity 'mirror' (times not moved) is rejected by check_mirror",
           loc.check_mirror(base, base, 0)["ok"] is False)
    links = kc.run_correlation(case["alerts"])
    _check("(e) an identity 'swap' (applied flag set, nothing moved) is rejected by check_swap",
           loc.check_swap(base, base, links, links, {"applied": True, "basis": "process_tree"})["ok"] is False)
    _check("(e) a swap that could not be applied says nothing (ok None), it never passes",
           loc.check_swap(base, base, links, links, {"applied": False})["ok"] is None)
    moved, _ = loc.shift_times(case["alerts"], delta_ms=0)
    _check("(e) check_shift rejects changed links", loc.check_shift(
        base, base, links, [dict(lk, order="conflict") for lk in links])["ok"] is False)
    _check("(e) a zero shift is the identity (sanity of the shift helper)", moved == case["alerts"])


def test_pooled(case: dict, r: dict) -> None:
    p = loc.pooled({"order6": r})
    _check("(f) pooled: mirror_ok, swap_ok, shift_1h_ok on the fixture",
           p["mirror_ok"] and p["swap_ok"] and p["shift_1h_ok"] and p["swap_directed"] == 1, str(p["failures"]))
    _check("(f) pooled conflict counts are the per-storyline counts",
           p["conflict"] == {"baseline": 0, "mirror": 3, "swap": r["conflict_swap"], "shift_1h": 0}, str(p["conflict"]))
    flow_only = copy.deepcopy(case)
    flow_only["truth"] = [lk for lk in case["truth"] if lk["basis"] == "network_flow"]
    rf = loc.run_order_controls(flow_only)
    pf = loc.pooled({"flow": rf})
    _check("(f) NEGATIVE: with only symmetric swaps, swap_ok is False (conflict could not be shown to rise)",
           rf["swap_info"]["basis"] == "network_flow" and pf["swap_directed"] == 0 and pf["swap_ok"] is False,
           str(pf))
    _check("(f) NEGATIVE: an empty pool is not ok", not any(loc.pooled({})[k] for k in ("mirror_ok", "swap_ok",
                                                                                         "shift_1h_ok")))


def test_per_basis_and_limits(case: dict, r: dict) -> None:
    d = r["direction_by_basis"]
    _check("(g) direction per basis: process_tree 3/3 -> mirror 0/3, network_flow 1/1 -> mirror 0/1",
           d["baseline"]["process_tree"] == {"k": 3, "n": 3} and d["mirror"]["process_tree"] == {"k": 0, "n": 3}
           and d["baseline"]["network_flow"] == {"k": 1, "n": 1} and d["mirror"]["network_flow"] == {"k": 0, "n": 1},
           str(d))
    _check("(g) the swapped pair itself is still emitted and now conflict", r["swap_verdict"]["swapped_pair"]
           == {"matched": True, "flipped": True}, str(r["swap_verdict"]))
    links = kc.run_correlation(case["alerts"])
    base = r["baseline"]
    lower = copy.deepcopy(base)
    lower["direction_accuracy"]["k"] -= 1
    _check("(g) NEGATIVE: check_swap fails when only a match was lost (pair not flipped)",
           loc.check_swap(base, lower, links, [dict(lk, order="conflict") for lk in links],
                          {"applied": True, "basis": "process_tree"}, {"matched": True, "flipped": False})["ok"]
           is False)
    _check("(g) NEGATIVE: check_swap fails when the swapped pair vanished",
           loc.check_swap(base, lower, links, [dict(lk, order="conflict") for lk in links],
                          {"applied": True, "basis": "process_tree"}, {"matched": False, "flipped": False})["ok"]
           is False)
    zero = copy.deepcopy(base)
    zero["direction_accuracy"]["k"] = 0
    _check("(g) NEGATIVE: check_mirror does not pass on a baseline with 0 correct directions",
           loc.check_mirror(zero, zero, 0)["ok"] is False)
    p = loc.pooled({"order6": r})
    _check("(g) pooled direction per basis and the testable storylines are reported",
           p["direction_by_basis"]["process_tree"]["mirror"] == {"k": 0, "n": 3}
           and p["order_testable_storylines"] == ["order6"] and p["order_untestable_storylines"] == [], str(p))

    flow_only = copy.deepcopy(case)
    flow_only["truth"] = [lk for lk in case["truth"] if lk["basis"] == "network_flow"]
    ws8 = kc.ws8_module()
    real = ws8._link_order
    ws8._link_order = lambda f, t: "forward"  # a ws8 ignoring time on links
    try:
        rf = loc.run_order_controls(flow_only)
    finally:
        ws8._link_order = real
    _check("(g) LIMIT recorded: on a flow-only storyline a ws8 ignoring time STILL passes mirror and swap "
           "(the flow direction is the time order by construction), and the storyline is marked order_testable False",
           rf["order_testable"] is False and rf["mirror_verdict"]["ok"] is True and rf["swap_verdict"]["ok"] is True,
           f"{rf['mirror_verdict']} {rf['swap_verdict']}")
    _check("(g) the real ws8 _link_order is restored", ws8._link_order is real)


def main() -> int:
    case = make_case()
    r = test_baseline_and_controls(case)
    test_mutants(case)
    test_pooled(case, r)
    test_per_basis_and_limits(case, r)
    print()
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("all link_order_controls checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
