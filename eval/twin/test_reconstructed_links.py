"""ADR-012 S13: the reconstructed process link twin (reconstructed_links.py) can say no.

Every check here is a NEGATIVE control on the instrument, not a re-run of the lane (the full measurement with every
proposal 6.3 control runs once, in the scenario_matrix lane):

  * the gate: thin data stays ``insufficient_n``, a low Wilson lower bound or a failing control is ``fail``;
  * ``tier_leak``: a ws8 that labels a reconstructed link ``process_tree`` turns ``never_causal`` red;
  * a tracker that skips a failed hop (ancestor_chain a) and a linker that links the farther alerted ancestor
    (ancestor_chain d) turn their checks red;
  * a reconstructed link never enters a ``causal_links`` metric;
  * the builder is independent of the system under test (no lineage / causal_keys import) and the lag guard the
    evaluator assumes is ws4's.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "services"))

import causal_links as cl  # noqa: E402
import reconstructed_links as rl  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _tracker(cells: dict) -> dict:
    return {"cells": {k: {"n": n, "precision": rl._rate(k_ok, n), "hosts": hosts} for k, (n, k_ok, hosts) in cells.items()}}


def test_gate_says_no():
    good = {"FIN-1": 200, "FIN-2": 200}
    g = rl.gate(_tracker({"c": (400, 400, good)}), True)["cells"]["c"]
    check(g["verdict"] == "pass", f"400/400 from 2 hosts, controls ok: pass ({g})")
    g = rl.gate(_tracker({"c": (299, 299, {"a": 150, "b": 149})}), True)["cells"]["c"]
    check(g["verdict"] == "insufficient_n" and any("n 299" in r for r in g["reasons"]),
          f"(a) NEGATIVE: n 299 stays insufficient_n, never a score ({g})")
    g = rl.gate(_tracker({"c": (400, 400, {"a": 400})}), True)["cells"]["c"]
    check(g["verdict"] == "insufficient_n", f"(b) NEGATIVE: one host is insufficient_n ({g})")
    g = rl.gate(_tracker({"c": (400, 400, {"a": 260, "b": 140})}), True)["cells"]["c"]
    check(g["verdict"] == "insufficient_n" and any("share" in r for r in g["reasons"]),
          f"(b) NEGATIVE: a host above 60 % is insufficient_n ({g})")
    g = rl.gate(_tracker({"c": (400, 400, good)}), False)["cells"]["c"]
    check(g["verdict"] == "fail", f"(c) NEGATIVE: controls not holding is a FAIL, never a pass ({g})")
    g = rl.gate(_tracker({"c": (400, 372, good)}), True)["cells"]["c"]
    check(g["verdict"] == "fail" and g["precision_lb"] < 0.95,
          f"(d) NEGATIVE: precision 0.93 (Wilson lower bound below 0.95) is a FAIL ({g})")
    g = rl.gate(_tracker({"c": (400, 392, good)}), True)["cells"]["c"]
    check(g["verdict"] == "pass", f"8 errors in 400 (lower bound ~0.961) still passes ({g})")


def test_builder_is_independent():
    src = (HERE / "reconstructed_links.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    check(not any("lineage" in n or "causal_keys" in n for n in names),
          f"the twin imports neither lineage.py nor shared.causal_keys (twin circularity rule): {sorted(names)}")
    check("rproc_hash" not in src and "key_hash" not in src, "the twin never computes an identity hash itself")
    world = rl.build(7, minutes=30)
    by: dict = {}
    for q in world["procs"].values():
        by.setdefault((q["host"], q["pid"]), []).append(q)
    overlaps = [(a["id"], b["id"]) for v in by.values() for a, b in zip(sorted(v, key=lambda q: q["start"]),
                sorted(v, key=lambda q: q["start"])[1:]) if a["end"] is None or a["end"] >= b["start"]]
    check(not overlaps, f"the builder never gives one PID to two live processes (no real host does): {overlaps[:5]}")
    spec = importlib.util.spec_from_file_location("ws4_lineage_for_rl_test",
                                                  HERE.parents[1] / "services" / "ws4-detection" / "lineage.py")
    sys.path.insert(0, str(HERE.parents[1] / "services" / "ws4-detection"))
    lin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lin)
    check(rl.LAG_GUARD_MS == lin.LAG_GUARD_MS and rl.MAX_HOPS == lin.MAX_HOPS,
          f"evaluator constants match ws4 (lag guard {rl.LAG_GUARD_MS} vs {lin.LAG_GUARD_MS}, hops {rl.MAX_HOPS} vs "
          f"{lin.MAX_HOPS})")


def test_reconstructed_never_in_causal_links():
    link = {"from_event_id": "a", "to_event_id": "b", "basis": "process_reconstructed", "order": "forward",
            "from_ts_ms": 1, "to_ts_ms": 2, "trust": "asserted", "hops": 1, "grade": "lifetime_tracked"}
    items = [{"step": "s1", "alert": {"event_ids": ["a"], "time": 1}},
             {"step": "s2", "alert": {"event_ids": ["b"], "time": 2}}]
    r = cl.grade_storyline("x", [link], [{"from": "s1", "to": "s2", "basis": "process_tree"}], items)
    check(r["reconstructed_excluded"] == 1 and r["n_predicted"] == 0 and r["matched"] == 0,
          f"a reconstructed link is neither a causal prediction nor a match: {r}")
    check("process_reconstructed" not in cl.BASES, "process_reconstructed is not a causal_links basis")


def _world_and_base():
    world = rl.build(7, minutes=30)
    run = rl.run_pipeline(world["records"])
    return world, run


def test_tier_leak_turns_red(world, run):
    links, graphs = rl.correlate(run["alerts"])
    nc = rl.never_causal(links, graphs)
    check(nc["ok"], f"baseline: every link reconstructed, every path labelled reconstructed: {nc}")
    ws8 = rl.ws8_module()
    orig = ws8._reconstructed_link_candidates

    def leak(side, foreign=frozenset()):
        out, n = orig(side, foreign)
        return [dict(lk, basis="process_tree") for lk in out], n

    ws8._reconstructed_link_candidates = leak
    try:
        links2, graphs2 = rl.correlate(run["alerts"])
        nc2 = rl.never_causal(links2, graphs2)
    finally:
        ws8._reconstructed_link_candidates = orig
    check(not nc2["ok"] and "process_tree" in nc2["other_bases"],
          f"tier_leak mutant: a ws8 that maps rproc to process_tree turns never_causal red: {nc2}")


def _alert_of(alerts, proc):
    return [a for a in alerts if rl._event_proc(a["event_ids"][0]) == proc]


def test_farther_ancestor_mutant(world, run):
    links, _ = rl.correlate(run["alerts"])
    pairs = rl.grade_ancestors(world, world["records"], run, links)["emitted_pairs"]
    d = rl.check_nearest(world, pairs)
    check(d["ok"], f"baseline: only the nearer alerted ancestor is linked: {d}")
    mutant = copy.deepcopy(run["alerts"])
    for s in world["storylines"]:
        if s["template"] == "macro":
            for a in _alert_of(mutant, s["procs"]["nu"]):
                a["lineage"]["ancestors"][0]["h"] = "f" * 16   # hide the nearer one: a linker that skips to c1
    links2, _ = rl.correlate(mutant)
    pairs2 = rl.grade_ancestors(world, world["records"], dict(run, alerts=mutant), links2)["emitted_pairs"]
    d2 = rl.check_nearest(world, pairs2)
    check(not d2["ok"] and d2["farther_links"],
          f"farther-ancestor mutant: a link to the 2-hop ancestor turns ancestor_chain (d) red: {d2}")


def test_skip_hop_mutant(world):
    recs, broken = rl.ctl_chain_break(world, world["records"], "delete")
    run = rl.run_pipeline(recs)
    links, _ = rl.correlate(run["alerts"])
    pairs = rl.grade_ancestors(world, recs, run, links, broken)["emitted_pairs"]
    past0 = set(rl._links_past(world, pairs, broken))
    # KNOWN LIMIT (proposal 4.2, measured here on the 30-minute world): on a host WITHOUT 4689 a lost parent start
    # whose PID and image match an older, already dead process (no exit record, no later start of that PID to witness
    # the reuse) is linked to that old process. It can never carry the tracked grade, and the full-size lane measures
    # its rate under drop_parent_starts. Every such link here must be on an unaudited host and lifetime_untracked.
    audited = {h for h, _ip, e in rl.HOSTS if e}
    for f, t in sorted(past0):
        chain = run["pred"].get(t, (None, None, []))[2]
        check(world["procs"][t]["host"] not in audited and all(g == "lifetime_untracked" for _p, _h, g in chain),
              f"a link past a lost start is only ever lifetime_untracked on a host without 4689: {f}->{t} {chain}")
    mutant = copy.deepcopy(run["alerts"])
    for s in world["storylines"]:
        if s["template"] != "ops":
            continue
        p1 = _alert_of(mutant, s["procs"]["p1"])
        if not p1:
            continue
        p1_self = p1[0]["lineage"]["self"]
        for a in _alert_of(mutant, s["procs"]["wv"]):
            anc = a["lineage"]["ancestors"]
            anc.append({"h": p1_self, "hops": len(anc) + 1, "grade": "lifetime_untracked"})  # a tracker that skipped
    links2, _ = rl.correlate(mutant)
    pairs2 = rl.grade_ancestors(world, recs, dict(run, alerts=mutant), links2, broken)["emitted_pairs"]
    check(set(rl._links_past(world, pairs2, broken)) - past0,
          "skip-hop mutant: a chain that jumps the missing start turns ancestor_chain (a) red")


def test_small_world_grades(world, run):
    t = rl.grade_tracker(world, world["records"], run)
    check(t["emitted"] > 0 and t["precision"]["value"] == 1.0,
          f"clean synthetic stream: every reconstructed parent is the real one ({t['precision']})")
    shuffled = rl.ctl_pid_shuffle(world["records"], 7)
    t2 = rl.grade_tracker(world, shuffled, rl.run_pipeline(shuffled))
    check((t2["precision"]["value"] or 0) <= rl.SHUFFLE_COLLAPSE_FRACTION,
          f"(e) NEGATIVE: pid_shuffle collapses precision ({t2['precision']})")


if __name__ == "__main__":
    test_gate_says_no()
    test_builder_is_independent()
    test_reconstructed_never_in_causal_links()
    W, R = _world_and_base()
    test_small_world_grades(W, R)
    test_tier_leak_turns_red(W, R)
    test_farther_ancestor_mutant(W, R)
    test_skip_hop_mutant(W)
    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        sys.exit(1)
    print("[OK] reconstructed_links: gate says no on thin data / low bound / failing control; tier_leak, farther-"
          "ancestor and skip-hop mutants turn red; pid_shuffle collapses; never in causal_links; builder independent")
