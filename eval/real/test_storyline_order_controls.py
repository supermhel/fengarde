"""The order controls on real captures (``storyline_gate.order_controls``: mirror, swap, shift_1h) can say no.

EVERY CAPTURE HERE IS SIMULATED, the same made-up ones as ``test_storyline_gate.py``. An ``ok`` below shows that the tool
can reach one; it proves nothing about real traffic. The controls themselves are ``eval/twin/link_order_controls.py``
(tested there); this file tests the adapter for captures, with the real ws8 and with broken linkers in its place:

  * the real ws8: every control ``ok`` on both bases, and only ``process_tree`` is named as evidence for direction;
  * ignores keys, direction from arrival order: mirror and swap ``failed`` on both bases;
  * "the earlier event is the cause": ``failed`` on ``process_tree``; on ``network_flow`` it passes, which is why an
    ``ok`` there is not evidence;
  * drops direction (no order, endpoints by id): mirror and swap ``failed`` on both bases;
  * every time equal: mirror and swap ``not testable``, never ``ok``;
  * nothing to test (no case, no link, a run without a testable pair) never reads ``ok``.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import test_storyline_gate as base  # noqa: E402  (shared simulated captures; it also memoises ws2/ws4/ws8 runs)

sg = base.sg
NET = sg.BASIS
FAILS: list = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def states(res: dict, basis: str) -> dict:
    return {c: v["status"] for c, v in res["per_basis"][basis]["controls"].items()}


# ---------------------------------------------------------------------------
# Broken linkers, in ws8's place
# ---------------------------------------------------------------------------
def ignores_keys(basis: str):
    """Links every earlier ARRIVAL to every later one: no key, no time."""
    def correlate(alerts):
        return [{"from_event_id": sg.cl._handle(a), "to_event_id": sg.cl._handle(b), "basis": basis, "order": "forward",
                 "from_ts_ms": a["time"], "to_ts_ms": b["time"], "trust": "observed"}
                for i, a in enumerate(alerts) for b in alerts[i + 1:]], {}
    return correlate


def earlier_is_cause(alerts):
    """ws8's pairs, always drawn from the earlier event to the later one, never ``conflict``."""
    out = []
    for lk in _WS8(alerts)[0]:
        if lk["from_ts_ms"] > lk["to_ts_ms"]:
            lk = {**lk, "from_event_id": lk["to_event_id"], "to_event_id": lk["from_event_id"],
                  "from_ts_ms": lk["to_ts_ms"], "to_ts_ms": lk["from_ts_ms"]}
        out.append({**lk, "order": "concurrent" if lk["from_ts_ms"] == lk["to_ts_ms"] else "forward"})
    return out, {}


def drops_direction(alerts):
    """ws8's pairs with no order, the endpoints sorted by event id."""
    out = []
    for lk in _WS8(alerts)[0]:
        if str(lk["from_event_id"]) > str(lk["to_event_id"]):
            lk = {**lk, "from_event_id": lk["to_event_id"], "to_event_id": lk["from_event_id"],
                  "from_ts_ms": lk["to_ts_ms"], "to_ts_ms": lk["from_ts_ms"]}
        out.append({**lk, "order": "unordered"})
    return out, {}


_WS8 = sg.rl.correlate


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def test_real_ws8(process: dict, net: dict):
    res = sg.order_controls([process, net], sg.plan_attacks())
    ok = {c: "ok" for c in sg.loc.ORDER_CONTROLS}
    check(states(res, "process_tree") == ok and states(res, NET) == ok,
          f"the real ws8 passes on SIMULATED data ({states(res, 'process_tree')}, {states(res, NET)})")
    check(res["direction_evidence_from"] == ["process_tree"] and res["in_gate_verdict"] is False,
          f"only process_tree is evidence for direction ({res['direction_evidence_from']})")
    check("NOT evidence" in res["per_basis"][NET]["note"] and "NOT evidence" in sg.order_controls_text(res),
          "the output says in words that network_flow is not evidence")
    counted = res["per_basis"]["process_tree"]["controls"]["mirror"]["storylines"]
    check(sum(counted.values()) == len(set(sg.plan_attacks().values()))
          and sum(res["per_basis"][NET]["controls"]["mirror"]["storylines"].values()) == 1,
          f"runs of one attack and network variants count as one storyline ({counted})")
    s = res["storylines"]["FBLAB-S1"]
    check(s["gradable_pairs"]["same_time"] > 0 and s["direction"]["mirror"]["k"] <= s["gradable_pairs"]["same_time"]
          and s["direction"]["baseline"]["k"] == s["direction"]["baseline"]["n"],
          f"a mirror cannot move a tie; only tied links keep their direction ({s['gradable_pairs']}, {s['direction']})")
    only_net = sg.order_controls([net], sg.plan_attacks())
    check(only_net["direction_evidence_from"] == [] and states(only_net, NET) == ok
          and set(states(only_net, "process_tree").values()) == {sg.NOT_TESTABLE},
          f"NEGATIVE: a network_flow pass alone is no evidence, and an absent basis is not ok ({only_net['per_basis']})")


def test_broken_linkers(process: dict, net: dict):
    attacks = sg.plan_attacks()
    for case in (process, net):
        basis = case["basis"]
        for name, linker in (("ignores keys, orders by arrival", ignores_keys(basis)),
                             ("drops direction", drops_direction)):
            res = sg.order_controls([case], attacks, linker)
            got = states(res, basis)
            check(got["mirror"] == "failed" and got["swap"] == "failed" and res["direction_evidence_from"] == [],
                  f"NEGATIVE: {name} fails mirror and swap on {basis} ({got})")
    res = sg.order_controls([process], attacks, earlier_is_cause)
    got = states(res, "process_tree")
    check(got["mirror"] == "failed" and got["swap"] == "failed" and res["direction_evidence_from"] == [],
          f"NEGATIVE: 'the earlier event is the cause' fails on process_tree ({got})")
    res = sg.order_controls([net], attacks, earlier_is_cause)
    check(states(res, NET)["mirror"] == "ok" and states(res, NET)["swap"] == "ok" and res["direction_evidence_from"] == [],
          f"the same linker passes on network_flow, so an ok there is no evidence ({states(res, NET)})")


def test_nothing_to_test(process: dict, net: dict):
    attacks = sg.plan_attacks()
    flat = [{**c, "alerts": [{**a, "time": base.T0} for a in c["alerts"]]} for c in (process, net)]
    for c in flat:
        by_id = {a["alert_id"]: a for a in c["alerts"]}
        c["items"] = [{"step": it["step"], "alert": by_id[it["alert"]["alert_id"]]} for it in c["items"]]
    res = sg.order_controls(flat, attacks)
    for basis in ("process_tree", NET):
        got = states(res, basis)
        check(got["mirror"] == sg.NOT_TESTABLE and got["swap"] == sg.NOT_TESTABLE,
              f"NEGATIVE: every time equal is not testable on {basis}, never ok ({got})")
    check(res["direction_evidence_from"] == [], "NEGATIVE: every time equal is evidence for nothing")

    none = sg.order_controls([process, net], attacks, lambda alerts: ([], {}))
    empty = sg.order_controls([], attacks)
    for name, r in (("a linker that draws nothing", none), ("no capture", empty)):
        seen = {s for b in ("process_tree", NET) for s in states(r, b).values()}
        check(seen == {sg.NOT_TESTABLE} and r["direction_evidence_from"] == [], f"NEGATIVE: {name} is never ok ({seen})")

    check(sg._one_storyline(["ok", sg.NOT_TESTABLE]) == "ok" and sg._one_storyline(["ok", "failed"]) == "failed"
          and sg._roll_up(["ok", sg.NOT_TESTABLE])["status"] == sg.NOT_TESTABLE
          and sg._roll_up([])["status"] == sg.NOT_TESTABLE,
          "NEGATIVE: one storyline that cannot be tested keeps its basis from reading ok")


def test_in_the_result(net: dict):
    res = sg.grade([], [net])
    check(res["order_controls"]["per_basis"][NET]["controls"]["mirror"]["status"] == "ok"
          and res["gate"]["verdict"] == "insufficient_n",
          f"the grader's result carries the controls beside the gate ({res['gate']['verdict']})")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        process = sg.process_case(base.windows(base.windows_capture(root)), sg.plan_markers())
        convs = base.conversations(**base.PLAN_NET)
        loaded = sg.load_network(base.write(root / "net", base.zeek_logs(convs), base.truth_doc(convs)), 0)
        net = sg.network_case(loaded)
        test_real_ws8(process, net)
        test_broken_linkers(process, net)
        test_nothing_to_test(process, net)
        test_in_the_result(loaded)
    if FAILS:
        for f in FAILS:
            print("FAIL:", f.encode("ascii", "replace").decode())
        sys.exit(1)
    print("[OK] order controls on captures, SIMULATED only: broken linkers turn them red, equal times are not testable, "
          "network_flow is never counted as evidence for direction")
