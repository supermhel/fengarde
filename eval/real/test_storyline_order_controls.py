"""The order controls on real captures (``storyline_gate.order_controls``: mirror, swap, shift_1h) can say no.

EVERY CAPTURE HERE IS SIMULATED, the same made-up ones as ``test_storyline_gate.py``. An ``ok`` below shows that the tool
can reach one; it proves nothing about real traffic. The controls themselves are ``eval/twin/link_order_controls.py``
(tested there); this file tests the adapter for captures, with the real ws8 and with broken linkers in its place:

  * the real ws8: every control ``ok`` on both bases, and only ``process_tree`` is named as evidence for direction;
  * ignores keys, direction from arrival order: mirror and swap ``failed`` on both bases;
  * "the earlier event is the cause": ``failed`` on ``process_tree``; on ``network_flow`` it passes, which is why an
    ``ok`` there is not evidence;
  * drops direction (no order, endpoints by id): mirror and swap ``failed`` on both bases;
  * part of the links drawn child to parent: ``failed``, and the backwards pairs show in the figures;
  * everything under 4.5 s called a tie: ``failed`` (ties come from the alert times, not from ws8's label);
  * one record against the truth, or a second alert of a process at another time: the real ws8 still reads ``ok``;
  * links that vanish or change when the clock moves: ``failed``, ``shift_1h`` included;
  * every time equal: mirror and swap ``not testable``, never ``ok``;
  * nothing to test (no case, no link, a run without a testable pair) never reads ``ok``;
  * the pass mark (owner decision 2026-12-24): a ``failed`` control fails the recording, ``not testable`` does not and
    is listed beside the outcome.
"""
from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import test_storyline_gate as base  # noqa: E402  (shared simulated captures; it also memoises ws2/ws4/ws8 runs)

sg = base.sg
sg.order_controls = base.ORDER_CONTROLS
NET = sg.BASIS
FAILS: list = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def states(res: dict, basis: str) -> dict:
    return {c: v["status"] for c, v in res["per_basis"][basis]["controls"].items()}


def rows(res: dict, basis: str = "process_tree") -> dict:
    """Over the storylines that have links, for captures with only some of the planned attacks (their basis roll-up
    reads ``not testable``): ``failed`` if any failed, ``ok`` only if all are ok."""
    got = [s["controls"] for s in res["storylines"].values() if s["basis"] == basis]
    return {c: sg._roll_up([s[c]["status"] for s in got])["status"] for c in sg.loc.ORDER_CONTROLS}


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


def part_reversed(alerts):
    """Every second link of ws8 drawn the other way round."""
    out = []
    for i, lk in enumerate(_WS8(alerts)[0]):
        if i % 2:
            lk = {**lk, "from_event_id": lk["to_event_id"], "to_event_id": lk["from_event_id"],
                  "from_ts_ms": lk["to_ts_ms"], "to_ts_ms": lk["from_ts_ms"]}
        out.append(lk)
    return out, {}


def coarse_ties(alerts):
    """ws8, but everything under 4.5 s is a tie."""
    return [{**lk, "order": "concurrent"} if abs(lk["from_ts_ms"] - lk["to_ts_ms"]) < 4_500 else lk
            for lk in _WS8(alerts)[0]], {}


def arrival_with_clock_labels(basis: str):
    """Draws from arrival order, keys ignored, but labels ``order`` from the times."""
    def correlate(alerts):
        return [{**lk, "order": "forward" if lk["from_ts_ms"] < lk["to_ts_ms"] else
                 "concurrent" if lk["from_ts_ms"] == lk["to_ts_ms"] else "conflict"}
                for lk in ignores_keys(basis)(alerts)[0]], {}
    return correlate


_WS8 = sg.rl.correlate


def two_storylines(case: dict) -> dict:
    """S1 and S2 of the process capture (S2's first shell raises two alerts from one record)."""
    steps = {step for step, (m, _why) in case["marker"].items() if m in ("FBLAB-S1", "FBLAB-S2")}
    items = [it for it in case["items"] if it["step"] in steps]
    ids = {it["alert"]["alert_id"] for it in items}
    return {**case, "items": items, "alerts": [a for a in case["alerts"] if a["alert_id"] in ids],
            "truth": [lk for lk in case["truth"] if lk["to"] in steps],
            "marker": {k: v for k, v in case["marker"].items() if k in steps}}


def run_of(case: dict):
    """Which of the adapter's runs a linker is being asked for, read off the alert times."""
    recorded = [a["time"] for a in case["alerts"]]
    lo, hi = min(recorded), max(recorded)
    named = {"baseline": recorded, "mirror": [lo + hi - t for t in recorded],
             "shift_1h": [t + sg.loc.HOUR_MS for t in recorded]}
    return lambda alerts: next((r for r, ts in named.items() if [a["time"] for a in alerts] == ts), "swap")


def retimed(case: dict, time_of) -> dict:
    """``case`` with every alert's time replaced by ``time_of(alert)``."""
    alerts = [{**a, "time": time_of(a)} for a in case["alerts"]]
    by_id = {a["alert_id"]: a for a in alerts}
    return {**case, "alerts": alerts,
            "items": [{"step": it["step"], "alert": by_id[it["alert"]["alert_id"]]} for it in case["items"]]}


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def test_real_ws8(process: dict, net: dict):
    res = sg.order_controls([process, net], sg.plan_attacks())
    ok = {c: "ok" for c in sg.loc.ORDER_CONTROLS}
    check(states(res, "process_tree") == ok and states(res, NET) == ok,
          f"the real ws8 passes on SIMULATED data ({states(res, 'process_tree')}, {states(res, NET)})")
    swaps = {m: x["controls"]["swap"]["status"] for m, x in res["storylines"].items()}
    check(set(swaps.values()) == {"ok"}, f"the swap reverses its pair in every storyline ({swaps})")
    check(res["direction_evidence_from"] == ["process_tree"] and res["in_gate_verdict"] is False,
          f"only process_tree is evidence for direction ({res['direction_evidence_from']})")
    check("NOT evidence" in res["per_basis"][NET]["note"] and "NOT evidence" in sg.order_controls_text(res),
          "the output says in words that network_flow is not evidence")
    counted = res["per_basis"]["process_tree"]["controls"]["mirror"]["storylines"]
    check(sum(counted.values()) == len(set(sg.plan_attacks().values()))
          and sum(res["per_basis"][NET]["controls"]["mirror"]["storylines"].values()) == 1,
          f"runs of one attack and network variants count as one storyline ({counted})")
    s = res["storylines"]["FBLAB-S1"]
    check(s["gradable_pairs"]["same_time"] > 0 and s["direction"]["mirror"]["k"] == s["gradable_pairs"]["same_time"]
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


def test_partial_linkers(process: dict, net: dict):
    attacks = sg.plan_attacks()
    for case in (process, net):
        basis = case["basis"]
        res = sg.order_controls([case], attacks, part_reversed)
        seen = res["per_basis"][basis]["direction_correct"]["baseline"]
        check(set(states(res, basis).values()) == {"failed"} and res["direction_evidence_from"] == []
              and 0 < seen["backwards"] < seen["n"] and seen["k"] == seen["n"] - seen["backwards"],
              f"NEGATIVE: part of the links reversed fails and shows on {basis} ({states(res, basis)}, {seen})")
    res = sg.order_controls([process], attacks, coarse_ties)
    check(states(res, "process_tree")["mirror"] == "failed" and res["direction_evidence_from"] == [],
          f"NEGATIVE: a tie under 4.5 s does not pass ({states(res, 'process_tree')})")

    recorded = [a["time"] for a in process["alerts"]]

    def only_at_first(alerts):   # the links exist only while the clock is the recorded one
        return _WS8(alerts) if [a["time"] for a in alerts] == recorded else ([], {})

    def by_the_wall(alerts):     # an order that depends on the absolute time
        links = _WS8(alerts)[0]
        late = max(a["time"] for a in alerts) > max(a["time"] for a in process["alerts"])
        return [{**lk, "order": "conflict"} for lk in links] if late else links, {}

    for name, linker in (("vanishing links", only_at_first), ("an order by the wall clock", by_the_wall)):
        got = states(sg.order_controls([process], attacks, linker), "process_tree")
        check(got["shift_1h"] == "failed", f"NEGATIVE: {name} fail shift_1h ({got})")
    got = states(sg.order_controls([process], attacks, only_at_first), "process_tree")
    check(got["mirror"] == "failed" and got["swap"] == "failed", f"NEGATIVE: vanished links fail ({got})")


def test_honest_data(process: dict):
    """The real ws8 on data that is not tidy: nothing here may read ``failed``."""
    attacks = sg.plan_attacks()
    process = two_storylines(process)
    keyed = [a for a in process["alerts"] if sg._keyed(a, "proc")]
    other = [a for a in process["alerts"] if not sg._keyed(a, "proc")]
    check(bool(keyed) and bool(other), f"the simulated capture has keyed and unkeyed alerts ({len(keyed)}, {len(other)})")
    ok = {c: "ok" for c in sg.loc.ORDER_CONTROLS}

    # a child whose other record (no key, the 4688) is stamped before its cause, while the keyed records ws8 compares are
    # right: a swap that moved those times too would not reverse the pair, and ws8 would read "failed"
    parts: dict = sg.defaultdict(lambda: {"items": [], "truth": [], "emitted": []})
    sg._split(process, [], parts)
    early_by: dict = {}
    for part in (parts["FBLAB-S1"], parts["FBLAB-S2"]):
        signs = sg._signs(process["alerts"], part["items"], part["truth"], "process_tree")
        cause, child = next(pair for pair, sign in signs.items() if sign)
        at = {it["step"]: it["alert"]["time"] for it in part["items"] if sg._keyed(it["alert"], "proc")}
        early_by[child] = at[child] - at[cause] + 1_000
    owner = sg.cl.step_of_alert(sg.cl.owner_items(process["items"]))
    moved = retimed(process, lambda a: a["time"] if sg._keyed(a, "proc")
                    else a["time"] - early_by.get(owner.get(a["alert_id"]), 0))
    got = rows(sg.order_controls([moved], attacks))
    check(len(early_by) == 2 and got == ok, f"unkeyed records off their time fail nothing ({got})")

    # one record against the truth: a childless process logged 1 s before its parent
    base = sg.order_controls([process], attacks)
    part = parts["FBLAB-S1"]
    owner = sg.cl.step_of_alert(sg.cl.owner_items(part["items"]))
    at = {owner[a["alert_id"]]: a["time"] for a in keyed if a["alert_id"] in owner}
    causes = {lk["from"] for lk in part["truth"]}
    cause, child = next((lk["from"], lk["to"]) for lk in part["truth"]
                        if lk["to"] not in causes and lk["from"] in at and lk["to"] in at)
    early = retimed(process, lambda a: at[cause] - 1_000 if owner.get(a["alert_id"]) == child else a["time"])
    res = sg.order_controls([early], attacks)
    before, after = (r["per_basis"]["process_tree"] for r in (base, res))
    check(rows(res) == ok
          and after["gradable_pairs"]["against_truth_order"] == 1 + before["gradable_pairs"]["against_truth_order"]
          and sum(after["gradable_pairs"].values()) == sum(before["gradable_pairs"].values())
          and after["direction_correct"]["baseline"]["k"] == after["direction_correct"]["baseline"]["n"] - 1
          and after["direction_correct"]["baseline"]["backwards"] == 0
          and "1 with times against the truth" in sg.order_controls_text(res),
          f"one honest exception is counted and fails nothing ({states(res, 'process_tree')}, "
          f"{after['gradable_pairs']}, {after['direction_correct']})")

    # a truth link to a process that raised no alert is not gradable: no control may count it
    step = process["truth"][0]["to"]
    extra = {**process, "truth": process["truth"] + [{"from": step, "to": "proc:0:999999", "basis": "process_tree"}],
             "marker": {**process["marker"], "proc:0:999999": process["marker"][step]}}
    res = sg.order_controls([extra], attacks)
    check(rows(res) == ok and res["per_basis"]["process_tree"]["gradable_pairs"]
          == base["per_basis"]["process_tree"]["gradable_pairs"], "NEGATIVE: an ungradable link counts nowhere")


def test_missing_attack(process: dict):
    """An attack that raised no alert at all is a row that reads ``not testable``."""
    attacks = sg.plan_attacks()
    lost = sorted(set(attacks.values()))[0]
    gone = {step for step, (m, _why) in process["marker"].items() if attacks.get(m) == lost}
    case = {**process, "items": [it for it in process["items"] if it["step"] not in gone],
            "marker": {k: v for k, v in process["marker"].items() if k not in gone}}
    res = sg.order_controls([case], attacks)
    v = res["per_basis"]["process_tree"]
    check(v["storylines"][f"FBLAB-S: {lost}"] == {c: sg.NOT_TESTABLE for c in sg.loc.ORDER_CONTROLS}
          and v["controls"]["mirror"] == {"status": sg.NOT_TESTABLE, "storylines": {
              "ok": 3, "failed": 0, sg.NOT_TESTABLE: 1}} and res["direction_evidence_from"] == []
          and f"FBLAB-S: {lost}: mirror not testable" in sg.order_controls_text(res),
          f"NEGATIVE: an attack without an alert is visible ({v['controls']['mirror']})")


def test_nothing_to_test(process: dict, net: dict):
    attacks = sg.plan_attacks()
    flat = [retimed(c, lambda _a: base.T0) for c in (process, net)]
    res = sg.order_controls(flat, attacks)
    for basis in ("process_tree", NET):
        got = states(res, basis)
        check(got["mirror"] == sg.NOT_TESTABLE and got["swap"] == sg.NOT_TESTABLE,
              f"NEGATIVE: every time equal is not testable on {basis}, never ok ({got})")
        check(res["per_basis"][basis]["gradable_pairs"]["same_time"] > 0, f"the ties are counted on {basis}")
    check(res["direction_evidence_from"] == [] and "at the same time" in sg.order_controls_text(res),
          "NEGATIVE: every time equal is evidence for nothing")

    none = sg.order_controls([process, net], attacks, lambda alerts: ([], {}))
    empty = sg.order_controls([], attacks)
    for name, r in (("a linker that draws nothing", none), ("no capture", empty)):
        seen = {s for b in ("process_tree", NET) for s in states(r, b).values()}
        check(seen == {sg.NOT_TESTABLE} and r["direction_evidence_from"] == [], f"NEGATIVE: {name} is never ok ({seen})")

    check(sg._one_storyline(["ok", sg.NOT_TESTABLE]) == "ok" and sg._one_storyline(["ok", "failed"]) == "failed"
          and sg._roll_up(["ok", sg.NOT_TESTABLE])["status"] == sg.NOT_TESTABLE
          and sg._roll_up([])["status"] == sg.NOT_TESTABLE,
          "NEGATIVE: one storyline that cannot be tested keeps its basis from reading ok")


def test_evidence_and_gate(process: dict, net: dict):
    def made(mirror, swap, basis="process_tree"):
        return {basis: {"controls": {"mirror": {"status": mirror}, "swap": {"status": swap}}}}

    check(sg._direction_evidence(made("ok", "ok")) == ["process_tree"]
          and sg._direction_evidence(made("ok", "failed")) == []
          and sg._direction_evidence(made("failed", "ok")) == []
          and sg._direction_evidence(made("ok", sg.NOT_TESTABLE)) == []
          and sg._direction_evidence(made("ok", "ok", NET)) == [],
          "NEGATIVE: evidence needs mirror AND swap, on a basis where a key carries the direction")

    twice = sg.order_controls([net, net], sg.plan_attacks())
    check("FBLAB-N1 (capture 2)" in twice["storylines"] and len(twice["storylines"]) == 6
          and list(twice["per_basis"][NET]["storylines"]) == [sg.NETWORK_ATTACK],
          f"a marker met in two captures keeps both rows and one storyline ({sorted(twice['storylines'])})")

    gate = {"verdict": "pass", "failures": [], "claimable_bases": [NET, "process_tree"]}
    good = sg.order_controls([process, net], sg.plan_attacks())
    bad = sg.order_controls([process], sg.plan_attacks(), part_reversed)
    check(sg.FAILED_ORDER_CONTROL_FAILS_GATE is True, "owner decision 2026-12-24: a failed control fails the recording")
    got = sg.apply_order_controls(gate, bad)
    check(got["verdict"] == "fail" and "order control mirror failed on process_tree" in got["failures"]
          and got["claimable_bases"] == [NET], f"NEGATIVE: a failed control fails the recording ({got})")
    few = sg.apply_order_controls({**gate, "verdict": "insufficient_n"}, bad)
    check(few["verdict"] == "fail", f"NEGATIVE: also on too little data ({few['verdict']})")
    kept = sg.apply_order_controls(gate, good)
    check(kept == {**gate, "order_controls_not_testable": []}, f"ok controls leave the gate as it was ({kept})")

    def made_up(failed=None, untested=None):
        def one(key):
            status = "failed" if key == failed else sg.NOT_TESTABLE if key == untested else "ok"
            return {"status": status, "storylines": {k: int(k == status) for k in ("ok", "failed", sg.NOT_TESTABLE)}}
        return {"per_basis": {b: {"controls": {c: one((b, c)) for c in sg.loc.ORDER_CONTROLS}}
                              for b in ("process_tree", NET)}}

    one = sg.apply_order_controls(gate, made_up(failed=("process_tree", "swap")))
    check(one["claimable_bases"] == [NET] and one["verdict"] == "fail"
          and one["failures"] == ["order control swap failed on process_tree"],
          f"NEGATIVE: a basis where only swap fails is not claimable ({one})")
    untried = sg.apply_order_controls(gate, made_up(untested=("process_tree", "swap")))
    check(untried == {**gate, "order_controls_not_testable": ["swap on process_tree: 1 of 1 storylines"]},
          f"not testable is no failure and is listed beside the outcome ({untried})")
    text = sg.order_controls_text(bad)
    check("process_tree: mirror failed, swap failed" in text and "a failed one fails the recording" in text
          and "evidence that direction follows time and keys: none" in text and "backwards" in text,
          f"the terminal text says what failed ({text})")


def test_who_is_compared(process: dict, net: dict):
    """The parts a broken adapter could get wrong: which times, which run, which alerts."""
    attacks = sg.plan_attacks()
    two = two_storylines(process)

    # the step's time: the earliest keyed alert where a key carries the direction, the latest on network_flow
    def alert(aid, t, ns):
        return {"alert_id": aid, "time": t, "causal_keys": [{"ns": ns, "h": "x"}]}
    for basis, sign in (("process_tree", 1), (NET, -1)):
        alerts = [alert("a1", 100, sg.KEY_NS[basis]), alert("a2", 300, sg.KEY_NS[basis]),
                  alert("b1", 200, sg.KEY_NS[basis])]
        items = [{"step": x["alert_id"][0], "alert": x} for x in alerts]
        got = sg._signs(alerts, items, [{"from": "a", "to": "b", "basis": basis}], basis)
        check(got == {("a", "b"): sign}, f"the step's time on {basis} ({got})")

    # two alerts of one record keep their own times in every run
    by_handle: dict = {}
    for it in two["items"]:
        by_handle.setdefault(sg.cl._handle(it["alert"]), set()).add(it["alert"]["alert_id"])
    twins = next((ids for ids in by_handle.values() if len(ids) > 1), set())
    again = sg.kc._items_with_keys(two["items"], two["alerts"])
    check(bool(twins) and twins <= {it["alert"]["alert_id"] for it in again},
          f"NEGATIVE: two alerts of one record are both kept ({twins})")

    # wrong only on the recorded clock: the other runs read right, the controls must still fail
    which = run_of(two)

    def wrong_as_recorded(alerts):
        links = _WS8(alerts)[0]
        return ([{**lk, "order": "conflict"} for lk in links] if which(alerts) == "baseline" else links), {}
    got = rows(sg.order_controls([two], attacks, wrong_as_recorded))
    check(set(got.values()) == {"failed"}, f"NEGATIVE: a wrong answer on the recording fails every control ({got})")

    # the shifted run alone differs, in a field no truth pair shows
    def other_trust_when_shifted(alerts):
        links = _WS8(alerts)[0]
        return ([{**lk, "trust": "asserted"} for lk in links] if which(alerts) == "shift_1h" else links), {}
    got = rows(sg.order_controls([two], attacks, other_trust_when_shifted))
    check(got == {"mirror": "ok", "swap": "ok", "shift_1h": "failed"}, f"NEGATIVE: shifted links must be identical ({got})")

    # links that vanish in the swap run: any of them on process_tree, the swapped pair on network_flow
    recorded = {sg.cl._handle(a): a["time"] for a in two["alerts"]}

    def others_gone_when_swapped(alerts):   # keeps every link at a moved event, the swapped pair among them
        links = _WS8(alerts)[0]
        if which(alerts) != "swap":
            return links, {}
        moved = {sg.cl._handle(a) for a in alerts if a["time"] != recorded[sg.cl._handle(a)]}
        return [lk for lk in links if {lk["from_event_id"], lk["to_event_id"]} & moved], {}
    got = rows(sg.order_controls([two], attacks, others_gone_when_swapped))
    check(got == {"mirror": "ok", "swap": "failed", "shift_1h": "ok"},
          f"NEGATIVE: any process link that vanishes in the swap fails it ({got})")
    on_net = run_of(net)

    def none_when_swapped(alerts):
        return ([], {}) if on_net(alerts) == "swap" else _WS8(alerts)
    got = states(sg.order_controls([net], attacks, none_when_swapped), NET)
    check(got == {"mirror": "ok", "swap": "failed", "shift_1h": "ok"}, f"NEGATIVE: the swapped pair must stay ({got})")

    # a swap that turns nothing round has tested nothing, though ws8 reads every pair right
    real = sg.loc.swap_step_times
    sg.loc.swap_step_times = lambda alerts, _items, _a, _b: (alerts, {"applied": True})
    try:
        got = rows(sg.order_controls([two], attacks))
    finally:
        sg.loc.swap_step_times = real
    check(got["swap"] == sg.NOT_TESTABLE and got["mirror"] == "ok", f"NEGATIVE: a swap of nothing is never ok ({got})")

    # KNOWN LIMIT: drawn by arrival order with labels from the clock passes both bases (only key_shuffle sees it)
    for case in (two, net):
        got = rows(sg.order_controls([case], attacks, arrival_with_clock_labels(case["basis"])), case["basis"])
        check(got["mirror"] == "ok" and got["swap"] == "ok",
              f"known limit: arrival order with clock labels passes on {case['basis']} ({got})")


def test_in_the_result(net: dict):
    res = sg.grade([], [net])
    check(res["order_controls"]["per_basis"][NET]["controls"]["mirror"]["status"] == "ok"
          and res["gate"]["verdict"] == "insufficient_n",
          f"the grader's result carries the controls beside the gate ({res['gate']['verdict']})")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("only", nargs="*", help="test names; the whole set takes about four minutes")
    only = ap.parse_args().only
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        process = sg.process_case(base.windows(base.windows_capture(root)), sg.plan_markers())
        convs = base.conversations(**base.PLAN_NET)
        loaded = sg.load_network(base.write(root / "net", base.zeek_logs(convs), base.truth_doc(convs)), 0)
        net = sg.network_case(loaded)
        tests: dict = {test_real_ws8: (process, net), test_broken_linkers: (process, net),
                 test_partial_linkers: (process, net), test_honest_data: (process,), test_missing_attack: (process,),
                 test_nothing_to_test: (process, net), test_evidence_and_gate: (process, net),
                 test_who_is_compared: (process, net), test_in_the_result: (loaded,)}
        for test, args in tests.items():
            if not only or test.__name__ in only:
                test(*args)
        if not only or "figures" in only:
            figures = sg.order_controls([process, net], sg.plan_attacks())["per_basis"]
            print("SIMULATED, truth pairs (right, drawn, backwards):", {
                b: {r: (x["k"], x["n"], x["backwards"]) for r, x in v["direction_correct"].items()}
                for b, v in figures.items()})
    if FAILS:
        for f in FAILS:
            print("FAIL:", f.encode("ascii", "replace").decode())
        sys.exit(1)
    print("[OK] order controls on captures, SIMULATED only: broken linkers turn them red, equal times are not testable, "
          "network_flow is never counted as evidence for direction")
