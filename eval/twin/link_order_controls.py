"""link_order_controls -- the three ADR-012 s.3 ORDER controls on the causal links: ``mirror``, ``swap``, ``shift_1h``.

The order-side twin of ``key_controls.py`` (which holds the four KEY controls) and the causal-link analogue of
``eval/adversarial/order_controls.py`` (which holds the same three controls for ADR-011's edge order). Each control
is a METRIC CONTROL for the instrument (``causal_links``), not a mutation of the product: it rewrites the event
time (``time``) carried by the captured ws4 alerts BEFORE ws8 runs, re-runs the REAL ws8 Correlator and re-grades.
The keys are never touched, so these controls separate the two kinds of evidence a causal link needs: the KEY
(which events belong together) and the ORDER (which came first).

    control    what it does to the alert times                       must happen (ADR-012 s.3 table)
    ---------  ----------------------------------------------------  ---------------------------------------------
    mirror     every timed alert moves to ``lo + hi - t``            key links unchanged (precision and recall keep
               (the attack runs backwards)                           their exact (k, n)); ``causal_direction_accuracy``
                                                                     collapses: a matched link may keep its
                                                                     direction ONLY if the mirror cannot move it
                                                                     (every event link on it ``concurrent`` or
                                                                     ``unordered`` in the baseline)
    swap       the alerts of the two steps of ONE truth link         direction accuracy drops (fewer correct
               exchange their start times (each block keeps its     directions than the baseline); on a directed
               internal offsets)                                     (``process_tree``) link the ``conflict`` count
                                                                     over the emitted links rises
    shift_1h   every timed alert moves by +1 h                       no change: the emitted links (event pair,
                                                                     basis, order, trust) and every grade are
                                                                     identical (keys are time-free)

The checks above are fixed in code BEFORE any storyline was measured with them (B3, 2026-12-01); a control that
does not do what the table says is reported as a finding, never re-tuned.

Why alert level and not raw-event level (``order_controls.mirror_event_time`` rewrites payloads before ws2): a raw
time rewrite also moves ws4's sliding windows, so a stateful rule may stop firing and the control would measure
ws4, not the linker. ws8 reads only the alert's ``time`` for a link's order and its own processing clock for
membership, so rewriting the alert time isolates exactly what the direction metric grades. ``run_correlation``
derives its processing clock from the (perturbed) alert times, so the clock moves with the data. ``shift_1h`` is
a POSITIVE control: a uniform shift keeps every difference, window and bucket relation, so it cannot catch a
translation-invariant ws8 bug, and its only demonstrated failure is a HARNESS mutant (the processing clock pinned at
the unshifted run's latest event, so shifted times read skew-future and lose their order), not a product mutant.

WHAT CAN FAIL WHERE (B3 review, finding 4). ws8 directs a ``process_tree`` link by its keys (parent -> child) and
orders it by time, so ``mirror`` / ``swap`` test a key-carried direction there. A ``network_flow`` link always runs
from the earlier member to the later one (a time-sorted chain), so its "direction" IS the time order: ``mirror`` and
``swap`` flip it by construction, it can never be ``conflict``, and a ws8 that ignored time on links would still pass
both controls on a storyline whose truth links are all ``network_flow``. Only storylines with ``process_tree`` truth
links can fail ``mirror`` / ``swap`` on ws8's order logic; ``direction_by_basis`` and ``order_testable`` say which.

Everything here is deterministic: no randomness, fixed ordering, no wall clock. Inputs are never mutated.
"""
from __future__ import annotations

import copy
from typing import Any, Callable, Optional

import causal_links as cl
import key_controls as kc

HOUR_MS = 3_600_000
#: Orders the mirror cannot move: a tie stays a tie, a missing time stays missing.
IMMOVABLE_ORDERS = frozenset({"concurrent", "unordered"})
ORDER_CONTROLS = ("mirror", "swap", "shift_1h")


def _t(alert: dict) -> Optional[int]:
    t = alert.get("time")
    return t if isinstance(t, int) and not isinstance(t, bool) else None


# ---------------------------------------------------------------------------
# The controls (alerts in -> perturbed deep copy + info out)
# ---------------------------------------------------------------------------
def mirror_times(alerts: list) -> tuple:
    """Every timed alert to ``lo + hi - t`` over the alerts' own time span."""
    out = copy.deepcopy(alerts)
    ts = [t for t in (_t(a) for a in out) if t is not None]
    if not ts:
        return out, {"control": "mirror", "changed": 0, "lo": None, "hi": None}
    lo, hi = min(ts), max(ts)
    changed = 0
    for a in out:
        t = _t(a)
        if t is not None:
            a["time"] = lo + hi - t
            changed += a["time"] != t
    return out, {"control": "mirror", "changed": changed, "lo": lo, "hi": hi}


def shift_times(alerts: list, delta_ms: int = HOUR_MS) -> tuple:
    """Every timed alert moved by ``delta_ms`` (the POSITIVE control)."""
    out = copy.deepcopy(alerts)
    changed = 0
    for a in out:
        t = _t(a)
        if t is not None:
            a["time"] = t + delta_ms
            changed += 1
    return out, {"control": "shift_1h", "changed": changed, "delta_ms": delta_ms}


def _step_starts(alerts: list, owner: dict) -> dict:
    starts: dict = {}
    for a in alerts:
        s, t = owner.get(a.get("alert_id")), _t(a)
        if s is not None and t is not None:
            starts[s] = min(starts.get(s, t), t)
    return starts


def pick_swap_link(alerts: list, items: list, truth: list) -> Optional[dict]:
    """The truth link the ``swap`` control exchanges: the FIRST (oracle order) ``process_tree`` link whose two
    steps both raised an alert with distinct start times, else the first such link of any basis. A directed link
    is preferred because only there can ``conflict`` rise (a symmetric link's order follows the times by
    construction). None when no truth link qualifies (the control then says nothing and is reported unapplied)."""
    owner = cl.step_of_alert(cl.owner_items(items))
    starts = _step_starts(alerts, owner)
    ok = [lk for lk in truth or []
          if lk.get("from") in starts and lk.get("to") in starts and starts[lk["from"]] != starts[lk["to"]]]
    for lk in ok:
        if lk.get("basis") not in cl.SYMMETRIC_BASES:
            return dict(lk)
    return dict(ok[0]) if ok else None


def swap_step_times(alerts: list, items: list, a: str, b: str) -> tuple:
    """Exchange the start times of the alert blocks of steps ``a`` and ``b`` (alerts attributed to a step through
    ``causal_links.step_of_alert``, the grader's own attribution rule). Each block keeps its internal offsets;
    alerts of other steps and decoys are untouched."""
    out = copy.deepcopy(alerts)
    owner = cl.step_of_alert(cl.owner_items(items))
    starts = _step_starts(out, owner)
    info: dict[str, Any] = {"control": "swap", "applied": False, "steps": (a, b), "changed": 0}
    if a not in starts or b not in starts:
        return out, info
    sa, sb = starts[a], starts[b]
    for al in out:
        s, t = owner.get(al.get("alert_id")), _t(al)
        if t is None or s not in (a, b):
            continue
        al["time"] = (sb + (t - sa)) if s == a else (sa + (t - sb))
        info["changed"] += al["time"] != t
    info["applied"] = info["changed"] > 0
    info["start_ms"] = {a: sa, b: sb}
    return out, info


# ---------------------------------------------------------------------------
# Measurements and verdicts
# ---------------------------------------------------------------------------
def conflict_links(links: list) -> int:
    """Emitted links whose logged order is reversed (ADR-012 s.1 condition 2: counted, never hidden)."""
    return sum(1 for lk in cl.graded_links(links) if lk.get("order") == "conflict")


def _link_set(links: list) -> set:
    return {(str(lk.get("from_event_id")), str(lk.get("to_event_id")), lk.get("basis"), lk.get("order"),
             lk.get("trust")) for lk in cl.graded_links(links)}


def _kn(grade: dict, m: str) -> tuple:
    return (grade[m]["k"], grade[m]["n"])


def direction_by_basis(name: str, links: list, truth: list, items: list) -> dict:
    """``{basis: {"k", "n"}}``: direction accuracy graded on one basis at a time (links and truth of that basis
    only), so the key-carried ``process_tree`` direction is never pooled out of sight with the flow chain order."""
    out: dict = {}
    for b in sorted({lk.get("basis") for lk in truth or []}):
        g = cl.grade_storyline(name, [lk for lk in links or [] if lk.get("basis") == b],
                               [lk for lk in truth if lk.get("basis") == b], items)
        out[b] = {"k": g["direction_accuracy"]["k"], "n": g["direction_accuracy"]["n"]}
    return out


def swapped_pair_state(links: list, items: list, a: str, b: str, basis) -> dict:
    """How ws8 emitted the swapped truth pair itself: ``matched`` (some link of that basis joins the two steps) and
    ``flipped`` (one of those links runs b -> a, or is ``conflict``). Uses the grader's own attribution."""
    index = cl.index_items(cl.owner_items(items))
    state = {"matched": False, "flipped": False}
    for lk in links or []:
        if lk.get("basis") != basis:
            continue
        fs = cl.endpoint_step(index, lk.get("from_event_id"), lk.get("from_ts_ms"))
        ts = cl.endpoint_step(index, lk.get("to_event_id"), lk.get("to_ts_ms"))
        if {fs, ts} != {a, b}:
            continue
        state["matched"] = True
        if (fs, ts) == (b, a) or lk.get("order") == "conflict":
            state["flipped"] = True
    return state


def immovable_matched(links: list, truth: list, items: list) -> int:
    """Matched step-pairs whose event links are ALL ``concurrent``/``unordered``: the only ones a time mirror cannot
    move, so the only ones allowed to keep a correct direction under ``mirror``. Computed on the BASELINE links with
    the grader's own mapping: matched pairs over all links minus matched pairs over the movable links alone (a pair
    that carries even one movable event link is movable)."""
    movable = [lk for lk in links or [] if lk.get("order") not in IMMOVABLE_ORDERS]
    return (cl.grade_storyline("all", links, truth, items)["matched"]
            - cl.grade_storyline("movable", movable, truth, items)["matched"])


def check_mirror(baseline: dict, mirrored: dict, immovable: int) -> dict:
    """``mirror``: precision and recall keep their exact (k, n), and direction-correct links fall to <= ``immovable``
    from a baseline that HAS a movable correct link (a baseline with nothing movable correct, e.g. 0 correct
    directions, cannot show a collapse, so the control does not pass on it)."""
    keys_same = all(_kn(baseline, m) == _kn(mirrored, m) for m in ("precision", "recall"))
    k_base, k_mir = baseline["direction_accuracy"]["k"], mirrored["direction_accuracy"]["k"]
    collapsed = k_base > immovable and k_mir <= immovable
    return {"ok": bool(keys_same and collapsed and baseline["matched"] > 0), "links_unchanged": keys_same,
            "direction_collapsed": collapsed, "direction_correct_before": k_base,
            "direction_correct_after": k_mir, "immovable_matched": immovable,
            "direction_accuracy_after": mirrored["direction_accuracy"]["value"]}


def check_swap(baseline: dict, swapped: dict, base_links: list, swap_links: list, info: dict,
               pair: Optional[dict] = None) -> dict:
    """``swap``: fewer correct directions than the baseline; the swapped truth pair ITSELF is still emitted and now
    runs the wrong way or is ``conflict`` (so lost matches alone cannot pass); on a directed link the conflict count
    rises. ``pair`` is ``swapped_pair_state`` on the swapped run (missing = not shown, the check fails)."""
    if not info.get("applied"):
        return {"ok": None, "applied": False}
    k_base, k_swap = baseline["direction_accuracy"]["k"], swapped["direction_accuracy"]["k"]
    c_base, c_swap = conflict_links(base_links), conflict_links(swap_links)
    directed = info.get("basis") not in cl.SYMMETRIC_BASES
    pair = pair or {"matched": False, "flipped": False}
    ok = k_swap < k_base and pair["matched"] and pair["flipped"] and (c_swap > c_base if directed else True)
    return {"ok": bool(ok), "applied": True, "basis": info.get("basis"), "directed": directed,
            "swapped_pair": dict(pair),
            "direction_correct_before": k_base, "direction_correct_after": k_swap,
            "conflict_before": c_base, "conflict_after": c_swap,
            "links_unchanged": all(_kn(baseline, m) == _kn(swapped, m) for m in ("precision", "recall"))}


def check_shift(baseline: dict, shifted: dict, base_links: list, shift_links: list) -> dict:
    """``shift_1h``: identical emitted links (event pair, basis, order, trust) and identical grades."""
    same_links = _link_set(base_links) == _link_set(shift_links)
    same_grades = all(_kn(baseline, m) == _kn(shifted, m) for m in ("precision", "recall", "direction_accuracy"))
    return {"ok": bool(same_links and same_grades and baseline["matched"] > 0), "links_identical": same_links,
            "grades_identical": same_grades, "links_before": len(cl.graded_links(base_links)),
            "links_after": len(cl.graded_links(shift_links))}


# ---------------------------------------------------------------------------
# One storyline, all three controls
# ---------------------------------------------------------------------------
def run_order_controls(case: dict, run: Callable = kc.run_correlation,
                       base_links: Optional[list] = None) -> dict:
    """Run baseline + ``mirror`` / ``swap`` / ``shift_1h`` for ONE storyline and re-grade each.

    ``case``: ``{name, alerts, items, truth}`` exactly as ``key_controls.run_controls`` takes it (``alerts`` is what
    ws8 consumes, decoys included; ``items`` the attack alerts the grader maps through). ``run`` is injectable so a
    test can drive a mutated ws8 or clock. Returns per-control grades (``grade_storyline`` results, poolable with
    ``causal_links.combine``), the conflict counts and a verdict per control."""
    name, alerts, items, truth = case["name"], case["alerts"], case["items"], case["truth"]
    if base_links is None:
        base_links = run(alerts)
    baseline = cl.grade_storyline(name, base_links, truth, items)

    def regrade(perturbed: list, links: list) -> dict:
        return cl.grade_storyline(name, links, truth, kc._items_with_keys(items, perturbed))

    m_alerts, m_info = mirror_times(alerts)
    m_links = run(m_alerts)
    mirrored = regrade(m_alerts, m_links)
    imm = immovable_matched(base_links, truth, items)

    pick = pick_swap_link(alerts, items, truth)
    if pick is not None:
        s_alerts, s_info = swap_step_times(alerts, items, pick["from"], pick["to"])
        s_info["basis"] = pick.get("basis")
    else:
        s_alerts, s_info = copy.deepcopy(alerts), {"control": "swap", "applied": False, "steps": None,
                                                   "reason": "no truth link with two alerted steps at distinct times"}
    s_links = run(s_alerts) if s_info.get("applied") else base_links
    swapped = regrade(s_alerts, s_links)
    pair_state = (swapped_pair_state(s_links, kc._items_with_keys(items, s_alerts), pick["from"], pick["to"],
                                     pick.get("basis"))
                  if pick is not None and s_info.get("applied") else None)

    h_alerts, h_info = shift_times(alerts)
    h_links = run(h_alerts)
    shifted = regrade(h_alerts, h_links)

    by_basis = {"baseline": direction_by_basis(name, base_links, truth, items),
                "mirror": direction_by_basis(name, m_links, truth, kc._items_with_keys(items, m_alerts)),
                "swap": direction_by_basis(name, s_links, truth, kc._items_with_keys(items, s_alerts)),
                "shift_1h": direction_by_basis(name, h_links, truth, kc._items_with_keys(items, h_alerts))}
    return {
        "storyline": name,
        # mirror / swap can fail on ws8's order logic only where a key carries the direction (process_tree)
        "order_testable": any(lk.get("basis") not in cl.SYMMETRIC_BASES for lk in truth or []),
        "direction_by_basis": by_basis,
        "baseline": baseline, "conflict_baseline": conflict_links(base_links),
        "mirror": mirrored, "mirror_info": m_info, "conflict_mirror": conflict_links(m_links),
        "mirror_verdict": check_mirror(baseline, mirrored, imm),
        "swap": swapped, "swap_info": s_info, "conflict_swap": conflict_links(s_links),
        "swap_verdict": check_swap(baseline, swapped, base_links, s_links, s_info, pair_state),
        "shift_1h": shifted, "shift_info": h_info, "conflict_shift_1h": conflict_links(h_links),
        "shift_verdict": check_shift(baseline, shifted, base_links, h_links),
    }


def summary(ctl: dict) -> dict:
    """The compact per-storyline record the report / scenario matrix keep (no full grades)."""
    def d(g: dict) -> dict:
        return {"k": g["direction_accuracy"]["k"], "n": g["direction_accuracy"]["n"],
                "value": g["direction_accuracy"]["value"]}
    return {
        "direction": {c: d(ctl[c]) for c in ("baseline",) + ORDER_CONTROLS},
        "conflict": {"baseline": ctl["conflict_baseline"], "mirror": ctl["conflict_mirror"],
                     "swap": ctl["conflict_swap"], "shift_1h": ctl["conflict_shift_1h"]},
        "precision_recall": {c: {"precision": ctl[c]["precision"]["value"], "recall": ctl[c]["recall"]["value"]}
                             for c in ("baseline",) + ORDER_CONTROLS},
        "swap_link": ({"steps": list(ctl["swap_info"].get("steps") or []), "basis": ctl["swap_info"].get("basis")}
                      if ctl["swap_info"].get("applied") else None),
        "verdicts": {"mirror": ctl["mirror_verdict"], "swap": ctl["swap_verdict"], "shift_1h": ctl["shift_verdict"]},
    }


def pooled(per_story: dict) -> dict:
    """Pool the per-storyline order controls (``{storyline: run_order_controls(...)}``) into the gate-side record:
    pooled direction accuracy and conflict count per control (``causal_links.combine`` over the grades) and one
    boolean per control. ``swap_ok`` requires at least one applied swap, at least one of them on a directed link
    (else ``conflict`` could not have been shown to rise), and every applied swap ok."""
    names = sorted(per_story)
    out: dict[str, Any] = {"direction_accuracy": {}, "conflict": {}, "precision": {}, "recall": {}}
    for c in ("baseline",) + ORDER_CONTROLS:
        comb = cl.combine([per_story[n][c] for n in names]) if names else None
        out["direction_accuracy"][c] = comb["direction_accuracy"] if comb else None
        out["precision"][c] = comb["precision"]["value"] if comb else None
        out["recall"][c] = comb["recall"]["value"] if comb else None
        out["conflict"][c] = sum(per_story[n][f"conflict_{c}"] for n in names)
    by_basis: dict = {}
    for c in ("baseline",) + ORDER_CONTROLS:
        for n in names:
            for b, kn in (per_story[n].get("direction_by_basis") or {}).get(c, {}).items():
                slot = by_basis.setdefault(b, {}).setdefault(c, {"k": 0, "n": 0})
                slot["k"] += kn["k"]
                slot["n"] += kn["n"]
    out["direction_by_basis"] = by_basis
    out["order_testable_storylines"] = sorted(n for n in names if per_story[n].get("order_testable"))
    out["order_untestable_storylines"] = sorted(n for n in names if not per_story[n].get("order_testable"))
    swaps = [per_story[n]["swap_verdict"] for n in names if per_story[n]["swap_verdict"].get("applied")]
    out["mirror_ok"] = bool(names) and all(per_story[n]["mirror_verdict"]["ok"] for n in names)
    out["shift_1h_ok"] = bool(names) and all(per_story[n]["shift_verdict"]["ok"] for n in names)
    out["swap_applied"] = len(swaps)
    out["swap_directed"] = sum(1 for s in swaps if s["directed"])
    out["swap_ok"] = bool(swaps) and out["swap_directed"] > 0 and all(s["ok"] for s in swaps)
    out["failures"] = sorted(
        [f"{n}: mirror" for n in names if not per_story[n]["mirror_verdict"]["ok"]]
        + [f"{n}: shift_1h" for n in names if not per_story[n]["shift_verdict"]["ok"]]
        + [f"{n}: swap" for n in names if per_story[n]["swap_verdict"].get("ok") is False])
    return out
