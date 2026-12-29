#!/usr/bin/env python3
"""How far do simple guesses get on a recording? They put the grader's figure into proportion; they decide nothing.

    python lab/network/baselines.py lab/network/runs/<run>/<run>-zeek

The steps, their times and the truth links are the grader's own (``eval/real/storyline_gate.py``). Each guess throws the
gradable steps into groups and links neighbours in time inside each group, as FENGARDE does with Zeek's ``uid``.
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "eval" / "real"))

import network_truth as nt  # noqa: E402
import storyline_gate as sg  # noqa: E402

GUESSES = {
    "uid": lambda ends, rec: rec["uid"],
    "address and port, without time": lambda ends, rec: ends,
    "client address only": lambda ends, rec: min(ends, key=lambda e: e[1] == 53),
    "time only": lambda ends, rec: None,
}


def baselines(cap: dict) -> dict:
    """``{guess: (right, drawn, gradable, Wilson lower bound of right / drawn)}``."""
    case = sg.network_case(cap)
    record = {f"net|{r['cap']}|{r['line']}": r for r in cap["records"]}
    steps: dict = {}
    for item in case["items"]:
        if case["marker"][item["step"]][0] is None:
            continue   # the port scans: no single conversation
        r = record[item["alert"]["trigger_event_id"]]
        at = max(item["alert"]["time"], steps.get(item["step"], (0,))[0])
        steps[item["step"]] = (at, tuple(sorted(nt.seen(r["source_type"], r["rec"]).ends)), r["rec"])
    truth = {(x["from"], x["to"]) for x in case["truth"]}
    out = {}
    for name, key in GUESSES.items():
        groups = defaultdict(list)
        for step, (at, ends, rec) in steps.items():
            k = key(ends, rec)
            groups[k[0] if name == "client address only" else k].append((at, step))
        drawn = [(a[1], b[1]) for g in groups.values() for a, b in zip(sorted(g), sorted(g)[1:])]
        right = sum(d in truth for d in drawn)
        out[name] = (right, len(drawn), len(truth), sg.cl.wilson_interval(right, len(drawn))[0] if drawn else None)
    return out


def main(argv: list) -> int:
    if len(argv) != 1 or not (Path(argv[0]) / "dns.log").is_file():
        print("usage: baselines.py <run>/<run>-zeek", file=sys.stderr)
        return 2
    for name, (right, drawn, planned, low) in baselines(sg.load_network(Path(argv[0]), 0)).items():
        print(f"{name}: {right} right of {drawn} drawn, {planned} planned; Wilson lower bound {low:.3f}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
