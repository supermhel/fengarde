"""Applies the rule of README.md to the raw files: python verdict.py"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from capacity_envelope import step_held  # noqa: E402

HOLD, SOAKS = "hold100-ws2x1-ws4x3-sealer", ("soak150-ws4x1-run1", "soak150-ws4x1-run2")
RAMPS, HIGH = ("ramp300-ws4x3-run1", "ramp300-ws4x3-run2"), "hold500-ws2x2-ws4x3-run1"
REPLICAS = {HOLD: (1, 3), HIGH: (2, 3), **{n: (1, 1) for n in SOAKS}, **{n: (1, 3) for n in RAMPS}}


def load(name):
    return json.loads((HERE / f"{name}.json").read_text(encoding="utf-8"))


def no_measurement(name):
    """Why this run is no measurement, or an empty text."""
    d = load(name)
    start = d["context"]["start"]
    assert not start["code_differs_from_commit"], f"{name}: {start['code_differs_from_commit']}"
    assert (start["replicas"]["ws2-normalization"], start["replicas"]["ws4-detection"]) == REPLICAS[name], start["replicas"]
    assert start["replicas"]["ws10-sealer"] == 1 and start["ws3_seal_leaves_env"] == "1", f"{name}: sealing off"
    assert all(w["rules_loaded"] == 60 for w in start["ws4"]), start["ws4"]
    starts = (HERE / "starts.txt").read_text(encoding="utf-8").splitlines()
    began = [i for i, line in enumerate(starts) if line.startswith(f"{name} load starts ")][-1]
    if f"CUT {name}" in starts[began:]:
        return "cut"
    at = int(starts[began].split()[3])
    before = [json.loads(line) for line in (HERE / f"{name}.host.jsonl").read_text(encoding="utf-8").splitlines()]
    idle = [s["idle"] for s in before if at - 65 <= s["t"] < at]
    assert len(idle) > 20, f"{name}: {len(idle)} samples before the load"
    if sum(idle) / len(idle) < 90:
        return f"machine only {sum(idle) / len(idle):.0f}% idle before the load"
    for s in [d["soak"]] if d.get("soak") else d["steps"]:
        if s["produced_eps"] < 0.95 * s["offered_eps"]:
            return f"only {s['produced_eps']} of {s['offered_eps']} events/s offered"
    return ""


def held(name):
    """The points of the rule that a 12-minute run missed; none: it held."""
    s, text = load(name)["soak"], (HERE / f"{name}.counters.txt").read_text(encoding="utf-8")
    assert s["minutes"] == 12 and len(s["per_minute"]) >= 11, name
    missed = []
    if s["os_events_docs_per_s"] < 0.95 * s["offered_eps"]:
        missed.append(f"1: {s['os_events_docs_per_s']} stored a second")
    most = max(m["lag_end"] for m in s["per_minute"])
    if most >= 2 * s["offered_eps"]:
        missed.append(f"2: {most} messages waiting at a full minute")
    if s["post_drain_seconds"] is None or s["post_drain_seconds"] > 10:
        missed.append(f"3: empty after {s['post_drain_seconds']} s")
    count = int(re.findall(r'"count":(\d+)', text)[0])
    failed = sum(int(n) for n in re.findall(r'"failed_items": (\d+)', text))
    restarts = [line for line in text.splitlines() if "restarts=" in line and "restarts=0 oom=false" not in line]
    dead = text.split("## dead-letter streams\n")[1].split("## ")[0].split()
    if count != s["events_sent"] or failed or restarts or dead:
        missed.append(f"4: {count} of {s['events_sent']} stored, {failed} failed, restarts {restarts}, dead letters {dead}")
    return missed


def main():
    good = {}
    for name in (HOLD, *SOAKS, HIGH):
        why = no_measurement(name)
        missed = held(name)
        s = load(name)["soak"]
        good[name] = None if why else not missed
        result = f"NO MEASUREMENT, {why}" if why else f"did not hold, {'; '.join(missed)}" if missed else "held"
        most = max(m["lag_end"] for m in s["per_minute"])
        rate = f"{s['os_events_docs_per_s']} of {s['offered_eps']} a second"
        print(f"{name}: {result} ({rate}, at most {most} waiting at a full minute, "
              f"empty after {s['post_drain_seconds']} s)")
    for name in RAMPS:
        why = no_measurement(name)
        steps = {s["offered_eps"]: step_held(s) for s in load(name)["steps"]}
        assert sorted(steps) == [300, 400, 500, 600], steps
        good[name] = None if why else steps[300]
        shown = ", ".join(f"{rate} {'held' if ok else 'not held'}" for rate, ok in steps.items())
        print(f"{name}: {f'NO MEASUREMENT, {why}; ' if why else ''}{shown}")
    for row, runs in (("perf-live", (HOLD,)), ("perf-measured-capacity", (HOLD, *SOAKS, *RAMPS))):
        results = [good[n] for n in runs]
        print(f"{row}: {'FAIL' if False in results else 'INSUFFICIENT' if None in results else 'PASS'}")


if __name__ == "__main__":
    main()
