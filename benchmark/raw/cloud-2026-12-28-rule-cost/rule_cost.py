"""CPU time WS-2 and WS-4 need per event, for one source tree: python rule_cost.py TREE NAME

The live harness's own event mix (make_chunk, 20,000 events) through WS-2's handler and WS-4's Detector on the memory bus,
five passes with a new Detector each. No Docker, Redis or OpenSearch: it compares two trees, it is not a capacity figure.
"""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

tree = Path(sys.argv[1]).resolve()
os.environ["BUS_BACKEND"] = "memory"
sys.path[:0] = [str(tree / d) for d in ("services/ws4-detection", "services/ws2-normalization", "services", "tools")]
import fengarde_loadtest_live as live  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, tree / path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ws2, ws4 = load("ws2_main", "services/ws2-normalization/main.py"), load("ws4_main", "services/ws4-detection/main.py")
mix = live.make_chunk(0, 20_000, "cost")
out: dict = {"tree": sys.argv[2], "ws2_cpu_us_per_event": [], "ws4_cpu_us_per_event": [], "rule_matches": []}
for _ in range(5):
    start = time.process_time()
    events = [ws2.normalize_one(e)[0] for e in mix]
    out["ws2_cpu_us_per_event"].append(round((time.process_time() - start) / len(mix) * 1e6))
    assert all(events)
    detector, matches = ws4.Detector(), 0
    start = time.process_time()
    for event in events:
        matches += len(detector.process(event)[1])
    out["ws4_cpu_us_per_event"].append(round((time.process_time() - start) / len(mix) * 1e6))
    out["rule_matches"].append(matches)
print(json.dumps(out))
