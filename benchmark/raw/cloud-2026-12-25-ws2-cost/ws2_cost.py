"""CPU time WS-2 needs per event, for one source tree: python ws2_cost.py TREE NAME

The live harness's own event mix (make_chunk, 20,000 events) through WS-2's handler on the memory bus, five passes.
No Docker, Redis or OpenSearch: it compares WS-2's code between two trees, it is not a capacity figure.
"""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

tree = Path(sys.argv[1]).resolve()
os.environ["BUS_BACKEND"] = "memory"
sys.path[:0] = [str(tree / "services/ws2-normalization"), str(tree / "services"), str(tree / "tools")]
import fengarde_loadtest_live as live  # noqa: E402
from shared.bus import Bus  # noqa: E402

spec = importlib.util.spec_from_file_location("ws2_main", tree / "services/ws2-normalization/main.py")
assert spec and spec.loader
ws2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ws2)
bus = Bus()
stats = {"normalized": 0, "dropped": 0}
handler = ws2.make_handler(bus, stats)
mix = live.make_chunk(0, 20_000, "cost")
passes = []
for _ in range(5):
    events = json.loads(json.dumps(mix))
    start = time.process_time()
    for event in events:
        handler(event)
    passes.append(round((time.process_time() - start) / len(events) * 1e6))
print(json.dumps({"tree": sys.argv[2], "cpu_us_per_event": passes, "stats": stats}))
