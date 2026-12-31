"""Cost of WS-4's window and WS-8's state on a real Redis, for one source tree: python redis_cost.py TREE NAME PORT

The live harness's own events (make_chunk, 20,000) through WS-2, then WS-4's Detector with RedisWindowCounter, then WS-8's
correlator with its state in the same Redis. Per pass: the service's own CPU, Redis's CPU, and how often a script was sent
whole (eval, script|load) or by its SHA-1 (evalsha). One local redis-server without a password, as in the load runs; records
go to a list instead of the bus. It compares two trees, it is not a capacity figure.
"""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

tree, port, passes = Path(sys.argv[1]).resolve(), int(sys.argv[3]), 3
os.environ.update(BUS_BACKEND="memory", REDIS_URL=f"redis://127.0.0.1:{port}/0")
sys.path[:0] = [str(tree / d) for d in ("services/ws8-correlation", "services/ws4-detection", "services/ws2-normalization",
                                        "services", "tools")]
import redis  # noqa: E402
import fengarde_loadtest_live as live  # noqa: E402
from shared.window import RedisWindowCounter  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, tree / path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Records:
    def __init__(self):
        self.sent = []

    def produce(self, topic, key=None, payload=None, **kwargs):
        self.sent.append((topic, payload))


ws2, ws4 = load("ws2_main", "services/ws2-normalization/main.py"), load("ws4_main", "services/ws4-detection/main.py")
ws8 = load("ws8_main", "services/ws8-correlation/main.py")
r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)


def measured(work, n):
    r.config_resetstat()
    before, start = r.info("cpu"), time.process_time()
    work()
    own, after = time.process_time() - start, r.info("cpu")
    spent = sum(after[k] - before[k] for k in ("used_cpu_user", "used_cpu_sys"))
    calls = {k.removeprefix("cmdstat_"): v["calls"] for k, v in r.info("commandstats").items()}
    return {"n": n, "own_cpu_us": round(own / n * 1e6, 1), "redis_cpu_us": round(spent / n * 1e6, 1),
            **{k: calls.get(k, 0) for k in ("eval", "evalsha", "script|load")}}


events = [ws2.normalize_one(e)[0] for e in live.make_chunk(0, 20_000, "cost")]
assert all(events)
out: dict = {"tree": sys.argv[2], "ws4": [], "ws8": [], "alerts": [], "incidents": []}
for _ in range(passes):
    r.flushall()
    detector, records = ws4.Detector(), Records()
    detector._window_counter = counter = RedisWindowCounter(r)
    for rule in detector.rules:
        if rule.stateful:
            rule.set_counter(counter)
    out["ws4"].append(measured(lambda: [ws4.detect_one(records, detector, json.loads(json.dumps(e))) for e in events], len(events)))
    alerts = [p for topic, p in records.sent if topic == "alerts"]
    os.environ["BUS_BACKEND"], sys.stdout = "redis", sys.stderr     # make_correlator logs one line
    correlated = Records()
    handle = ws8.make_handler(correlated, ws8.make_correlator())
    os.environ["BUS_BACKEND"], sys.stdout = "memory", sys.__stdout__
    out["ws8"].append(measured(lambda: [handle(a) for a in alerts], len(alerts)))
    out["alerts"].append(len(alerts))
    out["incidents"].append(len({p["incident_id"] for topic, p in correlated.sent if topic == "incidents"}))
print(json.dumps(out))
