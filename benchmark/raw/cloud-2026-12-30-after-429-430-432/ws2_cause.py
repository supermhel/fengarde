"""Which lines make WS-2 dearer, and why: python ws2_cause.py TREE NAME

CPU us per event of WS-2 for each kind of line of the live harness's mix (20,000 events), the fastest of seven passes.
The harness writes a fixed "Jun 10" in its sshd lines, which is too far from the receipt to be used. So the same is done once
more with one second before the receipt as the date (`current`), for WS-2 and for WS-4 on the whole mix: only then does WS-4 meet
events that are dated by their line. On a tree that reads this date, two more values for the sshd lines, made by a patch in this
process only: `known` answers every date from a table (the most that a cheaper reading of the date could save), `none` skips it.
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


def fastest(work, n, passes=7):
    best = 1e9
    for _ in range(passes):
        start = time.process_time()
        done = work()
        best = min(best, time.process_time() - start)
        assert all(done)
    return round(best / n * 1e6, 1)


def ws2_cost(events):
    return fastest(lambda: [ws2.normalize_one(e)[0] for e in events], len(events))


def ws4_cost(events):
    def work():
        detector = ws4.Detector()
        return [detector.process(e) for e in ready]
    ready = [ws2.normalize_one(e)[0] for e in events]
    return fastest(work, len(events), 5), sum(bool(e["siem"].get("time_from_line")) for e in ready)


ws2, ws4 = load("ws2_main", "services/ws2-normalization/main.py"), load("ws4_main", "services/ws4-detection/main.py")
from parsers import linux_ssh  # noqa: E402

mix = live.make_chunk(0, 20_000, "cost")
kinds: dict = {}
for e in mix:
    kinds.setdefault(e["source_type"], []).append(e)
ssh = kinds["linux_ssh"]
assert all(e["raw"].startswith("Jun 10 ") for e in ssh)
current = {}
for e in ssh:
    date = time.strftime("%b %d %H:%M:%S", time.gmtime(e["meta"]["received_at"] - 1))
    current[id(e)] = dict(e, raw=date + e["raw"][15:])
out: dict = {"tree": sys.argv[2], "events": {k: len(v) for k, v in kinds.items()},
             "ws2_us": {k: ws2_cost(v) for k, v in kinds.items()}}
out["ws2_us"]["linux_ssh, current date"] = ws2_cost(list(current.values()))
for name, events in (("mix", mix), ("mix, current date", [current.get(id(e), e) for e in mix])):
    out.setdefault("ws4_us", {})[name], out.setdefault("dated_by_line", {})[name] = ws4_cost(events)
if hasattr(linux_ssh, "header_stamp"):
    from parsers import line_time
    read, known = line_time.read_date, {}

    def look_up(text, received):
        key = (text, received)
        if key not in known:
            known[key] = read(text, received)
        return known[key]
    line_time.read_date = look_up
    out["ws2_us"]["linux_ssh, known"] = ws2_cost(ssh)
    line_time.read_date, linux_ssh.header_stamp = read, lambda line: None
    out["ws2_us"]["linux_ssh, none"] = ws2_cost(ssh)
print(json.dumps(out))
