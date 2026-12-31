"""Samples EVERY Redis stream (length, per-group lag and pending) every 5 s, beside tools/fengarde_loadtest_live.py.

The harness's own sampler covers seven topics; this one also sees seal.leaves, incident.graph, .deadletter, ...
Usage: python streams.py <port> <out.jsonl>      sample until killed
"""
import json
import sys
import time

import redis

r = redis.Redis(host="127.0.0.1", port=int(sys.argv[1]), decode_responses=True)
with open(sys.argv[2], "a", encoding="ascii") as out:
    while True:
        t0 = time.time()
        row = {"t": round(t0, 1), "redis_mem_mb": round(r.info("memory")["used_memory"] / 1048576, 1), "streams": {}}
        for key in r.scan_iter(_type="stream", count=1000):
            row["streams"][key] = {"len": r.xlen(key), "groups": {
                g["name"]: [g.get("lag"), g["pending"], g.get("entries-read")] for g in r.xinfo_groups(key)}}
        out.write(json.dumps(row) + "\n")
        out.flush()
        time.sleep(max(0.0, 5 - (time.time() - t0)))
