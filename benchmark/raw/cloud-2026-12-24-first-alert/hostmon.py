"""Host sampler for the 2026-12-24 cloud runs: CPU split (steal included), load average, free memory.

Usage: python hostmon.py <out.jsonl> [interval_s]        sample until killed
       python hostmon.py --window <out.jsonl> <t0> <t1>  summary (JSON) of one epoch-seconds window
"""
import json
import os
import statistics
import sys
import time

FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")


def cpu():
    with open("/proc/stat", encoding="ascii") as f:
        return [int(x) for x in f.readline().split()[1:9]]


def mem_available_mb():
    with open("/proc/meminfo", encoding="ascii") as f:
        for line in f:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    return None


def sample(path, interval):
    prev = cpu()
    with open(path, "a", encoding="ascii") as out:
        while True:
            time.sleep(interval)
            cur = cpu()
            d = [b - a for a, b in zip(prev, cur)]
            prev = cur
            total = sum(d) or 1
            row = {"t": round(time.time(), 1), "load1": round(os.getloadavg()[0], 2),
                   "mem_avail_mb": mem_available_mb()}
            row.update({k: round(100 * v / total, 1) for k, v in zip(FIELDS, d)})
            out.write(json.dumps(row) + "\n")
            out.flush()


def window(path, t0, t1):
    with open(path, encoding="ascii") as f:
        rows = [r for r in map(json.loads, f) if t0 <= r["t"] <= t1]
    if not rows:
        return {"samples": 0}
    busy = [100 - r["idle"] - r["iowait"] - r["steal"] for r in rows]
    return {"samples": len(rows),
            "busy_pct_mean": round(statistics.mean(busy), 1), "busy_pct_max": round(max(busy), 1),
            "steal_pct_mean": round(statistics.mean(r["steal"] for r in rows), 2),
            "steal_pct_max": max(r["steal"] for r in rows),
            "iowait_pct_mean": round(statistics.mean(r["iowait"] for r in rows), 2),
            "load1_mean": round(statistics.mean(r["load1"] for r in rows), 2),
            "load1_max": max(r["load1"] for r in rows),
            "mem_avail_mb_min": min(r["mem_avail_mb"] for r in rows)}


if __name__ == "__main__":
    if sys.argv[1] == "--window":
        print(json.dumps(window(sys.argv[2], float(sys.argv[3]), float(sys.argv[4]))))
    else:
        sample(sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 2.0)
