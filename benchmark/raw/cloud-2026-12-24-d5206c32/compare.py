"""Table of one hold: python compare.py <run.json> <run.samples.jsonl> <run.streams.jsonl> <host.jsonl>"""
import json, statistics as st, sys
d = json.load(open(sys.argv[1])); s = d["soak"]
print({k: v for k, v in s.items() if not isinstance(v, (dict, list))})
for k in ("cpu", "cpu_mean", "container_cpu", "mem"):
    if k in s: print(k, s[k])
rows = [json.loads(x) for x in open(sys.argv[2])]
soak = [r for r in rows if str(r.get("phase", "")).startswith("soak")]
t0, t1 = soak[0]["t"], soak[-1]["t"]
cpu = {}
for r in soak:
    for n, v in (r.get("docker") or {}).items():
        if isinstance(v, dict): cpu.setdefault(n, []).append(v["cpu_pct"])
print("cpu mean", {k: round(st.mean(v)) for k, v in sorted(cpu.items(), key=lambda x: -st.mean(x[1]))})
str_ = [r for r in map(json.loads, open(sys.argv[3]))]
def absolute(t): return t if t > 1e9 else None
if not absolute(t0):  # samples carry seconds since the start of the harness
    off = d.get("t0_epoch") or 0; t0 += off; t1 += off
w = [r for r in str_ if t0 <= r["t"] <= t1]
print("window", t0, t1, "stream samples", len(w), "redis MB first/last", w[0]["redis_mem_mb"], w[-1]["redis_mem_mb"], "max", max(r["redis_mem_mb"] for r in w))
half = w[len(w) // 2:]
tot = lambda r: sum((g[0] or 0) + g[1] for q in r["streams"].values() for g in q["groups"].values())
print("total backlog max", max(map(tot, w)), "end", tot(w[-1]))
drained = next((r["t"] for r in str_ if r["t"] > t1 and tot(r) == 0), None); print("empty after stop s", drained and round(drained - t1))
for t in sorted(w[-1]["streams"]):
    for g in w[-1]["streams"][t]["groups"]:
        b = [((r["streams"].get(t, {}).get("groups", {}).get(g) or [0, 0, 0])) for r in w]; back = [(x[0] or 0) + x[1] for x in b]
        hb, ht = back[len(w) // 2:], [r["t"] for r in half]; m = st.mean(ht)
        slope = 60 * sum((x - m) * (y - st.mean(hb)) for x, y in zip(ht, hb)) / sum((x - m) ** 2 for x in ht)
        print(f"{t:20}{g:16} read/s {((b[-1][2] or 0) - (b[0][2] or 0)) / (w[-1]['t'] - w[0]['t']):7.1f}  max {max(back):6}  end {back[-1]:6}  trend/min {slope:8.1f}  len {w[-1]['streams'][t]['len']}")
h = [r for r in map(json.loads, open(sys.argv[4])) if t0 <= r["t"] <= t1]
busy = [100 - r["idle"] - r["iowait"] - r["steal"] for r in h]
print("host busy", round(st.mean(busy), 1), max(busy), "steal", round(st.mean(r["steal"] for r in h), 2), max(r["steal"] for r in h), "mem min", min(r["mem_avail_mb"] for r in h), "load", round(st.mean(r["load1"] for r in h), 2))
