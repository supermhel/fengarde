"""Tables for one load run: harness summary, backlog of every consumer group, streams nobody reads, host load.

Usage (from the repository root): python benchmark/raw/cloud-2026-12-24/load_summary.py <run name> [host file]
Reads <run name>.json, .samples.jsonl and .streams.jsonl next to this file. The rules for "held" and for the
WS-8 trend are the ones in tools/capacity_envelope.py, imported and not copied.
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import capacity_envelope as ce  # noqa: E402

spec = importlib.util.spec_from_file_location("hostmon", HERE / "hostmon.py")
hostmon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hostmon)

STAGE = {"cg-normalize": "WS-2", "cg-detect": "WS-4", "cg-index": "WS-3", "cg-correlate": "WS-8",
         "cg-entity": "WS-9", "cg-entity-self": "WS-9", "cg-ai": "WS-5", "cg-seal": "WS-10"}


def rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def group_table(samples, streams, t0, t1):
    """Backlog (lag + pending) per group; harness samples (3 s) where they cover the topic, else streams.py (5 s)."""
    series = {}
    for s in samples:
        if t0 <= s["t"] <= t1 and "error" not in s:
            for topic, v in s["streams"].items():
                for g, x in v["groups"].items():
                    if x["lag"] is not None:
                        series.setdefault((topic, g), []).append((s["t"], x["lag"] + x["pending"], x["read"] or 0))
    seen = set(series)
    for s in streams:
        if t0 <= s["t"] <= t1:
            for topic, v in s["streams"].items():
                for g, (lag, pend, read) in v["groups"].items():
                    if (topic, g) not in seen and lag is not None:
                        series.setdefault((topic, g), []).append((s["t"], lag + pend, read or 0))
    print("| Stage | Stream / group | Read/s | Backlog start | max | end | Trend, second half (msgs/min) |")
    print("|---|---|---|---|---|---|---|")
    for (topic, g), pts in sorted(series.items(), key=lambda kv: (STAGE.get(kv[0][1], "?"), kv[0])):
        span = pts[-1][0] - pts[0][0]
        slope = ce._slope_per_min([(t, float(b)) for t, b, _ in pts[len(pts) // 2:]])
        print(f"| {STAGE.get(g, '?')} | `{topic}` / `{g}` | {(pts[-1][2] - pts[0][2]) / span if span else 0:.1f} | "
              f"{pts[0][1]:,} | {max(b for _, b, _ in pts):,} | {pts[-1][1]:,} | "
              f"{'n/a' if slope is None else f'{slope:.1f}'} |")


def unread(streams, t0, t1):
    w = [s for s in streams if t0 <= s["t"] <= t1]
    for topic, v in sorted(w[-1]["streams"].items()) if w else []:
        if not v["groups"]:
            first = w[0]["streams"].get(topic, {"len": 0})["len"]
            print(f"no consumer group: `{topic}` {first:,} -> {v['len']:,} entries "
                  f"({(v['len'] - first) / (w[-1]['t'] - w[0]['t']):.1f}/s)")
    if w:
        print(f"Redis memory: {w[0]['redis_mem_mb']} -> {w[-1]['redis_mem_mb']} MB")


def host(path, t0, t1):
    w = [s for s in rows(path) if t0 <= s["t"] <= t1]
    if not w:
        return "no host samples"
    busy = [100 - s["idle"] - s["iowait"] for s in w]
    steal = [s["steal"] for s in w]
    return (f"host busy mean {sum(busy) / len(w):.0f}% max {max(busy):.0f}%, steal mean {sum(steal) / len(w):.2f}% "
            f"max {max(steal):.1f}%, load1 mean {sum(s['load1'] for s in w) / len(w):.2f} "
            f"max {max(s['load1'] for s in w):.2f}, free memory min {min(s['mem_avail_mb'] for s in w):,} MB, "
            f"{len(w)} samples, longest gap {max(b['t'] - a['t'] for a, b in zip(w, w[1:])):.1f} s")


def main():
    name, hostfile = sys.argv[1], HERE / (sys.argv[2] if len(sys.argv) > 2 else "host-load.jsonl")
    summary = json.loads((HERE / f"{name}.json").read_text(encoding="utf-8"))
    samples, streams = rows(HERE / f"{name}.samples.jsonl"), rows(HERE / f"{name}.streams.jsonl")
    phases = {}
    for s in samples:
        phases.setdefault(s["phase"], []).append(s["t"])
    print(f"# {name}, {summary['date_utc']}, errors in samples: {sum('error' in s for s in samples)}\n")
    if summary["steps"]:
        print("| Offered ev/s | WS-2 read/s | WS-4 read/s | OpenSearch event docs/s | raw / normalized lag at end | "
              "WS-8 backlog at end | Total backlog at end | Redis CPU | Host busy / steal (mean) | Held |")
        print("|---|---|---|---|---|---|---|---|---|---|")
        for st in summary["steps"]:
            ts = phases[f"ramp-{st['offered_eps']}"]
            last = [s for s in samples if s["phase"] == f"ramp-{st['offered_eps']}" and "error" not in s][-1]
            w = [h for h in rows(hostfile) if ts[0] <= h["t"] <= ts[-1]]
            hb = sum(100 - h["idle"] - h["iowait"] for h in w) / len(w)
            hs = sum(h["steal"] for h in w) / len(w)
            print(f"| {st['offered_eps']:,} | {st['ws2_normalize_eps']:,.0f} | {st['ws4_detect_eps']:,.0f} | "
                  f"{st['os_events_docs_per_s']:,.0f} | {st['raw_lag_end']:,} / {st['norm_lag_end']:,} | "
                  f"{ce.ws8_backlog(last):,} | {st['lag_end']:,} | {ce._cpu(st, 'redis')} | {hb:.0f}% / {hs:.2f}% | "
                  f"{'yes' if ce.step_held(st) else 'no'} |")
        cpu = summary["steps"]
        print("\nCPU mean per step (one core = 100%, replicas summed):")
        for st in cpu:
            print(f"  {st['offered_eps']:>5}: " + ", ".join(f"{k} {v['mean']:.0f}"
                  for k, v in st["container_cpu_pct"].items()) + f"; sum {sum(v['mean'] for v in st['container_cpu_pct'].values()):.0f}")
        print(f"drain: {summary['drain']['backlog_msgs_at_stop']} messages in {summary['drain']['drain_seconds']} s")
    if summary.get("soak"):
        so = {k: v for k, v in summary["soak"].items() if k != "per_minute"}
        t0, t1 = phases["soak"][0], phases["soak"][-1]
        print(json.dumps(so, indent=1), "\n")
        print("per minute, OpenSearch docs/s:", [m["os_events_docs_per_s"] for m in summary["soak"]["per_minute"]])
        print("per minute, total backlog:", [m["lag_end"] for m in summary["soak"]["per_minute"]], "\n")
        group_table(samples, streams, t0, t1)
        print()
        unread(streams, t0, t1)
        print("WS-8 verdict:", json.dumps(ce.ws8_soak_verdict(samples, summary["soak"])))
        a = [s for s in samples if s["phase"] == "soak" and "error" not in s]
        print(f"alert documents {a[0]['alerts_docs']} -> {a[-1]['alerts_docs']}, longest sample gap "
              f"{max(y - x for x, y in zip(phases['soak'], phases['soak'][1:])):.1f} s")
        print(host(hostfile, t0, t1))


if __name__ == "__main__":
    main()
