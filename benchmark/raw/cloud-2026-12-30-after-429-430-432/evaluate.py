"""Medians, spread and the rule of README.md for every cost: python evaluate.py [--tables]

Reads the .txt files beside it. --tables: the two tables of benchmark/loadtest.md, section 11l."""
import json
import re
import sys
from pathlib import Path
from statistics import median

here = Path(__file__).resolve().parent


def series(name):
    """cost -> tree -> one value per process, in the order of the rounds."""
    out: dict = {}

    def put(cost, tree, value):
        out.setdefault(cost, {}).setdefault(tree, []).append(value)
    for line in (here / name).read_text(encoding="utf-8").splitlines():
        if line.startswith("{"):
            d = json.loads(line)
            if "ws2_cpu_us_per_event" in d:
                put("WS-2, CPU us per event", d["tree"], min(d["ws2_cpu_us_per_event"]))
                put("WS-4, CPU us per event", d["tree"], min(d["ws4_cpu_us_per_event"]))
                put("rule matches", d["tree"], d["rule_matches"][0])
            elif "ws2_us" in d:
                for ws in ("ws2_us", "ws4_us"):
                    for kind, value in d[ws].items():
                        put(f"{ws[:3]}, {kind}, CPU us per event", d["tree"], value)
            elif "ws8" in d:
                for s in ("ws4", "ws8"):
                    for k in ("own_cpu_us", "redis_cpu_us"):
                        put(f"{s} on Redis, {k}", d["tree"], min(p[k] for p in d[s]))
            elif "seal_cpu_s" in d:
                put("sealing 200,000 leaves, CPU s", d["tree"], d["seal_cpu_s"])
                put("sealing 200,000 leaves, peak MB", d["tree"], d["peak_rss_mb"])
        elif m := re.match(r"(\w+) (\{.*)", line):
            d = json.loads(m[2])
            stage = d["scenario"]
            put(f"{stage}, events/s", m[1], d.get("events_per_s") or d["achieved_eps"])
            put(f"{stage}, peak MB", m[1], d["peak_rss_mb"])
        elif m := re.match(r"(\w+) \[bench-docs\] (\d+) leaves, \d per document, (\d+) checkpoints: ", line):
            verify, full = (float(x) for x in re.findall(r"(?:verify ok|full open) \(cpu ([\d.]+) s", line))
            put(f"verify {m[2]} leaves, {m[3]} checkpoints, CPU s", m[1], verify)
            put(f"full open {m[2]} leaves, {m[3]} checkpoints, CPU s", m[1], full)
    return out


FILES = ("rule_cost.txt", "redis_cost.txt", "zero_infra.txt", "sealer_cost.txt", "ws2_cause.txt")
BEFORE = ("a27545ff", "46840886", "c055a3c3", "4f155379")


def compared(a, b):
    """Difference of the medians, rounds that point the same way, and whether that is a move by the rule."""
    diff = median(b) / median(a) - 1
    same = max(sum(y > x for x, y in zip(a, b)), sum(y < x for x, y in zip(a, b)))
    return diff, same, abs(diff) > 0.05 and same >= 0.75 * len(a)


def report():
    for name in FILES:
        print(f"## {name}")
        for cost, trees in series(name).items():
            old = next((t for t in BEFORE if t in trees), "8cf63c17")
            a = trees[old]
            print(f"{cost}\n  {old}: median {median(a):g} ({min(a):g} to {max(a):g}), {len(a)} rounds")
            for tree in (t for t in ("8cf63c17", "affe4f26") if t in trees):
                b = trees[tree]
                diff, same, moved = compared(a, b)
                print(f"  {tree}: median {median(b):g} ({min(b):g} to {max(b):g}), {diff:+.1%}, {same} of {len(a)} one way: "
                      + ("MOVED" if moved else "not moved"))


SHOWN = [("rule_cost.txt", "WS-2, CPU us per event", "WS-2, us per event, whole mix"),
         ("ws2_cause.txt", "ws2, linux_ssh, CPU us per event", "WS-2, us per sshd line"),
         ("ws2_cause.txt", "ws2, cisco_asa, CPU us per event", "WS-2, us per Cisco ASA line"),
         ("ws2_cause.txt", "ws2, generic_syslog, CPU us per event", "WS-2, us per other syslog line"),
         ("rule_cost.txt", "WS-4, CPU us per event", "WS-4, us per event, whole mix"),
         ("ws2_cause.txt", "ws4, mix, current date, CPU us per event", "WS-4, us per event, sshd lines with today's date"),
         ("redis_cost.txt", "ws4 on Redis, own_cpu_us", "WS-4 with Redis, us per event"),
         ("redis_cost.txt", "ws4 on Redis, redis_cpu_us", "Redis for WS-4, us per event"),
         ("redis_cost.txt", "ws8 on Redis, own_cpu_us", "WS-8 with Redis, us per alert"),
         ("redis_cost.txt", "ws8 on Redis, redis_cpu_us", "Redis for WS-8, us per alert"),
         ("sealer_cost.txt", "sealing 200,000 leaves, CPU s", "WS-10, sealing 200,000 leaves, s")]
for n, what in ((10, "10,000"), (84, "1,200"), (100, "1,000")):
    SHOWN += [("sealer_cost.txt", f"verify 100000 leaves, {n} checkpoints, CPU s",
               f"WS-10, verify 100,000 leaves, {what} per checkpoint, s"),
              ("sealer_cost.txt", f"full open 100000 leaves, {n} checkpoints, CPU s", "WS-10, full open of the same, s")]


def memory():
    """(what, own memory at its peak before, after) in MB, one run each."""
    rows: dict = {}
    for name in ("sealer_memory2.txt", "sealer_memory.txt"):
        per, shape = "2", "equal"
        for line in (here / name).read_text(encoding="utf-8").splitlines():
            if m := re.match(r"# sizes (.*), (\d) leaves per document", line):
                per, shape = m[2], "of 1,050 to 100,000 leaves" if "x" in m[1] else "equal"
            if not line.startswith("{") or (name == "sealer_memory.txt" and "sign" in line):
                continue        # signing with two leaves per document: in the file only
            d = json.loads(line)
            n, sign = d.get("checkpoints", 1), d["what"].startswith("sign")
            split = f"{n} checkpoints, {shape}" if n > 1 else "one checkpoint"
            label = (f"{'Sign' if sign else 'Check'} {d['leaves']:,} leaves in {split}, "
                     f"{d.get('leaves_per_document', per)} per document")
            rows.setdefault(label, {})[d["tree"]] = d["own_peak_mb"]
    end = {}
    for tree in ("c055a3c3", "8cf63c17"):
        text = (here / f"sealer_growth_{tree}.txt").read_text(encoding="utf-8")
        end[tree] = int(re.findall(r"(?m)^1000000 .*?'RssAnon': (\d+)", text)[0])
    rows["The service after 1,000,000 leaves in 100 checkpoints"] = end
    return [(k, v["c055a3c3"], v["8cf63c17"]) for k, v in rows.items()]


def tables():
    print("| CPU time, median (lowest to highest) | Before | After, `8cf63c17` | Difference | Rounds that agree | Moved |")
    print("|---|---|---|---|---|---|")
    for name, cost, label in SHOWN:
        trees = series(name)[cost]
        old = next(t for t in BEFORE if t in trees)
        a, b = trees[old], trees["8cf63c17"]
        diff, same, moved = compared(a, b)
        was, now = (f"{median(x):.4g} ({min(x):g} to {max(x):g})" for x in (a, b))
        print(f"| {label} | {was}, `{old}` | {now} | {diff:+.1%} "
              f"| {same} of {len(a)} | {'**yes**' if moved else 'no'} |")
    print("\n| Sealer, the process's own memory | Before, `c055a3c3` | After, `8cf63c17` |\n|---|---|---|")
    for label, was, now in memory():
        print(f"| {label} | {was:,} MB | {now:,} MB |")


if __name__ == "__main__":
    tables() if "--tables" in sys.argv else report()
