"""Bytes per event from the recorded samples: used_memory = base + a * waiting events + b * raw entries (base =
the empty stack at the start; a and b by least squares, samples between the OpenSearch stop and the first refusal), and the table made from it.
SHARE=0.92: the intake stops at that share of maxmemory, and raw entries are cleaned up early there (since bus.FILL_UP_TO).
  python3 model.py <run.jsonl> [...]"""
import json, os, sys

SHARE = float(os.getenv("SHARE", "1"))
MAX, REAP = 768 * 2**20 * SHARE, 300 if SHARE == 1 else 0


def solve(rows, base):  # least squares for a and b, the empty stack's memory is known
    s = {k: 0.0 for k in ("nn", "nr", "rr", "nu", "ru")}
    for n, r, u in rows:
        u -= base
        s["nn"] += n * n; s["nr"] += n * r; s["rr"] += r * r; s["nu"] += n * u; s["ru"] += r * u  # noqa: E702
    det = s["nn"] * s["rr"] - s["nr"] ** 2
    return (s["nu"] * s["rr"] - s["ru"] * s["nr"]) / det, (s["ru"] * s["nn"] - s["nu"] * s["nr"]) / det


for path in sys.argv[1:]:
    rows, first, down, base = [], None, False, 0
    for line in open(path):
        d = json.loads(line)
        if d["kind"] == "start":
            base = d["sample"]["used_memory"]
        elif d["kind"] == "opensearch_stopped":
            down, t_down, sent_down = True, d["t"], d["sent"]
        elif d["kind"] == "first_refusal":
            first = d
        elif d["kind"] == "sample" and down and not first and not d["streams"].get("seal.leaves", {}).get("len"):
            s = d["streams"]
            rows.append((s["scored.events"]["len"], s["raw.events"]["len"], d["used_memory"]))
    if len(rows) < 3:
        print(f"{path.split('/')[-1]}: too few samples without sealing records for the fit")
        rows = []
    else:
        a, b = solve(rows, base)
    worst = max((abs(base + a * n + b * r - u) / u for n, r, u in rows), default=0)
    if rows:
        print(f"{path.split('/')[-1]}: {len(rows)} samples; empty stack {base / 1e6:.1f} MB, waiting event {a:.0f} bytes "
              f"(both copies), raw entry {b:.0f} bytes, worst residual {100 * worst:.2f} %")
        for rate in (1, 5, 50):
            n = (MAX - base - rate * REAP * b) / a
            print(f"  {rate:>3}/s: {n:,.0f} events, {n / rate / 3600:.2f} h = {n / rate / 86400:.2f} days")
    if first:
        print(f"  measured: first refusal {first['since_down'] / 3600:.3f} h ({first['since_down']:.0f} s) after the stop, "
              f"{first['sent_since_down']:,} events, raw entries {first['streams']['raw.events']['len']:,}")
