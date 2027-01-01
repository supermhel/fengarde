"""Medians, spread and the rule of README.md for every cost, as the table of benchmark/loadtest.md, section 11o:

    python evaluate.py          be24e6e3 and c50832da
    python evaluate.py limit    c50832da and 82f3cfd4
    python evaluate.py check    3439658a and 55f327d9, the cheaper file check
    python evaluate.py before   be24e6e3 and 55f327d9
"""
import json
import re
import sys
from pathlib import Path
from statistics import median

here = Path(__file__).resolve().parent
CHECK = ("check_cost.txt", "check_memory.txt")
FILES, OLD, NEW = {"": (("sealer_cost.txt", "sealer_memory.txt"), "be24e6e3", "c50832da"),
                   "limit": (("limit_cost.txt", "limit_memory.txt"), "c50832da", "82f3cfd4"),
                   "check": (CHECK, "3439658a", "55f327d9"), "before": (CHECK, "be24e6e3", "55f327d9")}["".join(sys.argv[1:])]
PER = {10: "10,000", 84: "1,200", 100: "1,000"}


def series():
    """cost -> tree -> one value per process, in the order of the rounds."""
    out: dict = {}

    def put(cost, tree, value):
        out.setdefault(cost, {}).setdefault(tree, []).append(value)
    for line in "\n".join((here / f).read_text(encoding="utf-8") for f in FILES).splitlines():
        if line.startswith("{"):
            d = json.loads(line)
            if "own_peak_mb" in d:
                put("Own memory to sign 100,000 leaves, peak, MB", d["tree"], d["own_peak_mb"])
            elif "small_leaves" in d:
                put("Sealing 60,000 leaves, 20 a batch, CPU s", d["tree"], d["seal_cpu_s"])
            else:
                put("Sealing 200,000 leaves, 200 a batch, CPU s", d["tree"], d["seal_cpu_s"])
        elif m := re.match(r"(\w+) \[bench-docs\] 100000 leaves, \d per document, (\d+) checkpoints: .*?verify ok \(cpu ([\d.]+) s"
                           r".*?full open \(cpu ([\d.]+) s", line):
            put(f"Verify 100,000 leaves, {PER[int(m[2])]} per checkpoint, CPU s", m[1], float(m[3]))
            put(f"Full open of the same, {PER[int(m[2])]} per checkpoint, CPU s", m[1], float(m[4]))
    return out


def rows():
    for cost, trees in series().items():
        a, b = trees[OLD], trees[NEW]
        assert len(a) == len(b), cost
        diff = median(b) / median(a) - 1
        same = max(sum(y > x for x, y in zip(a, b)), sum(y < x for x, y in zip(a, b)))
        moved = abs(diff) > 0.05 and same >= 0.75 * len(a)
        was, now = (f"{median(x):.4g} ({min(x):g} to {max(x):g})" for x in (a, b))
        yield [cost, was, now, f"{diff:+.1%}", f"{same} of {len(a)}", "**yes**" if moved else "no"]


if __name__ == "__main__":
    print(f"| Median (lowest to highest) | Before, `{OLD}` | After, `{NEW}` | Difference | Rounds that agree | Moved |\n|---|---|---|---|---|---|")
    for r in rows():
        print("| " + " | ".join(r) + " |")
