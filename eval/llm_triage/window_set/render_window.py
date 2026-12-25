"""Write RESULTS.md from the recorded answers. Written before the scored run.

    python eval/llm_triage/window_set/render_window.py [--check]"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import statistic as st  # noqa: E402

RESULTS, OUT = HERE / "results", HERE / "RESULTS.md"
NAMES = {"all": "all 60 pairs", "no_lists": "27 pairs without value lists", "strict": "24 pairs of part (b)"}


def load(name: str):
    p = RESULTS / f"{name}.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def pv(p: float) -> str:
    return "< 0.0001" if p < 0.0001 else f"{p:.4f}"


def pairs_of(rows: list) -> list:
    return sorted({r["pair"] for r in rows})


def line(name: str, s: dict) -> str:
    a, b = s["without"], s["with"]
    return (f"| {name} | {a['cases_right']} / {b['cases_right']} of {s['cases']} | {a['pairs_right']} / {b['pairs_right']} of {s['pairs']} "
            f"| {a['attacks_right']} / {b['attacks_right']} | {a['false_alarms_right']} / {b['false_alarms_right']} "
            f"| {s['gained']} / {s['lost']} | {pv(s['p'])} |")


HEAD = ["| Set | Cases right | Pairs right | Attacks found | False alarms recognised | Gained / lost | p |", "|---|---|---|---|---|---|---|"]


def verdicts(s: dict) -> str:
    return "; ".join(f"{k} `context`: " + ", ".join(f"{'unusable' if v == 'None' else v} {n}" for v, n in s[k]["verdicts"].items())
                     for k in ("without", "with"))


def render() -> str:
    out = ["# Results on the window set", "", "Computed by `render_window.py` from the files in `results/`; do not edit by hand. Rule and limits:",
           "[`PROTOCOL.md`](PROTOCOL.md), sections 7 and 9. In every cell the first figure is without `context`, the second with it.", ""]
    doc = load("scored")
    if doc and doc["complete"]:
        rows, pairs = doc["rows"], pairs_of(doc["rows"])
        sets, d = st.subsets(pairs), st.decide(doc["rows"], pairs)
        s = {k: st.summary(rows, v) for k, v in sets.items()}
        out += ["## The one scored run", "", f"**{'The gain counts.' if d['gain_counts'] else 'No gain shown: the rule is not met.'}**", "",
                f"- (a) all 60 pairs: p = {pv(s['all']['p'])} (needed: below 0.05), {s['all']['with']['pairs_right']} pairs right with `context` "
                f"(needed: 34). **{'Holds' if d['a_holds'] else 'Does not hold'}.**",
                f"- (b) 24 pairs: {s['strict']['gained']} gained, {s['strict']['lost']} lost, p = {pv(s['strict']['p'])} (needed: more gained than "
                f"lost and below 0.05). **{'Holds' if d['b_holds'] else 'Does not hold'}.**", "",
                f"`{doc['model']}`, prompt {doc['prompt']}, started {doc['sessions'][0]['started']} from commit `{doc['sessions'][0]['git_head'][:8]}`, "
                f"{len(doc['sessions'])} session(s), Ollama {doc['ollama']}.", "", "### The three sets", ""] + HEAD
        out += [line(NAMES[k], s[k]) for k in NAMES]
        out += ["", "p: paired one-sided test with the rule as unit. Without deciding: McNemar over single cases "
                + ", ".join(f"{pv(s[k]['p_mcnemar'])}" for k in NAMES) + "; 14 groups of related rules "
                + ", ".join(f"{pv(s[k]['p_groups'])}" for k in NAMES) + " (same order).", "", "Answers: " + verdicts(s["all"]) + ".", ""]
        lists = [p for p in pairs if p not in sets["no_lists"]]
        clear = [p for p in pairs if not any(r["arguable"] for r in rows if r["pair"] == p)]
        out += ["### Other cuts, without deciding", ""] + HEAD
        out += [line("33 pairs with value lists", st.summary(rows, lists)), line("6 pairs the review doubts", st.summary(rows, sorted(st.DOUBTED))),
                line("pairs without an arguable case", st.summary(rows, clear))]
        out += ["", "| History | Cases right |", "|---|---|"]
        for h in ("none", "same", "other"):
            n = [sum(st.correct(r) for r in rows if r["history"] == h and r["input"] == x) for x in ("without", "with")]
            out.append(f"| {h} | {n[0]} / {n[1]} of {sum(r['history'] == h for r in rows) // 2} |")
        out += ["", "### Each rule", ""] + HEAD
        out += [line(f"`{r}`", st.summary(rows, [p for p in pairs if p.split(":")[0] == r])) for r in sorted({r["rule"] for r in rows})]
        out += ["", "With one rule the test can never go below p = 0.5; the column is kept for completeness.", ""]
    else:
        out += ["The scored run has not been made or is not complete.", ""]
    out += ["## Choice of the prompt (20 development pairs, counts for no claim)", ""] + HEAD
    for name in ("P1", "P2", "P3"):
        dev = load(f"dev_{name}")
        if dev and dev["complete"]:
            out.append(line(name, st.summary(dev["rows"], pairs_of(dev["rows"]))))
    p = HERE / "PROMPT.json"
    if p.exists():
        out += ["", f"Chosen by the fixed order: **{json.loads(p.read_text(encoding='utf-8'))['prompt']}**."]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    text = render()
    if "--check" in (sys.argv[1:] if argv is None else argv):
        ok = OUT.exists() and OUT.read_bytes().decode().replace("\r\n", "\n") == text
        print("RESULTS.md is current" if ok else "RESULTS.md differs from results/")
        return 0 if ok else 1
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
