"""Statistics, the pre-committed choices and the report for the window-context experiment (see PROTOCOL.md).

    python eval/llm_triage/context/analyse_context.py            # write RESULTS.md from results/calls.jsonl
    python eval/llm_triage/context/analyse_context.py --check    # fail if RESULTS.md differs
"""
from __future__ import annotations

import json
import sys
from math import comb
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE.parent) not in sys.path:
    sys.path.insert(0, str(HERE.parent))

import run_eval  # noqa: E402

CALLS = HERE / "results" / "calls.jsonl"
RESULTS_MD = HERE / "RESULTS.md"
RENDERINGS = ("R1_list", "R2_digest")
MAX_FAILED_SHARE = 0.05
MIN_RULES = 4
ALPHA = 0.05


# ---------------------------------------------------------------- statistics (pure)
def mcnemar(gains: int, losses: int) -> float:
    """Exact two-sided McNemar p-value from the discordant pairs."""
    n = gains + losses
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(gains, losses) + 1)) / 2 ** n) if n else 1.0


def fisher(found: int, attacks: int, wrong: int, false_alarms: int) -> float:
    """One-sided Fisher p-value: at least `found` attacks called malicious, given the margins."""
    called, total = found + wrong, attacks + false_alarms
    return sum(comb(attacks, i) * comb(false_alarms, called - i) for i in range(found, min(called, attacks) + 1)
               if 0 <= called - i <= false_alarms) / comb(total, called)


# ---------------------------------------------------------------- reading the call log
def final_records(records: list[dict]) -> list[dict]:
    """One record per call: a successful attempt wins, otherwise the last failure."""
    final: dict[str, dict] = {}
    for rec in records:
        if rec["type"] == "call" and (rec["key"] not in final or final[rec["key"]]["error"]):
            final[rec["key"]] = rec
    return list(final.values())


def pick(calls: list[dict], stage: str, cond: str, set_name: str | None = None) -> list[dict]:
    return [c for c in calls if c["stage"] == stage and c["cond"] == cond and set_name in (None, c["set"])]


def correct(c: dict) -> bool:
    return not c["error"] and run_eval.to_pred(c["verdict"]) == c["label"]


def tally(rows: list[dict]) -> dict:
    atk = [r for r in rows if r["label"] == "true_positive"]
    fa = [r for r in rows if r["label"] == "false_positive"]
    found, recognised = sum(map(correct, atk)), sum(map(correct, fa))
    lat = sorted(r["latency_ms"] for r in rows)
    return {"n": len(rows), "attacks": len(atk), "found": found, "false_alarms": len(fa), "recognised": recognised,
            "called_malicious": sum(not r["error"] and r["verdict"] == "malicious" for r in fa),
            "j": (found / len(atk) + recognised / len(fa) - 1) if atk and fa else None,
            "accuracy_ci": run_eval.wilson(found + recognised, len(rows)),
            "abstained": sum(not r["error"] and run_eval.to_pred(r["verdict"]) == "needs_review" for r in rows),
            "failed": sum(bool(r["error"]) for r in rows), "p50_ms": lat[len(lat) // 2] if lat else None}


def too_many_failures(rows: list[dict]) -> bool:
    return bool(rows) and sum(bool(r["error"]) for r in rows) / len(rows) > MAX_FAILED_SHARE


# ---------------------------------------------------------------- pre-committed choices
def choose_rendering(calls: list[dict]) -> str | None:
    """The rendering for HOLDOUT and FRESH, or None for the early stop."""
    a = tally(pick(calls, "dev", "A"))
    b = {r: tally(pick(calls, "dev", f"B:{r}")) for r in RENDERINGS}
    if all(t["found"] <= a["found"] for t in b.values()):
        return None
    return max(RENDERINGS, key=lambda r: (b[r]["j"], b[r]["found"], r == "R2_digest"))


def gain_test(base: list[dict], other: list[dict]) -> dict:
    """Does `other` find more attacks than `base`? Paired by case."""
    before = {r["case_id"]: correct(r) for r in base if r["label"] == "true_positive"}
    after = {r["case_id"]: r for r in other if r["label"] == "true_positive"}
    if before.keys() != after.keys():
        raise ValueError("conditions do not cover the same cases")
    gains = [r for k, r in after.items() if correct(r) and not before[k]]
    losses = sum(not correct(r) and before[k] for k, r in after.items())
    rules = len({tuple(r["rules"]) for r in gains})
    p = mcnemar(len(gains), losses)
    return {"gains": len(gains), "losses": losses, "p": p, "rules": rules,
            "passes": len(gains) > losses and p < ALPHA and rules >= MIN_RULES}


def decide(a: list[dict], b: list[dict], c: list[dict]) -> dict:
    t1, t2, tb = gain_test(a, b), gain_test(c, b), tally(b)
    p3 = fisher(tb["found"], tb["attacks"], tb["called_malicious"], tb["false_alarms"])
    t3 = {"p": p3, "passes": p3 < ALPHA}
    more = tb["found"] - tally(a)["found"]
    if any(map(too_many_failures, (a, b, c))):
        outcome = ("The run is invalid: more than 5 % of the calls of one condition failed.", "no recommendation")
    elif t1["passes"] and t2["passes"] and t3["passes"]:
        outcome = ("Context helps this model judge.", "continue with context")
    elif t1["passes"] and t2["passes"]:
        outcome = ("Context makes the model more suspicious, not better at judging.", "neither")
    elif t1["passes"]:
        outcome = ("The gain is not shown to come from the content of the events.", "neither")
    elif more <= 2:
        outcome = ("No sign of a useful effect.",
                   "context alone is not enough for the 3B; the 14B on these same cases is the next question")
    else:
        outcome = ("Unclear.", "none from this run; more cases would be needed")
    return {"T1": t1, "T2": t2, "T3": t3, "more_attacks": more, "reading": outcome[0], "recommendation": outcome[1]}


# ---------------------------------------------------------------- report
def _row(name: str, t: dict) -> str:
    acc = f"{(t['found'] + t['recognised']) / t['n']:.0%} ({t['accuracy_ci'][0]:.0%} to {t['accuracy_ci'][1]:.0%})"
    j = "n/a" if t["j"] is None else f"{t['j']:+.2f}"
    return (f"| {name} | {t['found']} of {t['attacks']} | {t['recognised']} of {t['false_alarms']} | {j} | {acc} | "
            f"{t['abstained']} | {t['failed']} | {t['p50_ms'] / 1000:.0f} s |")


HEAD = ("| Input | Attacks found | False alarms recognised | J | Accuracy (95 % interval) | Abstained | Failed | Median time |\n"
        "|---|---|---|---|---|---|---|---|")
NAMES = {"A": "A: event only", "B": "B: plus related events", "C": "C: plus unrelated events"}


def render(records: list[dict]) -> str:
    runs = [r for r in records if r["type"] == "run"]
    attempts = [r for r in records if r["type"] == "call"]
    calls = final_records(records)
    out = ["# Window context for qwen2.5:3b: measured results", "",
           "Generated by `analyse_context.py` from `results/calls.jsonl`. Do not edit by hand. The questions, conditions and",
           "decision rule were fixed beforehand in [`PROTOCOL.md`](PROTOCOL.md).", ""]
    r = runs[-1]
    heads = ", ".join(sorted({f"`{x['git_head'][:8]}`" for x in runs}))
    out += [f"- Model `{r['model']}` (digest `{r['model_digest'][:12]}`), Ollama {r['ollama_version']}, "
            f"first run started {runs[0]['started']}",
            f"- Cases `context_cases.json`, sha256 `{r['context_cases_sha256'][:16]}...`; code at {heads}",
            f"- Largest prompt: {max((c['prompt_tokens'] or 0) for c in calls)} tokens, limit 3896", ""]
    chosen = choose_rendering(calls)
    out += ["## DEV: choosing the layout", "", HEAD, _row(NAMES["A"], tally(pick(calls, "dev", "A")))]
    for rd in RENDERINGS:
        out += [_row(f"{NAMES[k]}, `{rd}`", tally(pick(calls, "dev", f"{k}:{rd}"))) for k in "BC"]
    if chosen is None:
        return "\n".join(out + ["", "**Early stop:** related events found no additional attack on DEV in either layout. "
                                "HOLDOUT and FRESH were not run.", ""] + _failures(attempts)) + "\n"
    out += ["", f"Chosen by the rule in the protocol: `{chosen}`.", ""]
    noise = []
    for cond in ("A", f"B:{chosen}"):
        first = {c["case_id"]: c["verdict"] for c in pick(calls, "dev", cond)}
        again = pick(calls, "noise", cond)
        noise.append(f"{sum(first[c['case_id']] != c['verdict'] for c in again)} of {len(again)} for {cond[0]}")
    out += [f"Verdicts that changed when DEV was repeated: {', '.join(noise)}.", ""]

    fresh = {k: pick(calls, "confirm", "A" if k == "A" else f"{k}:{chosen}", "FRESH") for k in "ABC"}
    hold = {k: pick(calls, "confirm", "A" if k == "A" else f"{k}:{chosen}", "HOLDOUT") for k in "ABC"}
    d = decide(fresh["A"], fresh["B"], fresh["C"])
    out += ["## FRESH: the decision", "", HEAD, *(_row(NAMES[k], tally(fresh[k])) for k in "ABC"), "",
            "| Test | Result | p | Passed |", "|---|---|---|---|"]
    for t, text in (("T1", "B finds more attacks than A"), ("T2", "B finds more attacks than C")):
        x = d[t]
        out.append(f"| {t}: {text} | {x['gains']} gained, {x['losses']} lost, gains from {x['rules']} rules | {x['p']:.3f} | "
                   f"{'yes' if x['passes'] else 'no'} |")
    tb = tally(fresh["B"])
    out += [f"| T3: B separates attacks from false alarms | `malicious` on {tb['found']} of {tb['attacks']} attacks and "
            f"{tb['called_malicious']} of {tb['false_alarms']} false alarms | {d['T3']['p']:.3f} | "
            f"{'yes' if d['T3']['passes'] else 'no'} |", "",
            f"**Outcome:** {d['reading']} Recommendation from the protocol's table: {d['recommendation']}.", "",
            "## HOLDOUT: consistency check, no part in the decision", "", HEAD, *(_row(NAMES[k], tally(hold[k])) for k in "ABC"), ""]

    out += ["## For description only", "", "Shipped prompt at temperature 0 on DEV:", "", HEAD,
            _row("event only", tally(pick(calls, "shipped", "SA"))),
            _row("plus related events", tally(pick(calls, "shipped", f"SB:{chosen}"))), ""]
    single = pick(calls, "single", "A")
    ctx = {k: pick(calls, "dev", "A" if k == "A" else f"B:{chosen}") + hold[k] for k in "AB"}
    out += ["The 54 frozen cases (29 have no related events, so both inputs are the same there). "
            "Always answering `malicious` gets 44 of 54.", "", HEAD, _row("A on all 54", tally(single + ctx["A"])),
            _row("B where there are related events, else A", tally(single + ctx["B"])), ""]
    out += ["## FRESH verdicts per case", "", "| Case | Label | A | B | C |", "|---|---|---|---|---|"]
    by = {k: {c["case_id"]: c for c in fresh[k]} for k in "ABC"}
    for cid, c in by["A"].items():
        label = "attack" if c["label"] == "true_positive" else "false alarm"
        out.append(f"| `{cid}` | {label} | " + " | ".join(by[k][cid]["verdict"] or "failed" for k in "ABC") + " |")
    return "\n".join([*out, "", *_failures(attempts)]) + "\n"


def _failures(attempts: list[dict]) -> list[str]:
    bad = [a for a in attempts if a["error"]]
    head = ["## Failed calls", "", f"{len(bad)} of {len(attempts)} attempts failed. A failed call is repeated once.", ""]
    return head + [f"- {a['stage']}, {a['cond']}, `{a['case_id']}`, attempt {a['attempt']}: {a['error']}" for a in bad]


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    text = render([json.loads(x) for x in CALLS.read_text(encoding="utf-8").splitlines()]).rstrip("\n") + "\n"
    if "--check" in args:
        same = RESULTS_MD.read_text(encoding="utf-8") == text
        print("RESULTS.md is up to date" if same else "RESULTS.md differs from results/calls.jsonl")
        return 0 if same else 1
    RESULTS_MD.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {RESULTS_MD.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
