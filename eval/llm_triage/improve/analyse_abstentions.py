"""Why do the recorded models abstain? Counts from committed result files only; no model is called.

    python eval/llm_triage/improve/analyse_abstentions.py
"""
from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
import run_eval  # noqa: E402

RUNS = {  # name -> (result file, index of the run)
    "qwen2.5:14b production": ("2026-12-24_qwen2.5-14b.json", 1),
    "qwen2.5:14b --direct": ("2026-12-24_qwen2.5-14b.json", 2),
    "qwen2.5:7b production": ("2026-10-28_qwen2.5-7b.json", 1),
    "llama3.1:8b production": ("2026-12-02_llama3.1-8b.json", 1),
    "llama3.1:8b --direct": ("2026-12-02_llama3.1-8b.json", 2),
}
GROUPS = ["count rule", "single-event rule"]


def rules_by_title() -> dict:
    out = {}
    for f in sorted((ROOT / "contracts" / "rules").rglob("*.yml")):
        for d in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if isinstance(d, dict) and d.get("title"):
                out[d["title"]] = d
    return out


def is_count_rule(rule: dict) -> bool:
    return bool((rule.get("siem") or {}).get("window_seconds"))


def group(case: dict, rules: dict) -> str:
    """`count rule`: every rule that fired counted events in a window, of which the model sees only the last."""
    return GROUPS[0] if all(is_count_rule(rules[t]) for t in case["request"]["reason"]) else GROUPS[1]


def signature(case: dict) -> tuple:
    return (tuple(case["request"]["reason"]), case["request"]["event"]["siem"]["source_type"])


def load_rows(name: str) -> dict:
    f, i = RUNS[name]
    return {r["case_id"]: r for r in json.loads((run_eval.RESULTS / f).read_text(encoding="utf-8"))["runs"][i]["rows"]}


def analyse() -> dict:
    cases, rules = run_eval.load_cases()["cases"], rules_by_title()
    labels = collections.defaultdict(set)
    for c in cases:
        labels[signature(c)].add(c["label"])
    out = {"longest_event_chars": max(len(json.dumps(c["request"]["event"])) for c in cases),
           "false_alarms_sharing_signature_with_attack":
               sum(c["label"] == "false_positive" and len(labels[signature(c)]) > 1 for c in cases), "runs": {}}
    for name in RUNS:
        rows = load_rows(name)
        abst = [c for c in cases if rows[c["case_id"]]["pred"] == "needs_review"]
        out["runs"][name] = {
            "abstained": len(abst),
            "answered_suspicious": sum(rows[c["case_id"]]["verdict"] == "suspicious" for c in abst),
            "made_abstention_by_our_code": sum(rows[c["case_id"]]["verdict"] != "suspicious" for c in abst),
            "level_medium": sum(rows[c["case_id"]]["level"] == "medium" for c in abst),
            "by_group": {g: {lab: dict(collections.Counter(
                str(rows[c["case_id"]]["verdict"]) for c in cases if group(c, rules) == g and c["label"] == lab))
                for lab in run_eval.CLASSES} for g in GROUPS},
            "abstained_on_shared_signature": sum(len(labels[signature(c)]) > 1 for c in abst),
        }
    return out


if __name__ == "__main__":
    print(json.dumps(analyse(), indent=1))
