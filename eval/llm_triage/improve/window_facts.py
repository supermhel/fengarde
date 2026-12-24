"""What WS-4 could add to an `ai.requests` message, measured on the 54 known cases. No model, nothing is stored.

Rebuilds the known cases through the real WS-2 and WS-4 and reads, at the moment each request would be sent, the rule's
own window and the earlier alerts of the same account or source address. Labels are only used for the summary.
Used by docs/design/proposals/2026-12-ai-request-context.md.  Run: python eval/llm_triage/improve/window_facts.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import build_labelled_set as builder  # noqa: E402


def collect() -> tuple[dict, dict]:
    """(the rebuilt case set, facts by event id)."""
    cls = builder.report._WS4_MOD.Detector
    original, facts = cls.process, {}

    def process(self, event):
        event, matched, tier = original(self, event)
        user = (event.get("actor") or {}).get("user") or {}
        who = {("account", user.get("name")), ("address", (event.get("src_endpoint") or {}).get("ip"))}
        who = {w for w in who if w[1]}
        earlier = self.__dict__.setdefault("_probe_alerts", [])
        if matched:
            windows = []
            for r in matched:
                seen = r.window_evidence(event) if r.stateful else None
                if seen:
                    windows.append({"threshold": r.threshold, "count": len(seen[1]), "field": r.distinct_field})
            facts[event["siem"]["ingest_id"]] = {"windows": windows, "earlier": sum(bool(who & w) for w in earlier)}
            earlier.append(who)
        return event, matched, tier

    cls.process = process
    try:
        return builder.build(), facts
    finally:
        cls.process = original


def main() -> int:
    doc, facts = collect()
    known = json.loads((HERE.parent / "labelled_cases.json").read_text(encoding="utf-8"))
    if doc["cases"] != known["cases"]:
        print("[FAIL] the rebuilt cases differ from labelled_cases.json")
        return 1
    rows = [(c["label"], facts[c["request"]["event_id"]]) for c in doc["cases"]]
    windows = [w for _, f in rows for w in f["windows"]]
    print(f"cases with a window rule: {sum(bool(f['windows']) for _, f in rows)} of {len(rows)}")
    print(f"count equals the rule's threshold: {sum(w['count'] == w['threshold'] for w in windows)} of {len(windows)}")
    print(f"window counts distinct values: {sum(w['field'] is not None for w in windows)} of {len(windows)}")
    for label in ("true_positive", "false_positive"):
        some = [f["earlier"] > 0 for lab, f in rows if lab == label]
        print(f"{label}: an earlier alert of the same account or address in {sum(some)} of {len(some)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
