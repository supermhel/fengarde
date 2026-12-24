"""Build the unseen set: raw log input -> WS-2 -> WS-4 -> the request WS-5 gets (see PROTOCOL.md).

    python eval/llm_triage/unseen/build_unseen.py --check   # does today's code still produce the frozen file?
    python eval/llm_triage/unseen/build_unseen.py           # write it (refused once the set is frozen)
    python eval/llm_triage/unseen/build_unseen.py --freeze  # write MANIFEST.json for it, once

The request of a case is the first message WS-4 puts on `ai.requests`, taken off the bus and stored as it is.
Nothing in this file writes or edits an event.
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
for _p in (HERE, ROOT / "eval" / "twin", ROOT / "services"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import report  # noqa: E402  (eval/twin/report.py: loads the real ws2 and ws4 modules, as build_labelled_set.py does)
import scenarios  # noqa: E402
from shared.bus import Bus  # noqa: E402

WS4 = report._WS4_MOD
# Every service has a module called `main`. A worker process that is started fresh (Windows) inherits a search path
# where another service may come first, so put ws2 in front before loading it.
_ws2_dir = str(ROOT / "services" / "ws2-normalization")
sys.path[:] = [_ws2_dir] + [p for p in sys.path if p != _ws2_dir]
WS2 = report.scenario._get_ws2()

CASES = HERE / "unseen_cases.json"
MANIFEST = HERE / "MANIFEST.json"
ORDER_SEED = 20261224
RECEIVED_AFTER_MS = 1200  # a collector gets a record shortly after it was written
MAX_EVENT_CHARS = 4000  # what WS-5 shows a model (llm_adapter._MAX_EVENT_CHARS; the gate test compares the two)
_LEVELS = ["low", "medium", "high", "critical"]
_LABEL = {"mal": "true_positive", "ben": "false_positive"}


class BuildError(Exception):
    """A scenario does not hold what PROTOCOL.md promises."""


def replay(envelopes: list) -> tuple:
    """Raw envelopes through the real parsers and a fresh, default-configured detector.

    Returns (first `ai.requests` payload or None, rule ids that fired on that event)."""
    os.environ["BUS_BACKEND"] = "memory"
    for var in ("FENGARDE_OPT_IN_RULES", "TENANT_ID"):
        os.environ.pop(var, None)
    detector, bus = WS4.Detector(plugin_rule_dirs=[]), Bus()
    for env in envelopes:
        event, errors = WS2.normalize_one(copy.deepcopy(env))
        if event is None or errors:
            raise BuildError(f"did not normalize: {errors} {env['raw']}")
        WS4.detect_one(bus, detector, event)
        for msg in bus.consume("ai.requests", group="unseen-builder"):
            alerts = [m.payload for m in bus.consume("alerts", group="unseen-builder")]
            fired = [a for a in alerts if a.get("event_id", msg.payload["event_id"]) == msg.payload["event_id"]]
            return msg.payload, sorted({a["rule_id"] for a in fired})
    return None, []


def replay_all(batches: list) -> list:
    """replay() for every case, in a few processes: each case loads its own detector, which takes most of the time."""
    with ProcessPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        return list(pool.map(replay, batches, chunksize=4))


def lookup(obj, path: str):
    """Value at a dotted path, or None."""
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def pair_signature(case: dict) -> tuple:
    """What must be equal between partners."""
    ev = case["request"]["event"]
    return (tuple(case["request"]["reason"]), ev["siem"]["source_type"], ev["siem"]["sector"], ev["siem"]["score"],
            case["request"]["tier"], ev["severity_id"], ev["class_uid"], ev["activity_id"])


def plan() -> list:
    """[(pair key, 'mal' or 'ben', scenario side, raw envelopes)] in the final, shuffled order."""
    todo = [(p["key"], kind, p[kind]) for p in scenarios.PAIRS for kind in ("mal", "ben")]
    random.Random(ORDER_SEED).shuffle(todo)
    out, serial = [], 0
    for key, kind, side in todo:
        envelopes = []
        for source_type, t, record in side["raw"]:
            serial += 1
            envelopes.append({"source_type": source_type, "raw": record, "meta": {
                "received_at": t + RECEIVED_AFTER_MS, "ingest_id": f"evt-{serial:05d}", "trace_id": f"trace-{serial:05d}",
                "tenant_id": "default"}})
        out.append((key, kind, side, envelopes))
    return out


def build() -> dict:
    levels = {r.id: r.level for r in WS4.Detector(plugin_rule_dirs=[]).rules}
    cases, todo = [], plan()
    replayed = replay_all([envelopes for *_, envelopes in todo])
    for number, ((key, kind, side, envelopes), (request, rules)) in enumerate(zip(todo, replayed), 1):
        if request is None:
            raise BuildError(f"{key}/{kind}: raises no request to WS-5")
        text = json.dumps(request["event"])  # as llm_adapter does
        if len(text) >= MAX_EVENT_CHARS:
            raise BuildError(f"{key}/{kind}: event has {len(text)} characters, WS-5 would cut it")
        for path in side["evidence"]:
            if lookup(request["event"], path) in (None, "", []):
                raise BuildError(f"{key}/{kind}: evidence field {path} is not in the request")
        top = max(_LEVELS.index(levels[r]) for r in rules)
        cases.append({
            "case_id": f"u{number:03d}", "pair": key, "label": _LABEL[kind],
            "expected_level": _LEVELS[top] if kind == "mal" else "low",
            "label_reason": side["why"], "evidence": side["evidence"], "arguable": side["arguable"],
            "prod_tier": request["tier"], "rules": rules, "request": request, "input": envelopes})
    for key in {c["pair"] for c in cases}:
        a, b = [c for c in cases if c["pair"] == key]
        if pair_signature(a) != pair_signature(b) or a["rules"] != b["rules"]:
            raise BuildError(f"{key}: partners differ: {pair_signature(a)} / {pair_signature(b)}")
    return {
        "schema_version": 1,
        "set": "unseen",
        "protocol": "eval/llm_triage/unseen/PROTOCOL.md",
        "note": "Synthetic cases written by us, not real incidents. One scored run per model.",
        "label_space": ["true_positive", "false_positive"],
        "counts": {
            "n": len(cases),
            "pairs": len(scenarios.PAIRS),
            "true_positive": sum(c["label"] == "true_positive" for c in cases),
            "false_positive": sum(c["label"] == "false_positive" for c in cases),
            "arguable": sum(c["arguable"] is not None for c in cases),
            "reach_llm_tier_in_prod": sum(c["prod_tier"] == "llm" for c in cases),
        },
        "cases": cases,
    }


def render(doc: dict) -> str:
    # keys keep the order the source and the pipeline gave them: it shows in the request (tool arguments, prompt)
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    text = render(build())
    if "--freeze" in args:
        if MANIFEST.exists() or CASES.read_text(encoding="utf-8") != text:
            print("already frozen, or unseen_cases.json is not what the scenarios produce", file=sys.stderr)
            return 2
        MANIFEST.write_text(json.dumps({
            "file": CASES.name, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "sha256_note": "over the file with LF line ends", "frozen_on": datetime.date.today().isoformat(),
            "counts": json.loads(text)["counts"]}, indent=1) + "\n", encoding="utf-8", newline="\n")
        print("frozen:", MANIFEST.name)
        return 0
    if "--check" in args:
        if CASES.read_bytes().decode("utf-8").replace("\r\n", "\n") == text:
            print("unseen_cases.json equals what today's parsers and rules produce")
            return 0
        print("unseen_cases.json differs from what today's parsers and rules produce. The set is frozen: do not rewrite "
              "it. See 'If the product moves on' in the README.", file=sys.stderr)
        return 1
    if MANIFEST.exists():
        print("the set is frozen (MANIFEST.json exists); no case may change any more, see PROTOCOL.md", file=sys.stderr)
        return 2
    CASES.write_text(text, encoding="utf-8", newline="\n")
    print("wrote", CASES.name, json.loads(text)["counts"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
