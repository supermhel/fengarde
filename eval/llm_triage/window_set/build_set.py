"""Build the window set: raw records -> WS-2 -> WS-4 -> the request WS-5 gets, plus the proposed `context`.

    python eval/llm_triage/window_set/build_set.py            # write scored.json and dev.json (refused once frozen)
    python eval/llm_triage/window_set/build_set.py --check    # does today's code still produce the frozen files?
    python eval/llm_triage/window_set/build_set.py --freeze   # write MANIFEST.json, once
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import replay as rp  # noqa: E402
import scenarios  # noqa: E402

FILES = {"scored": HERE / "scored.json", "dev": HERE / "dev.json"}
MANIFEST = HERE / "MANIFEST.json"
SEED = 20261225
MAX_EVENT_CHARS = 4000
FIRST_MONDAY = int(datetime.datetime(2026, 10, 5, tzinfo=datetime.timezone.utc).timestamp() * 1000)
_LABEL = {"mal": "true_positive", "ben": "false_positive"}
_LEVELS = ["low", "medium", "high", "critical"]


def plan(which: str) -> list:
    """[(pair, 'mal' or 'ben', records with their burst flag)] in a shuffled order. Partners get the same weekday and
    nearly the same hour in different weeks, so time says nothing."""
    pairs = [p for p in scenarios.PAIRS if p["dev"] == (which == "dev")]
    rng, todo = random.Random(f"{SEED}-{which}"), []
    for p in pairs:
        day, hour = rng.randrange(7), p.get("hour", rng.randrange(24))
        weeks = rng.sample(range(1, 10), 2)
        for kind, week in zip(("mal", "ben"), weeks):
            minute = rng.randrange(5, 25) if "hour" in p else rng.randrange(60)
            t = FIRST_MONDAY + ((week * 7 + day) * 24 + hour) * 3_600_000 + minute * 60_000 + rng.randrange(60) * 1000
            c = p[kind]
            burst = c["burst"](t, 0)
            rows = [(x, False) for x in c["before"](t, c["burst"])] + [(x, True) for x in burst]
            todo.append((p, kind, sorted(rows, key=lambda x: x[0][1])))
    rng.shuffle(todo)
    out, serial, letter = [], 0, "w" if which == "scored" else "d"
    for p, kind, rows in todo:
        items = []
        for (source, t, record, extra), is_burst in rows:
            serial += 1
            items.append({"burst": is_burst, "envelope": {"source_type": source, "raw": record, "meta": {
                "received_at": t + 1200, "ingest_id": f"{letter}-{serial:06d}", "trace_id": f"trace-{serial:06d}",
                "tenant_id": "default", **extra}}})
        out.append((p, kind, items))
    return out


def lookup(obj, path: str):
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def signature(case: dict) -> tuple:
    ev = case["request"]["event"]
    return (tuple(case["request"]["reason"]), ev["siem"]["source_type"], ev["siem"]["sector"], ev["siem"]["score"],
            case["request"]["tier"], ev["severity_id"], ev["class_uid"], ev["activity_id"])


def _replay(job: tuple):
    name, items = job
    try:
        return rp.replay(items)
    except Exception as e:  # noqa: BLE001  (named and raised by build())
        return f"{name}: {type(e).__name__}: {e}"


def build(which: str) -> dict:
    rules = {r.id: r for r in rp.WS4.Detector(plugin_rule_dirs=[]).rules}
    stem = {}
    import yaml
    for f in (rp.ROOT / "contracts" / "rules").glob("*.yml"):
        stem[yaml.safe_load(f.read_text(encoding="utf-8"))["id"]] = f.stem
    todo, problems, cases = plan(which), [], []
    with ProcessPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        done = list(pool.map(_replay, [(f"{p['key']}/{k}", items) for p, k, items in todo], chunksize=2))
    for n, ((p, side, items), got) in enumerate(zip(todo, done), 1):
        name, c = f"{p['key']}/{side}", p[side]
        if isinstance(got, str):
            problems.append(got)
            continue
        if [stem[i] for i in got["rules"]] != [p["rule"]]:
            problems.append(f"{name}: rules {[stem[i] for i in got['rules']]}")
        if got["kind"] != c["kind"]:
            problems.append(f"{name}: history {got['kind']}, planned {c['kind']}: {got['earlier']}")
        if len(json.dumps(got["request"]["event"])) >= MAX_EVENT_CHARS:
            problems.append(f"{name}: event too long")
        for path in c["evidence"]:
            where = {"event": got["request"]["event"], "context": got["context"]}
            if lookup(where, path) in (None, "", [], {}):
                problems.append(f"{name}: no {path}")
        level = max((rules[i].level for i in got["rules"]), key=_LEVELS.index)
        cases.append({"case_id": f"{'w' if which == 'scored' else 'd'}{n:03d}", "pair": p["key"], "rule": p["rule"],
                      "label": _LABEL[side], "expected_level": level if side == "mal" else "low", "label_reason": c["why"],
                      "evidence": c["evidence"], "arguable": c["arguable"], "history": got["kind"],
                      "prod_tier": got["request"]["tier"], "request": got["request"], "context": got["context"]})
    by_pair: dict = {}
    for c in cases:
        by_pair.setdefault(c["pair"], []).append(c)
    for key, two in by_pair.items():
        if len(two) == 2 and signature(two[0]) != signature(two[1]):
            problems.append(f"{key}: partners differ: {signature(two[0])} / {signature(two[1])}")
    if problems:
        raise rp.BuildError("\n".join(problems))
    raw = json.dumps([items for _p, _k, items in todo], sort_keys=True)
    return {"schema_version": 1, "set": which, "protocol": "eval/llm_triage/window_set/PROTOCOL.md",
            "note": "Invented cases, not real incidents. " + ("No model may see them before the one scored run."
                                                              if which == "scored" else "For prompt work only."),
            "raw_sha256": hashlib.sha256(raw.encode()).hexdigest(),
            "counts": {"cases": len(cases), "pairs": len(by_pair), "raw_records": sum(len(i) for *_x, i in todo),
                       "pairs_with_an_arguable_case": len({c["pair"] for c in cases if c["arguable"]}),
                       "pairs_with_evidence_in_context": len({c["pair"] for c in cases
                                                              if any(e.startswith("context.") for e in c["evidence"])}),
                       "reach_llm_tier_in_prod": sum(c["prod_tier"] == "llm" for c in cases)},
            "cases": cases}


def render(doc: dict) -> str:
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    texts = {w: render(build(w)) for w in FILES}
    if "--check" in args or "--freeze" in args:
        same = all(read(FILES[w]) == t for w, t in texts.items())
        print("the files equal what today's parsers and rules produce" if same else "the files DIFFER; do not rewrite a frozen set")
        if not same or "--check" in args:
            return 0 if same else 1
        if MANIFEST.exists():
            print("already frozen")
            return 2
        MANIFEST.write_text(json.dumps({"frozen_on": datetime.date.today().isoformat(), "sha256_note": "over the file with LF line ends",
                                        "files": {FILES[w].name: hashlib.sha256(t.encode()).hexdigest() for w, t in texts.items()}},
                                       indent=1) + "\n", encoding="utf-8", newline="\n")
        print("frozen")
        return 0
    if MANIFEST.exists():
        print("the set is frozen; no case may change any more")
        return 2
    for w, t in texts.items():
        FILES[w].write_text(t, encoding="utf-8", newline="\n")
        print(w, json.loads(t)["counts"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
