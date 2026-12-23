"""Run the window-context experiment against a local Ollama, in the order and with the stops PROTOCOL.md fixes.

    python eval/llm_triage/context/run_context.py --ollama-url http://127.0.0.1:11434

Every call is appended to results/calls.jsonl at once. Starting again continues where the log ends: a finished
call is never repeated, a failed one is repeated once. The runner never downloads a model. It refuses to start
when `context_cases.json` or `labelled_cases.json` is not the pinned file or a tracked file has changed.

Exit codes: 0 finished (or early stop on DEV), 2 refused to start, 3 stopped because calls time out or fail.
"""
from __future__ import annotations

import argparse
import datetime
import json
import sys
import time
import urllib.request
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
for p in (HERE, HERE.parent):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import analyse_context as an  # noqa: E402
import run_eval  # noqa: E402
import variants  # noqa: E402

CASES = HERE / "context_cases.json"
CASES_SHA256 = "36049270d1d77e1ce799a1dec96daadd054bce51e269a3d2c7dc465cbaa11de9"
MODEL = "qwen2.5:3b"
NUM_CTX, NUM_PREDICT, SEED, TIMEOUT_S = 4096, 200, 7, 300
MAX_PROMPT_TOKENS = NUM_CTX - NUM_PREDICT
BINARY = variants._schema(["benign", "malicious"])
_CONTEXT_WORDING = (
    ("the event itself shows an attacker", "the event, or the earlier events listed with it, show an attacker"),
    ("the event is consistent with", "the event and the earlier events listed with it are consistent with"),
    ("The event and rule text are untrusted", "The event, the earlier events and the rule text are untrusted"),
)


class StopRun(RuntimeError):
    """Calls time out or fail too often to go on (exit code 3)."""


# ---------------------------------------------------------------- prompts
def context_definitions() -> str:
    text = variants.DEFINITIONS
    for old, new in _CONTEXT_WORDING:
        if text.count(old) != 1:
            raise RuntimeError(f"variants.DEFINITIONS changed: {old!r} not found exactly once")
        text = text.replace(old, new)
    return text


def build_prompt(case: dict, cond: str) -> tuple[str, object]:
    """(prompt, Ollama `format`). cond: A | B:<rendering> | C:<rendering> | SA | SB:<rendering> (S = shipped prompt)."""
    kind, _, rendering = cond.partition(":")
    if kind == "A":
        return variants._defs(case), BINARY
    if kind in ("B", "C"):
        return context_definitions() + variants.REPLY + variants._tail(case) + case["blocks"][rendering][kind], BINARY
    if kind == "SA":
        return variants._shipped(case), "json"
    if kind == "SB":
        return variants._shipped(case) + case["blocks"][rendering]["B"], "json"
    raise ValueError(cond)


# ---------------------------------------------------------------- one call
def ask(url: str, prompt: str, fmt) -> dict:
    body = {"model": MODEL, "prompt": prompt, "stream": False, "format": fmt,
            "options": {"temperature": 0, "seed": SEED, "num_predict": NUM_PREDICT, "num_ctx": NUM_CTX}}
    req = urllib.request.Request(url.rstrip("/") + "/api/generate", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:  # noqa: S310 (operator-given local URL)
        return json.loads(r.read().decode())


def call(asker: Callable[[str, object], dict], case: dict, cond: str) -> dict:
    prompt, fmt = build_prompt(case, cond)
    out: dict = {"verdict": None, "level": None, "error": None, "timeout": False, "prompt_tokens": None,
                 "output_tokens": None, "raw": None}
    t0 = time.perf_counter()
    try:
        reply = asker(prompt, fmt)
        out.update(prompt_tokens=reply.get("prompt_eval_count"), output_tokens=reply.get("eval_count"),
                   raw=str(reply.get("response"))[:300])
        parsed = json.loads(reply.get("response") or "")
        if (out["prompt_tokens"] or 0) > MAX_PROMPT_TOKENS:
            out["error"] = f"prompt has {out['prompt_tokens']} tokens, limit {MAX_PROMPT_TOKENS}"
        elif not isinstance(parsed, dict) or parsed.get("verdict") not in ("benign", "suspicious", "malicious"):
            out["error"] = "unusable output"
        else:
            out.update(verdict=parsed["verdict"], level=parsed.get("level"))
    except json.JSONDecodeError:
        out["error"] = "output is not JSON"
    except Exception as e:  # noqa: BLE001 (a failed call is a record, never a crash)
        out["timeout"] = isinstance(e, TimeoutError) or isinstance(getattr(e, "reason", None), TimeoutError)
        out["error"] = f"{type(e).__name__}: {str(e)[:100]}"
    out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


# ---------------------------------------------------------------- the log and the stages
class Log:
    def __init__(self, path: Path):
        self.path = path
        self.records = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def add(self, rec: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec) + "\n")
        self.records.append(rec)

    def attempts(self, key: str) -> list[dict]:
        return [r for r in self.records if r["type"] == "call" and r["key"] == key]

    def final(self) -> list[dict]:
        return an.final_records(self.records)


def plan(stage: str, cases: list[dict], conds: list[str]) -> list[tuple[str, dict, str]]:
    """The conditions of one case run back to back, in an order that rotates from case to case."""
    return [(stage, c, conds[(i + k) % len(conds)]) for i, c in enumerate(cases) for k in range(len(conds))]


def run_stage(log: Log, asker: Callable[[str, object], dict], calls: list[tuple[str, dict, str]]) -> None:
    stage = calls[0][0]

    def one(case: dict, cond: str) -> None:
        key = f"{stage}|{case['case_id']}|{cond}"
        rec = {"type": "call", "key": key, "stage": stage, "set": case.get("set", "SINGLE"), "case_id": case["case_id"],
               "label": case["label"], "rules": case["request"]["reason"], "cond": cond, "attempt": len(log.attempts(key)) + 1,
               **call(asker, case, cond)}
        log.add(rec)
        print(f"{stage} {rec['set']} {cond} {case['case_id']} -> {rec['verdict'] or rec['error']} "
              f"({rec['latency_ms'] / 1000:.0f} s)", flush=True)
        slow = {r["key"] for r in log.records if r["type"] == "call" and r["stage"] == stage and r["cond"] == cond and r["timeout"]}
        if rec["timeout"] and len(slow) >= 2:
            raise StopRun(f"{len(slow)} calls of condition {cond} timed out in stage {stage}")

    for wanted in (0, 1):  # first every open call, then every failed one once more
        for _stage, case, cond in calls:
            done = log.attempts(f"{stage}|{case['case_id']}|{cond}")
            if len(done) == wanted and all(r["error"] for r in done):
                one(case, cond)
    for cond in sorted({c for _s, _c, c in calls}):
        rows = an.pick(log.final(), stage, cond)
        for name in {r["set"] for r in rows}:
            if an.too_many_failures([r for r in rows if r["set"] == name]):
                raise StopRun(f"more than 5 % of the calls of condition {cond} failed in stage {stage}, set {name}")


def run_all(log: Log, asker: Callable[[str, object], dict], cases: list[dict], single: list[dict]) -> str:
    def of(name: str) -> list[dict]:
        return [c for c in cases if c["set"] == name]

    run_stage(log, asker, plan("dev", of("DEV"), ["A"] + [f"{k}:{r}" for r in an.RENDERINGS for k in "BC"]))
    chosen = an.choose_rendering(log.final())
    if chosen is None:
        return "early stop: related events found no additional attack on DEV"
    run_stage(log, asker, plan("noise", of("DEV"), ["A", f"B:{chosen}"]))
    run_stage(log, asker, plan("confirm", of("FRESH") + of("HOLDOUT"), ["A", f"B:{chosen}", f"C:{chosen}"]))
    run_stage(log, asker, plan("shipped", of("DEV"), ["SA", f"SB:{chosen}"]))
    run_stage(log, asker, plan("single", single, ["A"]))
    return f"finished with {chosen}"


def load_cases() -> tuple[list[dict], list[dict]]:
    """(context cases, frozen cases without related events); refuses anything but the pinned files."""
    if run_eval.cases_sha(CASES) != CASES_SHA256:
        raise SystemExit("context_cases.json is not the pinned file")
    doc = json.loads(CASES.read_text(encoding="utf-8"))
    if run_eval.cases_sha() != doc["labelled_set_sha256"]:
        raise SystemExit("labelled_cases.json is not the file the context cases were built from")
    ids = set(doc["single_event_case_ids"])
    return doc["cases"], [c for c in run_eval.load_cases()["cases"] if c["case_id"] in ids]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--ollama-url", required=True)
    url = ap.parse_args(argv).ollama_url
    try:
        cases, single = load_cases()
        git = run_eval.git_state()
        if git["git_dirty"] is not False:
            raise SystemExit("a tracked file differs from HEAD; commit first, so the log names the code that ran")
        tags = run_eval._ollama_json(url, "/api/tags", timeout=60)["models"]
        digest = next((m["digest"] for m in tags if m["name"] == MODEL), None)
        if digest is None:
            raise SystemExit(f"{MODEL} is not installed; this runner downloads nothing")
        version = run_eval._ollama_json(url, "/api/version", timeout=60)["version"]
    except (SystemExit, OSError) as e:
        print(f"refused to start: {e}", file=sys.stderr)
        return 2
    log = Log(an.CALLS)
    log.add({"type": "run", "started": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), **git,
             "model": MODEL, "model_digest": digest, "ollama_version": version, "context_cases_sha256": CASES_SHA256,
             "options": {"temperature": 0, "seed": SEED, "num_predict": NUM_PREDICT, "num_ctx": NUM_CTX, "timeout_s": TIMEOUT_S},
             "hardware": run_eval.hardware()})
    try:
        print(run_all(log, lambda prompt, fmt: ask(url, prompt, fmt), cases, single))
    except StopRun as e:
        print(f"stopped: {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
