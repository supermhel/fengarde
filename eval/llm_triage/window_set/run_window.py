"""Ask the model about the window set, each case with and without `context`.

    python eval/llm_triage/window_set/run_window.py dev P1        # development pairs, one run per candidate
    python eval/llm_triage/window_set/run_window.py choose        # apply the fixed choice, write PROMPT.json
    python eval/llm_triage/window_set/run_window.py scored        # the one scored run; the same command continues it

Every answer is written before the next question. An answered question is never asked again. A complete file is never
touched again."""
from __future__ import annotations

import datetime
import hashlib
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import build_set  # noqa: E402
import prompts  # noqa: E402
import run_eval  # noqa: E402
import statistic  # noqa: E402

MODEL = "qwen2.5:14b"
DIGEST = "7cdf5a0187d5c58cc5d369b255592f7841d1c4696d45a8c8a9489440385b22f6"
OPTIONS = {"temperature": 0, "seed": 7, "num_predict": 400, "num_ctx": 4096}
TIMEOUT = 300
RESULTS, CHOSEN = HERE / "results", HERE / "PROMPT.json"
URL = os.environ.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")


class ServerGone(Exception):
    """Nobody answered: not an answer of the model, so nothing is recorded and the run can be continued."""


def post(path: str, body: dict | None, timeout: float) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(URL + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (local server)
        return json.loads(r.read().decode())


def verdict_of(text: str):
    """The verdict of a reply, or None. Nothing is repaired or guessed."""
    try:
        v = json.loads(text)["verdict"]
    except (ValueError, KeyError, TypeError):
        return None
    v = v.strip().lower() if isinstance(v, str) else None
    return v if v in ("benign", "suspicious", "malicious") else None


def ask(text: str) -> dict:
    t0, row = time.perf_counter(), {"verdict": None, "error": None, "raw": ""}
    try:
        res = post("/api/generate", {"model": MODEL, "prompt": text, "stream": False, "format": "json", "options": OPTIONS,
                                     "keep_alive": "60m"}, TIMEOUT)
        row.update(raw=res.get("response", ""), prompt_tokens=res.get("prompt_eval_count"), done_reason=res.get("done_reason"))
        row["verdict"] = verdict_of(row["raw"])
        if row["verdict"] is None:
            row["error"] = "unusable answer"
    except TimeoutError:
        row["error"] = "timeout"
    except (urllib.error.URLError, http.client.HTTPException, ConnectionError, ValueError) as e:
        if isinstance(getattr(e, "reason", None), TimeoutError):
            row["error"] = "timeout"
        else:
            raise ServerGone(f"{type(e).__name__}: {e}") from e
    row["seconds"] = round(time.perf_counter() - t0, 1)
    return row


def questions(cases: list) -> list:
    """[(case, input)]: both inputs of a case follow each other, and which one is first alternates."""
    out = []
    for i, c in enumerate(cases):
        out += [(c, x) for x in (("without", "with") if i % 2 == 0 else ("with", "without"))]
    return out


def check_model() -> str:
    found = {m["name"]: m["digest"] for m in post("/api/tags", None, 30)["models"]}
    if found.get(MODEL) != DIGEST:
        raise SystemExit(f"{MODEL} has digest {found.get(MODEL)}, the protocol fixes {DIGEST}")
    return post("/api/version", None, 30)["version"]


def frozen_ok() -> None:
    want = json.loads(build_set.MANIFEST.read_text(encoding="utf-8"))["files"]
    for path in build_set.FILES.values():
        if hashlib.sha256(build_set.read(path).encode()).hexdigest() != want[path.name]:
            raise SystemExit(f"{path.name} is not the frozen file")


def run(which: str, name: str, out: Path) -> dict:
    cases = json.loads(build_set.FILES[which].read_text(encoding="utf-8"))["cases"]
    state = run_eval.git_state()
    if out.exists():
        doc = json.loads(out.read_text(encoding="utf-8"))
        if doc["complete"]:
            raise SystemExit(f"{out.name} is complete; it is never run again")
        if doc["prompt_sha256"] != prompts.sha(name):
            raise SystemExit("the prompt changed since this run began")
    else:
        doc = {"purpose": "THE ONE SCORED RUN" if which == "scored" else "DEVELOPMENT RUN. Does not count for any claim.",
               "set": which, "prompt": name, "prompt_sha256": prompts.sha(name), "model": MODEL, "digest": DIGEST, "options": OPTIONS,
               "timeout_seconds": TIMEOUT, "ollama": None, "hardware": run_eval.hardware(), "sessions": [], "complete": False, "rows": []}
    doc["ollama"] = check_model()
    doc["sessions"].append({"started": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                            "answers_before": len(doc["rows"]), **state})

    def save():
        tmp = out.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        tmp.replace(out)

    out.parent.mkdir(exist_ok=True)
    save()
    post("/api/generate", {"model": MODEL, "options": OPTIONS, "keep_alive": "60m"}, 1800)  # loads the model, asks nothing
    todo = questions(cases)
    for n, (c, given) in enumerate(todo[len(doc["rows"]):], len(doc["rows"]) + 1):
        row = {"case_id": c["case_id"], "pair": c["pair"], "rule": c["rule"], "label": c["label"], "history": c["history"],
               "arguable": bool(c["arguable"]), "input": given}
        row.update(ask(prompts.prompt(name, c, given == "with")))
        doc["rows"].append(row)
        save()
        print(f"{n}/{len(todo)} {row['seconds']}s {row['error'] or ''}", flush=True)  # no verdicts while it runs
    doc["complete"] = True
    save()
    return doc


def dev_file(name: str) -> Path:
    return RESULTS / f"dev_{name}.json"


def rank(name: str, rows: list) -> tuple:
    """The fixed order: pairs right over both inputs, then cases right, then the earlier candidate."""
    s = statistic.summary(rows, sorted({r["pair"] for r in rows}))
    return (s["with"]["pairs_right"] + s["without"]["pairs_right"], s["with"]["cases_right"] + s["without"]["cases_right"], -int(name[1:]))


def choose() -> str:
    if CHOSEN.exists():
        raise SystemExit("the prompt is already chosen")
    table = {}
    for name in prompts.CANDIDATES:
        doc = json.loads(dev_file(name).read_text(encoding="utf-8"))
        if not doc["complete"] or doc["prompt_sha256"] != prompts.sha(name):
            raise SystemExit(f"{name}: no complete run of this wording")
        table[name] = rank(name, doc["rows"])
    best = max(table, key=lambda n: table[n])
    CHOSEN.write_text(json.dumps({"prompt": best, "sha256": prompts.sha(best),
                                  "pairs_and_cases_right_over_both_inputs": {n: t[:2] for n, t in table.items()}}, indent=1) + "\n",
                      encoding="utf-8", newline="\n")
    return best


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["choose"]:
        print("chosen:", choose())
        return 0
    frozen_ok()
    if args[:1] == ["dev"] and args[1:] and args[1] in prompts.CANDIDATES and not CHOSEN.exists():
        run("dev", args[1], dev_file(args[1]))
        return 0
    if args == ["scored"]:
        chosen = json.loads(CHOSEN.read_text(encoding="utf-8"))
        if chosen["sha256"] != prompts.sha(chosen["prompt"]):
            raise SystemExit("the prompt is not the frozen one")
        out = RESULTS / "scored.json"
        if not out.exists() and run_eval.git_state()["git_dirty"] is not False:
            raise SystemExit("the scored run starts from a clean commit only")
        run("scored", chosen["prompt"], out)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ServerGone as gone:
        sys.exit(f"no answer from the server, nothing recorded for this question; run the same command again: {gone}")
