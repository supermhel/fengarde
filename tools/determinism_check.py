"""Nightly Layer C determinism (roadmap D13): run the seeded stub twice and name what differs.

Two separate processes run ``eval/adversarial/adversary_c.py`` with the same seed. They get
different ``PYTHONHASHSEED`` values, and the second grades the cases in reverse order, so a grade
that depends on what was graded ahead of it shows up. Compared field for field, per case: the grading
summary, and the raw data behind it, with list order and no field left out: every parsed OCSF event (as
parsed, and again after detection, whether or not it raised an alert), the fired detections, every alert,
and every incident the correlator emitted. The LLM mode is stochastic and is not compared.

This file is under tools/ on purpose: eval/adversarial/*.py is an input of the ratchet fingerprint.

Run: python tools/determinism_check.py
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ADVERSARIAL = Path(__file__).resolve().parents[1] / "eval" / "adversarial"
RUNS = (("1", "forward"), ("2", "reverse"))
KINDS = ("events", "processed", "detections", "alerts", "incidents")


def _snapshot(value: Any) -> Any:
    """A JSON copy taken at once, so later mutation of the object cannot change what is compared."""
    return json.loads(json.dumps(value, default=lambda o: sorted(o, key=repr) if isinstance(o, (set, frozenset))
                                 else repr(o)))


def _capture(adversary: Any) -> None:
    """Make every graded case carry the raw events, detections, alerts and incidents it was graded from."""
    import report
    import scenario

    raw: dict[str, list] = {}

    def spy(owner: Any, name: str, kind: str, take: Any = lambda out: out) -> None:
        real = getattr(owner, name)

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            out = real(*args, **kwargs)
            raw[kind].append(_snapshot(take(out)))
            return out

        setattr(owner, name, wrapper)

    spy(scenario, "run_chain", "events", lambda result: [e.event for e in result.events])
    spy(report, "_fire_alerts", "processed", lambda out: out[0])      # called for every parsed event
    spy(report, "_real_detection", "detections")
    spy(report, "_build_chain_alerts", "alerts")
    load_ws8 = report._ensure_ws8      # loaded late on purpose (module-name trap in report.py)
    wrapped: list = []

    def ensure_ws8() -> Any:
        ws8 = load_ws8()
        if not wrapped:
            spy(ws8.Correlator, "ingest_alert", "incidents")
            wrapped.append(ws8)
        return ws8

    report._ensure_ws8 = ensure_ws8
    grade = adversary._grade_composition

    def graded(*args: Any, **kwargs: Any) -> dict:
        raw.update({kind: [] for kind in KINDS})
        row = grade(*args, **kwargs)
        return {**row, "raw": dict(raw)}

    adversary._grade_composition = graded


def run_one(order: str, seed: int, out: Path, adversary_dir: Path) -> None:
    """One run of the stub in this process. The cases are listed in the same order both times."""
    sys.path.insert(0, str(adversary_dir))
    import adversary_c

    if hasattr(adversary_c, "_grade_composition"):
        _capture(adversary_c)
    draw = adversary_c._stub_compositions
    if order == "reverse":
        adversary_c._stub_compositions = lambda *a, **k: draw(*a, **k)[::-1]
    doc = adversary_c.run(seed, llm=False, out=out)
    if order == "reverse":
        doc["cases"] = doc["cases"][::-1]
    out.write_text(json.dumps(doc), encoding="utf-8")


def differences(left: Any, right: Any, path: str = "") -> list[str]:
    """One line per place where the two JSON documents differ."""
    if isinstance(left, dict) and isinstance(right, dict):
        out: list[str] = []
        for key in sorted(set(left) | set(right)):
            where = f"{path}.{key}" if path else str(key)
            if key not in left or key not in right:
                out.append(f"{where}: only in run {'1' if key in left else '2'}")
            else:
                out += differences(left[key], right[key], where)
        return out
    if isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
        return [line for i, (a, b) in enumerate(zip(left, right))
                for line in differences(a, b, f"{path}[{i}]")]
    # Compare the JSON text, so that 1 / 1.0 / true stay different values.
    a, b = json.dumps(left, sort_keys=True), json.dumps(right, sort_keys=True)
    return [] if a == b else [f"{path}: run 1 = {a[:200]} | run 2 = {b[:200]}"]


def check(seed: int = 7, adversary_dir: Path = ADVERSARIAL) -> tuple[int, list[str]]:
    """(number of cases compared, differences). Raises when a run fails."""
    docs = []
    with tempfile.TemporaryDirectory(prefix="determinism-") as tmp:
        for hash_seed, order in RUNS:
            out = Path(tmp) / f"run{hash_seed}.json"
            done = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--worker", order, "--seed", str(seed),
                 "--out", str(out), "--adversary-dir", str(adversary_dir)],
                env={**os.environ, "PYTHONHASHSEED": hash_seed},
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            if done.returncode != 0 or not out.is_file():
                raise RuntimeError(f"run {hash_seed} failed (exit {done.returncode}): {done.stderr[-800:]}")
            docs.append(json.loads(out.read_text(encoding="utf-8")))
    cases = docs[0].get("cases") or []
    if adversary_dir.resolve() == ADVERSARIAL:
        for kind in KINDS:
            if cases and not any(out for case in cases for out in case.get("raw", {}).get(kind, [])):
                raise RuntimeError(f"no raw {kind[:-1]} was captured in any case, so none was compared")
    return len(cases), differences(docs[0], docs[1])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--adversary-dir", type=Path, default=ADVERSARIAL, help=argparse.SUPPRESS)
    ap.add_argument("--worker", choices=("forward", "reverse"), help=argparse.SUPPRESS)
    ap.add_argument("--out", type=Path, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.worker:
        run_one(args.worker, args.seed, args.out, args.adversary_dir)
        return 0
    try:
        cases, diffs = check(args.seed, args.adversary_dir)
    except (RuntimeError, ValueError) as exc:
        print(f"[FAIL] determinism: {exc}")
        return 1
    if not cases:
        print("[FAIL] determinism: the runs produced no case, so nothing was compared")
        return 1
    if diffs:
        for line in diffs[:100]:
            print(f"[FAIL] determinism: {line}")
        print(f"[FAIL] determinism: {len(diffs)} difference(s) between two runs with seed {args.seed}")
        return 1
    print(f"[OK] determinism: two runs with seed {args.seed} are equal over {cases} case(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
