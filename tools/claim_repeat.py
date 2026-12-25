"""Judge a repeated measurement against the pass marks written in its row of docs/claims.yml.

    python tools/claim_repeat.py ROW PATH      # exit 1 = the claim is broken on this run
    python tools/claim_repeat.py --self-test   # every judge goes red on a bad or missing result (no Docker)

PATH is what the row's job produced (see .github/workflows/claim-repeats-*.yml). The marks are numbers under
`repeat: marks:` in the row; they were written before the first run and are read from there, never from here.
A missing file, an empty run or a missing number is red: the measurement scripts may exit 0 without measuring.

The numbers are those of the machine the job ran on. They are never put next to the laptop or cloud numbers.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

import yaml

ROOT = Path(__file__).resolve().parent.parent


def need(cond: object, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def load(path: Path) -> Any:
    need(path.is_file(), f"no result file {path.name}: nothing was measured")
    return json.loads(path.read_text(encoding="utf-8"))


def zero_infra(path: Path, m: dict) -> str:
    runs = load(path)["runs"]
    real = [r for r in runs if r.get("profile") == "realistic"]
    out = []
    for stage, key in (("stage-ws2", "normalize_eps_min"), ("stage-ws4", "detect_eps_min")):
        got = sorted(r["events_per_s"] for r in real if r["scenario"] == stage)
        need(got, f"no {stage} run")
        median = got[len(got) // 2]
        need(median >= m[key], f"{stage}: {median:.0f} events/s, mark {m[key]}")
        out.append(f"{stage} {median:.0f}/s")
    paced = [r for r in real if r["scenario"] == "e2e" and r["offered_eps"] == m["end_to_end_eps"]]
    need(paced and all(r["sustained"] and not r["dropped"] for r in paced),
         f"{m['end_to_end_eps']} events/s end to end was not sustained without drops")
    rss = max(r["peak_rss_mb"] for r in real)
    need(rss <= m["peak_rss_mb_max"], f"peak memory {rss:.0f} MB, mark {m['peak_rss_mb_max']}")
    return ", ".join(out) + f", {m['end_to_end_eps']}/s held, {rss:.0f} MB"


def soak(path: Path, m: dict) -> str:
    """``path`` is the harness's --out prefix: <path>.json, and <path>.stored.json (OpenSearch's _count of events-*)."""
    run = load(Path(f"{path}.json"))
    s = run.get("soak") or {}
    need(s, "the run has no soak")
    need(s["offered_eps"] == m["offered_eps"] and s["minutes"] >= m["minutes"],
         f"soak was {s['offered_eps']}/s for {s['minutes']} min, the row says {m['offered_eps']}/s, {m['minutes']} min")
    for key in ("ws4_detect_eps", "os_events_docs_per_s"):
        need(s.get(key) is not None and s[key] >= m["eps_min"], f"{key} {s.get(key)}, mark {m['eps_min']}")
    need(s.get("post_drain_seconds") is not None, "the backlog did not drain after the soak")
    need(s.get("lag_end") is not None and s["lag_end"] <= m["lag_end_max"],
         f"backlog at the end {s.get('lag_end')}, mark {m['lag_end_max']}")
    sent = run["total_events_sent"]  # the ramp step in front of the soak counts too
    stored = load(Path(f"{path}.stored.json"))["count"]
    need(sent - stored <= m["lost_max"], f"{sent - stored} of {sent} events not stored, mark {m['lost_max']}")
    return f"{s['offered_eps']}/s for {s['minutes']:.0f} min: stored {stored} of {sent}"


def envelope(path: Path, m: dict) -> str:
    """``path`` is the envelope.json of tools/capacity_envelope.py."""
    e = load(path)
    missing = [r for r in m["held_rates"] if r not in e.get("held_rates", [])]
    need(not missing, f"rates not held: {missing}; held {e.get('held_rates')}")
    ws8 = e.get("ws8_soak") or {}
    need(ws8.get("offered_eps") == m["soak_eps"] and ws8.get("verdict") == "KEPT UP",
         f"soak {ws8.get('offered_eps')}/s: {ws8.get('verdict')}")
    return f"held {e['held_rates']}, soak {m['soak_eps']}/s kept up"


def sealer(path: Path, m: dict) -> str:
    """``path`` is the captured output of test_tile_store.py --bench-docs runs."""
    need(path.is_file(), "no output file: nothing was measured")
    worst: dict[int, float] = {}
    for n, rest in re.findall(r"^\[bench-docs\] (\d+) leaves(.*)$", path.read_text(encoding="utf-8"), re.M):
        need("verify ok" in rest, f"verify did not succeed at {n} leaves")
        cpu = [float(x) for x in re.findall(r"(?:verify ok|full open) \(cpu ([\d.]+) s", rest)]
        need(cpu, f"no CPU time at {n} leaves")
        worst[int(n)] = max(worst.get(int(n), 0.0), *cpu)
    out = []
    for n, limit in ((100_000, m["cpu_s_max_100k"]), (1_000_000, m["cpu_s_max_1m"])):
        need(n in worst, f"no run with {n} leaves")
        need(worst[n] <= limit, f"{n} leaves: {worst[n]} s CPU, mark {limit} s")
        out.append(f"{n} leaves {worst[n]} s")
    return ", ".join(out)


def homelab(path: Path, m: dict) -> str:
    """``path`` is the .jsonl of one outage_buffer.py run."""
    need(path.is_file(), "no run file: nothing was measured")
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]
    start: dict = next((r for r in rows if r["kind"] == "start"), {})
    need(start and start["args"]["rate"] == m["rate"] and start["args"]["chars"] == m["chars"],
         "the run is not the one the row names (rate, message length)")
    first: dict = next((r for r in rows if r["kind"] == "first_refusal"), {})
    need(first, "Redis never refused a write: the run did not fill it")
    need(first["since_down"] >= m["seconds_min"],
         f"refused after {first['since_down'] / 60:.1f} min, mark {m['seconds_min'] / 60:.1f} min")
    return f"first refusal {first['since_down'] / 60:.1f} min after OpenSearch stopped"


def demo(path: Path, m: dict) -> str:
    """``path`` is the .json of demo_timing.py."""
    seen = {e.get("ev"): e["s"] for e in load(path).get("console", []) if "ev" in e}
    for ev, key in (("opened-alarm-row", "opened_s_max"), ("left-open-alarm-row", "left_open_s_max")):
        need(ev in seen, f"no alarm row ({ev}) in the console")
        need(seen[ev] <= m[key], f"{ev} after {seen[ev]} s, mark {m[key]} s")
    return f"alarm on a new page after {seen['opened-alarm-row']} s, on an open one {seen['left-open-alarm-row']} s"


def _category(cell: str) -> str:
    if cell == "-":
        return "-"
    got, sent = (int(x) for x in cell.split(" of "))
    return "all" if got == sent else "none" if got == 0 else "some"


def outage(path: Path, m: dict) -> str:
    """``path`` is a folder with outage-refused.json and outage-dropped.json of tools/shipping_proof.py. Counts vary
    with timing, so each case and phase must land in the same class as the committed run: all, some or none."""
    sys.path.insert(0, str(ROOT / "tools"))
    import shipping_proof as sp  # noqa: PLC0415
    checked = 0
    for name in m["runs"]:
        new = {r["case"]: r for r in load(path / f"{name}.json")["results"]}
        old = {r["case"]: r for r in load(ROOT / "docs" / "reports" / "shipping-proof" / f"{name}.json")["results"]}
        need(set(old) <= set(new), f"{name}: cases missing: {sorted(set(old) - set(new))}")
        for case, was in old.items():
            for phase in ("before", "down", "stopped", "down after restart", "after", "later"):
                a, b = _category(sp.count(was, phase)), _category(sp.count(new[case], phase))
                need(a == b, f"{name}, {case}, {phase}: recorded {a}, now {b} ({sp.count(new[case], phase)})")
                checked += 1
    return f"{checked} case phases as recorded"


def shipper_checks(path: Path, m: dict) -> str:
    """``path`` is a folder with the recipes.json / relay.json of tools/shipping_proof.py: every check true."""
    total = 0
    for name, want in m["cases"].items():
        results = load(path / f"{name}.json")["results"]
        need(len(results) >= want, f"{name}: {len(results)} cases ran, mark {want}")
        for r in results:
            bad = [k for k, v in r.get("checks", {}).items() if not v]
            need(not bad, f"{name}, {r.get('case') or r.get('config')}: failed {bad}")
            total += len(r.get("checks", {}))
    need(total, "no check ran")
    return f"{total} checks true"


JUDGES: dict[str, Callable[[Path, dict], str]] = {
    "perf-zero-infra": zero_infra, "perf-live": soak, "perf-measured-capacity": soak, "perf-ci-envelope": envelope,
    "sealer-verify-time-linux": sealer, "homelab-outage-buffer": homelab, "try-make-demo": demo,
    "testing-paths": demo, "shipping-outage-delivery": outage, "shipping-live-runs": shipper_checks,
    "shipping-second-pass": shipper_checks,
}


def marks(row: str, root: Path = ROOT) -> dict:
    doc = yaml.safe_load((root / "docs" / "claims.yml").read_text(encoding="utf-8"))
    m = next(c for c in doc["claims"] if c["id"] == row).get("repeat", {}).get("marks")
    need(m, f"row {row} has no pass marks")
    return m


def judge(row: str, path: Path) -> tuple[bool, str]:
    try:
        return True, JUDGES[row](path, marks(row))
    except (AssertionError, KeyError, ValueError, TypeError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def self_test() -> int:
    """One good and one bad result per judge, built from the row's own marks; plus a missing result."""
    bad: list[str] = []

    def both(row: str, write: Callable[[Path, bool], Path]) -> None:
        for good in (True, False):
            with tempfile.TemporaryDirectory() as d:
                ok, msg = judge(row, write(Path(d), good))
                if ok is not good:
                    bad.append(f"{row}: a {'good' if good else 'bad'} result came out {'green' if ok else 'red'}: {msg}")
        with tempfile.TemporaryDirectory() as d:
            if judge(row, Path(d) / "nothing")[0]:
                bad.append(f"{row}: a missing result came out green")

    def dump(path: Path, doc: Any) -> Path:
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def z(d: Path, good: bool) -> Path:
        m = marks("perf-zero-infra")
        k = 1.0 if good else 0.9
        runs = [{"profile": "realistic", "scenario": s, "events_per_s": m[key] * k, "peak_rss_mb": 50}
                for s, key in (("stage-ws2", "normalize_eps_min"), ("stage-ws4", "detect_eps_min"))]
        runs.append({"profile": "realistic", "scenario": "e2e", "offered_eps": m["end_to_end_eps"], "sustained": True,
                     "dropped": 0, "peak_rss_mb": 50})
        return dump(d / "z.json", {"runs": runs})

    def s(row: str) -> Callable[[Path, bool], Path]:
        def write(d: Path, good: bool) -> Path:
            m = marks(row)
            sent = int(m["offered_eps"] * 60 * m["minutes"])
            dump(d / "r.json", {"total_events_sent": sent, "soak": {
                "offered_eps": m["offered_eps"], "minutes": m["minutes"], "events_sent": sent,
                "ws4_detect_eps": m["eps_min"], "os_events_docs_per_s": m["eps_min"],
                "post_drain_seconds": 1.0, "lag_end": 0}})
            stored = sent if good else sent - m["lost_max"] - 1
            dump(d / "r.stored.json", {"count": stored})
            return d / "r"
        return write

    def env(d: Path, good: bool) -> Path:
        m = marks("perf-ci-envelope")
        return dump(d / "e.json", {"held_rates": m["held_rates"] if good else m["held_rates"][:-1],
                                   "ws8_soak": {"offered_eps": m["soak_eps"], "verdict": "KEPT UP"}})

    def seal(d: Path, good: bool) -> Path:
        m = marks("sealer-verify-time-linux")
        worst = m["cpu_s_max_1m"] + (0 if good else 1)
        line = "[bench-docs] {} leaves, 1 per document: verify ok (cpu {} s, wall 1 s); full open (cpu 1.0 s, wall 1 s)"
        (d / "s.txt").write_text(line.format(100000, 1.0) + "\n" + line.format(1000000, worst) + "\n", encoding="utf-8")
        return d / "s.txt"

    def home(d: Path, good: bool) -> Path:
        m = marks("homelab-outage-buffer")
        rows = [{"kind": "start", "args": {"rate": m["rate"], "chars": m["chars"]}},
                {"kind": "first_refusal", "since_down": m["seconds_min"] - (0 if good else 1)}]
        (d / "h.jsonl").write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
        return d / "h.jsonl"

    def dem(row: str) -> Callable[[Path, bool], Path]:
        def write(d: Path, good: bool) -> Path:
            m = marks(row)
            return dump(d / "d.json", {"console": [
                {"ev": "opened-alarm-row", "s": m["opened_s_max"] + (0 if good else 1)},
                {"ev": "left-open-alarm-row", "s": m["left_open_s_max"]}]})
        return write

    def committed(row: str) -> Callable[[Path, bool], Path]:
        def write(d: Path, good: bool) -> Path:
            m = marks(row)
            for name in m.get("runs") or m["cases"]:
                doc = json.loads((ROOT / "docs" / "reports" / "shipping-proof" / f"{name}.json").read_text("utf-8"))
                if not good:
                    doc["results"] = doc["results"][1:]
                dump(d / f"{name}.json", doc)
            return d
        return write

    # one failed check, or one case where nothing arrived, is red too (not only a case that did not run)
    for row, name in (("shipping-live-runs", "recipes"), ("shipping-outage-delivery", "outage-refused")):
        with tempfile.TemporaryDirectory() as d:
            folder = committed(row)(Path(d), True)
            doc = load(folder / f"{name}.json")
            if name == "recipes":
                first = next(r for r in doc["results"] if r.get("checks"))
                first["checks"][next(iter(first["checks"]))] = False
            else:
                for phase in doc["results"][0]["phases"].values():  # one case: nothing arrives any more
                    phase["arrived_s"] = [None] * len(phase["sent_s"])
            dump(folder / f"{name}.json", doc)
            if judge(row, folder)[0]:
                bad.append(f"{row}: a changed result in {name}.json came out green")
    both("perf-zero-infra", z)
    both("perf-live", s("perf-live"))
    both("perf-measured-capacity", s("perf-measured-capacity"))
    both("perf-ci-envelope", env)
    both("sealer-verify-time-linux", seal)
    both("homelab-outage-buffer", home)
    both("try-make-demo", dem("try-make-demo"))
    both("testing-paths", dem("testing-paths"))
    for row in ("shipping-outage-delivery", "shipping-live-runs", "shipping-second-pass"):
        both(row, committed(row))
    for line in bad:
        print(f"[FAIL] {line}")
    if not bad:
        print(f"[OK] claim repeat judges: {len(JUDGES)} rows, each green on a good result, red on a bad and a missing one")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("row", nargs="?", choices=sorted(JUDGES))
    ap.add_argument("path", nargs="?", type=Path)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.row or not a.path:
        ap.error("give ROW and PATH, or --self-test")
    ok, msg = judge(a.row, a.path)
    print(f"[{'OK' if ok else 'FAIL'}] {a.row}: {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
