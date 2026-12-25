"""Claims whose run CI cannot repeat: compute their numbers again from the committed raw files.

    python tools/test_claim_records.py

Each case reads the sentence (docs/claims.yml and the page it quotes), computes the same numbers from the files the
run left in the repository, and fails when text, raw file and report disagree. The second half of the run changes one
number at a time in a copy of those files and demands that the case goes red.

WHAT A GREEN RUN DOES NOT PROVE: that the run would give the same result today, on this code or another machine, or
that the raw files were produced the way the report says. Only the network-recording case runs today's code on the
recorded input (eval/real/storyline_gate.py on the committed archive).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Callable

import yaml

import md_tables

ROOT = Path(__file__).resolve().parents[1]
CLAIMS = "docs/claims.yml"
SIZING = "docs/guides/sizing.md"
RAW = "benchmark/raw/"
#: name -> (function, rows, inputs, mutations)
CASES: dict[str, tuple[Callable[[Path], None], tuple[str, ...], list[str], list[tuple[str, str, str]]]] = {}


def case(rows: tuple[str, ...], inputs: list[str], mutations: list[tuple[str, str, str]]):
    """``mutations``: (file, old, new), or ("row:<id>.<field>", old, new) for a field of docs/claims.yml."""
    def add(fn):
        CASES[fn.__name__] = (fn, rows, [CLAIMS, *inputs], mutations)
        return fn
    return add


def _one(text: str) -> str:
    return " ".join(text.split())


def _text(root: Path, rel: str) -> str:
    return _one((root / rel).read_text(encoding="utf-8"))


def _json(root: Path, rel: str):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def _row(root: Path, rid: str) -> dict:
    return next(r for r in yaml.safe_load((root / CLAIMS).read_text(encoding="utf-8"))["claims"] if r["id"] == rid)


def _field(root: Path, rid: str, field: str = "claim") -> str:
    return _one(str(_row(root, rid)[field]))


def _says(where: str, text: str, *phrases: str) -> None:
    for p in phrases:
        assert p in text, f"{where} does not say {p!r} (computed from the raw files)"


def _found(pattern: str, text: str) -> str:
    m = re.search(pattern, text)
    assert m, f"no match for {pattern!r} in {text[:200]!r}"
    return m.group(1)


def _floor100(x: float) -> str:
    return f"{int(x // 100 * 100):,}"


# ---------------------------------------------------------------------------- AI triage
RESULTS = "eval/llm_triage/results/"
RUNS = {"qwen2.5:3b": "2026-10-28.json", "qwen2.5:7b": "2026-10-28_qwen2.5-7b.json",
        "llama3.1:8b": "2026-12-02_llama3.1-8b.json", "qwen2.5:14b": "2026-12-24_qwen2.5-14b.json"}


def _model_runs(root: Path, model: str) -> dict:
    """"production" / "direct" -> the counts, taken from the per-case rows (not from the stored metrics)."""
    out: dict = {}
    for run in _json(root, RESULTS + RUNS[model])["runs"]:
        rows = run["rows"]
        right = sum(r["pred"] == r["label"] for r in rows)
        abstain = sum(r["pred"] == "needs_review" for r in rows)
        got = {"n": len(rows), "right": right, "abstain": abstain, "error": sum(bool(r["error"]) for r in rows),
               "stub": sum(r["engine"] == "stub" for r in rows),
               "benign_attacks": sum(r["label"] == "true_positive" and r["pred"] == "false_positive" for r in rows),
               "attacks": sum(r["label"] == "true_positive" for r in rows)}
        assert round(run["metrics"]["accuracy"] * len(rows)) == right, f"{model}: stored accuracy is not its rows"
        out["stub" if run["model"] is None else "direct" if run["direct"] else "production"] = got
    return out


@case(("why-ai-quality", "cap-ai-triage"),
      [RESULTS + f for f in RUNS.values()] + ["README.md", "docs/guides/capabilities.md"],
      [("README.md", "`qwen2.5:3b` got 1 right", "`qwen2.5:3b` got 2 right"),
       ("docs/guides/capabilities.md", "on 5 and 6 of 54", "on 9 and 6 of 54"),
       ("row:why-ai-quality.note", "7 and 9 of 54", "8 and 9 of 54"),
       ("row:why-ai-quality.status", "FAIL", "PASS"),
       (RESULTS + "2026-12-24_qwen2.5-14b.json", '"pred": "needs_review"', '"pred": "true_positive"'),
       ("row:cap-ai-triage.claim", "all four models", "all five models")])
def ai_triage_miss_the_bar(root: Path) -> None:
    runs = {m: _model_runs(root, m) for m in RUNS}
    n = {r["n"] for v in runs.values() for r in v.values()}
    assert n == {54}, n
    malicious = runs["qwen2.5:3b"]["stub"]["attacks"]
    stub = runs["qwen2.5:3b"]["stub"]["right"]
    cleared = [m for m, v in runs.items()
               if (d := v.get("direct", v["production"]))["right"] > max(stub, malicious) and d["abstain"] < 0.2 * 54
               and d["error"] < 0.05 * 54 and d["stub"] == 0]
    for rid in ("why-ai-quality", "cap-ai-triage"):
        assert (_row(root, rid)["status"] == "FAIL") == (not cleared), f"{rid}: bar cleared by {cleared}"
    words = {4: "four"}
    _says("row cap-ai-triage", _field(root, "cap-ai-triage"), f"all {words[len(RUNS) - len(cleared)]} models measured miss the bar")
    d8, p8 = runs["llama3.1:8b"]["direct"], runs["llama3.1:8b"]["production"]
    b14, p14 = runs["qwen2.5:14b"]["direct"], runs["qwen2.5:14b"]["production"]
    r3, r7 = runs["qwen2.5:3b"]["direct"]["right"], runs["qwen2.5:7b"]["production"]["right"]  # 7b: one model run
    _says("README.md", _text(root, "README.md"), f"`qwen2.5:3b` got {r3} right", f"`qwen2.5:7b` {r7}",
          f"`llama3.1:8b` {p8['right']} and {d8['right']}", f"abstained on {b14['abstain']} of the 54", f"gets {malicious}")
    _says("capabilities.md", _text(root, "docs/guides/capabilities.md"), f"`qwen2.5:3b` was right on {r3} of 54",
          f"`qwen2.5:7b` on {r7} of 54", f"right on {p8['right']} and {d8['right']} of 54",
          f"{p8['benign_attacks']} and {d8['benign_attacks']} of the {malicious} real attacks",
          f"right on {p14['right']} and {b14['right']} of 54", f"abstained on {p14['abstain']} and {b14['abstain']} of 54")
    note = _field(root, "why-ai-quality", "note")
    _says("row why-ai-quality", note, f"qwen2.5:3b {r3} of 54", f"qwen2.5:7b {r7} of 54",
          f"llama3.1:8b {p8['right']} and {d8['right']} of 54", f"qwen2.5:14b {p14['right']} and {b14['right']} of 54",
          f"the stub ({stub}/54)", f"always-malicious ({malicious}/54)")


# ---------------------------------------------------------------------------- zero-infra speed
ZERO = [RAW + "zero-infra-2026-12-24-cloud.json", RAW + "zero-infra-2026-12-24-cloud-run2.json"]


@case(("perf-zero-infra",), [*ZERO, SIZING],
      [("row:perf-zero-infra.claim", "~12,800 ev/s normalize", "~13,800 ev/s normalize"),
       ("row:perf-zero-infra.claim", "2,000 ev/s end to end", "3,000 ev/s end to end"),
       (SIZING, "13,315 / 12,816", "13,315 / 12,916"),
       (SIZING, "98.0 / 97.8 MB", "88.0 / 97.8 MB"),
       (ZERO[1], "12816.0", "11816.0")])
def zero_infra_speed(root: Path) -> None:
    runs = [_json(root, f) for f in ZERO]

    def pick(doc, scenario, profile="realistic", offered=None):
        return [r for r in doc["runs"] if (r["profile"], r["scenario"], r.get("offered_eps")) == (profile, scenario, offered)]

    def med(doc, scenario, key="events_per_s", **kw):
        return statistics.median(r[key] for r in pick(doc, scenario, **kw))

    ws2 = [med(d, "stage-ws2") for d in runs]
    ws4 = [med(d, "stage-ws4") for d in runs]
    paced = [r for d in runs for r in pick(d, "e2e", offered=2000)]
    top = max(x for d in runs for x in d["meta"]["params"]["rates"])
    assert len(paced) == 6 and all(r["sustained"] for r in paced) and top == 2000, "2,000 ev/s was not held by all"
    mem = [max(r["peak_rss_mb"] for r in d["runs"] if r["profile"] == "realistic") for d in runs]
    rules = {r["rules"] for d in runs for r in pick(d, "stage-ws4")}
    assert len(rules) == 1 and max(mem) < 100
    claim = _field(root, "perf-zero-infra")
    _says("row perf-zero-infra", claim, f"{rules.pop()} rules", f"~{_floor100(min(ws2))} ev/s normalize",
          f"~{_floor100(min(ws4))} ev/s detect", f"{top:,} ev/s end to end for {int(paced[0]['wall_s'] + 0.5)} s",
          f"<100 MB for {runs[0]['meta']['params']['n']:,} events")
    table = {r[0]: r[1] for t in md_tables.tables((root / SIZING).read_text(encoding="utf-8"))
             if t.header[0].startswith("Zero-infra") for r in t.rows}
    cell = lambda start: next(v for k, v in table.items() if k.startswith(start))  # noqa: E731
    _says("sizing.md, normalize", cell("WS-2 normalize"), f"~{_floor100(min(ws2))} (slower median): {ws2[0]:,.0f} / {ws2[1]:,.0f}")
    _says("sizing.md, detect", cell("WS-4 detect"), f"~{_floor100(min(ws4))} (slower median): {ws4[0]:,.0f} / {ws4[1]:,.0f}")
    ceiling = [med(d, "e2e", "achieved_eps", offered="max") for d in runs]
    allrep = [r["achieved_eps"] for d in runs for r in pick(d, "e2e", offered="max")]
    half_up = lambda x: f"{math.floor(x + 0.5):,}"  # noqa: E731
    _says("sizing.md, unpaced", cell("End to end, unpaced"),
          f"{half_up(ceiling[0])} / {half_up(ceiling[1])} events/s", f"{half_up(min(allrep))}-{half_up(max(allrep))}")
    _says("sizing.md, memory", cell("Peak resident"), f"<100 MB: {mem[0]:.1f} / {mem[1]:.1f} MB")


# ---------------------------------------------------------------------------- CI runner envelope
ENV = [RAW + f"ci-envelope-2026-12-03-run{i}{s}.json" for i in (1, 2) for s in ("", ".envelope")]


@case(("perf-ci-envelope",), [*ENV, SIZING],
      [("row:perf-ci-envelope.claim", "held 100-800", "held 100-900"),
       ("row:perf-ci-envelope.claim", "held through 1,200", "held through 1,400"),
       (SIZING, "fell behind at\n1,600", "fell behind at\n1,800"),
       (ENV[0], '"os_events_docs_per_s": 802.4', '"os_events_docs_per_s": 602.4')])
def ci_envelope(root: Path) -> None:
    held, behind, soak = [], [], []
    for i in (1, 2):
        run = _json(root, RAW + f"ci-envelope-2026-12-03-run{i}.json")
        env = _json(root, RAW + f"ci-envelope-2026-12-03-run{i}.envelope.json")
        ok = []
        for s in run["steps"]:  # the row's own rule: >= 95 % indexed and under one second of input waiting
            if s["os_events_docs_per_s"] >= 0.95 * s["offered_eps"] and s["raw_lag_end"] + s["norm_lag_end"] < s["offered_eps"]:
                ok.append(s["offered_eps"])
            else:
                break
        assert ok == env["held_rates"], f"run {i}: the steps give {ok}, the envelope file {env['held_rates']}"
        held.append(ok)
        behind.append(next((s["offered_eps"] for s in run["steps"] if s["offered_eps"] > ok[-1]), None))
        s = run["soak"]
        assert s["os_events_docs_per_s"] >= 0.95 * s["offered_eps"] and env["ws8_soak"]["verdict"] == "KEPT UP"
        soak.append((s["offered_eps"], int(env["ws8_soak"]["minutes"])))
    assert soak[0] == soak[1] and behind[0] is None
    rate, minutes = soak[0]
    lo, hi = held[0][0], held[0][-1]
    _says("row perf-ci-envelope", _field(root, "perf-ci-envelope"), f"held {lo}-{hi} events/s",
          f"held through {held[1][-1]:,} and fell behind at {behind[1]:,}", f"a {minutes}-minute {rate} events/s soak held on both")
    _says("sizing.md", _text(root, SIZING), f"whole {lo}-{hi} events/s ramp, the other held through {held[1][-1]:,} "
          f"events/s and fell behind at {behind[1]:,}", f"A {minutes}-minute soak at {rate} events/s held on both")


# ---------------------------------------------------------------------------- laptop live stack
SOAK100, SOAK150, SOAK500, RAMP = (RAW + n for n in (
    "live-soak-alerts-ws4x3-2026-10-28", "live-soak-lua-cap-r1-2026-10-29", "live-soak-idle-500-2026-10-29",
    "live-ramp-lua-cap-ws4x3-2026-10-29"))


def _soak(root: Path, base: str) -> dict:
    """One soak, with what the samples show: events that reached the store, and the replicas that ran."""
    soak = _json(root, base + ".json")["soak"]
    samples = [json.loads(x) for x in (root / (base + ".samples.jsonl")).read_text(encoding="utf-8").splitlines()]
    soaking = [s for s in samples if s["phase"] == "soak"]
    before = next(s for s in samples if s["produced"] == 0 and s.get("events_docs") is not None)
    replicas = {svc: {len(s["docker"][svc]["mem"].split("+")) for s in soaking if svc in s.get("docker", {})}
                for svc in ("ws2-normalization", "ws4-detection")}
    return {**soak, "stored": samples[-1]["events_docs"] - before["events_docs"],
            "ws2": replicas["ws2-normalization"], "ws4": replicas["ws4-detection"]}


def _no_loss(name: str, s: dict) -> None:
    assert s["events_sent"] == s["offered_eps"] * s["minutes"] * 60 + (s["events_sent"] % 100), f"{name}: rate x time"
    assert s["stored"] == s["events_sent"], f"{name}: sent {s['events_sent']}, the store grew by {s['stored']}"


LIVE_INPUTS = [b + e for b in (SOAK100, SOAK150, SOAK500) for e in (".json", ".samples.jsonl")] + [RAMP + ".json", SIZING]


@case(("perf-live", "perf-measured-capacity"), LIVE_INPUTS,
      [("row:perf-live.claim", "100 events/s with three", "200 events/s with three"),
       ("row:perf-measured-capacity.claim", "about 150 with one", "about 250 with one"),
       ("row:perf-measured-capacity.claim", "300 events/s only", "400 events/s only"),
       (SIZING, "(72,010 events)", "(73,010 events)"),
       (SIZING, "step-end lag 279", "step-end lag 179"),
       (SOAK100 + ".json", '"events_sent": 72010', '"events_sent": 72110'),
       (RAMP + ".json", '"offered_eps": 300', '"offered_eps": 350')])
def laptop_live_stack(root: Path) -> None:
    a, b, c = _soak(root, SOAK100), _soak(root, SOAK150), _soak(root, SOAK500)
    for name, s in (("100", a), ("150", b), ("500", c)):
        _no_loss(name, s)
    assert (a["ws2"], a["ws4"]) == ({1}, {3}), f"100 soak replicas {a['ws2']} {a['ws4']}"
    assert b["ws4"] == {1} and c["ws2"] == {2}, f"replicas {b['ws4']} {c['ws2']}"
    assert b["lag_end"] > 10 * b["lag_start"], "the 150 soak's lag no longer grew"
    step = _json(root, RAMP + ".json")["steps"][0]
    later = [s["os_events_docs_per_s"] for s in _json(root, RAMP + ".json")["steps"][1:]]
    assert step["os_events_docs_per_s"] >= 0.95 * step["offered_eps"] and all(x < 300 for x in later)
    m = int(a["minutes"])
    _says("row perf-live", _field(root, "perf-live"),
          f"on the order of {a['offered_eps']} events/s with three WS-4 replicas for {m} minutes")
    _says("row perf-measured-capacity", _field(root, "perf-measured-capacity"),
          f"{int(a['minutes'])} minutes without loss: {a['offered_eps']} events/s with three WS-4 replicas",
          f"about {b['offered_eps']} with one while its lag grew",
          f"{step['offered_eps']} events/s only in a {int(_json(root, RAMP + '.json')['params']['step_s'])}-second step")
    page = _text(root, SIZING)
    _says("sizing.md", page, f"({b['events_sent']:,} events)", f"({a['events_sent']:,} events)",
          f"**{step['offered_eps']} events/s held in a",
          f"step-end lag {step['lag_end']} (lag at step start {step['lag_start']})",
          f"held {a['offered_eps']} events/s for {m} minutes",
          f"held {c['offered_eps']} events/s for {int(c['minutes'])} minutes without loss",
          f"fell to {math.floor(min(later) / 5) * 5}-{math.ceil(max(later) / 5) * 5} events/s")


# ---------------------------------------------------------------------------- sealer (table: test_claim_guards.py)
SEAL = RAW + "sealer-verify-2026-12-24-cloud.txt"


@case(("sealer-verify-time-linux",), [SEAL],
      [("row:sealer-verify-time-linux.claim", "97.9 s at a million", "87.9 s at a million"),
       ("row:sealer-verify-time-linux.claim", "4.3 to 11.7 s", "4.3 to 10.7 s"),
       (SEAL, "1000000 leaves, 1 per document", "1000000 leaves, 7 per document")])
def sealer_sentence(root: Path) -> None:
    raw = (root / SEAL).read_text(encoding="utf-8")
    cpu: dict = {}
    for args, out in re.findall(r"(?m)^\$ python3 \S+ --bench-docs (.*)\n(\[bench-docs\].*)$", raw):
        cpu.setdefault(args, []).append(float(_found(r"verify ok \(cpu ([\d.]+) s", out)))
        assert out.startswith(f"[bench-docs] {args.split()[0]} leaves"), out
    at100k = [v for a, vs in cpu.items() if a.split()[0] == "100000" and "--cold" not in a for v in vs]
    (small,), million = set(cpu["1000"]), cpu["1000000"]
    assert "1 per document" in raw.split("--bench-docs 1000000\n")[1].splitlines()[0]
    _says("row sealer-verify-time-linux", _field(root, "sealer-verify-time-linux"), f"{small:.2f} s at 1,000 leaves",
          f"{min(at100k):.1f} to {max(at100k):.1f} s at 100,000", f"{million[0]:.1f} s at a million")


# ---------------------------------------------------------------------------- Windows capture: the committed aggregate
RD1 = "eval/real/rd1-grade-2026-12-10.json"


@case(("causal-real-capture", "reconstructed-real-capture"), [RD1],
      [("row:causal-real-capture.note", "(needs 40)", "(needs 4)"),
       ("row:causal-real-capture.status", "INSUFFICIENT", "PASS"),
       ("row:reconstructed-real-capture.note", "22 are gradable", "220 are gradable"),
       ("row:reconstructed-real-capture.note", "3495 of them", "3490 of them"),
       (RD1, '"Security|4688": 4060', '"Security|4688": 4061'),
       (RD1, '"verdict": "insufficient_n"', '"verdict": "pass"')])
def windows_capture_aggregate(root: Path) -> None:
    d = _json(root, RD1)
    g, facts, rec = d["causal"]["gate"], d["facts"], d["reconstructed"]
    graded = d["causal"]["graded"]
    for rid, ok in (("causal-real-capture", g["verdict"] == "pass"),
                    ("reconstructed-real-capture", rec["controls"]["all_ok"])):
        assert ok or _row(root, rid)["status"] != "PASS", f"{rid}: PASS, but the committed grade does not pass"
    events = d["captures"][0]["event_counts"]
    note = _field(root, "causal-real-capture", "note")
    _says("row causal-real-capture", note, f"raised {d['causal']['alerts']} alerts, {d['causal']['alerts_keyed']} of them keyed",
          f"{facts['truths_agree']['same_parent']} of {facts['truths_agree']['children_with_both_truths']} children",
          f"({graded['precision']['k']} of {graded['precision']['n']}, Wilson 95 % interval "
          f"{graded['precision']['wilson95'][0]:.2f} to {graded['precision']['wilson95'][1]:.1f})",
          f"verdict {g['verdict']}: {graded['n_gradable']} gradable link (needs 40)")
    note = _field(root, "reconstructed-real-capture", "note")
    parents = facts["children_whose_parent_start_is_not_in_stream_by_parent_image"]
    mirror = rec["controls"]["mirror"]
    _says("row reconstructed-real-capture", note,
          f"{events['Security|4688']} Security 4688 and {events['Security|4689']} 4689",
          f"{sum(parents.values())} the parent started before", f"{parents['powershell.exe']} of them",
          f"{mirror['exits_held']} exits were held and {mirror['exits_held_applied']} applied",
          f"{mirror['guard_off']['wrong_vs_sysmon_truth']} mirrored links, all wrong")
    pairs = d["pairing"]["machine-1"] if "machine-1" in d.get("pairing", {}) else d["pairing"]
    text = json.dumps(pairs)
    for n in re.findall(r"(\d+) pairs are one-to-one, (\d+) are ambiguous and (\d+) is unpaired", note)[0]:
        assert re.search(rf"\b{n}\b", text), f"the note's pairing count {n} is not in the aggregate"
    gradable = re.search(r"Of (\d+) children, (\d+) are gradable", note)
    assert gradable and int(gradable.group(1)) == events["Security|4688"]
    assert re.search(rf'gradable[a-z_]*": {gradable.group(2)}\b', json.dumps(rec)), f"gradable {gradable.group(2)}"


# ---------------------------------------------------------------------------- network recording: today's grader
ARCHIVE = "docs/reports/network-recording-attempt-1.tar.xz"
REPORT = "docs/reports/network-recording-2026-12.md"


def _network_grade(root: Path) -> tuple[dict, dict]:
    """The committed archive through today's eval/real/storyline_gate.py (in a child process)."""
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(root / ARCHIVE) as tar:
            tar.extractall(tmp, filter="data")
        runs = sorted(Path(tmp).rglob("*-capture-zeek"))
        assert len(runs) == 1, runs
        code = ("import json,sys\nfrom pathlib import Path\nsys.path.insert(0, sys.argv[1])\n"
                "import storyline_gate as s\ncase = s.network_case(s.load_network(Path(sys.argv[2]), 0))\n"
                "res = s.grade([], [s.load_network(Path(sys.argv[2]), 0)])\n"
                "out, _ = s._grade([case], [s.rl.correlate(s._shuffled(case, s.SHUFFLE_SEED))[0]])\n"
                "print(json.dumps([res, s.cl.combine(out)]))\n")
        out = subprocess.run([sys.executable, "-c", code, str(ROOT / "eval" / "real"), str(runs[0])],
                             capture_output=True, text=True, check=True).stdout
    res, shuffled = json.loads(out.strip().splitlines()[-1])
    return res, shuffled


@case(("causal-real-capture",), [ARCHIVE, ARCHIVE + ".sha256", REPORT],
      [("row:causal-real-capture.note", "36 of 36 planned network_flow links", "37 of 37 planned network_flow links"),
       (REPORT, "recall 0.083 (3 of 36)", "recall 0.083 (4 of 36)"),
       (REPORT, "| 36 of 36 | 0 of 82 |", "| 35 of 36 | 0 of 82 |"),
       (ARCHIVE + ".sha256", "", "")])
def network_recording_regraded(root: Path) -> None:
    want = (root / (ARCHIVE + ".sha256")).read_text(encoding="utf-8").split()
    assert want and hashlib.sha256((root / ARCHIVE).read_bytes()).hexdigest() == want[0], "archive checksum"
    res, shuffled = _network_grade(root)
    plan, pooled = res["planned_links"]["network_flow"], res["pooled"]
    pr, rc = pooled["precision"], pooled["recall"]
    assert res["outside"]["wrong_links"] == 0 and pr["k"] == pr["n"] == plan["gradable"]
    note = _field(root, "causal-real-capture", "note")
    _says("row causal-real-capture", note, f"{rc['k']} of {plan['planned']} planned network_flow links, none wrong",
          "key_shuffle collapses", f"verdict {res['gate']['verdict']} ({plan['gradable']} links, "
          f"{len(res['counted_storylines'])} storyline, 1 basis)")
    report = _text(root, REPORT)
    srec, sprec = shuffled["recall"], shuffled["precision"]
    assert srec["value"] <= 0.25 * rc["value"] and sprec["value"] <= 0.25 * pr["value"], "key_shuffle did not collapse"
    _says("network report", report, f"| {plan['gradable']} of {plan['planned']} | 0 of 82 |",
          f"recall {srec['value']:.3f} ({srec['k']} of {srec['n']}), precision {sprec['value']:.3f} ({sprec['k']} of {sprec['n']})")


# ---------------------------------------------------------------------------- planted-defect tables
GATES, AUDIT, CI = "docs/guides/ci-gates.md", "docs/reports/claim-tables-2026-12-24.md", ".github/workflows/ci.yml"


@case(("ci-gates-required", "ci-gates-other"), [GATES, AUDIT, CI],
      [("row:ci-gates-required.claim", "13 plants", "14 plants"),
       (GATES, "promotion took 12.95 s", "promotion took 11.95 s"),
       (GATES, "153313796875 `TS2322`", "153313796000 `TS2322`"),
       (AUDIT, "leaks found: 1\n153313796692", "leaks found: 0\n153313796692"),
       (CI, "\n  console:\n", "\n  console-renamed:\n"),
       ("row:ci-gates-other.claim", "three on a plant of their own", "four on a plant of their own")])
def planted_defects(root: Path) -> None:
    tables = md_tables.tables((root / GATES).read_text(encoding="utf-8"))
    required, other = [t for t in tables if t.header[:2] == ["Gate", "The defect it exists for"]][:2]
    kept: dict = {}
    for line in re.findall(r"(?ms)^```text\n(.*?)^```", (root / AUDIT).read_text(encoding="utf-8")):
        for x in line.splitlines():
            if m := re.match(r"(?:4976\d{7} )?(\d{11,12}) (.*)", x):
                kept[m.group(1)] = kept.get(m.group(1), "") + " " + _one(m.group(2))
    jobs = set(yaml.safe_load((root / CI).read_text(encoding="utf-8"))["jobs"]) | {"fuzz"}
    for row in [*required.rows, *other.rows]:
        gate, evidence = row[0], row[-1]
        job = _found(r"^`([\w-]+)`", gate)
        assert job in jobs, f"ci-gates.md names job {job!r}; ci.yml has none of that name"
        ids = re.findall(r"(?<![\d.])(\d{11,12})(?![\d.])", evidence)
        ids = [i for i in ids if not i.startswith("4976")]  # 4976... are run ids, the rest job ids
        if "stale stamp" in gate:
            continue
        audit = _text(root, AUDIT)
        missing = [i for i in ids if i not in kept]  # the report names a job whose log has no single deciding line
        assert ids and len(missing) < len(ids) and all(i in audit for i in missing), f"{gate}: no kept log line for {missing}"
        quoted = [p.strip() for q in re.findall(r"`([^`]+)`", evidence) for p in q.split("...") if len(p.strip()) > 2]
        lines = " ".join(kept.get(i, "") for i in ids)
        files = [q for q in quoted if q.startswith("test_") or q.endswith(".py")]
        logged = [q for q in quoted if q not in files]
        assert not logged or any(q in lines for q in logged), f"{gate}: none of {logged} is in the kept line(s): {lines}"
    jobs_only = [r for r in other.rows if "stale stamp" not in r[0]]
    own = sum(not r[2].startswith("(") for r in jobs_only)
    words = {3: "three", 5: "Five"}
    not_coverage = sum("coverage step" not in r[0] for r in jobs_only)
    _says("row ci-gates-other", _field(root, "ci-gates-other"), f"{words[not_coverage]} CI jobs that are not required checks",
          f"{words[own]} on a plant of their own, {words[len(jobs_only) - own]} on one made for another row")
    n = len(required.rows)
    _says("row ci-gates-required", _field(root, "ci-gates-required"), f"({n} plants, 2026-12-16)")


# ---------------------------------------------------------------------------- homelab outage table: the arithmetic
HOMELAB, OVERRIDE = "docs/guides/homelab.md", "infra/docker-compose.homelab.yml"


def outage_table(root: Path) -> tuple[int, list[tuple[float, int, float]]]:
    """(Redis cap in bytes, [(events per second, bytes per event, hours the page states)])."""
    code = [x for x in (root / OVERRIDE).read_text(encoding="utf-8").splitlines() if not x.lstrip().startswith("#")]
    sizes_set = set(re.findall(r"--maxmemory (\d+)mb", "\n".join(code)))
    assert len(sizes_set) == 1, f"the override starts Redis with different caps: {sizes_set}"
    cap = int(sizes_set.pop()) * 1024 ** 2
    table = next(t for t in md_tables.tables((root / HOMELAB).read_text(encoding="utf-8"))
                 if t.header[0] == "Events per second")
    sizes = [int(float(_found(r"^([\d.]+) KB", h)) * 1024) for h in table.header[1:]]
    cells = []
    for row in table.rows:
        for size, cell in zip(sizes, row[1:]):
            value, unit = cell.split()
            cells.append((float(row[0]), size, float(value) * {"day": 24, "hou": 1, "min": 1 / 60}[unit[:3]]))
    return cap, cells


def _shown(hours: float, cell_hours: float) -> bool:
    """Does ``hours`` round to the figure the page prints (days, whole hours or one decimal)?"""
    if cell_hours >= 48:
        return round(hours / 24) == cell_hours / 24
    return round(hours, 0 if cell_hours >= 10 else 1) == cell_hours


@case(("homelab-outage-buffer",), [HOMELAB, OVERRIDE],
      [("row:homelab-outage-buffer.claim", "768 MB", "512 MB"),
       ("row:homelab-outage-buffer.claim", "from 5 days", "from 6 days"),
       ("row:homelab-outage-buffer.claim", "to 1.1 hours", "to 2.1 hours"),
       (HOMELAB, "| 26 hours |", "| 30 hours |"),
       (OVERRIDE, "768mb --maxmemory-policy noeviction --requirepass", "512mb --maxmemory-policy noeviction --requirepass")])
def homelab_table_is_the_stated_division(root: Path) -> None:
    """The arithmetic only. Whether a real Redis holds that long: tools/check_homelab_buffer.py (needs a server)."""
    cap, cells = outage_table(root)
    for rate, size, hours in cells:
        assert _shown(cap / size / rate / 3600, hours), f"{rate}/s, {size} B: {cap / size / rate / 3600:.2f} h, page {hours}"
    first, last = cells[0], cells[-1]
    _says("row homelab-outage-buffer", _field(root, "homelab-outage-buffer"), f"{cap // 1024 ** 2} MB of Redis",
          f"from {first[2] / 24:.0f} days at {first[0]:.0f} event per second and {first[1] / 1024:.1f} KB per event",
          f"to {last[2]} hours at {last[0]:.0f} per second and {last[1] / 1024:.0f} KB")


# ---------------------------------------------------------------------------- runner
def _copy(tmp: Path, inputs: list[str]) -> None:
    for rel in inputs:
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp / rel)


def _dump(tmp: Path, doc: dict) -> None:
    (tmp / CLAIMS).write_text(yaml.safe_dump(doc, width=4000, allow_unicode=True), encoding="utf-8")


def _mutate(tmp: Path, target: str, old: str, new: str) -> None:
    if target.startswith("row:"):
        rid, field = target[4:].split(".")
        doc = yaml.safe_load((tmp / CLAIMS).read_text(encoding="utf-8"))
        row = next(r for r in doc["claims"] if r["id"] == rid)
        assert old in _one(row[field]), f"mutation: {old!r} not in {target}"
        row[field] = _one(row[field]).replace(old, new, 1)
        _dump(tmp, doc)
        return
    path = tmp / target
    if not old:  # a checksum file: flip its first character
        text = path.read_text(encoding="utf-8")
        path.write_text(("0" if text[0] != "0" else "1") + text[1:], encoding="utf-8")
        return
    text = path.read_text(encoding="utf-8")
    assert old in text, f"mutation: {old!r} not in {target}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main() -> int:
    failed, changed = 0, 0
    for name, (fn, rows, inputs, mutations) in CASES.items():
        try:
            fn(ROOT)
            print(f"  ok   {name} ({', '.join(rows)})")
        except Exception as e:  # noqa: BLE001  an unreadable input fails its case, it does not crash the others
            failed += 1
            print(f"  FAIL {name}: {type(e).__name__}: {e}")
            continue
        # control: an unchanged copy (claims.yml re-written by the same serialiser) stays green, so a red is the change
        with tempfile.TemporaryDirectory() as tmp:
            _copy(Path(tmp), inputs)
            _dump(Path(tmp), yaml.safe_load((ROOT / CLAIMS).read_text(encoding="utf-8")))
            try:
                fn(Path(tmp))
            except Exception as e:  # noqa: BLE001
                failed += 1
                print(f"  FAIL {name}: the unchanged copy is red, so its mutations prove nothing: {type(e).__name__}: {e}")
                continue
        for target, old, new in mutations:
            with tempfile.TemporaryDirectory() as tmp:
                _copy(Path(tmp), inputs)
                try:
                    _mutate(Path(tmp), target, old, new)
                    fn(Path(tmp))
                except AssertionError as e:
                    if str(e).startswith("mutation:"):
                        failed += 1
                        print(f"  FAIL {name}: {e}")
                    else:
                        changed += 1
                    continue
                except (KeyError, ValueError, StopIteration, AttributeError, IndexError):
                    changed += 1
                    continue
            failed += 1
            print(f"  FAIL {name}: stayed green with {target}: {old!r} -> {new!r}")
    print(f"[{'FAIL' if failed else 'OK'}] claim records: {len(CASES)} cases, {changed} changed copies went red"
          f"{f', {failed} problem(s)' if failed else ''}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
