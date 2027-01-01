"""The measured figures in the guides and in the claim register are the ones in the committed raw files (roadmap H1).

Each case computes the text of a table row or of a sentence from the raw files and compares it whole, so a figure that
is changed in the text alone, in either direction, is a red test. The last case proves that: it changes every number of
the guarded passages, one at a time, and wants a failure for each.

    python tools/test_measured_figures.py

  perf-live, perf-measured-capacity  both speed tables of docs/guides/sizing.md, the sentences around them, the tables
                                     of benchmark/loadtest.md sections 11g, 11j, 11k, 11n and 11o, reproduce.md
  perf-zero-infra                    the zero-infra table of docs/guides/sizing.md and benchmark/loadtest.md sections 10b to 10d
  homelab-outage-buffer              the table of docs/guides/homelab.md, and Redis' limit in the compose file
  visit-counter-cookies              no cookie, no outgoing connection, how long that was watched, the pinned version

Zero infra, standard library only.
"""
from __future__ import annotations

import functools
import json
import math
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

import md_tables
from capacity_envelope import HELD_FRACTION, max_held_before_failure, step_held

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "benchmark" / "raw"
SIZING, HOMELAB, LOADTEST = "docs/guides/sizing.md", "docs/guides/homelab.md", "benchmark/loadtest.md"
CLAIMS, REPRODUCE, COMPOSE = "docs/claims.yml", "docs/guides/reproduce.md", "infra/docker-compose.homelab.yml"
RUNNING, BASE_COMPOSE = "docs/guides/running-the-stack.md", "infra/docker-compose.yml"
HARDENED, SEALER_DOC = "docs/guides/hardened-profile.md", "services/ws10-sealer/INTERFACE.md"
Docs = dict[str, str]
CASES: list[Callable[[Docs], None]] = []


def case(fn: Callable[[Docs], None]) -> Callable[[Docs], None]:
    CASES.append(fn)
    return fn


def flat(text: str) -> str:
    return " ".join(text.split())


def claim(docs: Docs, row: str) -> str:
    """The register row as one line of text. Not parsed as YAML: the mutation case reads it hundreds of times."""
    part = docs[CLAIMS].split(f"\n- id: {row}\n", 1)
    assert len(part) == 2, f"docs/claims.yml has no row {row}"
    return flat(part[1].split("\n- id: ", 1)[0])


def says(where: str, text: str, *wanted: str) -> None:
    text = flat(text)
    for want in wanted:
        assert flat(want) in text, f"{where} does not say what the raw files give: {want!r}"


def table(docs: Docs, path: str, header: str, after: str = "") -> list[list[str]]:
    text = docs[path]
    if after:
        assert after in text, f"{path}: no {after!r}"
        text = text.split(after, 1)[1]
    found = [t for t in md_tables.tables(text) if t.header[0].startswith(header)]
    assert found, f"{path}: no table that starts with {header!r}"
    return [list(r) for r in found[0].rows]


def same_table(where: str, shown: list[list[str]], want: list[list[str]]) -> None:
    assert len(shown) == len(want), f"{where}: {len(shown)} rows, the raw files give {len(want)}"
    for s, w in zip(shown, want):
        assert s == w, f"{where}:\n  the table says  {s}\n  the raw files   {w}"


@functools.lru_cache(maxsize=None)
def raw(name: str) -> dict[str, Any]:
    out: dict[str, Any] = json.loads((RAW / f"{name}.json").read_text(encoding="utf-8"))
    return out



# --- the live stack: benchmark/loadtest.md section 11 -----------------------------------------------------------------
# (section, commit, raw file), newest first. A new run is added here, and the texts have to follow it.
HOLD100 = [("11n", "7dadc7e4", "cloud-2026-12-31-live/hold100-ws2x1-ws4x3-sealer"),
           ("11k", "a27545ff", "cloud-2026-12-25-a27545ff/hold100-ws2x1-ws4x3-sealer"),
           ("11i", "dfacdb69", "cloud-2026-12-25-dfacdb69/hold100-ws2x1-ws4x3-sealer"),
           ("11g", "d5206c32", "cloud-2026-12-24-d5206c32/hold100-ws2x1-ws4x3-sealer"),
           ("11d", "a53149d1", "cloud-2026-12-24/live-hold100-ws2x1-ws4x3-sealer")]
SOAK150 = [("11n", "7dadc7e4", "cloud-2026-12-31-live/soak150-ws4x1-run1"),
           ("11n", "7dadc7e4", "cloud-2026-12-31-live/soak150-ws4x1-run2"),
           ("11k", "a27545ff", "cloud-2026-12-25-a27545ff/soak150-ws4x1-run1"),
           ("11k", "a27545ff", "cloud-2026-12-25-a27545ff/soak150-ws4x1-run2"),
           ("11j", "711db02d", "cloud-2026-12-25-capacity/soak150-ws4x1-run1"),
           ("11j", "711db02d", "cloud-2026-12-25-capacity/soak150-ws4x1-run2")]
RAMP300 = [("11n", "7dadc7e4", "cloud-2026-12-31-live/ramp300-ws4x3-run1"),
           ("11n", "7dadc7e4", "cloud-2026-12-31-live/ramp300-ws4x3-run2"),
           ("11k", "a27545ff", "cloud-2026-12-25-a27545ff/ramp300-ws4x3-run1"),
           ("11k", "a27545ff", "cloud-2026-12-25-a27545ff/ramp300-ws4x3-run2"),
           ("11j", "711db02d", "cloud-2026-12-25-capacity/ramp300-ws4x3-run1"),
           ("11j", "711db02d", "cloud-2026-12-25-capacity/ramp300-ws4x3-run2")]
HOLD500 = [("11n", "7dadc7e4", "cloud-2026-12-31-live/hold500-ws2x2-ws4x3-run1"),
           ("11k", "a27545ff", "cloud-2026-12-25-a27545ff/hold500-ws2x2-ws4x3-run1"),
           ("11k", "a27545ff", "cloud-2026-12-25-a27545ff/hold500-ws2x2-ws4x3-run2"),
           ("11g", "d5206c32", "cloud-2026-12-24-d5206c32/hold500-ws2x2-ws4x3-sealer"),
           ("11g", "d5206c32", "cloud-2026-12-24-d5206c32/hold500-repeat"),
           ("11g", "a53149d1", "cloud-2026-12-24-d5206c32/hold500-control-a53149d1"),
           ("11d", "a53149d1", "cloud-2026-12-24/live-hold500-ws2x2-ws4x3-sealer")]
RAMP_SEALER, RAMP_NO_SEALER, RAMP_NO_SEALING = (f"cloud-2026-12-24/live-ramp-ws2x2-ws4x3{x}" for x in
                                               ("-sealer", "", "-sealing-off"))
# This run's images were built before from the clean commit; two sealer files then got new comments, and this test was new.
COMMENTS_ONLY = {"cloud-2026-12-25-a27545ff/soak150-ws4x1-run1": "M services/ws10-sealer/log_store.py\n"
                 " M services/ws10-sealer/service.py\n?? tools/test_measured_figures.py"}
WORDS = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")
STAGES = ("ws2_normalize_eps", "ws4_detect_eps", "os_events_docs_per_s")
Runs = list[tuple[str, str, str]]


def hold_held(s: dict[str, Any]) -> bool:
    """A 12-minute hold: at least 95 % reached OpenSearch, and at no full minute, nor at the end, two seconds of input wait
    (the rule committed before the runs of section 11n; the older ones are held to it too)."""
    return bool(s["os_events_docs_per_s"] >= HELD_FRACTION * s["offered_eps"]
                and max(*minute_backlog(s), s["lag_end"]) < 2 * s["offered_eps"])


def soaks(runs: Runs, rate: int, ws4: int, ws2: int) -> list[dict[str, Any]]:
    """The soak part of each run, after checking that the file is the run its name says."""
    out = []
    for _, commit, name in runs:
        d = raw(name)
        s, start = d["soak"], d.get("context", {}).get("start")
        assert (s["offered_eps"], s["minutes"]) == (rate, 12), f"{name}: {s['offered_eps']} events/s, {s['minutes']} min"
        if start:  # the two runs of the first morning recorded neither commit nor replicas
            assert start["commit"].startswith(commit) and start["code_differs_from_commit"] == COMMENTS_ONLY.get(name, ""), name
            assert (start["replicas"]["ws2-normalization"], start["replicas"]["ws4-detection"]) == (ws2, ws4), name
            assert start["replicas"]["ws10-sealer"] == 1 and start["ws3_seal_leaves_env"] == "1", f"{name}: sealing was off"
        else:
            assert commit == "a53149d1" and f"ws2x{ws2}-ws4x{ws4}-sealer" in name, name
        out.append(s)
    return out


def ramps() -> dict[int, list[dict[str, Any]]]:
    steps: dict[int, list[dict[str, Any]]] = {}
    for _, commit, name in RAMP300:
        d = raw(name)
        assert d["params"]["step_s"] == 40 and d["context"]["start"]["commit"].startswith(commit), name
        assert (d["context"]["start"]["replicas"]["ws2-normalization"], d["context"]["start"]["replicas"]["ws4-detection"]) == (1, 3)
        for s in d["steps"]:
            steps.setdefault(s["offered_eps"], []).append(s)
    assert sorted(steps) == [300, 400, 500, 600], sorted(steps)
    return steps


def sections(runs: Runs) -> str:
    return "loadtest " + ", ".join(dict.fromkeys(f"§{s}" for s, _, _ in runs))


def whole(x: float) -> str:
    """Rounded half up, as the tables are."""
    return f"{math.floor(x + 0.5):,}"


def span(values: list[float]) -> str:
    return f"{whole(min(values))} to {whole(max(values))}"


def last_held(name: str) -> int:
    return max_held_before_failure(raw(name)["steps"]) or 0


def minute_backlog(s: dict[str, Any]) -> list[int]:
    return [m["lag_end"] for m in s["per_minute"]]


def ramps_that_held(rate: int) -> dict[str, int]:
    """commit -> how many of its two ramps held this step."""
    out: dict[str, int] = {}
    for _, commit, name in RAMP300:
        s = next(s for s in raw(name)["steps"] if s["offered_eps"] == rate)
        out[commit] = out.get(commit, 0) + step_held(s)
    return out


@case
def current_stack_speed_is_the_recorded_one(docs: Docs) -> None:
    """perf-live, perf-measured-capacity: the four rows of the headline table, the first row of the live-stack table, the
    sentences about them in sizing.md and reproduce.md, and the figures in the two register rows."""
    h100, s150 = soaks(HOLD100, 100, 3, 1), soaks(SOAK150, 150, 1, 1)
    h500, steps = soaks(HOLD500, 500, 3, 2), ramps()
    assert all(hold_held(s) and s["lag_end"] == 0 for s in h100), "a 100 events/s run did not hold"
    assert all(hold_held(s) for s in s150), "a 150 events/s run did not hold"
    assert not any(hold_held(s) for s in h500), "a 500 events/s run held: the texts say none did"
    now, new, old = "7dadc7e4", "a27545ff", "711db02d"
    want = {300: (2, 2, 2), 400: (2, 2, 2), 500: (2, 2, 0), 600: (1, 0, 0)}
    got = {rate: tuple(ramps_that_held(rate)[c] for c in (now, new, old)) for rate in steps}
    assert got == want, f"which ramp steps held: {got}"
    n100, n150, n500, nramp = (WORDS[len(x)] for x in (h100, s150, h500, steps[300]))
    stored500, stored_ramp = (span([s["os_events_docs_per_s"] for s in x]) for x in
                            (h500, [s for s in steps[600] if not step_held(s)]))
    most150 = max(max(minute_backlog(s)) for s in s150)
    top = last_held(RAMP_SEALER)
    same_table("sizing.md, measured capacity", table(docs, SIZING, "Configuration"), [
        ["**Current stack**, 3 WS-4 replicas, one WS-2 (cloud machine)",
         f"**100 events/s** for 12 min, every backlog back at 0, in all {n100} runs", sections(HOLD100)],
        ["**Current stack**, **1 WS-4 replica**, one WS-2 (cloud machine)",
         f"**150 events/s** for 12 min, backlog flat (at most {most150} messages at a full minute), no loss, in all {n150} runs",
         sections(SOAK150)],
        ["**Current stack**, 3 WS-4 replicas, one WS-2 (cloud machine), **40-second steps, not a soak**",
         f"**300 events/s held**, 400 too, in all {nramp} runs; 500 in the four on `{now}` and `{new}`, not in the two on `{old}`; "
         f"600 in one of {nramp}, in the others WS-3 fell behind ({stored_ramp}/s stored)",
         sections(RAMP300)],
        ["**Current stack**, 3 WS-4 replicas, two WS-2 (cloud machine)",
         f"**500 events/s not held** for 12 min in any of {n500} runs: WS-3 stored {stored500}/s and fell behind; no loss. "
         f"Highest 60-second step held: {top} (one ramp)", sections(HOLD500)]])
    same_table("sizing.md, live stack", table(docs, SIZING, "Live stack (Redis streams")[:1], [
        ["**Current stack, 2026-12-24 to 31: 60 rules, evidence sealing on, shared 4-vCPU cloud machine, WS-4 x3**",
         f"**100 events/s, every backlog back at 0** (WS-2 x1, {n100} runs)",
         f"500 events/s (WS-2 x2, 12 min, {n500} runs): {stored500}/s stored; highest 60 s step held: {top}",
         "`ws3-indexer`, because of evidence sealing"]])
    commits = list(dict.fromkeys(c for _, c, _ in HOLD100 + SOAK150))
    says(SIZING, docs[SIZING], "on commits " + ", ".join(f"`{c}`" for c in commits[:-1]) + f" and `{commits[-1]}`",
         f"it held 100 events/s for 12 minutes, in all {n100} runs", f"WS-3 stored {stored500} events a second in {n500} runs",
         f"ramp {top} events/s held with the sealer, {last_held(RAMP_NO_SEALER)} without the sealer (WS-10) and "
         f"{last_held(RAMP_NO_SEALING)} with sealing off")
    says(REPRODUCE, docs[REPRODUCE],
         f"held 100 events/s for 12 minutes with three detection replicas and one WS-2, in all {n100} runs, and did not hold 500 "
         f"with two WS-2 in any of {n500} runs ({stored500} stored a second)")
    tested = [c for _, c, _ in HOLD100]
    # the sealer's memory in sizing.md: today's, then before pull request 432 the runs of 11g and the first of 11k, and the
    # one more run at 500
    says("sizing.md, sealer memory", docs[SIZING],
         f"grew from {mb(HOLD100[0][2], 'start')} to {mb(HOLD100[0][2], 'end')} MB at 100 events/s "
         f"and from {mb(HOLD500[0][2], 'start')} to {mb(HOLD500[0][2], 'end')} MB at 500 (one run each, loadtest section 11n)")
    for path in (HARDENED, SEALER_DOC):
        says(path, docs[path], f"grew from {mb(HOLD100[0][2], 'start')} to {mb(HOLD100[0][2], 'end')} MB in 12 minutes at 100 "
             f"events/s and from {mb(HOLD500[0][2], 'start')} to {mb(HOLD500[0][2], 'end')} MB at 500 (section 11n, one run each")
    runs100, runs500 = [HOLD100[1], HOLD100[3]], HOLD500[1:2] + HOLD500[3:6]
    ends = {rate: sorted({mb(n, "end") for _, _, n in runs})
            for rate, runs in ((100, runs100), (500, runs500))}
    samples = (RAW / f"{HOLD500[2][2]}.ws10-memory.tsv").read_text(encoding="utf-8").splitlines()[1:]
    more = [int(ln.split("\t")[2]) for ln in samples]
    highest = sorted(set(more))
    assert {mb(n, "start") for _, _, n in runs100 + runs500} == {"46"} and len(ends[100]) == 1, ends
    says("sizing.md, sealer memory", docs[SIZING], f"grew from 46 to {ends[100][0]} MB at 100 events/s and from 46 to "
         f"{ends[500][0]}-{ends[500][-1]} MB at 500", f"in one more run at 500 it fell from {highest[-2]} MB, "
         f"or {highest[-1]} during a checkpoint, to {more[-1]}")
    says("perf-live", claim(docs, "perf-live"), "with one WS-2 held 100 events/s for 12 minutes in all "
         f"{n100} runs (commits {', '.join(tested[:-1])} and {tested[-1]})",
         f"500 events/s did not hold with two WS-2 ({stored500} stored per second in {n500} runs",
         "100 events/s held for 12 minutes on shared cloud machines, 500 did not hold",
         f"it held 100 events/s for 12 minutes, in all {n100} runs")
    says("perf-measured-capacity", claim(docs, "perf-measured-capacity"),
         f"12 minutes without loss at 100 events/s with three WS-4 replicas ({n100} runs) and at 150 with one ({n150} runs); "
         f"300 events/s only in a 40-second step ({nramp} runs); 500 for 12 minutes not held")


def mb(name: str, when: str) -> str:
    """The sealer's process memory. The first morning's runs have it in a file of their own, started and ended with the 100/s run."""
    if "context" in raw(name):
        return whole(raw(name)["context"][when]["sealer"]["process_rss_mb"])
    rows = [ln.split("\t") for ln in (RAW / "cloud-2026-12-24" / "ws10-memory.tsv").read_text(encoding="utf-8").splitlines()[1:]]
    first = [r[2] for r in rows if r[1] == rows[0][1]]
    return first[0] if when == "start" else first[-1]


def seconds(x: float) -> str:
    return f"{x:.0f} s"


@case
def loadtest_tables_are_the_raw_files(docs: Docs) -> None:
    """benchmark/loadtest.md 11g, 11j, 11k and 11n: the tables behind the two rows, cell by cell."""
    def hold_cells(name: str) -> list[str]:
        s = raw(name)["soak"]
        return [f"{s['os_events_docs_per_s']:.1f}, {'' if hold_held(s) else 'not '}held", f"{s['lag_end']:,}",
                seconds(s["post_drain_seconds"])]
    labels = {"### 11g.": ["100 events/s, WS-2 x1", "100 events/s, WS-2 x1 (11d)", "500 events/s, WS-2 x2",
                           "500 events/s, WS-2 x2, again", "500 events/s, WS-2 x2, control", "500 events/s, WS-2 x2 (11d)"],
              "### 11k.": ["100 events/s, WS-2 x1", "500 events/s, WS-2 x2", "500 events/s, WS-2 x2, again"],
              "### 11n.": ["100 events/s, WS-2 x1", "500 events/s, WS-2 x2"]}
    for section, runs in (("### 11g.", HOLD100[3:] + HOLD500[3:]), ("### 11k.", HOLD100[1:2] + HOLD500[1:3]),
                          ("### 11n.", HOLD100[:1] + HOLD500[:1])):
        rows = table(docs, LOADTEST, "Run (12 minutes)", after=section)
        assert [r[0].strip("*") for r in rows] == labels[section], f"{section} {[r[0] for r in rows]}"
        shown = {(r[0].strip("*").split()[0], r[1].strip("`"), r[2].strip("*").split(",")[0]): r for r in rows}
        assert len(shown) == len(rows) == len(runs), f"{section} {len(rows)} rows for {len(runs)} runs"
        for _, commit, name in runs:
            s = raw(name)["soak"]
            row = shown.get((str(s["offered_eps"]), commit, f"{s['os_events_docs_per_s']:.1f}"))
            assert row, f"{section} no row for {name}: {s['offered_eps']} offered, {s['os_events_docs_per_s']} stored"
            assert [c.strip("*") for c in row[2:5]] == hold_cells(name), \
                f"{section} {row} is not {name}: {hold_cells(name)}"
            memory = "not recorded" if name == HOLD500[-1][2] else f"{mb(name, 'start')} / {mb(name, 'end')} MB"
            assert row[5] == memory, f"{section} sealer memory {row[5]}, {name}: {memory}"
    for section, s150, ramp in (("### 11j.", SOAK150[4:], RAMP300[4:]), ("### 11k.", SOAK150[2:4], RAMP300[2:4]),
                                ("### 11n.", SOAK150[:2], RAMP300[:2])):
        a, b = (raw(n)["soak"] for _, _, n in s150)
        flat_rows = [["Events offered and stored", *(f"{s['events_sent']:,}" for s in (a, b))],
                     ["WS-4 / OpenSearch, per second",
                      *(f"{s['ws4_detect_eps']:.1f} / {s['os_events_docs_per_s']:.1f}" for s in (a, b))],
                     ["Messages waiting at the full minutes",
                      *(f"{min(minute_backlog(s))} to {max(minute_backlog(s))}" for s in (a, b))],
                     ["Empty after the producer stopped", *(seconds(s["post_drain_seconds"]) for s in (a, b))],
                     ["Sealer memory, start / end", *(f"{mb(n, 'start')} / {mb(n, 'end')} MB" for _, _, n in s150)]]
        text = docs[LOADTEST].split(section, 1)[1]
        got = next((t for t in md_tables.tables(text) if "Run 1" in t.header), None)
        assert got, f"{section} no table with Run 1 and Run 2"
        same_table(section, [list(r) for r in got.rows], flat_rows)
        want = []
        for x, y in zip(*(raw(n)["steps"] for _, _, n in ramp)):
            ok = [step_held(s) for s in (x, y)]
            want.append([f"{x['offered_eps']}", *(f"{whole(x[k])} / {whole(y[k])}" for k in (*STAGES[1:], "lag_end")),
                         "yes" if all(ok) else f"run {ok.index(True) + 1} only" if any(ok) else "**no**"])
        same_table(section, table(docs, LOADTEST, "Offered ev/s", after=section), want)
    s500 = raw(HOLD500[0][2])["soak"]
    lags, before = minute_backlog(s500), [raw(n)["soak"]["os_events_docs_per_s"] for _, _, n in HOLD500[1:]]
    assert max(lags) == lags[-1], "the last full minute is not the worst"
    says("loadtest.md, 11n", docs[LOADTEST].split("### 11n.", 1)[1],
         f"500 events/s came closer than in any of the {WORDS[len(before)]} runs before ({span(before)} a second). In the first six "
         f"minutes at most {max(lags[:6]):,} messages waited; then WS-3 fell behind, up to {lags[-1]:,} at the last full minute, "
         f"against {2 * s500['offered_eps']:,} that the rule allows.")


@case
def laptop_speed_is_the_recorded_one(docs: Docs) -> None:
    """The laptop's rows in the live-stack table of sizing.md: rates from the raw files of 2026-10-28 and 29, the rest pinned."""
    def soak(name: str) -> int:
        s = raw(f"live-soak-{name}")["soak"]
        assert s["minutes"] == 12 and s["os_events_docs_per_s"] >= HELD_FRACTION * s["offered_eps"], name
        return int(s["offered_eps"])

    def ramp(name: str) -> dict[int, dict[str, Any]]:
        return {s["offered_eps"]: s for s in raw(f"live-ramp-{name}")["steps"]}

    def keeps(name: str) -> tuple[int, int]:  # (highest step that every stage kept, the next one)
        rates = sorted(ramp(name))
        ok = [r for r in rates if min(ramp(name)[r][k] for k in STAGES) >= HELD_FRACTION * r]
        return max(ok, default=0), next((r for r in rates if r > max(ok, default=0)), 0)

    def to5(x: float) -> int:
        return round(x / 5) * 5
    r1, x3 = ramp("lua-cap-r1-2026-10-29"), ramp("lua-cap-ws4x3-2026-10-29")
    one = [r1[r]["ws4_detect_eps"] for r in (200, 300, 400)]
    ws2 = [x3[r]["ws2_normalize_eps"] for r in (400, 500, 600)]
    idle1 = [ramp("idle-ws4x1-2026-10-29")[r]["ws4_detect_eps"] for r in (400, 500, 600)]
    last = raw("live-soak-idle-500-2026-10-29")["soak"]
    lags = minute_backlog(last)
    grows = (lags[-1] - lags[0]) / (len(lags) - 1) // 10 * 10
    p1, p2, i3 = keeps("pipeline-ws2x1-2026-10-29"), keeps("pipeline-ws2x2-2026-10-29"), keeps("idle-ws4x3-2026-10-29")
    want = [
        ["Laptop, 2026-10-28 and later, before sealing. Original: ws3 writes one document per HTTP request",
         f"{soak('2026-10-28')} events/s", f"~{keeps('2026-10-28')[1]} events/s",
         "`ws3-indexer` (~50 docs/s per OpenSearch single PUT vs ~4,700 via `_bulk`)"],
        ["+ ws3 bulk writes, 1 WS-4 replica", f"{soak('bulk-2026-10-28')} events/s (alert backlog drifted up)",
         f"~{keeps('bulk-2026-10-28')[0]} events/s",
         "WS-4 consume path: Redis window-counter round trips (~78% of its per-event time)"],
        ["+ batched alert writes, **3 WS-4 replicas**", f"**{soak('alerts-ws4x3-2026-10-28')} events/s, alert backlog flat**",
         f"not found; {keeps('alerts-ws4x3-2026-10-28')[0]} events/s kept pace, 300-400 inconclusive (neighbour load)", "not reached"],
        ["+ single-EVALSHA window ops, capped alert evidence, **1 WS-4 replica**",
         f"{soak('lua-cap-r1-2026-10-29')} events/s (lag flat 6 of 12 min, then grew on a busier host)",
         f"~{to5(min(one))}-{to5(max(one))} events/s; 3 replicas kept pace at {keeps('lua-cap-ws4x3-2026-10-29')[0]}",
         f"WS-2 / Redis near {to5(min(ws2))}-{to5(max(ws2))} events/s with 3 replicas (contended host)"],
        ["+ one pipelined Redis call per event for all window ops, WS-4 x3, WS-2 x1 / x2", "(ramps only)",
         f"1 WS-2 replica: keeps pace at {p1[0]}, behind at {p1[1]} "
         f"({ramp('pipeline-ws2x1-2026-10-29')[500]['ws2_normalize_eps']:.0f}/s); 2 WS-2 replicas: keeps pace at {p2[0]}",
         "Redis (78-88% of a core at 500 events/s), not run above 500; host not verified idle"],
        ["same, 300-800 events/s run (host CPU mean 78%: **contended**), WS-2 x2, WS-4 x3",
         f"**{soak('idle-500-2026-10-29')} events/s for 12 min on the event path, no loss; WS-8 falls behind "
         f"(lag +{grows:,.0f}/min)**",
         f"WS-4 x1: ~{round(min(idle1), -1):.0f}-{round(max(idle1), -1):.0f} events/s; x3: between {i3[0]} and {i3[1]}",
         f"Redis ({last['container_cpu_pct']['redis']['mean']:.0f}% of a core at 500), WS-8 on `alerts`"]]
    same_table("sizing.md, live stack on the laptop", table(docs, SIZING, "Live stack (Redis streams")[1:], want)


class ZeroInfra:
    """Recorded runs of tools/fengarde_loadtest.py, and the single processes of two or more builds in turn beside them."""

    def __init__(self, runs: tuple[str, ...], compared: str) -> None:
        self.names, self.files = runs, [raw(n) for n in runs]
        self.single: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for ln in (RAW / compared).read_text(encoding="utf-8").splitlines():
            if not ln.startswith("#"):
                tree, row = ln.split(" ", 1)
                self.single.setdefault((json.loads(row)["scenario"], tree), []).append(json.loads(row))
        assert all(len(rows) == 8 for rows in self.single.values()), "not eight processes each"
        self.peaks = [max(r["peak_rss_mb"] for r in f["runs"] if r["profile"] == "realistic") for f in self.files]

    def alone(self, scenario: str, tree: str) -> float:
        return statistics.median(r.get("events_per_s") or r["achieved_eps"] for r in self.single[scenario, tree])

    def top_mb(self, tree: str) -> float:
        return float(max(r["peak_rss_mb"] for s in ("stage-ws2", "stage-ws4", "e2e") for r in self.single[s, tree]))

    def pick(self, scenario: str, key: str, run: int, profile: str = "realistic") -> list[float]:
        rows = [r for r in self.files[run]["runs"]
                if r["profile"] == profile and scenario in (r["scenario"], str(r.get("offered_eps")))]
        assert len(rows) == 3, f"{self.names[run]}: {len(rows)} runs of {scenario}, {profile}"
        return sorted(float(r[key]) for r in rows)

    def medians(self, scenario: str, key: str, profile: str = "realistic") -> list[float]:
        return [self.pick(scenario, key, i, profile)[1] for i in range(len(self.files))]

    def each(self, scenario: str, key: str, profile: str = "realistic", runs: slice = slice(None)) -> str:
        return " / ".join(whole(v) for v in self.medians(scenario, key, profile)[runs])


@case
def zero_infra_speed_is_the_recorded_one(docs: Docs) -> None:
    """perf-zero-infra: the table of sizing.md, the figures of the claim and loadtest section 10d, from the two recorded runs
    on the current code and the single processes in turn."""
    z = ZeroInfra(ZERO_INFRA, f"{DATES}/zero_infra.txt")
    before, now = "be24e6e3", "e7e251eb"
    paced = [r for f in z.files for r in f["runs"] if r["profile"] == "realistic" and r.get("offered_eps") == 2000]
    assert len(paced) == 6 and all(r["sustained"] and r["dropped"] == 0 for r in paced), "2,000 events/s did not hold everywhere"

    def ms(scenario: str, key: str, digits: int) -> str:  # lowest and highest run, one figure where they round to the same
        got = [f"{math.floor(v * 10**digits + 0.5) / 10**digits:.{digits}f}" for v in z.medians(scenario, key)]
        return min(got) if min(got) == max(got) else f"{min(got)}-{max(got)}"
    want: list[list[str]] = []
    for stage, label in (("stage-ws2", "WS-2 normalize"), ("stage-ws4", "WS-4 detect")):
        seen = [int(v // 100 * 100) for v in (*z.medians(stage, "events_per_s"), z.alone(stage, now))]
        want.append([f"{label}, events/s (p50 / p95 per event)",
                     f"~{min(seen):,} to ~{max(seen):,} (lowest and highest median): {z.each(stage, 'events_per_s')}, "
                     f"then {whole(z.alone(stage, now))} ({ms(stage, 'p50_ms', 2)} ms / {ms(stage, 'p95_ms', 2)} ms)"])
        says("perf-zero-infra", claim(docs, "perf-zero-infra"), f"~{min(seen):,} to ~{max(seen):,} ev/s {label.split()[1]}")
    top = [x for i in range(2) for x in z.pick("max", "achieved_eps", i)]
    most = max(*z.peaks, z.top_mb(now))
    want += [["End to end, paced: highest rate sustained", "2,000 events/s for 10 s in both runs, the highest rate offered "
              f"(p50 {ms('2000', 'p50_ms', 1)} ms, p95 {ms('2000', 'p95_ms', 2)} ms)"],
             ["End to end, unpaced ceiling",
              f"{z.each('max', 'achieved_eps')} events/s (range of all six repeats {whole(min(top))}-{whole(max(top))}), "
              f"then {whole(z.alone('e2e', now))}"],
             ["Alert-heavy stress mix (~1.3 alerts per event), unpaced ceiling",
              f"{z.each('max', 'achieved_eps', 'alert-heavy')} events/s"],
             ["Peak resident memory, 20,000 events", f"about {most:.0f} MB: {' / '.join(f'{v:.1f}' for v in z.peaks)} MB, "
              f"then {z.top_mb(now):.1f} MB"]]
    same_table("sizing.md, zero-infra", table(docs, SIZING, "Zero-infra (measured"), want)
    says("perf-zero-infra", claim(docs, "perf-zero-infra"),
         f"2,000 ev/s end to end for 10 s (the highest rate offered), about {most:.0f} MB of memory at most for 20,000 events")
    old = ZeroInfra(ZERO_INFRA_430_DEARER, f"{DATES}/zero_infra.txt")
    rows10d = []
    for stage, label, key in ZERO_INFRA_ROWS:
        was, one = (z.alone("e2e" if stage == "max" else stage, t) for t in (before, now))
        rows10d.append([label, old.each(stage, key), z.each(stage, key), whole(was), whole(one), f"{(one / was - 1) * 100:+.0f}%"])
    rows10d.append(["Peak memory, MB", *(" / ".join(f"{v:.1f}" for v in p) for p in (old.peaks, z.peaks)),
                    *(f"{z.top_mb(t):.1f}" for t in (before, now)), f"{z.top_mb(now) - z.top_mb(before):+.1f} MB"])
    same_table("loadtest.md, 10d", table(docs, LOADTEST, "Realistic mix", after="### 10d."), rows10d)


@case
def the_zero_infra_runs_of_december_30_are_the_recorded_ones(docs: Docs) -> None:
    """Loadtest section 10c, history since WS-2 reads each date text once (8cf63c17 and affe4f26 differ in nothing this
    mix runs through)."""
    z, new = ZeroInfra(ZERO_INFRA_1230, f"{AFTER}/zero_infra.txt"), ("8cf63c17", "affe4f26")
    old = ZeroInfra(ZERO_INFRA_430, f"{AFTER}/zero_infra.txt")
    rows10c = []
    for stage, label, key in ZERO_INFRA_ROWS:
        one = [z.alone("e2e" if stage == "max" else stage, t) for t in ("46840886", *new)]
        rows10c.append([label, old.each(stage, key), z.each(stage, key, runs=slice(0, 2)), z.each(stage, key, runs=slice(2, 4)),
                        *(whole(v) for v in one), " / ".join(f"{(v / one[0] - 1) * 100:+.0f}%" for v in one[1:])])
    was = z.top_mb("46840886")
    rows10c.append(["Peak memory, MB", *(" / ".join(f"{v:.1f}" for v in p) for p in (old.peaks, z.peaks[:2], z.peaks[2:])),
                    *(f"{z.top_mb(t):.1f}" for t in ("46840886", *new)), " / ".join(f"{z.top_mb(t) - was:+.1f} MB" for t in new)])
    same_table("loadtest.md, 10c", table(docs, LOADTEST, "Realistic mix", after="### 10c."), rows10c)


@case
def the_zero_infra_runs_of_december_29_are_the_recorded_ones(docs: Docs) -> None:
    """Loadtest section 10b, history since pull request 430."""
    z = ZeroInfra(ZERO_INFRA_1229, "cloud-2026-12-29-zero-infra/compare.txt")
    before = [raw(n) for n in ZERO_INFRA_BEFORE]
    rows10b = []
    for stage, label, key in ZERO_INFRA_ROWS:
        was = [whole(sorted(r[key] for r in f["runs"] if r["profile"] == "realistic"
                            and stage in (r["scenario"], r.get("offered_eps")))[1]) for f in before]
        old, new = (z.alone("e2e" if stage == "max" else stage, t) for t in ("d44b158", "46840886"))
        rows10b.append([label, " / ".join(was), z.each(stage, key), whole(old), whole(new), f"{(new / old - 1) * 100:+.0f}%"])
    was_mb = [max(r["peak_rss_mb"] for r in f["runs"] if r["profile"] == "realistic") for f in before]
    rows10b.append(["Peak memory, MB", f"{was_mb[0]:.1f} / {was_mb[1]:.1f}", f"{z.peaks[0]:.1f} / {z.peaks[1]:.1f}",
                    f"{z.top_mb('d44b158'):.1f}", f"{z.top_mb('46840886'):.1f}",
                    f"{z.top_mb('46840886') - z.top_mb('d44b158'):+.1f} MB"])
    same_table("loadtest.md, 10b", table(docs, LOADTEST, "Realistic mix", after="### 10b."), rows10b)


AFTER, DATES = "cloud-2026-12-30-after-429-430-432", "cloud-2026-12-31-ws2-line-dates"
ZERO_INFRA = tuple(f"{DATES}/full-e7e251eb-{i}" for i in (1, 2))
ZERO_INFRA_430_DEARER = tuple(f"{DATES}/full-be24e6e3-{i}" for i in (1, 2))    # the build before that, on the same machine
ZERO_INFRA_1230 = tuple(f"{AFTER}/full-{t}-{i}" for t in ("8cf63c17", "affe4f26") for i in (1, 2))
ZERO_INFRA_430 = tuple(f"{AFTER}/full-46840886-{i}" for i in (1, 2))    # the build before pull request 430, on the same machine
ZERO_INFRA_1229 = ("cloud-2026-12-29-zero-infra/run1", "cloud-2026-12-29-zero-infra/run2")
ZERO_INFRA_BEFORE = ("zero-infra-2026-12-24-cloud", "zero-infra-2026-12-24-cloud-run2")
ZERO_INFRA_ROWS = (("stage-ws2", "WS-2 normalize, events/s", "events_per_s"), ("stage-ws4", "WS-4 detect, events/s", "events_per_s"),
                   ("max", "End to end, unpaced, events/s", "achieved_eps"))


@functools.lru_cache(maxsize=None)
def compared_tables() -> list[list[list[str]]]:
    """The rows of both tables that evaluate.py computes from the raw files beside it."""
    text = subprocess.run([sys.executable, str(RAW / AFTER / "evaluate.py"), "--tables"], capture_output=True, text=True,
                          check=True).stdout
    return [[[c.strip() for c in ln.strip("|").split("|")] for ln in part.strip().splitlines()[2:]] for part in text.split("\n\n")]


@case
def the_costs_before_and_after_are_the_recorded_ones(docs: Docs) -> None:
    """Loadtest section 11l: what pull requests 429, 430 and 432 cost, and the sealer's memory before and after 432."""
    cpu, memory = compared_tables()
    same_table("loadtest.md, 11l, CPU time", table(docs, LOADTEST, "CPU time, median", after="### 11l."), cpu)
    same_table("loadtest.md, 11l, memory", table(docs, LOADTEST, "Sealer, the process's own memory", after="### 11l."), memory)


    # sshd lines with a date that is used: what the live runs do not cover, in the notes of perf-live and perf-measured-capacity
    row = next(r for r in cpu if r[0] == "WS-4, us per event, sshd lines with today's date")
    was, now = (c.split()[0] for c in row[1:3])
    assert row[5] == "**yes**", row
    for name in ("perf-live", "perf-measured-capacity"):
        says(name, claim(docs, name), f"WS-4 cost about {float(row[3].strip('%+')):.0f}% more per event ({was} to {now} us), "
             "which counts as moved by the rule of section 11l")
    says("loadtest.md, 11n", docs[LOADTEST].split("### 11n.", 1)[1],
         f"With today's date WS-4 cost about {float(row[3].strip('%+')):.0f}% more per event, which counts as moved")


SEALER_434 = "cloud-2027-01-01-sealer-434"


@functools.lru_cache(maxsize=None)
def sealer_434(*which: str) -> list[list[str]]:
    text = subprocess.run([sys.executable, str(RAW / SEALER_434 / "evaluate.py"), *which], capture_output=True, text=True,
                          check=True).stdout
    return [[c.strip() for c in ln.strip("|\n").split("|")] for ln in text.splitlines()[2:]]


@case
def the_sealer_costs_of_434_are_the_recorded_ones(docs: Docs) -> None:
    """Loadtest section 11o, and what the three rows say about pull request 434 and about 436, the limit of a checkpoint."""
    section = docs[LOADTEST].split("### 11o.", 1)[1]
    shown = [[list(r) for r in t.rows] for t in md_tables.tables(section) if t.header[0].startswith("Median (lowest")]
    costs, limit = sealer_434(), sealer_434("limit")
    same_table("loadtest.md, 11o", shown[0], costs)
    same_table("loadtest.md, 11o, limit", shown[1], limit)
    cheaper, before = sealer_434("check"), sealer_434("before")
    same_table("loadtest.md, 11o, cheaper check", shown[2], cheaper)
    same_table("loadtest.md, 11o, cheaper check against before 434", shown[3], before)
    small = "Sealing 60,000 leaves, 20 a batch, CPU s"
    assert [r[0] for r in cheaper if r[5] != "no"] == [small] and cheaper[1][3].startswith("-"), "the check is not cheaper"
    assert [r[0] for r in before if r[5] != "no"] == [before[-1][0]], "more than the memory moved since before 434"
    checks = [r[3] for r in before if r[0].startswith("Verify")]
    third = (f"The cheaper file check (55f327d9) in turn with both: sealing batches of 20 {cheaper[1][3]} against 3439658a and "
             f"{before[1][3]} against be24e6e3, verifying {checks[0]}, {checks[1]} and {checks[2]} against be24e6e3.")
    moved_434, moved_limit = ([r[0] for r in rows if r[5] != "no"] for rows in (costs, limit))
    assert moved_434 == ["Sealing 60,000 leaves, 20 a batch, CPU s"] and moved_limit == [limit[-1][0]], (moved_434, moved_limit)
    (s200, s20, v1, v2, v3), (l200, l20, w1, w2, w3) = (
        [r[3] for r in rows if r[0].startswith(("Sealing", "Verify"))] for rows in (costs, limit))
    mem = [c.split()[0] for c in limit[-1][1:3]]
    for name in ("perf-live", "perf-measured-capacity", "sealer-verify-time-linux"):
        says(name, claim(docs, name),
             "434 compared in turn without Docker on 2027-01-01 (be24e6e3 and c50832da, 8 rounds, loadtest section 11o): "
             f"sealing {s200} in batches of 200 and {s20} in batches of 20, verifying 100,000 leaves {v1}, {v2} and {v3}.",
             "Pull request 436 (a limit of 10,000 leaves for one checkpoint) in turn with c50832da, as 82f3cfd4, whose WS-10 code is "
             "that of main 3439658a: sealing "
             f"{l200} and {l20}, verifying {w1}, {w2} and {w3}, own memory to sign one checkpoint {mem[0]} to {mem[1]} MB", third)
    runs: dict[str, list[float]] = {}
    for ln in (RAW / SEALER_434 / "seal_cause.txt").read_text(encoding="utf-8").splitlines():
        if ln.startswith("{"):
            runs.setdefault(json.loads(ln)["tree"], []).append(json.loads(ln)["seal_cpu_s"])
    was, now, off = (statistics.median(runs[t]) for t in ("be24e6e3", "c50832da", "c50832da-nocheck"))
    per_batch = [(b - a) / 3000 * 1000 for a, b in ((float(costs[1][1].split()[0]), float(costs[1][2].split()[0])), (was, now))]
    assert 0.6 < (now - off) / (now - was) < 0.7, "not about two thirds"
    for name in ("perf-live", "perf-measured-capacity"):
        says(name, claim(docs, name), f"434 costs {per_batch[0]:.2f} to {per_batch[1]:.2f} ms per batch")
    says("loadtest.md, 11o", section, f"Eight more rounds with 20 a batch: {was:.2f} s before, {now + 1e-9:.2f} with 434, "
         f"{off + 1e-9:.2f} with 434 and this check switched off, so the check is about two thirds of it.",
         f"Per batch it is {per_batch[0]:.2f} to {per_batch[1]:.2f} ms in all.")


@functools.lru_cache(maxsize=None)
def date_costs() -> dict[str, dict[str, list[float]]]:
    """kind of line -> tree -> one value per round, us of CPU per event: the fastest pass of each process."""
    out: dict[str, dict[str, list[float]]] = {}
    for file in ("rule_cost", "ws2_dates"):
        for ln in (RAW / DATES / f"{file}.txt").read_text(encoding="utf-8").splitlines():
            if not ln.startswith("#"):
                r = json.loads(ln)
                for kind, us in (r["us"] if "us" in r else {"whole mix": min(r["ws2_cpu_us_per_event"])}).items():
                    out.setdefault(kind, {}).setdefault(r["tree"], []).append(us)
    assert all(len(v) == 16 for trees in out.values() for v in trees.values()), "not 16 rounds each"
    return out


def moved(before: list[float], after: list[float]) -> tuple[float, str]:
    """(difference of the medians in percent, the table's cell); moved: over 5 % and three quarters of the rounds agree."""
    by = (statistics.median(after) / statistics.median(before) - 1) * 100
    agree = sum((b > a) if by > 0 else (b < a) for a, b in zip(before, after))
    return by, f"{by:+.1f}%, {agree} of {len(after)}" + (", **moved**" if abs(by) > 5 and agree >= 0.75 * len(after) else "")


@case
def the_costs_of_reading_dates_are_the_recorded_ones(docs: Docs) -> None:
    """Loadtest section 11m, and the share of WS-2's CPU time in sizing.md: before and after the cheaper reading."""
    want = []
    for kind, label in DATE_KINDS.items():
        trees = date_costs()[kind]
        base, old, new = (trees[t] for t in ("4f155379", "be24e6e3", "e7e251eb"))
        want.append([label, *(f"{statistics.median(v):.1f}" for v in (base, old, new)), moved(old, new)[1], moved(base, new)[1]])
    same_table("loadtest.md, 11m", table(docs, LOADTEST, "CPU time, median", after="### 11m."), want)
    whole_mix = date_costs()["whole mix"]
    was = float(compared_tables()[0][0][3].strip("%+"))
    now = moved(whole_mix["4f155379"], whole_mix["e7e251eb"])[0]
    says(SIZING, docs[SIZING], f"Pull request 430 made WS-2 about {was:.0f}% dearer per event (loadtest section 11l); "
         f"since each date text is read only once, about {now:.0f}% are left (loadtest section 11m)")


DATE_KINDS = {"whole mix": "WS-2, whole mix", "sshd": "sshd, as the harness writes them",
              "sshd, 20 a second": "sshd, 20 a second", "sshd, all different": "sshd, every line another date",
              "sshd, ISO, all different": "sshd, ISO 8601, every line another date", "sshd, no date": "sshd without a date",
              "cef, rt all different": "CEF, every line another `rt`", "cisco_asa": "Cisco ASA", "generic_syslog": "other syslog"}


# --- how long the homelab profile's Redis lasts while OpenSearch is down ----------------------------------------------
OUTAGE, OUTAGE_MODEL = "cloud-2026-12-25-redis-full-recovery", "cloud-2026-12-25-outage-buffer/model.py"


def intake_share() -> str:
    """The share of Redis' memory at which the intake stops (FILL_UP_TO)."""
    return re.findall(r'FILL_UP_TO = \{"raw.events": ([\d.]+)', (ROOT / "services/shared/bus.py").read_text(encoding="utf-8"))[0]


@functools.lru_cache(maxsize=None)
def outage_model() -> dict[str, dict[str, float]]:
    """run name -> hours at 1, 5 and 50 events/s ("1", "5", "50"), measured hours and what the fit leaves out, by model.py."""
    out: dict[str, dict[str, float]] = {}
    for name in ("slow50-1700", "slow50-4000"):
        text = subprocess.run([sys.executable, str(RAW / OUTAGE_MODEL), str(RAW / OUTAGE / f"{name}.jsonl")],
                              env={**os.environ, "SHARE": intake_share()},
                              capture_output=True, text=True, check=True).stdout
        got = {r: float(h) for r, h in re.findall(r"^ +(\d+)/s: [\d,]+ events, ([\d.]+) h", text, re.M)}
        got["measured"] = float(re.findall(r"first refusal ([\d.]+) h", text)[0])
        got["residual"] = float(re.findall(r"worst residual ([\d.]+) %", text)[0])
        out[name] = got
    return out


def lasts(hours: float) -> str:
    """Rounded down, as the guide says: under ten to a tenth, above to the whole."""
    value, unit = (hours * 60, "minutes") if hours < 1 else (hours, "hours") if hours < 24 else (hours / 24, "days")
    cut = math.floor(value * 10) / 10 if value < 10 else math.floor(value)
    return f"{cut:g} {unit}"


@case
def outage_times_are_the_recorded_ones(docs: Docs) -> None:
    """homelab-outage-buffer: the table of homelab.md, the figures of the register row and Redis' limit in the profile."""
    small, large = (outage_model()[n] for n in ("slow50-1700", "slow50-4000"))
    want = [[r, *(lasts(m["measured"] if r == "50" else m[r]) for m in (small, large))] for r in ("1", "5", "50")]
    same_table("homelab.md, outage", table(docs, HOMELAB, "Events per second"), want)
    first = json.loads((RAW / OUTAGE / "slow50-4000.jsonl").open(encoding="utf-8").readline())["sample"]["maxmemory"]
    assert first % 2**20 == 0
    limit = first // 2**20
    limits = re.findall(r"--maxmemory (\w+)", docs[COMPOSE])
    assert limits and set(limits) == {f"{limit}mb"}, f"{COMPOSE}: Redis' limit is {limits}, measured with {limit}mb"
    says(HOMELAB, docs[HOMELAB], f"--maxmemory {limit}mb --maxmemory-policy noeviction` inside", f"CONFIG SET maxmemory {limit}mb",
         f"brings the {limit} MB back")
    row = claim(docs, "homelab-outage-buffer")
    says("homelab-outage-buffer", row,
         f"How long the homelab profile's {limit} MB of Redis hold events while OpenSearch is down: from {want[0][1]} at 1 event per "
         f"second and 1.7 KB per event to {want[2][2]} at 50 per second and 4 KB. The 50 per second row is measured",
         f"refused writes after {large['measured'] * 60:.1f} minutes and {small['measured']:.2f} hours",
         "first refusal after {:.1f} to {:.1f} minutes with 4 KB events and after {:.2f} to {:.2f} hours with 1.7 KB".format(
             *(large["measured"] * 60 * f for f in (0.95, 1.05)), *(small["measured"] * f for f in (0.95, 1.05))))


# --- the visit counter -------------------------------------------------------------------------------------------------
@case
def visit_counter_sets_no_cookie_and_calls_nobody(docs: Docs) -> None:
    """visit-counter-cookies: the recorded answers and packets, the time they cover, and the version Compose starts."""
    folder = RAW / "cloud-2026-12-25-visit-counter"
    run, first, seen = ((folder / f"{n}.txt").read_text(encoding="utf-8") for n in ("run", "first-packet", "capture"))
    answers = re.findall(r"(?m)^[\d:]{8} GET (\S+) .*\n(?:    .*\n)*?    \[body \d+ bytes\] Set-Cookie lines: (\d+)$", run)
    assert [a for a, _ in answers] == ["/count", "/count", "/count.js", "/", "/user/new"], answers
    assert [n for a, n in answers if a != "/"] == ["0"] * 4, f"a page view was answered with a cookie: {answers}"
    visitor = re.findall(r"(?m)^visitor (\d+ .*) set-cookie=(.*)$", run)
    assert len(visitor) >= 6 and all(c == "[]" for _, c in visitor) and "\nvisitor cookies held: []\n" in run, visitor
    # capture.txt: who opened a connection. The container only answers on 8081; the other line is the control container.
    address = seen.split("container address: ", 1)[1].split()[0]
    opened = re.findall(r"(?m)^ +\d+ ([\d.]+) -> (\S+)$", seen)
    assert opened and not [o for o in opened if o[0] == address], f"the counter opened a connection: {opened}"
    assert [o for o in opened if o[0] != address and o[1] == "192.0.2.1.80"], "the control connection was not seen"
    for part in seen.split("\n== ")[3:]:
        lines = [ln for ln in part.split("\n")[1:] if ln and "packets in total" not in ln and not ln.startswith("2026-")]
        assert not lines, f"a connection or a name lookup inside the container: {lines}"
    sent = seen.split("\n== ")[2].splitlines()[1:]
    assert all("ethertype ARP" in ln for ln in sent if ln), f"the container sent more than ARP: {sent}"
    quiet, control = first.split("start to end:\n", 1)[1].split("(end of list", 1)
    assert quiet.strip() and all(re.search(r"ARP|igmp", ln) for ln in quiet.strip().splitlines()[:-1]), quiet
    assert "> 192.0.2.1.80: Flags [S]" in control, "the control connection was not seen"

    def minutes(text: str, start: str, end: str) -> int:
        h = [next(ln for ln in text.splitlines() if x in ln)[:8].split(":") for x in (start, end)]
        a, b = (int(x[0]) * 3600 + int(x[1]) * 60 + int(x[2]) for x in h)
        return (b - a) // 60
    long, short = minutes(run, "container started", "control: a name"), minutes(first, "GoatCounter started", "packets that are not")
    version = re.findall(r"image: arp242/goatcounter:(\S+)", docs[BASE_COMPOSE])
    assert len(version) == 1, version
    says("visit-counter-cookies", claim(docs, "visit-counter-cookies"),
         f"(GoatCounter {version[0]}) sets no cookie for visitors and sends nothing out of your network",
         f"In {long} minutes with a restart, and in {short} minutes captured from before the program's first packet",
         "the container opened no connection and looked up no name")
    says("the report", (ROOT / "docs/reports/live-claims-2026-12-25-cloud.md").read_text(encoding="utf-8"),
         f"`arp242/goatcounter:{version[0]}` (`{run.split('goatcounter@', 1)[1][:15]}...`)")
    says(RUNNING, docs[RUNNING], "cookie-free, nothing leaves your network")


# --- the guard on the guards --------------------------------------------------------------------------------------------
# (file, header the table starts with, text before it, rows that are checked); every number in them must be guarded.
GUARDED = [(SIZING, "Configuration", "", slice(None)), (SIZING, "Live stack (Redis streams", "", slice(None)),
           (SIZING, "Zero-infra (measured", "", slice(None)), (HOMELAB, "Events per second", "", slice(None)),
           (LOADTEST, "Realistic mix", "### 10b.", slice(None)), (LOADTEST, "Realistic mix", "### 10c.", slice(None)),
           (LOADTEST, "Realistic mix", "### 10d.", slice(None)), (LOADTEST, "CPU time, median", "### 11m.", slice(None)),
           (LOADTEST, "CPU time, median", "### 11l.", slice(None)),
           (LOADTEST, "Sealer, the process's own memory", "### 11l.", slice(None)),
           (LOADTEST, "| Run 1", "### 11j.", slice(None)), (LOADTEST, "| Run 1", "### 11k.", slice(None)),
           (LOADTEST, "Run (12 minutes)", "### 11g.", slice(None)), (LOADTEST, "Offered ev/s", "### 11j.", slice(None)),
           (LOADTEST, "Run (12 minutes)", "### 11k.", slice(None)), (LOADTEST, "Offered ev/s", "### 11k.", slice(None)),
           (LOADTEST, "| Run 1", "### 11n.", slice(None)), (LOADTEST, "Run (12 minutes)", "### 11n.", slice(None)),
           (LOADTEST, "Offered ev/s", "### 11n.", slice(None)),
           (LOADTEST, "Median (lowest to highest)", "### 11o.", slice(None)),
           (LOADTEST, "Median (lowest to highest)", "**Pull request 436** limits", slice(None)),
           (LOADTEST, "Median (lowest to highest)", "**The cheaper file check**", slice(None)),
           (LOADTEST, "Median (lowest to highest)", "Against the code before 434", slice(None))]
SENTENCES = [(CLAIMS, "- id: perf-live\n", "  source:"), (CLAIMS, "- id: perf-zero-infra\n", "  source:"),
             (REPRODUCE, "sealing held 100 events/s", "OpenSearch without its memory lock"),
             (CLAIMS, "- id: homelab-outage-buffer\n", "  source:"), (CLAIMS, "- id: visit-counter-cookies\n", "  source:"),
             (CLAIMS, "- id: perf-measured-capacity\n", "  source:"),
             (SIZING, "Pull request 430 made WS-2", "11m)"),
             (SIZING, " grew from 46 to 74", ", loadtest section 11n)"),
             (HARDENED, "the process grew from 46 to 74", " (section 11n, one run each"),
             (SEALER_DOC, "the process\n  grew from 46 to 74", " (section 11n, one run each"),
             (LOADTEST, "500 events/s came closer", " One run does not say why"),
             (CLAIMS, "WS-4 cost about 5%", "), which counts as moved"),
             (CLAIMS, "434 compared in turn", "%."),
             (CLAIMS, "Pull request 436 (a limit", " MB"), (CLAIMS, "434 costs", " ms per batch"),
             (CLAIMS, "The cheaper file check (55f327d9) in turn", "% against be24e6e3."),
             (LOADTEST, "Eight more rounds", "is about two thirds"), (LOADTEST, "Per batch it is", " ms in all"),
             (SIZING, "grew from 46 to 96", " (loadtest section 11g and the first run of 11k)"),
             (SIZING, "in one more run at 500 it fell", ". What is bounded is"),
             (COMPOSE, "exec redis-server --appendonly yes", "--maxmemory-policy")]
FREE = {"4", "60"}  # "4-vCPU", "60 rules": tools/check_counts.py and the raw files' machine, not a measured figure


def places() -> list[tuple[str, int, int]]:
    """(file, start, end) of every number that a mutation must not survive."""
    out = []
    for path, header, after, rows in GUARDED:
        text = (ROOT / path).read_text(encoding="utf-8")
        at = text.index("| " + header, text.index(after))
        end = re.compile(r"\n(?!\|)").search(text, at)
        lines = text[at:end.start() if end else len(text)].split("\n")
        pos = at + len(lines[0]) + 1 + len(lines[1]) + 1
        for line in lines[2:][rows]:
            out += [(path, pos + m.start(), pos + m.end()) for m in re.finditer(r"\d+(?:[.,]\d+)*", line)]
            pos += len(line) + 1
    for path, begin, stop in SENTENCES:
        text = (ROOT / path).read_text(encoding="utf-8")
        assert begin in text, f"{path}: no {begin!r}"
        for at in (b.start() for b in re.finditer(re.escape(begin), text)):
            part = text[at:text.index(stop, at)]
            out += [(path, at + m.start(), at + m.end()) for m in re.finditer(r"\d+(?:[.,]\d+)*", part) if m[0] not in FREE]
    return out


@case
def every_figure_is_guarded(docs: Docs) -> None:
    """Change one number at a time (and once each: 100 for 400 events/s, 57 minutes for 5 hours, 768 MB for 512); all red."""
    checks = [c for c in CASES if c is not every_figure_is_guarded]
    for c in checks:
        c(docs)  # a case that is red already would hide what it does not guard

    def survives(path: str, text: str) -> bool:
        for c in checks:
            try:
                c({**docs, path: text})
            except (AssertionError, StopIteration, ValueError, KeyError):
                return False
        return True
    spots, green = places(), []
    assert len(spots) > 150, f"only {len(spots)} numbers found: did a table move?"
    for path, a, b in spots:
        old = docs[path][a:b]
        new = old[:-1] + str((int(old[-1]) + 1) % 10)
        if survives(path, docs[path][:a] + new + docs[path][b:]):
            line = docs[path].count("\n", 0, a) + 1
            green.append(f"{path}:{line} {old} -> {new}")
    for path, old, new in ((SIZING, "**100 events/s** for 12 min", "**400 events/s** for 12 min"),
                           (HOMELAB, "| 54 minutes |", "| 5 hours |"), (COMPOSE, "--maxmemory 768mb", "--maxmemory 512mb"),
                           (HOMELAB, "--maxmemory 768mb", "--maxmemory 512mb"),
                           (CLAIMS, "held 100 events/s for 12 minutes in all", "held 400 events/s for 12 minutes in all"),
                           (CLAIMS, "to 54 minutes at 50 per second", "to 5 hours at 50 per second")):
        assert old in docs[path], f"{path} no longer says {old!r}"
        if survives(path, docs[path].replace(old, new)):
            green.append(f"{path}: {old} -> {new}")
    assert not green, f"{len(green)} changed figure(s) stay green: {green[:12]}"



def main() -> int:
    docs = {p: (ROOT / p).read_text(encoding="utf-8") for p in
            (SIZING, HOMELAB, LOADTEST, CLAIMS, REPRODUCE, COMPOSE, RUNNING, BASE_COMPOSE, HARDENED, SEALER_DOC)}
    failed = 0
    for fn in CASES:
        try:
            fn(docs)
            print(f"  ok   {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL {fn.__name__}: {e}")
    print(f"[{'FAIL' if failed else 'OK'}] measured figures: {len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
