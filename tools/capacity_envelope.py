"""capacity_envelope: runner specs + envelope table for the CI capacity lane (roadmap S4).

Two subcommands, used by .github/workflows/capacity-envelope.yml:

  specs   read the machine this runs on (vCPU, RAM, CPU model, OS, kernel, load,
          Docker's view of CPU/RAM, the GitHub runner image) and write JSON.
          Everything is read from the runner itself; nothing is assumed.
  report  turn one tools/fengarde_loadtest_live.py run (<out>.json summary plus
          <out>.samples.jsonl time series) and the specs JSON into the envelope
          table (Markdown) and a machine-readable verdict JSON.

The label is fixed on purpose: "CI runner envelope (GitHub-hosted runner, <specs>),
not server hardware". A shared, virtualised CI runner is not a server and its
numbers are not a server sizing statement.

WS-8 verdict at the soak rate (the S4 target is "WS-8 keeps up at 500 events/s"):
WS-8 reads the `alerts` stream as consumer group `cg-correlate`. It keeps up when
its backlog (lag + pending) does not grow over the second half of the soak
(least-squares slope below SLOPE_LIMIT_PER_MIN messages per minute) AND the
backlog drained after the producer stopped. The 2026-10-29 laptop soak
(benchmark/loadtest.md section 7a) failed this with a slope of ~1,150 messages
per minute.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

SLOPE_LIMIT_PER_MIN = 60.0  # 1 message/s of sustained backlog growth
HELD_FRACTION = 0.95        # a ramp step is held when the event path keeps >=95% of offered
LABEL = "CI runner envelope (GitHub-hosted runner, {specs}), not server hardware"


# ------------------------------------------------------------------ specs
def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _cpu_model(cpuinfo: str) -> str | None:
    for line in cpuinfo.splitlines():
        if line.lower().startswith("model name"):
            return line.split(":", 1)[1].strip()
    return None


def _mem_total_gib(meminfo: str) -> float | None:
    for line in meminfo.splitlines():
        if line.startswith("MemTotal:"):
            return round(int(line.split()[1]) / 1048576, 1)  # kB -> GiB
    return None


def _os_pretty(os_release: str) -> str | None:
    for line in os_release.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return None


def _docker_info() -> dict:
    if not shutil.which("docker"):
        return {}
    try:
        p = subprocess.run(["docker", "info", "--format", "{{json .}}"], capture_output=True,
                           text=True, timeout=30, check=True)
        d = json.loads(p.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}
    return {"ncpu": d.get("NCPU"), "mem_gib": round(d["MemTotal"] / 1073741824, 1) if d.get("MemTotal") else None,
            "server_version": d.get("ServerVersion")}


def collect_specs() -> dict:
    load = _read("/proc/loadavg").split()
    return {
        "vcpu": os.cpu_count(),
        "cpu_model": _cpu_model(_read("/proc/cpuinfo")),
        "ram_gib": _mem_total_gib(_read("/proc/meminfo")),
        "os": _os_pretty(_read("/etc/os-release")) or platform.platform(),
        "kernel": platform.release(),
        "loadavg_1_5_15": [float(x) for x in load[:3]] if len(load) >= 3 else None,
        "docker": _docker_info(),
        "runner": {k: os.environ.get(v) for k, v in (
            ("os", "RUNNER_OS"), ("arch", "RUNNER_ARCH"), ("name", "RUNNER_NAME"),
            ("environment", "RUNNER_ENVIRONMENT"), ("image_os", "ImageOS"),
            ("image_version", "ImageVersion"))},
        "git_sha": os.environ.get("GITHUB_SHA"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
    }


def specs_text(s: dict) -> str:
    parts = [f"{s.get('vcpu')} vCPU", f"{s.get('ram_gib')} GiB RAM"]
    if s.get("cpu_model"):
        parts.append(s["cpu_model"])
    if s.get("os"):
        parts.append(s["os"])
    return ", ".join(str(p) for p in parts)


# ------------------------------------------------------------------ report
def _grp(sample: dict, topic: str, group: str, key: str):
    try:
        return sample["streams"][topic]["groups"][group][key]
    except (KeyError, TypeError):
        return None


def ws8_backlog(sample: dict) -> int | None:
    lag, pend = _grp(sample, "alerts", "cg-correlate", "lag"), _grp(sample, "alerts", "cg-correlate", "pending")
    if lag is None or pend is None:
        return None
    return lag + pend


def _slope_per_min(points: list[tuple[float, float]]) -> float | None:
    if len(points) < 3:
        return None
    n = len(points)
    mx = sum(t for t, _ in points) / n
    my = sum(v for _, v in points) / n
    den = sum((t - mx) ** 2 for t, _ in points)
    if den == 0:
        return None
    return sum((t - mx) * (v - my) for t, v in points) / den * 60.0


def ws8_soak_verdict(samples: list[dict], soak: dict | None) -> dict:
    """Backlog trend of WS-8 (alerts / cg-correlate) over the soak phase."""
    pts: list[tuple[float, float]] = []
    for s in samples:
        if s.get("phase") == "soak" and "error" not in s:
            b = ws8_backlog(s)
            if b is not None:
                pts.append((float(s["t"]), float(b)))
    if len(pts) < 6 or not soak:
        return {"verdict": "NO DATA", "samples": len(pts)}
    second_half = pts[len(pts) // 2:]
    slope = _slope_per_min(second_half)
    t0 = pts[0][0]
    alert_read = [(s["t"], _grp(s, "alerts", "cg-correlate", "read")) for s in samples
                  if s.get("phase") == "soak" and "error" not in s]
    alert_read = [(t, r) for t, r in alert_read if r is not None]
    ws8_eps = None
    if len(alert_read) >= 2 and alert_read[-1][0] > alert_read[0][0]:
        ws8_eps = round((alert_read[-1][1] - alert_read[0][1]) / (alert_read[-1][0] - alert_read[0][0]), 1)
    drained = soak.get("post_drain_seconds")
    kept_up = slope is not None and slope < SLOPE_LIMIT_PER_MIN and drained is not None
    return {
        "verdict": "KEPT UP" if kept_up else "FELL BEHIND",
        "offered_eps": soak.get("offered_eps"),
        "minutes": soak.get("minutes"),
        "backlog_start": int(pts[0][1]),
        "backlog_max": int(max(v for _, v in pts)),
        "backlog_end": int(pts[-1][1]),
        "slope_second_half_per_min": round(slope, 1) if slope is not None else None,
        "slope_limit_per_min": SLOPE_LIMIT_PER_MIN,
        "ws8_alert_msgs_per_s": ws8_eps,
        "post_drain_seconds": drained,
        "soak_span_s": round(pts[-1][0] - t0, 1),
        "samples": len(pts),
    }


def step_held(step: dict) -> bool:
    off, got = step.get("offered_eps"), step.get("os_events_docs_per_s")
    if not off or got is None:
        return False
    lag = (step.get("raw_lag_end") or 0) + (step.get("norm_lag_end") or 0)
    return bool(got >= HELD_FRACTION * off and lag < off)


def max_held_before_failure(steps: list[dict]) -> int | None:
    """Highest offered rate held before the first step that was not held (ramp order)."""
    best = None
    for s in steps:
        if not step_held(s):
            break
        best = s["offered_eps"]
    return best


def _fmt(v, nd=0):
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:,.{nd}f}"
    return f"{v:,}"


def _cpu(step: dict, svc: str) -> str:
    c = (step.get("container_cpu_pct") or {}).get(svc)
    return f"{c['mean']:.0f}%" if c else "n/a"


def build_report(specs: dict, summary: dict, samples: list[dict], config: str) -> tuple[str, dict]:
    label = LABEL.format(specs=specs_text(specs))
    steps = summary.get("steps", [])
    ws8 = ws8_soak_verdict(samples, summary.get("soak"))
    held = [s["offered_eps"] for s in steps if step_held(s)]
    lines = [
        f"### {label}",
        "",
        f"Run {summary.get('date_utc')} on commit `{(specs.get('git_sha') or 'unknown')[:8]}`, "
        f"runner image {specs.get('runner', {}).get('image_os') or 'n/a'} "
        f"{specs.get('runner', {}).get('image_version') or ''}".rstrip() + ", "
        f"kernel {specs.get('kernel')}, load average before the run "
        f"{specs.get('loadavg_1_5_15')}. Docker sees {specs.get('docker', {}).get('ncpu')} CPUs / "
        f"{specs.get('docker', {}).get('mem_gib')} GiB. Config: {config}.",
        "",
        "Ramp (one step per rate, no drain between steps; \"held\" = OpenSearch event docs "
        f">= {HELD_FRACTION:.0%} of offered and raw+normalized backlog under one second of input):",
        "",
        "| Offered ev/s | WS-2 read/s | WS-4 read/s | OpenSearch event docs/s | Backlog at step end (all groups) | Redis CPU | Held |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in steps:
        lines.append(f"| {_fmt(s.get('offered_eps'))} | {_fmt(s.get('ws2_normalize_eps'), 0)} | "
                     f"{_fmt(s.get('ws4_detect_eps'), 0)} | {_fmt(s.get('os_events_docs_per_s'), 0)} | "
                     f"{_fmt(s.get('lag_end'))} | {_cpu(s, 'redis')} | {'yes' if step_held(s) else 'no'} |")
    drain = summary.get("drain") or {}
    lines += ["", f"Ramp backlog at stop: {_fmt(drain.get('backlog_msgs_at_stop'))} messages, drained in "
                  f"{_fmt(drain.get('drain_seconds'), 1)} s.", ""]
    soak = summary.get("soak")
    if soak:
        lines += [
            f"Soak: {_fmt(soak.get('offered_eps'))} events/s for {soak.get('minutes')} min, "
            f"{_fmt(soak.get('events_sent'))} events; OpenSearch event docs "
            f"{_fmt(soak.get('os_events_docs_per_s'), 1)}/s, WS-4 {_fmt(soak.get('ws4_detect_eps'), 1)}/s, "
            f"total backlog {_fmt(soak.get('lag_start'))} -> {_fmt(soak.get('lag_end'))}, "
            f"post-soak drain {_fmt(soak.get('post_drain_seconds'), 1)} s.",
            "",
            f"**WS-8 at {_fmt(ws8.get('offered_eps'))} events/s: {ws8['verdict']}.** "
            f"`alerts` / `cg-correlate` backlog {_fmt(ws8.get('backlog_start'))} -> max "
            f"{_fmt(ws8.get('backlog_max'))} -> end {_fmt(ws8.get('backlog_end'))}; slope over the second "
            f"half {_fmt(ws8.get('slope_second_half_per_min'), 1)} messages/min (limit "
            f"{SLOPE_LIMIT_PER_MIN:.0f}); WS-8 read {_fmt(ws8.get('ws8_alert_msgs_per_s'), 1)} alert messages/s.",
        ]
    verdict = {"label": label, "specs": specs, "config": config, "held_rates": held,
               "max_held_rate": max_held_before_failure(steps), "ws8_soak": ws8,
               "date_utc": summary.get("date_utc")}
    return "\n".join(lines) + "\n", verdict


def load_samples(path: Path) -> list[dict]:
    out: list[dict] = []
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("specs")
    sp.add_argument("--out", type=Path, required=True)
    rp = sub.add_parser("report")
    rp.add_argument("--specs", type=Path, required=True)
    rp.add_argument("--run", type=Path, required=True, help="loadtest --out prefix (reads <run>.json and <run>.samples.jsonl)")
    rp.add_argument("--config", default="see workflow inputs")
    rp.add_argument("--md", type=Path, required=True)
    rp.add_argument("--json", type=Path, required=True)
    a = ap.parse_args(argv)

    if a.cmd == "specs":
        s = collect_specs()
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(s, indent=2), encoding="utf-8")
        print(LABEL.format(specs=specs_text(s)))
        return 0

    summary_path = Path(f"{a.run}.json")
    if not summary_path.exists():
        print(f"[FAIL] {summary_path} missing: the load test did not run (a [SKIP] means the stack was unreachable)")
        return 1
    specs = json.loads(a.specs.read_text(encoding="utf-8"))
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    md, verdict = build_report(specs, summary, load_samples(Path(f"{a.run}.samples.jsonl")), a.config)
    a.md.write_text(md, encoding="utf-8")
    a.json.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
