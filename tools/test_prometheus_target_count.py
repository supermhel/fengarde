"""container-smoke's Prometheus checks must count every scrape target (CI audit 2026-12-16).

Two places find the targets in infra/prometheus.yml with a line pattern: the job's wait step in ci.yml (`grep -cE`)
and tools/console_e2e/prom.mjs. The old pattern skipped a target line ending in a comment. A canary run with one
target on a wrong port and a comment on its line printed "prometheus targets up: 7 of 7 configured" while 8 were
configured. This compares both patterns with a YAML parse of the file, on the real file and on planted target forms
(a trailing comment, double quotes), so a target the patterns miss fails here, at PR time.

Run: python tools/test_prometheus_target_count.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PROM = ROOT / "infra" / "prometheus.yml"


def yaml_targets(text: str) -> list[str]:
    doc = yaml.safe_load(text) or {}
    return [t for job in doc.get("scrape_configs") or [] for sc in job.get("static_configs") or []
            for t in sc.get("targets") or []]


def ci_pattern() -> re.Pattern:
    wf = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    m = re.search(r"want=\$\(grep -cE '([^']+)' infra/prometheus\.yml\)", wf)
    assert m, "ci.yml no longer counts the targets with grep -cE '<pattern>' infra/prometheus.yml"
    return re.compile(m.group(1), re.M)  # this ERE (\s, ?, (#.*)?) reads the same in Python


def mjs_pattern() -> re.Pattern:
    src = (ROOT / "tools" / "console_e2e" / "prom.mjs").read_text(encoding="utf-8")
    m = re.search(r"matchAll\(/(.+?)/gm\)", src)
    assert m, "prom.mjs no longer reads the targets with matchAll(/<pattern>/gm)"
    return re.compile(m.group(1), re.M)


def main() -> int:
    problems: list[str] = []
    ci, mjs = ci_pattern(), mjs_pattern()
    real = PROM.read_text(encoding="utf-8")
    planted = real.rstrip("\n") + (
        '\n  - job_name: canary-comment\n    static_configs:\n      - targets:\n'
        '          - canary-one:9101  # planted: a trailing comment\n'
        '          - "canary-two:9102"\n')
    for label, text in (("infra/prometheus.yml", real), ("planted comment + quoted targets", planted)):
        want = yaml_targets(text)
        got_ci = len(ci.findall(text))
        got_mjs = [m.group(1) for m in mjs.finditer(text)]
        if got_ci != len(want):
            problems.append(f"{label}: ci.yml's wait step counts {got_ci} targets, the YAML has {len(want)}")
        if sorted(got_mjs) != sorted(want):
            problems.append(f"{label}: prom.mjs reads {got_mjs}, the YAML has {want}")
    if len(yaml_targets(real)) < 8:
        problems.append(f"infra/prometheus.yml has only {len(yaml_targets(real))} targets; expected the 8 services")
    if problems:
        print(f"[FAIL] Prometheus target count: {len(problems)} problem(s)")
        for p in problems:
            print("   -", p)
        return 1
    print("[OK] Prometheus target count: ci.yml and prom.mjs see every target the YAML lists (comments, quotes too)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
