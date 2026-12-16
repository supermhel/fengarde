"""container-smoke's Prometheus checks must count every scrape target (CI audit 2026-12-16).

The wait step in ci.yml and tools/console_e2e/prom.mjs both need the targets in infra/prometheus.yml. They used
line patterns, and each pattern missed valid YAML: a trailing comment (a canary run printed "prometheus targets up:
7 of 7 configured" while 8 were configured), then single quotes and flow lists (reported by kubbsdev). Both now
take the list from tools/prom_targets.py, a YAML parse. This checks:

  1. the helper returns exactly the YAML's targets for the real file and for every planted form (plain, comment,
     double and single quotes, a flow list), and refuses an empty or malformed list;
  2. ci.yml's wait step and prom.mjs both call the helper and read the file no other way;
  3. that check goes red on the old grep and the old matchAll (a bypassed helper), so it cannot pass vacuously.

Run: python tools/test_prometheus_target_count.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import prom_targets  # noqa: E402

PROM = ROOT / "infra" / "prometheus.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
MJS = ROOT / "tools" / "console_e2e" / "prom.mjs"
HELPER = ROOT / "tools" / "prom_targets.py"

# (label, static_configs of a planted scrape job, the targets it adds)
FORMS = [
    ("trailing comment", "      - targets:\n          - canary-a:9101  # planted\n", ["canary-a:9101"]),
    ("double quotes", '      - targets:\n          - "canary-b:9102"\n', ["canary-b:9102"]),
    ("single quotes", "      - targets:\n          - 'canary-c:9103'\n", ["canary-c:9103"]),
    ("flow list, mixed quotes", "      - targets: ['canary-d:9104', \"canary-e:9105\", canary-f:9106]\n",
     ["canary-d:9104", "canary-e:9105", "canary-f:9106"]),
    ("flow list with a comment", "      - targets: ['canary-g:9107']  # planted\n", ["canary-g:9107"]),
]
MALFORMED = [
    ("a target without a port", "      - targets: ['canary-x']\n"),
    ("a non-string target", "      - targets: [9100]\n"),
]


def with_job(real: str, static_configs: str) -> str:
    return real.rstrip("\n") + "\n  - job_name: canary\n    static_configs:\n" + static_configs


def ci_step(wf: str) -> str:
    """The Prometheus wait step, up to the next step."""
    m = re.search(r"- name: Start Prometheus.*?\n(?=      - (?:name|uses):)", wf, re.S)
    return m.group(0) if m else ""


def caller_problems(wf: str, mjs: str) -> list[str]:
    """Both callers must take the targets from the helper and read the file no other way."""
    out = []
    step = ci_step(wf)
    body = step.split("run: |", 1)[1] if "run: |" in step else ""
    code = [ln for ln in body.splitlines() if not ln.strip().startswith("#")]
    if not step:
        out.append("ci.yml has no 'Start Prometheus ...' wait step")
    elif not any(re.search(r"want=\$\(python tools/prom_targets\.py --count\)", ln) for ln in code):
        out.append("ci.yml's wait step does not take its count from python tools/prom_targets.py --count")
    if any("prometheus.yml" in ln for ln in code):
        out.append("ci.yml's wait step reads infra/prometheus.yml itself, around the helper")
    if "prom_targets.py" not in mjs or "execFileSync" not in mjs:
        out.append("prom.mjs does not take its targets from tools/prom_targets.py")
    if re.search(r"readFileSync\([^)]*prometheus\.yml|matchAll\(", mjs):
        out.append("prom.mjs reads infra/prometheus.yml itself, around the helper")
    return out


def run_helper(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HELPER), *args], capture_output=True, text=True)


def main() -> int:
    problems: list[str] = []
    real = PROM.read_text(encoding="utf-8")
    base = prom_targets.targets(real)
    if len(base) < 8:
        problems.append(f"infra/prometheus.yml has only {len(base)} targets; expected the 8 services")

    # 1. the helper, on the real file and every planted form
    for label, extra, added in FORMS:
        got = prom_targets.targets(with_job(real, extra))
        if got != base + added:
            problems.append(f"{label}: the helper read {got[len(base):]}, the planted job lists {added}")
    for label, extra in MALFORMED:
        try:
            prom_targets.targets(with_job(real, extra))
            problems.append(f"{label}: the helper accepted it")
        except ValueError:
            pass
    # the CLI both callers run: a JSON list, --count, and a non-zero exit on an empty or malformed file
    r = run_helper()
    if r.returncode != 0 or json.loads(r.stdout or "null") != base:
        problems.append(f"prom_targets.py printed {r.stdout.strip()!r} (rc {r.returncode}), expected {base}")
    r = run_helper("--count")
    if r.returncode != 0 or r.stdout.strip() != str(len(base)):
        problems.append(f"prom_targets.py --count printed {r.stdout.strip()!r}, expected {len(base)}")
    with tempfile.TemporaryDirectory() as d:
        for label, text in (("no targets", "scrape_configs: []\n"),
                            ("a malformed target", with_job(real, MALFORMED[0][1]))):
            f = Path(d) / "prometheus.yml"
            f.write_text(text, encoding="utf-8")
            r = run_helper("--count", str(f))
            if r.returncode == 0:
                problems.append(f"prom_targets.py exits 0 on {label}; the wait step would not stop")

    # 2. both callers use the helper
    wf, mjs = CI.read_text(encoding="utf-8"), MJS.read_text(encoding="utf-8")
    problems += caller_problems(wf, mjs)

    # 3. the caller check goes red when the helper is bypassed (the line patterns this replaced)
    old_grep = "want=$(grep -cE '^\\s*-\\s*\"?[A-Za-z][A-Za-z0-9._-]*:[0-9]+\"?\\s*(#.*)?$' infra/prometheus.yml)"
    old_match = ('const TARGETS = [...fs.readFileSync(path.join(REPO, "infra", "prometheus.yml"), "utf8")'
                 '.matchAll(/^\\s*-\\s*"?([A-Za-z][A-Za-z0-9._-]*:\\d+)"?\\s*(?:#.*)?$/gm)].map((m) => m[1]);')
    wf_bypassed = re.sub(r"want=\$\(python tools/prom_targets\.py --count\)[^\n]*", lambda _: old_grep, wf)
    mjs_bypassed = re.sub(r"const TARGETS = [^\n]*prom_targets\.py[^\n]*", lambda _: old_match, mjs)
    if wf_bypassed == wf or mjs_bypassed == mjs:
        problems.append("could not plant the bypass (a caller changed shape): update this test")
    else:
        if not caller_problems(wf_bypassed, mjs):
            problems.append("the caller check passed with ci.yml's old grep in place of the helper")
        if not caller_problems(wf, mjs_bypassed):
            problems.append("the caller check passed with prom.mjs's old matchAll in place of the helper")

    if problems:
        print(f"[FAIL] Prometheus target count: {len(problems)} problem(s)")
        for p in problems:
            print("   -", p)
        return 1
    print("[OK] Prometheus target count: ci.yml and prom.mjs take every target from a YAML parse "
          "(comments, both quote styles, flow lists); a bypassed helper fails the check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
