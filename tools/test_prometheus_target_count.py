"""container-smoke's Prometheus checks must count every scrape target (CI audit 2026-12-16).

The wait step in ci.yml and tools/console_e2e/prom.mjs both need the targets in infra/prometheus.yml. They used
line patterns, and each pattern missed valid YAML: a trailing comment (a canary run printed "prometheus targets up:
7 of 7 configured" while 8 were configured), then single quotes and flow lists (reported by kubbsdev). Both now
take the list from tools/prom_targets.py, a YAML parse. This checks:

  1. the helper returns exactly the YAML's targets for the real file and for every planted form (plain, comment,
     double and single quotes, a flow list), and refuses an empty or malformed list;
  2. ci.yml's wait step and prom.mjs both call the helper and read the file no other way, checked on code with the
     comments removed: the wait step's one assignment to `want` is exactly the helper line ending `|| exit 1`, and
     prom.mjs's `const TARGETS =` statement is exactly the frozen execFileSync call of the helper, with TARGETS
     assigned and changed nowhere else (#339 review L2: a substring check let `|| want=0`, a later `want=7` and a
     hard-coded list with the helper named in a comment pass). Node then runs that exact statement and every write
     to the list must throw; the same statement without Object.freeze must not, so the check can tell;
  3. that check goes red on every bypass named above and on the old grep and matchAll, so it cannot pass vacuously.

Run: python tools/test_prometheus_target_count.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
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
    ("IP literals", "      - targets:\n          - 10.0.0.5:9100\n          - '[::1]:9101'\n",
     ["10.0.0.5:9100", "[::1]:9101"]),
]
MALFORMED = [
    ("a target without a port", "      - targets: ['canary-x']\n"),
    ("an IP literal without a port", "      - targets: ['10.0.0.5']\n"),
    ("a port above 65535", "      - targets: ['canary-y:99999']\n"),
    ("a non-string target", "      - targets: [9100]\n"),
]

CI_LINE = "want=$(python tools/prom_targets.py --count) || exit 1"
MJS_STMT = ('const TARGETS = Object.freeze(JSON.parse(execFileSync(process.env.PYTHON || "python", '
            '[path.join(REPO, "tools", "prom_targets.py")], { encoding: "utf8" })));')
UNFROZEN_STMT = ('const TARGETS = JSON.parse(execFileSync(process.env.PYTHON || "python", '
                 '[path.join(REPO, "tools", "prom_targets.py")], { encoding: "utf8" }));')
# Writes that would shrink or replace the checked list after the helper call.
WRITES = ["TARGETS.length = 0", "Object.assign(TARGETS, { length: 1 })", "TARGETS.push('extra:1')",
          "TARGETS[0] = 'x:1'", "TARGETS.splice(0)"]
# A shell assignment or read of `want` (want=, want+=, export want=, read want); "$want" is a use, not one.
_WANT_SET = re.compile(r"(?<![\w$])want\s*[-+*/]?=(?!=)|\bread\b[^\n;|&]*\bwant\b")
# Any binding of TARGETS, or a change to its contents after the one assignment.
_TARGETS_SET = re.compile(r"(?<![\w.$])TARGETS\s*=(?!=)")
_TARGETS_CHANGE = re.compile(
    r"(?<![\w.$])TARGETS\s*(?:\.\s*(?:push|pop|shift|unshift|splice|fill|sort|reverse|copyWithin)\s*\(|"
    r"\.\s*length\s*=(?!=)|\[[^\]]*\]\s*=(?!=))"
    r"|(?:Object\.(?:assign|defineProperty|defineProperties|setPrototypeOf)|Reflect\.\w+)\s*\(\s*TARGETS\b")


def with_job(real: str, static_configs: str) -> str:
    return real.rstrip("\n") + "\n  - job_name: canary\n    static_configs:\n" + static_configs


def ci_step(wf: str) -> str:
    """The Prometheus wait step, up to the next step."""
    m = re.search(r"- name: Start Prometheus.*?\n(?=      - (?:name|uses):)", wf, re.S)
    return m.group(0) if m else ""


def shell_code(step: str) -> list[str]:
    """The run block's lines, stripped, without comment lines or trailing comments."""
    body = step.split("run: |", 1)[1] if "run: |" in step else ""
    out = []
    for ln in body.splitlines():
        ln = re.sub(r"(^|\s)#.*$", "", ln).strip()
        if ln:
            out.append(ln)
    return out


def js_code(src: str) -> str:
    """The module without /* */ blocks or // comments (no string in prom.mjs contains //)."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return "\n".join(re.sub(r"(^|[\s;,{}()])//.*$", r"\1", ln).rstrip() for ln in src.splitlines())


def caller_problems(wf: str, mjs: str) -> list[str]:
    """Both callers must take the targets from the helper, exactly, and set them no other way."""
    out = []
    step = ci_step(wf)
    code = shell_code(step)
    if not step:
        out.append("ci.yml has no 'Start Prometheus ...' wait step")
    else:
        sets = [ln for ln in code if _WANT_SET.search(ln)]
        if sets != [CI_LINE]:
            out.append(f"ci.yml's wait step must set want once, by exactly {CI_LINE!r}; it sets it by {sets}")
        if any("prometheus.yml" in ln for ln in code):
            out.append("ci.yml's wait step reads infra/prometheus.yml itself, around the helper")
    js = js_code(mjs)
    stmts = [ln.strip() for ln in js.splitlines() if _TARGETS_SET.search(ln)]
    if stmts != [MJS_STMT]:
        out.append(f"prom.mjs must assign TARGETS once, by exactly the helper call {MJS_STMT!r}; got {stmts}")
    if _TARGETS_CHANGE.search(js):
        out.append("prom.mjs changes TARGETS after the helper call")
    if re.search(r"readFileSync\([^)]*prometheus\.yml|matchAll\(", js):
        out.append("prom.mjs reads infra/prometheus.yml itself, around the helper")
    return out


def node_writes(stmt: str) -> dict | None:
    """Run ``stmt`` as prom.mjs does (an ES module), then try each write. None when node is not on PATH."""
    node = shutil.which("node")
    if not node:
        return None
    lines = ['import { execFileSync } from "node:child_process";', 'import path from "node:path";',
             f"const REPO = {json.dumps(str(ROOT))};", stmt, "const out = {};"]
    for w in WRITES:
        lines.append(f"try {{ {w}; out[{json.dumps(w)}] = 'no throw'; }} "
                     f"catch (e) {{ out[{json.dumps(w)}] = e.constructor.name; }}")
    lines.append("console.log(JSON.stringify({ targets: TARGETS.length, out }));")
    r = subprocess.run([node, "--input-type=module", "-e", "\n".join(lines)], capture_output=True, text=True,
                       env={**os.environ, "PYTHON": sys.executable})
    if r.returncode != 0:
        return {"error": (r.stderr or r.stdout).strip()[-300:]}
    return json.loads(r.stdout)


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

    # 2b. the frozen list: every write throws, and the unfrozen statement is the control that lets them through
    frozen, unfrozen = node_writes(MJS_STMT), node_writes(UNFROZEN_STMT)
    if frozen is None or unfrozen is None:
        if os.environ.get("CI"):
            problems.append("node is not on PATH in CI: the frozen-TARGETS check cannot run")
        else:
            print("   [SKIP] node not on PATH: the frozen-TARGETS write check did not run here (CI requires it)")
    elif "error" in frozen or "error" in unfrozen:
        problems.append(f"node could not run the TARGETS statement: {frozen.get('error') or unfrozen.get('error')}")
    else:
        if frozen["targets"] != len(base):
            problems.append(f"the frozen statement read {frozen['targets']} targets, the YAML has {len(base)}")
        for w, got in frozen["out"].items():
            if got != "TypeError":
                problems.append(f"prom.mjs's TARGETS: `{w}` must throw TypeError, got {got}")
        if all(got == "TypeError" for got in unfrozen["out"].values()):
            problems.append("the writes threw on an unfrozen list too: the write check cannot tell frozen apart")

    # 3. the caller check goes red on every way round the helper (the patterns it replaced, and #339 review L2)
    old_grep = "want=$(grep -cE '^\\s*-\\s*\"?[A-Za-z][A-Za-z0-9._-]*:[0-9]+\"?\\s*(#.*)?$' infra/prometheus.yml)"
    old_match = ('const TARGETS = [...fs.readFileSync(path.join(REPO, "infra", "prometheus.yml"), "utf8")'
                 '.matchAll(/^\\s*-\\s*"?([A-Za-z][A-Za-z0-9._-]*:\\d+)"?\\s*(?:#.*)?$/gm)].map((m) => m[1]);')
    hard_coded = ('const TARGETS = ["ws1-collectors:8001", "ws2-normalization:8002"];  '
                  '// JSON.parse(execFileSync("python", ["tools/prom_targets.py"]))')
    wf_plants = [
        ("ci.yml's old grep in place of the helper", old_grep),
        ("ci.yml falling back to want=0 when the helper fails", "want=$(python tools/prom_targets.py --count) || want=0"),
        ("ci.yml setting want=7 after the helper line", CI_LINE + "\n          want=7"),
        ("ci.yml with the helper line only in a comment",
         "# " + CI_LINE + "\n          want=$(grep -c ':80' infra/prometheus.yml)"),
        ("ci.yml reading want with read", CI_LINE + "\n          read -r want < /dev/null || true"),
    ]
    mjs_plants = [
        ("prom.mjs's old matchAll in place of the helper", old_match),
        ("prom.mjs with a hard-coded list, the helper named in a comment", hard_coded),
        ("prom.mjs reassigning TARGETS after the helper", MJS_STMT + "\nlet T2 = 0; TARGETS = [];"),
        ("prom.mjs trimming TARGETS after the helper", MJS_STMT + "\nTARGETS.splice(7);"),
        ("prom.mjs with the helper call not frozen", UNFROZEN_STMT),
        ("prom.mjs emptying TARGETS by Object.assign", MJS_STMT + "\nObject.assign(TARGETS, { length: 0 });"),
    ]
    if CI_LINE not in wf or MJS_STMT not in mjs:
        problems.append("could not plant the bypasses (a caller changed shape): update this test")
    else:
        for label, line in wf_plants:
            if not caller_problems(wf.replace(CI_LINE, line), mjs):
                problems.append(f"the caller check passed with {label}")
        for label, stmt in mjs_plants:
            if not caller_problems(wf, mjs.replace(MJS_STMT, stmt)):
                problems.append(f"the caller check passed with {label}")

    if problems:
        print(f"[FAIL] Prometheus target count: {len(problems)} problem(s)")
        for p in problems:
            print("   -", p)
        return 1
    print("[OK] Prometheus target count: ci.yml and prom.mjs take every target from a YAML parse "
          "(comments, both quote styles, flow lists, IP literals); every bypass planted fails the check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
