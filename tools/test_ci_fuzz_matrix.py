"""tools/ci_fuzz_matrix.py: the fuzz.yml matrix a change runs (some parsers, all of them, or none)."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "services"))
sys.path.insert(0, str(ROOT / "services" / "ws2-normalization"))
import ci_fuzz_matrix as M  # noqa: E402
from parsers import _REGISTRY  # noqa: E402

P = "services/ws2-normalization/parsers/"
ALL = M.all_targets()

# 1. The full (nightly) matrix is every registered parser, each with its harness and parser module: the same 23
#    targets the hand-written list in fuzz.yml named before 2026-12-16.
assert ALL == sorted(_REGISTRY), f"full matrix {ALL} != registered parsers {sorted(_REGISTRY)}"
assert len(ALL) == 23, len(ALL)
for t in ALL:
    assert (ROOT / P / f"{t}.py").is_file(), f"harness fuzz_{t}.py has no parser module {P}{t}.py"

# 2. Parser-only change: that parser's target, plus every target whose module imports it.
assert M.targets_for([P + "linux_ssh.py"]) == ["linux_ssh"]
assert M.targets_for([P + "ruggedcom_ros.py", P + "cisco_asa.py"]) == ["cisco_asa", "ruggedcom_ros"]
assert M.targets_for([P + "dns_query.py"]) == ["dns_query", "suricata_eve", "zeek_json"], "suricata/zeek import dns_query"
assert M.targets_for([P + "generic_syslog.py"]) == ["cef", "generic_syslog"], "cef imports generic_syslog"
assert M.targets_for(["tools/fuzz/fuzz_cef.py"]) == ["cef"], "a harness change fuzzes its own target"
assert M.targets_for([P + "linux_ssh.py", P + "test_linux_ssh.py", "docs/guides/adding-a-parser.md"]) == ["linux_ssh"]
assert M.targets_for([P.replace("/", "\\") + "sysmon.py"]) == ["sysmon"], "windows separators"

# 3. Shared change: the full matrix.
for p in (P + "__init__.py", P + "base.py", P + "timeutil.py", P + "_netjson.py", P + "proc_launch.py", P + "plugins.py",
          P + "new_helper.py", P + "test_fixtures/suricata_eve_real.json",
          "services/shared/ocsf.py", "services/shared/ip_utils.py", "services/shared/envelope.py",
          "tools/validate_contract.py", "contracts/ocsf-event.schema.json", "tools/check_rule_producers.py",
          "tools/fuzz/_common.py", "tools/fuzz/make_seeds.py", "tools/fuzz/oss-fuzz/build.sh", "tools/fuzz/fuzz_removed.py",
          ".github/workflows/fuzz.yml", ".github/ci-requirements/atheris.txt",
          "tools/ci_fuzz_matrix.py", "tools/test_ci_fuzz_matrix.py"):
    assert M.targets_for([p]) == ALL, f"{p} must run the full matrix"
    assert M.targets_for([P + "linux_ssh.py", p]) == ALL, f"{p} with a parser change must still run the full matrix"

# 4. No relevant change: nothing.
for p in ("README.md", "CHANGELOG.md", "services/ws4-detection/engine.py", "services/shared/bus.py",
          "services/ws2-normalization/main.py", P + "test_linux_ssh.py", "contracts/rules/ssh_bruteforce.yml",
          ".github/workflows/ci.yml", "tools/ci_eval_filter.py"):
    assert M.targets_for([p]) == [], f"{p} must not fuzz anything"
assert M.targets_for([]) == [] and M.targets_for(["", " "]) == []

# 5. The import graph is read from the tree: a fake repo where b imports a (through a helper) and c does not.
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / P).mkdir(parents=True)
    (root / "tools/fuzz").mkdir(parents=True)
    for t in ("a", "b", "c", "Bad-Name"):
        (root / "tools/fuzz" / f"fuzz_{t}.py").write_text("")
    (root / P / "a.py").write_text("X = 1\n")
    (root / P / "helper.py").write_text("from .a import X\n")
    (root / P / "b.py").write_text("from . import helper\n")
    (root / P / "c.py").write_text("import parsers.helper_two\n")
    assert M.all_targets(root) == ["a", "b", "c"], "a harness name outside [a-z0-9_] is never a target (it reaches a shell)"
    assert M.targets_for([P + "a.py"], root) == ["a", "b"]
    assert M.targets_for([P + "c.py"], root) == ["c"]
    (root / P / "b.py").write_text("def (:\n")
    assert M.targets_for([P + "a.py"], root) == ["a", "b", "c"], "an unreadable parser module fails closed (full matrix)"

# 6. Drift guard: every repo module a harness loads (parsers package + the OCSF validator, in a fresh
#    interpreter) is covered: a target module, or a path that runs the full matrix.
probe = ("import sys, json; sys.path[:0] = [sys.argv[1] + '/services', sys.argv[1] + '/services/ws2-normalization'];"
         "import parsers; from shared.ocsf import validate;"
         "print(json.dumps([getattr(m, '__file__', None) for m in list(sys.modules.values())]))")
r = subprocess.run([sys.executable, "-c", probe, str(ROOT)], capture_output=True, text=True, cwd=ROOT)
assert r.returncode == 0, r.stderr
loaded = sorted({Path(f).resolve().relative_to(ROOT).as_posix() for f in json.loads(r.stdout)
                 if f and Path(f).resolve().is_relative_to(ROOT)})
assert P + "__init__.py" in loaded and "services/shared/ocsf.py" in loaded, loaded
uncovered = [f for f in loaded if not M.targets_for([f])]
assert not uncovered, f"harness code that runs no fuzz target when changed (add to FULL_PATHS): {uncovered}"

# 7. The workflow: pull_request paths cover everything the script can pick, the matrix comes from the script,
#    and nightly/manual runs still take the full list.
wf_text = (ROOT / ".github/workflows/fuzz.yml").read_text(encoding="utf-8")
wf = yaml.safe_load(wf_text)
on = wf.get("on", wf.get(True))  # PyYAML reads the bare key `on` as True
assert "schedule" in on and "workflow_dispatch" in on
patterns = on["pull_request"]["paths"]
for pat in patterns:
    assert "*" not in pat or (pat.endswith("/**") and "*" not in pat[:-3]), f"unsupported paths pattern {pat}"


def triggers(path: str) -> bool:
    return any(path == pat or (pat.endswith("/**") and path.startswith(pat[:-2])) for pat in patterns)


for entry in M.FULL_PATHS + (M.FUZZ_DIR, M.PARSERS_DIR):
    probe_path = entry + "x.py" if entry.endswith("/") else entry
    assert triggers(probe_path), f"fuzz.yml pull_request paths miss {entry}: such a PR would never start the workflow"
assert not triggers("services/ws4-detection/engine.py") and not triggers("README.md")
assert wf["jobs"]["fuzz"]["strategy"]["matrix"]["target"] == "${{ fromJSON(needs.matrix.outputs.targets) }}"
assert wf["jobs"]["fuzz"]["if"] == "needs.matrix.outputs.targets != '[]'", "an empty matrix must skip the job, not fail it"
assert "tools/ci_fuzz_matrix.py -z" in wf_text and "tools/ci_fuzz_matrix.py --all" in wf_text
assert "${{ matrix.target }}" not in "".join(s.get("run", "") for s in wf["jobs"]["fuzz"]["steps"]), \
    "pass the target to run: steps through env, not ${{ }} interpolation"


# 8. CLI: NUL-separated input (git diff -z), newline input, --all.
def cli(data: str, *args: str) -> list:
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "ci_fuzz_matrix.py"), *args], input=data,
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


assert cli(f"docs/a b.md\0{P}cef.py\0", "-z") == ["cef"]
assert cli(f"README.md\n{P}base.py\n") == ALL
assert cli("README.md\n") == [] and cli("") == []
assert cli("", "--all") == ALL
print(f"[OK] ci_fuzz_matrix: full matrix = {len(ALL)} registered parsers; a parser change fuzzes it and its importers, "
      "shared harness code runs everything, unrelated changes run nothing; workflow paths cover the filter")
