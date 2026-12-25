"""tools/ci_fuzz_matrix.py: the fuzz.yml matrix a change runs (some parsers, all of them, or none)."""
import ast
import json
import re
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

# 1. The full (nightly) matrix is every registered parser, each with its harness and parser module. 23 is a floor:
#    the hand-written list in fuzz.yml named 23 targets before 2026-12-16; a new parser needs no edit here.
assert ALL == sorted(_REGISTRY), f"full matrix {ALL} != registered parsers {sorted(_REGISTRY)}"
assert len(ALL) >= 23, f"the full matrix lost targets: {len(ALL)} < 23"
for t in ALL:
    assert (ROOT / P / f"{t}.py").is_file(), f"harness fuzz_{t}.py has no parser module {P}{t}.py"

# 2. Parser-only change: that parser's target, plus every target whose module imports it.
assert M.targets_for([P + "linux_ssh.py"]) == ["linux_ssh"]
assert M.targets_for([P + "ruggedcom_ros.py", P + "cisco_asa.py"]) == ["cisco_asa", "ruggedcom_ros"]
assert M.targets_for([P + "dns_query.py"]) == ["dns_query", "suricata_eve", "zeek_json"], "suricata/zeek import dns_query"
assert M.targets_for([P + "generic_syslog.py"]) == [
    "cef", "dns_query", "generic_syslog", "linux_ssh", "ruggedcom_ros", "siemens_netsyslog", "suricata_eve", "zeek_json"
], "line_time imports generic_syslog's year rule, suricata/zeek import dns_query"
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

    # Every absolute and relative import form the graph follows, at module level or inside a function.
    (root / P / "__init__.py").write_text("from .a import X\nfrom .c import Y\n")
    for src in ("from parsers import a\n", "from parsers.a import X\n", "import parsers.a\n", "from . import a\n",
                "from .a import X\n", "def parse():\n    from parsers import a\n",
                "from parsers import resolve\n", "from . import resolve\n"):  # a name, not a module: __init__ runs
        (root / P / "b.py").write_text(src)
        assert M.targets_for([P + "a.py"], root) == ["a", "b"], f"b.py importing a via {src!r} must fuzz b"
    # Import forms the graph cannot follow: the full matrix.
    for src in ("import parsers\n", "def parse():\n    import parsers\n", "from parsers import *\n", "from . import *\n",
                "import importlib\nm = importlib.import_module('parsers.a')\n",
                "from importlib import import_module\n", "m = __import__('parsers.a')\n",
                "from importlib.util import spec_from_file_location\n",
                # #331 review N1: forms that walked around the call-name deny-list. The trigger is now the
                # capability (a loader module, sys.modules, a code-running builtin), however the call is spelled.
                "import sys\nm = sys.modules['parsers.a']\n",
                "import sys as s\ndef parse():\n    return s.modules.get('parsers.a')\n",
                "from sys import modules\n",
                "import importlib\nm = getattr(importlib, 'import' + '_module')('parsers.a')\n",
                "import importlib.util as u\nspec = u.find_spec('parsers.a')\nm = u.module_from_spec(spec)\n",
                "import runpy\nrunpy.run_module('parsers.a')\n",
                "def parse():\n    import runpy\n    return runpy.run_path('a.py')\n",
                "import pkgutil\n",
                "exec(open('a.py').read())\n",
                "f = eval\nf('1')\n",
                "code = compile('import parsers.a', 'x', 'exec')\n",
                # #339 review L1: forms that walked around the first capability list.
                "import builtins\nbuiltins.exec(open('a.py').read())\n",
                "from builtins import exec as run\n",
                "m = getattr(__builtins__, '__imp' + 'ort__')('parsers.a')\n",
                "import sys\nm = getattr(sys, 'mod' + 'ules')['parsers.a']\n",
                "import sys\nm = vars(sys)['modules']['parsers.a']\n",
                "import sys\nm = sys.__dict__['modules']['parsers.a']\n",
                "import sys as s\ndef parse():\n    return getattr(s, 'mod' + 'ules')\n",
                "import sys\nalias = sys\n",
                "import sys\ndef f(x):\n    return x\nf(sys)\n"):
        (root / P / "b.py").write_text(src)
        assert M.targets_for([P + "a.py"], root) == ["a", "b", "c"], f"b.py with {src!r} must run the full matrix"
    # The plugins.py exemption is that file and that module only.
    (root / P / "b.py").write_text("from importlib.metadata import entry_points\n")
    assert M.targets_for([P + "a.py"], root) == ["a", "b", "c"], "importlib.metadata outside plugins.py is a loader"
    (root / P / "b.py").write_text("X = 2\n")
    (root / P / "plugins.py").write_text("from importlib.metadata import EntryPoint, entry_points\n")
    assert M.targets_for([P + "a.py"], root) == ["a"], "plugins.py's entry-point import is the reviewed exception"
    (root / P / "plugins.py").write_text("from importlib.metadata import entry_points\nimport importlib\n")
    assert M.targets_for([P + "a.py"], root) == ["a", "b", "c"], "any other loader import in plugins.py still trips"
    (root / P / "plugins.py").unlink()
    # ...while ordinary attribute calls that share a name stay followable (re.compile is everywhere in parsers/)
    for src in ("import re\n_X = re.compile('a')\n", "import sys\nsys.exit\n", "import json\njson.loads('1')\n",
                "import sys\nif sys.version_info >= (3, 11):\n    X = sys.maxsize\n"):
        (root / P / "b.py").write_text(src)
        assert M.targets_for([P + "a.py"], root) == ["a"], f"b.py with {src!r} must not run the full matrix"
    (root / P / "b.py").write_text("X = 2\n")
    (root / P / "test_b.py").write_text("import parsers\nimport importlib\nimportlib.import_module('parsers.b')\n")
    assert M.targets_for([P + "a.py"], root) == ["a"], "parser tests are not harness code: their imports do not count"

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


# 6b. The probe above sees only imports made at load time. A services/shared module imported inside a function
#     (plugins.py imports shared.log that way) is found by scanning the source: every parser module, the harness
#     code and the validator, then each shared module they import, in turn. Each one must run the full matrix.
def shared_imports(path: Path) -> set[str]:
    """``shared`` module names ``path`` imports anywhere in the file."""
    in_shared = path.parent == ROOT / "services" / "shared"
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names if a.name.split(".")[0] == "shared"}
        elif isinstance(node, ast.ImportFrom):
            mod = "shared" + (f".{node.module}" if node.module else "") if node.level == 1 and in_shared else node.module
            if mod and mod.split(".")[0] == "shared":
                found.add(mod)
                found |= {f"{mod}.{a.name}" for a in node.names}  # `from shared import log` names a module
    return found


def shared_file(module: str) -> str | None:
    """Repo path of a ``shared`` module, or None for a name that is not a module (a function, a constant)."""
    base = ROOT / "services" / Path(*module.split("."))
    for f in (base.with_suffix(".py"), base / "__init__.py"):
        if f.is_file():
            return f.relative_to(ROOT).as_posix()
    return None


todo = [p for p in (ROOT / P).glob("*.py") if not p.name.startswith("test_")]
todo += list((ROOT / "tools" / "fuzz").glob("*.py")) + [ROOT / "tools" / "validate_contract.py"]
scanned: set[Path] = set()
shared_used: set[str] = set()
while todo:
    path = todo.pop()
    if path in scanned:
        continue
    scanned.add(path)
    for module in shared_imports(path):
        f = shared_file(module)
        if f and f not in shared_used:
            shared_used.add(f)
            todo.append(ROOT / f)
assert "services/shared/log.py" in shared_used, "the scan must see plugins.py's function-body import of shared.log"
missed = sorted(f for f in shared_used if M.targets_for([f]) != ALL)
assert not missed, f"services/shared modules the parsers or harness import (maybe lazily) that do not run the full matrix " \
                   f"when changed (add to FULL_PATHS): {missed}"
with tempfile.TemporaryDirectory() as d:
    lazy = Path(d) / "lazy.py"
    lazy.write_text("def parse():\n    from shared.bus import make_bus\n    import shared.sanitize\n", encoding="utf-8")
    assert shared_imports(lazy) == {"shared.bus", "shared.bus.make_bus", "shared.sanitize"}, shared_imports(lazy)
    assert shared_file("shared.bus") == "services/shared/bus.py" and shared_file("shared.bus.make_bus") is None
    assert M.targets_for(["services/shared/bus.py"]) == [], "so a parser that adds such an import must extend FULL_PATHS"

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
pick = "\n".join(line.split("#", 1)[0] for s in wf["jobs"]["matrix"]["steps"] for line in s.get("run", "").splitlines())
assert "tools/ci_fuzz_matrix.py -z" in pick and "tools/ci_fuzz_matrix.py --all" in pick, "the matrix step calls the filter"
assert pick.index('"::stop-commands::$stop"') < pick.index("tr '\\0' '\\n'") < pick.index('"::$stop::"'), \
    "PR file names are printed with workflow commands stopped"
# #331 review N2: the stop token must be unguessable per run. A fixed token lets a PR file name that contains
# "::<token>::" resume command processing; the line above passes with `stop=fixedtoken`, so pin the source.
stop_lines = [line.strip() for line in pick.splitlines() if line.strip().startswith("stop=")]
assert len(stop_lines) == 1, f"one stop= assignment in the matrix step, got {stop_lines}"
_tok = re.fullmatch(r"stop=\$\(python3 -c 'import secrets; print\(secrets\.token_hex\((\d+)\)\)'\)", stop_lines[0])
assert _tok and int(_tok.group(1)) >= 16, \
    f"the stop token must come from secrets.token_hex(>=16) on each run, got {stop_lines[0]!r}"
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
