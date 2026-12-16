#!/usr/bin/env python3
"""Pick the atheris targets .github/workflows/fuzz.yml runs for a change.

Reads changed file paths on stdin (newline-separated, or NUL-separated with ``-z``) and prints a JSON list of
fuzz targets, the job matrix. ``--all`` prints every target (the nightly and manual runs). fuzz.yml's ``matrix``
job feeds it ``git diff --name-only --no-renames -z <base>...HEAD`` on pull requests.

    git diff --name-only --no-renames -z origin/main...HEAD | python tools/ci_fuzz_matrix.py -z
    python tools/ci_fuzz_matrix.py --all

A target is a harness ``tools/fuzz/fuzz_<target>.py``; it fuzzes ``services/ws2-normalization/parsers/<target>.py``.

* A changed parser module runs its own target plus every target whose module imports it, directly or through
  another parser module (dns_query.py also runs suricata_eve and zeek_json). A changed harness runs its target.
* Code every harness loads runs the FULL matrix: the parser registry and the parsers' shared helpers (any module
  in the parsers package that is not a target), the services/shared modules the parsers import, the OCSF
  validator and schema, the rest of tools/fuzz/ (_common.py, make_seeds.py), the seed fixtures, the workflow,
  its pinned requirements, and this filter with its test (a filter edit must be judged by the full matrix).
  tools/test_ci_fuzz_matrix.py fails if a repo module the harness code loads is not covered here: it imports
  that code in a fresh interpreter, and it scans the source for services/shared imports made inside functions.
* An import the graph cannot follow (a bare ``import parsers``, ``importlib.import_module``, ``__import__``)
  runs the full matrix, as does a parser module that does not parse.
* Anything else (other services, tests, docs) runs nothing: fuzz is not a required check, so an empty matrix
  does not block a merge.
"""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FUZZ_DIR = "tools/fuzz/"
PARSERS_DIR = "services/ws2-normalization/parsers/"

#: Paths that run the full matrix. Entries ending in "/" are directory prefixes.
FULL_PATHS = (
    # services/shared modules the parsers and the harness import (ocsf -> ip_utils; base -> envelope -> log).
    "services/shared/__init__.py", "services/shared/ocsf.py", "services/shared/ip_utils.py",
    "services/shared/causal_keys.py", "services/shared/envelope.py", "services/shared/log.py",
    # Contract A validation every harness runs on each parsed event.
    "tools/validate_contract.py", "contracts/ocsf-event.schema.json",
    # Seeds: make_seeds.py writes check_rule_producers.FIXTURES, which also reads parsers/test_fixtures/.
    "tools/check_rule_producers.py", PARSERS_DIR + "test_fixtures/",
    ".github/workflows/fuzz.yml", ".github/ci-requirements/atheris.txt", ".github/ci-requirements/yaml.txt",
    "tools/ci_fuzz_matrix.py", "tools/test_ci_fuzz_matrix.py",
)

_TARGET_NAME = re.compile(r"[a-z0-9_]+\Z")


class FullMatrix(Exception):
    """Raised inside the path walk when one path needs every target."""


def all_targets(root: Path = ROOT) -> list[str]:
    """Every target with a harness, sorted. Names outside [a-z0-9_] are never a target (they reach a shell step)."""
    names = (p.name[len("fuzz_"):-len(".py")] for p in (root / FUZZ_DIR).glob("fuzz_*.py"))
    return sorted(n for n in names if _TARGET_NAME.match(n))


#: Calls that import a module by computed name: the graph cannot follow them, so a parser module using one
#: runs the full matrix. (plugins.py's ``EntryPoint.load()`` loads third-party plugins, never a sibling module.)
_DYNAMIC_IMPORTS = frozenset({"import_module", "__import__", "spec_from_file_location"})


def _parser_imports(root: Path) -> dict[str, set[str]]:
    """Module name -> sibling parser modules it imports, anywhere in the file (function bodies included).

    Followed: ``from .x import``, ``from . import x``, ``from parsers.x import``, ``from parsers import x``,
    ``import parsers.x``. A name that is not a module (``from parsers import resolve``) runs the package
    ``__init__``, which imports every parser, so it counts as importing ``__init__``. Not followable, so it raises
    FullMatrix: a bare ``import parsers`` (then ``parsers.x.attr``), a star import of the package, and the dynamic
    imports above. Parser tests are skipped: no harness loads them.
    """
    paths = [p for p in (root / PARSERS_DIR).glob("*.py") if not p.name.startswith("test_")]
    stems = {p.stem for p in paths}

    def sibling(name: str) -> str:
        return name if name in stems else "__init__"

    graph: dict[str, set[str]] = {}
    for path in paths:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError):
            raise FullMatrix(f"cannot parse {path.name}")
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                names = [a.name for a in node.names]
                if _DYNAMIC_IMPORTS.intersection(names):
                    raise FullMatrix(f"dynamic import in {path.name}")
                if node.level == 1 and mod:
                    deps.add(mod.split(".")[0])
                elif node.level == 1 or (node.level == 0 and mod == "parsers"):
                    if "*" in names:
                        raise FullMatrix(f"star import of the parsers package in {path.name}")
                    deps.update(sibling(n) for n in names)
                elif node.level == 0 and mod.startswith("parsers."):
                    deps.add(mod.split(".")[1])
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "parsers":
                        raise FullMatrix(f"bare 'import parsers' in {path.name}")
                    if a.name.startswith("parsers."):
                        deps.add(a.name.split(".")[1])
            elif (isinstance(node, ast.Name) and node.id in _DYNAMIC_IMPORTS) or \
                    (isinstance(node, ast.Attribute) and node.attr in _DYNAMIC_IMPORTS):
                raise FullMatrix(f"dynamic import in {path.name}")
        graph[path.stem] = deps
    return graph


def _dependents(module: str, targets: list[str], graph: dict[str, set[str]]) -> set[str]:
    """Targets whose module imports ``module``, directly or transitively."""
    out = set()
    for t in targets:
        seen, todo = set(), [t]
        while todo:
            m = todo.pop()
            if m in seen:
                continue
            seen.add(m)
            todo.extend(graph.get(m, ()))
        if module in seen:
            out.add(t)
    return out


def _is_full(p: str) -> bool:
    return any(p.startswith(e) if e.endswith("/") else p == e for e in FULL_PATHS)


def targets_for(paths: list[str], root: Path = ROOT) -> list[str]:
    """The sorted targets a change to ``paths`` must fuzz: a subset, all of them, or none."""
    targets = all_targets(root)
    try:
        picked: set[str] = set()
        graph: dict[str, set[str]] | None = None
        for raw in paths:
            p = raw.strip().replace("\\", "/")
            if not p:
                continue
            if _is_full(p):
                raise FullMatrix(p)
            if p.startswith(FUZZ_DIR):
                name = p[len(FUZZ_DIR):]
                t = name[len("fuzz_"):-len(".py")] if name.startswith("fuzz_") and name.endswith(".py") else ""
                if t not in targets:
                    raise FullMatrix(p)  # _common.py, make_seeds.py, oss-fuzz/, a removed or new harness
                picked.add(t)
            elif p.startswith(PARSERS_DIR):
                name = p[len(PARSERS_DIR):]
                if name.startswith("test_") and "/" not in name:
                    continue  # a parser test does not change what the harness runs
                module = name[:-len(".py")] if name.endswith(".py") and "/" not in name else ""
                if module not in targets:
                    raise FullMatrix(p)  # __init__.py (the registry), base.py, timeutil.py, _netjson.py, ...
                if graph is None:
                    graph = _parser_imports(root)
                picked |= {module} | _dependents(module, targets, graph)
    except FullMatrix:
        return targets
    return sorted(picked)


def main(argv: list[str]) -> int:
    if "--all" in argv:
        out = all_targets()
    else:
        data = sys.stdin.read()
        out = targets_for(data.split("\0") if "-z" in argv else data.splitlines())
    print(json.dumps(out, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
