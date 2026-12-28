"""The services talk only through the bus (ADR-004). Every direct call between two services is named here.

Checked: no service file imports from, or points at the folder of, another service; every module that uses an HTTP
client is listed with what it calls; every address of another service in the Compose files is listed. A new entry in
CALLS needs a decision of its own (ADR-014 for the newest one), not just a green test.

Not seen by this check: a call hidden behind a string built at run time, and the console's nginx, which is the
browser's way in to the APIs (services/ws7-dashboard/templates).

Run: python tools/test_bus_only_coupling.py
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
NAMES = sorted(p.name for p in SERVICES.iterdir() if re.fullmatch(r"ws\d+-[a-z]+", p.name))

# (calling module, variable with the address) -> (called service, the one request, why it is allowed)
CALLS = {
    ("ws3-indexer/inventory_write.py", "INVENTORY_URL"): (
        "ws6-inventory", "/assets/upsert", "an admin adds a device by hand (since 2026-12-02, older than this check)"),
    ("ws6-inventory/session_access.py", "WS3_AUTH_URL"): (
        "ws3-indexer", "/auth/me", "WS-6 asks whose login it is (ADR-014)"),
}
# Modules with an HTTP client that calls something outside FENGARDE's services.
OUTSIDE = {
    "ws3-indexer/reporting.py": "the operator's report backend",
    "ws3-indexer/webhooks.py": "the operator's webhooks",
    "ws3-indexer/storage/opensearch.py": "OpenSearch",
    "ws5-ai/llm_adapter.py": "Ollama",
}
HTTP_CLIENTS = {"urllib.request", "http.client", "requests", "httpx", "aiohttp", "urllib3", "shared.outbound_http", "xmlrpc.client"}
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def imports(tree: ast.AST) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out |= {node.module} | {f"{node.module}.{a.name}" for a in node.names}
    return out


def strings(tree: ast.AST) -> list[str]:
    """Every string in the code, docstrings left out."""
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and n.body and isinstance(n.body[0], ast.Expr)}
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]


def problems(rel: str, source: str) -> list[str]:
    """What this service file does that the rule does not allow."""
    own = rel.split("/")[0]
    tree = ast.parse(source)
    allowed = {CALLS[c][0] for c in CALLS if c[0] == rel}
    found = []
    for name in NAMES:
        if name == own:
            continue
        for text in strings(tree):
            # an address or a path; a plain mention in a message is fine
            if re.search(rf"(//|@){name}\b", text) and name not in allowed:
                found.append(f"{rel}: address of {name}: {text[:60]!r}")
            elif text == name or f"services/{name}" in text or f"{name}/" in text:
                found.append(f"{rel}: folder or host of {name}: {text[:60]!r}")
    others = {p.stem for n in NAMES if n != own for p in (SERVICES / n).glob("*.py")}
    mine = {p.stem for p in (SERVICES / own).glob("*.py")} | {p.name for p in (SERVICES / own).iterdir() if p.is_dir()}
    stolen = {m.split(".")[0] for m in imports(tree)} & others - mine - set(sys.stdlib_module_names)
    found += [f"{rel}: imports {m}, a module of another service" for m in sorted(stolen)]
    if imports(tree) & HTTP_CLIENTS and rel not in OUTSIDE and rel not in {c[0] for c in CALLS}:
        found.append(f"{rel}: uses an HTTP client but is not listed in CALLS or OUTSIDE")
    return found


def service_files() -> dict[str, str]:
    return {p.relative_to(SERVICES).as_posix(): p.read_text(encoding="utf-8")
            for n in NAMES for p in sorted((SERVICES / n).rglob("*.py"))
            if not p.name.startswith(("test_", "live_")) and "node_modules" not in p.parts}


class _Loader(yaml.SafeLoader):
    """Compose files with !override and !reset."""


_Loader.add_multi_constructor("!", lambda loader, _suffix, node: (
    loader.construct_mapping(node, deep=True) if isinstance(node, yaml.MappingNode)
    else loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode) else loader.construct_scalar(node)))


def compose_calls() -> set[tuple[str, str, str]]:
    """(service, variable, called service) for each address of another service in infra/docker-compose*.yml."""
    out = set()
    for path in sorted((ROOT / "infra").glob("docker-compose*.yml")):
        for service, spec in (yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader).get("services") or {}).items():
            if service not in NAMES:
                continue
            env = (spec or {}).get("environment") or {}
            pairs = env.items() if isinstance(env, dict) else (e.partition("=")[::2] for e in env)
            for var, value in pairs:
                out |= {(service, var, n) for n in NAMES if n != service and re.search(rf"\b{n}\b", str(value or ""))}
    return out


def test_the_code():
    files = service_files()
    check(len(files) > 50, f"found only {len(files)} service files")
    for rel, source in files.items():
        for p in problems(rel, source):
            check(False, p)
    for rel in {c[0] for c in CALLS} | set(OUTSIDE):
        check(rel in files and imports(ast.parse(files[rel])) & HTTP_CLIENTS, f"{rel} is listed but uses no HTTP client: remove it")
    for (rel, var), (_, request, _why) in CALLS.items():
        texts = strings(ast.parse(files[rel]))
        paths = {t for t in texts if re.fullmatch(r"/[a-z][a-z/-]*", t)}
        check(var in texts and paths == {request}, f"{rel}: must read {var} and call {request} only, has {sorted(paths)}")


def test_compose():
    expected = {(rel.split("/")[0], var, called) for (rel, var), (called, _, _) in CALLS.items()}
    check(compose_calls() == expected, f"addresses of other services in Compose: {compose_calls() ^ expected}")


def test_the_check_finds_violations():
    for label, rel, source in (
            ("HTTP client", "ws4-detection/x.py", "import urllib.request"),
            ("HTTP client, other form", "ws4-detection/x.py", "from http import client"),
            ("the shared client", "ws8-correlation/x.py", "from shared.outbound_http import no_redirect_urlopen"),
            ("address", "ws4-detection/x.py", "u = 'http://ws3-indexer:8013'"),
            ("another address in an allowed module", "ws6-inventory/session_access.py", "u = 'http://ws4-detection:8004'"),
            ("host by name", "ws4-detection/x.py", "h = 'ws3-indexer'"),
            ("folder", "ws4-detection/x.py", "import sys; sys.path.append('../ws3-indexer/')"),
            ("import", "ws4-detection/x.py", "import inventory_write"),
            ("import from", "ws6-inventory/x.py", "from triage_api import make_handler")):
        check(problems(rel, source), f"the check misses: {label}")
    harmless = "'''Asks http://ws3-indexer nothing.'''\nimport json\nm = 'WS-3 must run'"
    check(not problems("ws4-detection/x.py", harmless), "false alarm")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] bus-only coupling: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print(f"[OK] bus-only coupling: {len(NAMES)} services, direct calls: "
          + "; ".join(f"{rel.split('/')[0]} -> {called} {request}" for (rel, _), (called, request, _w) in CALLS.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
