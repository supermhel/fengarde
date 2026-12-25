"""WS-3 routes against contracts/triage-api.yaml, in both directions, without network
(OpenSSF Baseline OSPS-SA-02.01, docs/security/openssf-baseline-gap.md F5).

Three sources must name the same (method, path) set:

  code      the dispatcher itself, read from the source of `triage_api.Handler` (AST), not
            from the hand-kept ROUTE_INVENTORY;
  inventory `triage_api.ROUTE_INVENTORY`;
  contract  the operations in contracts/triage-api.yaml, all under /api/v1.

What the reader does not know is an error, not a gap it passes over:
  - in the dispatcher, any other use of the path (`path.startswith(...)`, `path in (...)`, a new helper);
  - outside the dispatcher, any read of the request path (HANDLER_MODULES), e.g. in `_check_auth`;
  - on the assembled class, a `do_*` method that the reader did not read, however it got there
    (`do_DELETE = do_POST`, a base class, setattr), and a replaced request loop of http.server.
This covers the ways a route is normally written, not every possible one. Not found:
  - code that hides the path from a reader of the source (`getattr(self, name)`, a module not in
    HANDLER_MODULES);
  - a path helper that accepts more than its arguments say. The reader takes the arguments of
    `_id_from_path` and `_alert_id_from_path` at their word, so widening `_id_from_path` to a second
    prefix would serve, for example, `/cases/{id}` unnoticed.

Then every contract operation is sent to the assembled handler in memory (no socket; connect and
bind raise). It must be routed bare and under /api/v1, without a crash (500), and `x-rbac-only: true`
must be set exactly on the operations that do not exist while RBAC is off.

Not checked here: request and response bodies, query parameters, status codes, and which role a
route asks for.

Run: python services/ws3-indexer/test_route_contract.py
"""
from __future__ import annotations

import ast
import contextlib
import functools
import io
import json
import os
import re
import socket
import sys
import types
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
CONTRACT_PATH = HERE.parent.parent / "contracts" / "triage-api.yaml"
CODE_PATH = HERE / "triage_api.py"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
# Settings that would change which answer a route gives; read at import or per request.
for _name in ("FENGARDE_API_KEY", "FENGARDE_REQUIRE_ADMIN_MFA", "RATE_LIMIT_REQUESTS_PER_MIN",
              "FENGARDE_SESSION_BACKEND"):
    os.environ.pop(_name, None)

from shared.sessions import SessionStore  # noqa: E402
from shared.users import UserStore  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
import triage_api  # noqa: E402

PREFIX = "/api/v1"
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
# Which HTTP methods reach each dispatcher function of Handler.
DISPATCHERS = {"do_GET": {"GET"}, "_route_get": {"GET"}, "do_POST": {"POST"}, "_route_post": {"POST"},
               "do_PUT": {"PUT"}, "do_PATCH": {"PATCH"}, "_do_admin_write": {"PUT", "PATCH"}}
# The modules whose functions get the handler, and the only expressions there that may read the raw path.
HANDLER_MODULES = ("triage_api.py", "admin_api.py", "inventory_write.py")
PATH_READS = {"urlparse(self.path).query", "_strip_api_v1(urlparse(self.path).path)"}
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


# -- the dispatcher, read from its source -------------------------------------

def _shape(path: str) -> str:
    """Parameter names do not matter for routing: /alerts/{alert_id}/triage -> /alerts/{}/triage."""
    return re.sub(r"\{[^}]*\}", "{}", path)


def _strings(nodes) -> list[str] | None:
    out = [n.value for n in nodes if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    return out if len(out) == len(nodes) else None


class _DispatchReader(ast.NodeVisitor):
    """Collects (method, path shape) from one dispatcher function. Every other use of `path` is a problem."""

    def __init__(self, func: str, methods: set[str]):
        self.func, self.methods = func, set(methods)
        self.routes: set[tuple[str, str]] = set()
        self.problems: list[str] = []

    def _unknown(self, node: ast.AST) -> None:
        self.problems.append(f"{self.func} line {getattr(node, 'lineno', '?')}: `{ast.unparse(node)}` uses the request "
                             "path in a way this test cannot read; write it like the other routes or teach the test")

    def _add(self, path: str) -> None:
        self.routes |= {(m, _shape(path)) for m in self.methods}

    def visit_If(self, node: ast.If) -> None:
        t = node.test
        if isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "method":
            names = _strings(t.comparators)
            if names is None or len(t.ops) != 1 or not isinstance(t.ops[0], ast.Eq):
                return self._unknown(t)
            before = self.methods
            for methods, body in ((before & set(names), node.body), (before - set(names), node.orelse)):
                self.methods = methods
                for child in body:
                    self.visit(child)
            self.methods = before
            return
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        sides = [node.left, *node.comparators]
        if any(isinstance(s, ast.Name) and s.id == "path" for s in sides):
            literal = _strings(node.comparators)
            if isinstance(node.left, ast.Name) and literal and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
                return self._add(literal[0])
            return self._unknown(node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if any(isinstance(a, ast.Name) and a.id == "path" for a in node.args):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
            rest = _strings(node.args[1:])
            if node.keywords or rest is None or not (isinstance(node.args[0], ast.Name) and node.args[0].id == "path"):
                return self._unknown(node)
            if name in ("_route_get", "_route_post") and not rest:
                return
            if name == "_alert_id_from_path" and len(rest) <= 1:
                return self._add(f"/alerts/{{}}/{rest[0] if rest else 'triage'}")
            if name == "_id_from_path" and len(rest) in (1, 2):
                return self._add("/".join(["", rest[0], "{}", *rest[1:]]))
            return self._unknown(node)
        self.generic_visit(node)

    def visit_keyword(self, node: ast.keyword) -> None:
        if node.arg == "path" and ast.unparse(node.value) == "self.path":
            return  # the log calls name the raw path
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id == "path" and isinstance(node.ctx, ast.Load):
            self._unknown(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if ast.unparse(node) == "path = self._normalized_path()":
            return
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if ast.unparse(node) in ("self.path", "self._normalized_path"):
            return self._unknown(node)
        self.generic_visit(node)


class _PathReads(ast.NodeVisitor):
    """Reads of the request path outside the dispatcher functions: a check there would be a route nobody listed."""

    def __init__(self, module: str):
        self.module = module
        self.problems: list[str] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if not (self.module == "triage_api.py" and node.name in DISPATCHERS):  # those: _DispatchReader
            self.generic_visit(node)

    def visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.expr) and ast.unparse(node) in PATH_READS:
            return
        super().visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        of_module = isinstance(node.value, ast.Name) and node.value.id in ("os", "_os", "sys")
        if node.attr in ("_normalized_path", "requestline", "raw_requestline") or (node.attr == "path" and not of_module):
            self.problems.append(f"{self.module} line {node.lineno}: `{ast.unparse(node)}` reads the request path outside "
                                 "the dispatcher; route in the dispatcher or teach this test")
        self.generic_visit(node)


def path_reads(module: str, source: str) -> list[str]:
    reader = _PathReads(module)
    reader.visit(ast.parse(source))
    return reader.problems


def _handler_functions(source: str) -> dict[str, ast.FunctionDef]:
    handler = next(n for n in ast.parse(source).body if isinstance(n, ast.ClassDef) and n.name == "Handler")
    return {n.name: n for n in handler.body if isinstance(n, ast.FunctionDef)}


def class_problems(api: types.ModuleType, source: str) -> list[str]:
    """The assembled class must run the functions that were read from `source`, and no other request method."""
    cls = api.make_handler(MemoryStore(), audit_log=_QuietAudit())
    funcs = _handler_functions(source)
    out = [f"the handler answers {name[3:]} requests, but the test does not read {name}"
           for name in dir(cls) if name.startswith("do_") and name not in DISPATCHERS]
    for name in DISPATCHERS:
        code = getattr(getattr(cls, name, None), "__code__", None)
        if name in funcs and (code is None or (code.co_name, code.co_firstlineno) != (name, funcs[name].lineno)):
            out.append(f"Handler.{name} at run time is not the function in the source that this test reads")
    out += [f"the handler replaces {name} of http.server, so requests may not reach the dispatcher"
            for name in ("handle", "handle_one_request", "parse_request", "__getattribute__")
            if getattr(cls, name) is not getattr(BaseHTTPRequestHandler, name)]
    if hasattr(cls, "__getattr__"):
        out.append("the handler has __getattr__, so it may answer request methods this test does not see")
    return out


def code_routes(source: str) -> tuple[set[tuple[str, str]], list[str]]:
    """(routes, problems) read from the Handler class in `source`."""
    funcs = _handler_functions(source)
    problems = [f"Handler.{name} is a request method this test does not read; add it to DISPATCHERS"
                for name in sorted(funcs) if name.startswith(("do_", "_route_", "_do_")) and name not in DISPATCHERS]
    routes: set[tuple[str, str]] = set()
    for name, methods in DISPATCHERS.items():
        if name not in funcs:
            problems.append(f"Handler.{name} is gone; update DISPATCHERS")
            continue
        reader = _DispatchReader(name, methods)
        for stmt in funcs[name].body:
            reader.visit(stmt)
        routes |= reader.routes
        problems += reader.problems
    return routes, problems


# -- the contract -------------------------------------------------------------

class _StrictLoader(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys without a word, so a second `/path` or `get:` would hide the first."""


def _no_duplicate_keys(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicate_keys)


def contract_routes(text: str) -> tuple[dict[tuple[str, str], bool], list[str]]:
    """({(METHOD, path without /api/v1): x-rbac-only}, problems)."""
    try:
        spec = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError as exc:
        return {}, [f"contract does not load: {exc}"]
    routes: dict[tuple[str, str], bool] = {}
    problems: list[str] = []
    for full, item in spec["paths"].items():
        if not full.startswith(PREFIX + "/"):
            problems.append(f"contract path {full} is not under {PREFIX}")
            continue
        wanted = set(re.findall(r"\{([^}]*)\}", full))
        for method, op in item.items():
            if method not in HTTP_METHODS:
                problems.append(f"contract path {full}: `{method}` is not an HTTP method")
                continue
            where = f"{method.upper()} {full}"
            rbac_only = op.get("x-rbac-only", False)
            if not isinstance(rbac_only, bool):
                problems.append(f"{where}: x-rbac-only must be true or false")
            routes[(method.upper(), full[len(PREFIX):])] = rbac_only is True
            declared = {p["name"] for p in op.get("parameters", []) if p.get("in") == "path" and p.get("required") is True}
            if declared != wanted:
                problems.append(f"{where}: path parameters declared {sorted(declared)}, in the path {sorted(wanted)}")
            bad = [c for c in map(str, op.get("responses", {})) if not re.fullmatch(r"[1-5][0-9]{2}|default", c)]
            if bad or not op.get("responses"):
                problems.append(f"{where}: responses missing or not a status code: {bad}")
    return routes, problems


# -- comparisons --------------------------------------------------------------

def compare(code: set[tuple[str, str]], inventory, contract: dict[tuple[str, str], bool]) -> list[str]:
    out = []
    shapes = {(m, _shape(p)) for m, p in contract}
    out += [f"served by the code, missing in the contract: {m} {p}" for m, p in sorted(code - shapes)]
    out += [f"in the contract, not served by the code: {m} {p}" for m, p in sorted(shapes - code)]
    listed = {(m, p): rbac for m, p, rbac in inventory}
    out += [f"in ROUTE_INVENTORY, missing in the contract: {m} {p}" for m, p in sorted(set(listed) - set(contract))]
    out += [f"in the contract, missing in ROUTE_INVENTORY: {m} {p}" for m, p in sorted(set(contract) - set(listed))]
    out += [f"RBAC-only differs for {m} {p}: ROUTE_INVENTORY {listed[(m, p)]}, contract {contract[(m, p)]}"
            for m, p in sorted(set(listed) & set(contract)) if listed[(m, p)] != contract[(m, p)]]
    return out


# -- the assembled handler, in memory -----------------------------------------

class _QuietAudit:
    def record(self, **_):
        pass

    def recent(self, _limit=50):
        return []


def _request(handler_cls, method: str, path: str, headers: dict[str, str]) -> tuple[int, dict]:
    """One request through BaseHTTPRequestHandler.handle() on byte buffers: parsing and dispatch are the real ones."""
    body = b"{}" if method != "GET" else b""
    head = "".join(f"{k}: {v}\r\n" for k, v in {**headers, "Host": "test", "Connection": "close",
                                                "Content-Length": str(len(body))}.items())
    h = handler_cls.__new__(handler_cls)
    h.rfile, h.wfile = io.BytesIO(f"{method} {path} HTTP/1.1\r\n{head}\r\n".encode() + body), io.BytesIO()
    h.client_address, h.server = ("127.0.0.1", 0), None
    h.handle()
    status, _, payload = h.wfile.getvalue().partition(b"\r\n\r\n")
    try:
        answer = json.loads(payload)
    except ValueError:  # the stdlib's own error page, e.g. 501 for a method without do_*
        answer = {"error": "not JSON"}
    return int(status.split()[1]), answer


@functools.cache
def _users() -> UserStore:
    """One store for all probes: creating a user costs most of a second (scrypt), a session costs nothing."""
    users = UserStore(":memory:")
    users.create_user("root", "not-a-real-password", role="admin")
    return users


def _probe(method: str, path: str, *, rbac: bool, api: types.ModuleType = triage_api) -> tuple[bool, int]:
    """(routed, status) for one request: as a fresh admin session with RBAC on, anonymous with RBAC off.
    A 500 counts as routed: the request reached a handler, which then crashed."""
    users = sessions = None
    headers: dict[str, str] = {}
    if rbac:
        users, sessions = _users(), SessionStore()
        token = sessions.create("root", "admin", "default")
        session = sessions.resolve(token)
        assert session is not None
        headers = {"Cookie": f"fengarde_session={token}", "X-CSRF-Token": session.csrf_token}
    cls = api.make_handler(MemoryStore(), users_db=users, sessions=sessions, audit_log=_QuietAudit())
    status, answer = _request(cls, method, path, headers)
    return status != 501 and answer.get("error") != "no such path", status


def probe_contract(contract: dict[tuple[str, str], bool], api: types.ModuleType = triage_api) -> list[str]:
    out = []
    for (method, path), rbac_only in sorted(contract.items()):
        bare = re.sub(r"\{[^}]*\}", "x1", path)
        for concrete in (bare, PREFIX + bare):
            routed, status = _probe(method, concrete, rbac=True, api=api)
            if status == 500:
                out.append(f"RBAC on: {method} {concrete} crashes (HTTP 500)")
            if not routed:
                out.append(f"RBAC on: {method} {concrete} is in the contract but not routed (HTTP {status})")
            routed, status = _probe(method, concrete, rbac=False, api=api)
            if status == 500:
                out.append(f"RBAC off: {method} {concrete} crashes (HTTP 500)")
            if routed == rbac_only:
                out.append(f"RBAC off: {method} {concrete} is {'routed' if routed else 'not routed'} (HTTP {status}), "
                           f"but the contract says x-rbac-only: {str(rbac_only).lower()}")
    return out


def _no_network(*_args, **_kwargs):
    raise AssertionError("test_route_contract.py must not use the network")


# -- the test, and its own controls -------------------------------------------

def test_contract_matches_code():
    source = CODE_PATH.read_text(encoding="utf-8")
    code, problems = code_routes(source)
    problems += class_problems(triage_api, source)
    for module in HANDLER_MODULES:
        problems += path_reads(module, (HERE / module).read_text(encoding="utf-8"))
    contract, contract_problems = contract_routes(CONTRACT_PATH.read_text(encoding="utf-8"))
    for p in problems + contract_problems + compare(code, triage_api.ROUTE_INVENTORY, contract) + probe_contract(contract):
        check(False, p)
    check(len(code) >= 29, f"only {len(code)} routes read from the dispatcher; there were 29 on 2026-12-24")
    return len(contract)


def test_unknown_paths_are_not_routed():
    """The probe can say no: without this, a probe that calls everything routed would pass."""
    for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        check(not _probe(method, "/no/such/route", rbac=True)[0], f"control: {method} /no/such/route reads as routed")


def _planted_module(source: str) -> types.ModuleType:
    """triage_api with a planted change, run from its text; the real module stays as it is."""
    module = types.ModuleType("triage_api_planted")
    module.__file__ = str(CODE_PATH)
    sys.modules[module.__name__] = module  # dataclasses look their module up
    exec(compile(source, str(CODE_PATH), "exec"), module.__dict__)  # noqa: S102 - our own source with one planted change
    return module


def test_differences_are_found():
    """Each kind of difference, planted in a copy of the source or the contract, must be reported."""
    source = CODE_PATH.read_text(encoding="utf-8")
    text = CONTRACT_PATH.read_text(encoding="utf-8")
    contract, _ = contract_routes(text)
    code, _ = code_routes(source)

    def planted_code(old: str, new: str) -> list[str]:
        check(source.count(old) == 1, f"control: anchor not unique in triage_api.py: {old!r}")
        routes, problems = code_routes(source.replace(old, new))
        return problems + path_reads("triage_api.py", source.replace(old, new)) + compare(
            routes, triage_api.ROUTE_INVENTORY, contract)

    def planted_class(old: str, new: str) -> list[str]:
        check(source.count(old) == 1, f"control: anchor not unique in triage_api.py: {old!r}")
        changed = source.replace(old, new)
        return class_problems(_planted_module(changed), changed)

    def planted_probe(old: str, new: str, operation: tuple[str, str]) -> list[str]:
        check(source.count(old) == 1, f"control: anchor not unique in triage_api.py: {old!r}")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):  # it logs the crash
            return probe_contract({operation: contract[operation]}, _planted_module(source.replace(old, new)))

    anchor = '        if path == "/rules":\n'
    auth = "    def _check_auth(self) -> bool:\n"
    put = "    def do_PUT(self):\n"
    cases = {
        "a new literal route": planted_code(anchor, '        if path == "/export":\n            return None\n' + anchor),
        "a removed route": planted_code(anchor, "        if False:\n"),
        "a startswith route": planted_code(anchor, '        if path.startswith("/debug"):\n            return None\n' + anchor),
        "a route in a tuple": planted_code(anchor, '        if path in ("/a", "/b"):\n            return None\n' + anchor),
        "a new id route": planted_code(anchor, '        if self._id_from_path(path, "cases"):\n            return None\n' + anchor),
        "a new request method": planted_code(put, "    def do_DELETE(self):\n        pass\n\n" + put),
        "a request method by assignment": planted_class(put, "    do_DELETE = do_POST\n\n" + put),
        "a dispatcher replaced after the class": planted_class(
            "def make_handler(store,", "Handler._route_get = lambda self, path: None\n\n\ndef make_handler(store,"),
        "a replaced request loop": planted_class(put, "    def handle_one_request(self):\n        pass\n\n" + put),
        "a path check in _check_auth": planted_code(auth, auth + '        if self._normalized_path() == "/x":\n            pass\n'),
        "a raw path check in _check_auth": planted_code(auth, auth + '        if self.path == "/x":\n            pass\n'),
        "an RBAC-only route without its RBAC check": planted_probe(
            'if self.deps.rbac_enabled and path == "/users":\n            return admin_api.route_list_users(self)',
            'if path == "/users":\n            return admin_api.route_list_users(self)', ("GET", "/users")),
        "a missing contract route": compare(code, triage_api.ROUTE_INVENTORY,
                                            {k: v for k, v in contract.items() if k != ("GET", "/webhooks")}),
        "an invented contract route": probe_contract({("GET", "/ghost"): False}),
        "a wrong RBAC flag": probe_contract({("GET", "/users"): False}),
        "a duplicate contract path": contract_routes(text.replace("  /api/v1/webhooks:\n", "  /api/v1/users:\n"))[1],
    }
    for name, found in cases.items():
        check(found, f"control: {name} was not reported")


def main():
    socket.socket.connect = _no_network  # type: ignore[method-assign, assignment]
    socket.socket.bind = _no_network  # type: ignore[method-assign, assignment]
    n = test_contract_matches_code()
    if not FAILS:  # the controls plant one difference each, which means nothing when there is a real one already
        test_unknown_paths_are_not_routed()
        test_differences_are_found()
    if FAILS:
        print(f"[FAIL] WS-3 routes vs contract: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] WS-3 routes vs contracts/triage-api.yaml: {n} operations, equal in both directions, each one routed "
          "bare and under /api/v1, RBAC-only flags correct (in memory, no network)")


if __name__ == "__main__":
    main()
