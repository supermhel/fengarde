"""Can the nightly cross-check with ocsf-server fail? (S6b, WP4 of docs/design/proposals/2026-12-ocsf-conformance.md)

tools/ocsf_server_crosscheck.py needs the real server, so the gate cannot run it. This runs it against a stub on
127.0.0.1 that answers in the server's format, first in agreement with our validator, then wrong in one way at a time.
It does NOT show that the real server agrees: only the job ocsf-server-crosscheck does.

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Zero infra. Run:

    python tools/test_ocsf_server_crosscheck.py
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ocsf_server_crosscheck as cross  # noqa: E402
import test_ocsf_strict as strict  # noqa: E402

WORKFLOW = strict.ROOT / ".github" / "workflows" / "ocsf-server-crosscheck.yml"
_FAILURES: list[str] = []
Answer = tuple[int, dict]
Twist = Callable[[dict, dict], Answer]      # (event, the agreeing answer) -> what the stub sends


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        _FAILURES.append(name)


def agreeing(checker: strict.Checker, event: dict) -> dict:
    """What the server would answer if it judged as we do, in its own words."""
    words = {ours: theirs for theirs, ours in reversed(cross.SERVER_KINDS.items())}
    errors, warnings = [], []
    for kind, path in sorted(cross.our_verdict(checker, event)):
        if kind == "version_mismatch":
            warnings.append({"warning": "version_earlier", "attribute_path": path})
        else:
            errors.append({"error": words[kind], "attribute_path": path})
    return {"errors": errors, "warnings": warnings, "error_count": len(errors), "warning_count": len(warnings)}


def ask(checker: strict.Checker, todo: list[cross.Case], twist: Twist, version: str = "", zero: bool = False) -> tuple[int, str]:
    """(exit code, output) of the cross-check against a stub that answers through ``twist``."""

    class Stub(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True      # else every answer waits 40 ms for the client's delayed ACK

        def _send(self, status: int, doc: dict) -> None:
            raw = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            self._send(200, {"version": version or checker.version})

        def do_POST(self) -> None:  # noqa: N802
            event = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self._send(*twist(event, agreeing(checker, event)))

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            code = cross.run(f"http://127.0.0.1:{server.server_address[1]}", require_zero=zero, todo=todo)
    finally:
        server.shutdown()
        server.server_close()
    return code, out.getvalue()


def plain(_event: dict, answer: dict) -> Answer:
    return 200, answer


def test_run(checker: strict.Checker, todo: list[cross.Case]) -> None:
    code, out = ask(checker, todo, plain)
    _check(f"a server that judges as we do: green over {len(todo)} cases",
           code == 0 and f"agree on all {len(todo)}" in out, out[-400:])

    first = todo[0][2]

    def once(change: Callable[[dict], Answer]) -> Twist:
        return lambda event, answer: change(answer) if event == first else (200, answer)

    twists: list[tuple[str, Twist, str]] = [
        ("the server finds an error that we do not", once(lambda a: (200, {**a, "errors": [
            *a["errors"], {"error": "attribute_wrong_type", "attribute_path": "time"}]})),
         "only the server [('type_mismatch', 'time')]"),
        ("the server misses an error that we find", once(lambda a: (200, {**a, "errors": a["errors"][1:]})), "only ours [('"),
        ("the same error on another attribute", once(lambda a: (200, {**a, "errors": [
            {**a["errors"][0], "attribute_path": "elsewhere"}, *a["errors"][1:]]})), "'elsewhere')"),
        ("an error name that this tool does not know", once(lambda a: (200, {**a, "errors": [
            *a["errors"], {"error": "brand_new", "attribute_path": "time"}]})), "server: brand_new"),
        ("an answer that is no verdict", once(lambda _a: (200, {"error": "nope"})), "no verdict"),
        ("a server error page", once(lambda _a: (500, {})), "answered 500"),
    ]
    for what, twist, expected in twists:
        code, out = ask(checker, todo[:3], twist)
        _check(f"NEGATIVE: {what}: red", code == 1 and expected in out and "disagree on 1 of 3" in out, f"exit {code}: {out[-400:]}")
    code, out = ask(checker, todo[:3], plain, version="1.9.0")
    _check("NEGATIVE: a server on another schema version: red", code == 1 and "1.9.0" in out, out[-400:])
    code, out = ask(checker, todo[:3], plain, zero=True)
    _check("NEGATIVE: --require-zero is red while events have errors", code == 1 and "finds errors in 3 of 3" in out, out[-400:])


def test_cases(events: strict.Events, checker: strict.Checker, targets: strict.Targets, todo: list[cross.Case]) -> None:
    moved = [(s, ev) for s, ev in events if strict.target_uid(s, ev, targets) not in (None, ev["class_uid"])]
    _check("every corpus event is sent, every moved one again in its WP0 class, and every planted fault",
           len(todo) == len(events) + len(moved) + len(strict.FAULTS) + len(strict.ACCEPTED), str(len(todo)))
    retargeted = [ev for what, _s, ev in todo if what == "in its WP0 class"]
    _check("a moved event is sent with the numbers of its WP0 class", bool(moved) and not any(
        p.kind in ("type_uid_mismatch", "class_unknown") or p.path == "category_uid" for ev in retargeted for p in checker.check(ev)))


def test_schema_form(schema: dict, types: dict) -> None:
    form = cross.server_schema(schema, types)
    _check("the file for the server is the vendored schema with the data types put back",
           form["browser_mode?"] is True and form["compile_version"] == 1 and form["dictionary"]["types"]["attributes"] == types
           and all(form[k] == schema[k] for k in ("version", "classes", "objects", "profiles", "extensions")))


def test_workflow() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    _check("the job pins the server's commit and its base image by digest",
           bool(re.search(r"^\s+SERVER_COMMIT: [0-9a-f]{40}\b", text, re.M))
           and bool(re.search(r"^\s+BASE_IMAGE: \S+@sha256:[0-9a-f]{64}\b", text, re.M)))


def main() -> int:
    schema, types = strict.load_schema()
    checker, targets = strict.Checker(schema, types), strict.wp0_targets(strict.wp0_rows())
    events: strict.Events = strict.profile_test.emitted_events()
    todo = cross.cases(events, checker, targets)
    test_run(checker, todo)
    test_cases(events, checker, targets, todo)
    test_schema_form(schema, types)
    test_workflow()
    print()
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("OCSF server cross-check: the comparison goes green on agreement and red on every kind of disagreement")
    return 0


if __name__ == "__main__":
    sys.exit(main())
