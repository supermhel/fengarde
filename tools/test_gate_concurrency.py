"""Two gate runs on one machine must not collide: run each port-binding suite twice AT ONCE and require both to pass.

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Run:

    python tools/test_gate_concurrency.py

Why: several sessions build PRs on one machine. Concurrent ``run_all_tests.sh`` runs used to collide on fixed test
ports (``services/shared/test_runner.py`` counted health ports up from 8099; on Windows ``SO_REUSEADDR`` let both runs
bind it and one run's ``/metrics`` request reached the other run's server), so a shared lock,
``~/.fengarde-gate.lock``, serialised them. The suites below start a server whose port a client must learn: the runner
health server (in process), the real ws1 daemon (subprocess; health, mTLS and syslog-TLS ports read back from its log)
and the PLC twin's Modbus server. Each now binds port 0 and reads the OS-assigned port back, so two copies started
together must both pass.

Checks:
  (a) every suite passes twice when both copies run at the same time (with each run's wall-clock time)
  (b) negative control through the SAME harness: two copies of a tiny suite that serves on one FIXED port the old way
      (``ThreadingHTTPServer``, ``SO_REUSEADDR``) and asks it five times for its own token. At least one copy must
      fail (Linux: the second bind fails; Windows: both bind and one copy gets the other's answers). So a suite that
      regresses to a fixed port turns check (a) red; it is not just passing everything.
  (c) a suite that fails one check early and then prints on: the report of a failed copy still names that check
      (the last lines alone would not), and its length stays bounded.

A failed copy is reported as the lines that name a failing check, then the last lines of its output, each cut to a
fixed width.

Child output goes to temporary files, not pipes: a Windows pipe holds 4 KB, and a suite that prints more blocks until
someone reads it (the first version of this harness only polled, and deadlocked on Windows).
"""
from __future__ import annotations

import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Suites that bind a server socket a client then connects to (the gate runs each from the repo root, as here).
SUITES = [
    "services/shared/test_runner.py",
    "services/ws1-collectors/test_main_health_metrics.py",
    "services/ws1-collectors/test_http_json_sender_tokens.py",
    "services/ws1-collectors/test_client_cert_identity.py",
    "eval/twin/test_plc_server.py",
]
COPIES = 2
TIMEOUT_S = 300
# Bounds of a failed copy's report: lines that name a failure, last lines, characters per line.
MAX_FAIL_LINES = 10
TAIL_LINES = 25
MAX_LINE_CHARS = 300
# "[FAIL] name" (this repo's suites), "FAIL name", and unittest's "FAIL: name" / "ERROR: name".
_FAIL_LINE = re.compile(r"^\s*(\[FAIL\]|FAIL[: ]|ERROR: )")

FAILS: list[str] = []


def check(cond: bool, msg: str) -> None:
    print(("[OK]   " if cond else "[FAIL] ") + msg)
    if not cond:
        FAILS.append(msg)


def failure_report(text: str) -> str:
    """What to print for a copy that failed. The failing check is usually far above the end of the output, so the
    lines that name a failure come first (the first ``MAX_FAIL_LINES``), then the last ``TAIL_LINES`` lines."""
    lines = text.splitlines()
    named = [line for line in lines if _FAIL_LINE.match(line)]
    out = ["failing checks:"] + named[:MAX_FAIL_LINES] if named else ["no line names a failing check"]
    if len(named) > MAX_FAIL_LINES:
        out.append(f"... and {len(named) - MAX_FAIL_LINES} more")
    out += [f"last {TAIL_LINES} lines:"] + lines[-TAIL_LINES:]
    return "\n".join("       | " + line[:MAX_LINE_CHARS] for line in out)


def run_at_once(argvs: list[list[str]]) -> list[tuple[int | None, float, str]]:
    """Start every argv at once; return (returncode or None on timeout, seconds, output) per argv, in order."""
    procs = []
    t0 = time.monotonic()
    for argv in argvs:
        out = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
        p = subprocess.Popen(argv, cwd=str(ROOT), stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        procs.append((p, out, time.monotonic()))
    ended: dict[int, float] = {}
    while len(ended) < len(procs) and time.monotonic() - t0 < TIMEOUT_S:
        for i, (p, _out, _t) in enumerate(procs):
            if i not in ended and p.poll() is not None:
                ended[i] = time.monotonic()
        time.sleep(0.05)
    results = []
    for i, (p, out, started) in enumerate(procs):
        if i not in ended:
            p.kill()
            p.wait()
        out.seek(0)
        text = out.read()
        out.close()
        results.append((p.returncode if i in ended else None, ended.get(i, time.monotonic()) - started, text))
    return results


def concurrent_suites() -> None:
    argvs = [[sys.executable, suite] for suite in SUITES for _ in range(COPIES)]
    t0 = time.monotonic()
    results = run_at_once(argvs)
    for n, (argv, (rc, took, text)) in enumerate(zip(argvs, results)):
        state = f"rc={rc}" if rc is not None else f"TIMED OUT after {TIMEOUT_S}s (killed)"
        check(rc == 0, f"(a) {argv[1]} copy {n % COPIES + 1}/{COPIES} {state} in {took:.1f}s")
        if rc != 0:
            print(failure_report(text))
    print(f"       all {len(argvs)} runs at once: {time.monotonic() - t0:.1f}s wall clock")


# The old pattern on purpose: a fixed port shared by both copies, a server with SO_REUSEADDR, a client that trusts
# whatever answers. Each copy waits until both have tried to bind, asks five times, then waits until both are done
# asking before it closes, so the two servers overlap for the whole exchange.
_FIXED_PORT_SUITE = r"""
import os, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, token, sync = int(sys.argv[1]), sys.argv[2], sys.argv[3]

def mark(name):
    open(os.path.join(sync, f"{name}.{token}"), "w").close()

def wait_for(name, n=2, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end and sum(f.startswith(name + ".") for f in os.listdir(sync)) < n:
        time.sleep(0.05)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = token.encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

try:
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
except OSError as exc:
    mark("bound"); mark("asked")
    print("bind failed:", exc); sys.exit(1)
threading.Thread(target=srv.serve_forever, daemon=True).start()
mark("bound"); wait_for("bound")
answers = []
for _ in range(5):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
        answers.append(r.read().decode())
mark("asked"); wait_for("asked")
srv.shutdown(); srv.server_close()
print("answers:", answers)
sys.exit(0 if answers == [token] * 5 else 1)
"""


def negative_control() -> None:
    with socket.socket() as probe:        # any free port number; both copies then use it as their FIXED port
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory() as sync:
        argvs = [[sys.executable, "-c", _FIXED_PORT_SUITE, str(port), f"copy{i}", sync] for i in (1, 2)]
        results = run_at_once(argvs)
    detail = "; ".join(f"rc={rc}: {(o.strip().splitlines() or [''])[-1][:90]}" for rc, _t, o in results)
    # A copy fails FOR THE COLLISION: its bind was refused, or it got the other copy's token. Two copies failing for
    # some unrelated reason (no Python, a crash) must not count as the control saying no.
    collided = [rc != 0 and ("bind failed" in out or f"copy{3 - i}" in out)
                for i, (rc, _t, out) in enumerate(results, start=1)]
    check(any(collided),
          f"(b) two copies of a fixed-port suite at once: one fails on the shared port (refused bind or the other "
          f"copy's answers), so a fixed-port regression is caught ({detail})")


# One check fails early, many lines follow (one of them very long): what a red suite in this repo looks like.
_FAILING_SUITE = r"""
import sys
print("[OK] the first check")
print("[FAIL] deliberately failing check")
for i in range(200):
    print(f"[OK] later check {i}")
print("x" * 100000)
print("FAILED: 1 check(s)")
sys.exit(1)
"""


def report_control() -> None:
    [(rc, _took, text)] = run_at_once([[sys.executable, "-c", _FAILING_SUITE]])
    report = failure_report(text)
    widest = max(len(line) for line in report.splitlines())
    check(rc == 1 and "[FAIL] deliberately failing check" in report and "FAILED: 1 check(s)" in report
          and len(report.splitlines()) <= MAX_FAIL_LINES + TAIL_LINES + 3 and widest <= MAX_LINE_CHARS + 16,
          f"(c) the report of a failed copy names its failing check and stays bounded (rc={rc}, "
          f"{len(report.splitlines())} lines, widest {widest})")


def main() -> int:
    concurrent_suites()
    negative_control()
    report_control()
    print()
    if FAILS:
        print(f"[FAIL] gate concurrency: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] gate concurrency: every port-binding suite passes with two copies running at once")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
