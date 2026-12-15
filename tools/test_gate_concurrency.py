"""Two gate runs on one machine must not collide: run each port-binding suite twice AT ONCE and require both to pass.

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Run:

    python tools/test_gate_concurrency.py

Why: several sessions build PRs on one machine. Concurrent ``run_all_tests.sh`` runs used to collide on fixed test
ports (``services/shared/test_runner.py`` counted health ports up from 8099), so a shared lock,
``~/.fengarde-gate.lock``, serialised them. The suites below are the ones that bind real sockets for a server whose
port a client must learn: the runner health server (in process), the real ws1 daemon (subprocess; health, mTLS and
syslog-TLS ports read back from its log) and the PLC twin's Modbus server. Each now binds port 0 and reads the
OS-assigned port back, so two copies started together must both pass.

Checks:
  (a) every suite passes twice when both copies run at the same time (with wall-clock times)
  (b) negative control: a server binding a port another process already holds fails loudly, so this harness can see
      a fixed-port collision, it is not just passing everything
"""
from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Suites that bind a server socket a client then connects to (the gate runs each from the repo root, as here).
SUITES = [
    "services/shared/test_runner.py",
    "services/ws1-collectors/test_http_json_sender_tokens.py",
    "eval/twin/test_plc_server.py",
]
COPIES = 2
TIMEOUT_S = 240

FAILS: list[str] = []


def check(cond: bool, msg: str) -> None:
    print(("[OK]   " if cond else "[FAIL] ") + msg)
    if not cond:
        FAILS.append(msg)


def run_concurrently() -> None:
    procs = []
    t0 = time.monotonic()
    for suite in SUITES:
        for copy in range(COPIES):
            p = subprocess.Popen([sys.executable, suite], cwd=str(ROOT), stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
            procs.append((suite, copy, p, time.monotonic()))
    # Each process's own end time: poll them all, so a slow suite does not inflate a fast one's figure. Output is
    # read only after exit; each suite prints well under a pipe buffer.
    ended: dict[int, float] = {}
    while len(ended) < len(procs) and time.monotonic() - t0 < TIMEOUT_S:
        for i, (_s, _c, p, _t) in enumerate(procs):
            if i not in ended and p.poll() is not None:
                ended[i] = time.monotonic()
        time.sleep(0.05)
    for i, (suite, copy, p, started) in enumerate(procs):
        if i not in ended:
            p.kill()
        out, _ = p.communicate()
        took = ended.get(i, time.monotonic()) - started
        ok = p.returncode == 0
        check(ok, f"(a) {suite} copy {copy + 1}/{COPIES} rc={p.returncode} in {took:.1f}s")
        if not ok:
            print("\n".join("       | " + line for line in out.splitlines()[-25:]))
    print(f"       all {len(procs)} runs at once: {time.monotonic() - t0:.1f}s wall clock")


_HOLDER = """
import socket, sys
s = socket.socket()
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError as exc:
    print("bind failed:", exc)
    sys.exit(3)
sys.exit(0)
"""


def negative_control() -> None:
    # Hold a port (as a first gate run's fixed-port server would), then start a second process that binds the same
    # port the old way. It must fail: a real collision is visible to the harness, not silently tolerated.
    with socket.socket() as held:
        if sys.platform == "win32":
            held.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", 0), 1)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        r = subprocess.run([sys.executable, "-c", _HOLDER, str(port)], capture_output=True, text=True, timeout=60)
    check(r.returncode == 3 and "bind failed" in r.stdout,
          f"(b) a second bind of a held port fails loudly (rc={r.returncode}): fixed-port collisions are detectable")


def main() -> int:
    run_concurrently()
    negative_control()
    print()
    if FAILS:
        print(f"[FAIL] gate concurrency: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] gate concurrency: every port-binding suite passes with two copies running at once")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
