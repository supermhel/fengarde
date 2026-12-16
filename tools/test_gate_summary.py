"""The gate's failure summary must name the failed SECTIONS, whole (CI audit 2026-12-16).

run_all_tests.sh collects the header of every failing stanza into FAILED and prints them at the end. The summary
used to split FAILED on every space, so a red gate printed single sorted words ("S3", "h", "hardened", ...) that
named no section. This runs the script's real summary block with two planted failures and checks that both headers
come out whole, once each, and that a green run prints ALL TESTS PASS.

Run: python tools/test_gate_summary.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "run_all_tests.sh"


def summary_block() -> str:
    text = GATE.read_text(encoding="utf-8")
    start = text.rindex('if [ "$fail" -eq 0 ]; then')
    end = text.index("exit $fail", start)
    return text[start:end + len("exit $fail")]


def run(failed: str, fail: int) -> tuple[int, str]:
    bash = shutil.which("bash") or "bash"
    script = f'FAILED={failed!r}\nfail={fail}\n' + summary_block() + "\n"
    proc = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout


def main() -> int:
    problems: list[str] = []
    a = "== S3b h: hardened profile, owner-only env file =="
    b = "== ws1 syslog TCP listener (WP-1.2): RFC 6587 framing, seed=7 =="
    # the way the gate builds it: a leading space, the same header twice when two commands in one stanza fail
    rc, out = run(f" {a} {b} {a}", 1)
    lines = out.splitlines()
    if rc != 1:
        problems.append(f"a red run must exit 1, got {rc}")
    for h in (a, b):
        if lines.count(h) != 1:
            problems.append(f"header not printed whole exactly once: {h!r}\n      output: {lines}")
    stray = [ln for ln in lines if ln not in (a, b, "SOME TESTS FAILED", "failed invocations (by last section header):")]
    if stray:
        problems.append(f"the summary printed lines that are no section header: {stray}")
    rc, out = run("", 0)
    if rc != 0 or "ALL TESTS PASS" not in out:
        problems.append(f"a green run must print ALL TESTS PASS and exit 0, got rc={rc} out={out!r}")
    if problems:
        print(f"[FAIL] gate failure summary: {len(problems)} problem(s)")
        for p in problems:
            print("   -", p)
        return 1
    print("[OK] gate failure summary names each failed section whole, once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
