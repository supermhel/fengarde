#!/usr/bin/env python3
"""Run the gate and report where its time goes.

    GATE_TIER=fast python tools/gate_timing.py -- bash run_all_tests.sh
    python tools/gate_timing.py --top 25 --log gate.log -- bash run_all_tests.sh

The gate's output passes through unchanged. Each ``== header ==`` line that
run_all_tests.sh echoes starts a stanza, and a stanza's time runs until the
next header (or the end). At the end this prints the slowest stanzas and the
total, then exits with the gate's own exit code, so it can stand in for the
plain command anywhere.

Headers are echoed by bash itself, so their timestamps are exact even when a
child process buffers its own output.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from typing import Iterable

HEADER_PREFIX = "== "


def stanza_durations(timed_lines: Iterable[tuple[float, str]],
                     end: float) -> list[tuple[str, float]]:
    """[(header, seconds)] in run order. Time before the first header is
    reported as '(preamble)' when there is any output there."""
    out: list[tuple[str, float]] = []
    current: str | None = None
    started: float | None = None
    for t, line in timed_lines:
        if started is None:
            started = t
            current = "(preamble)"
        if line.startswith(HEADER_PREFIX):
            if current is not None and not (current == "(preamble)" and t == started):
                out.append((current, t - started))
            current, started = line.strip(), t
    if current is not None and started is not None:
        out.append((current, end - started))
    return out


def report(durations: list[tuple[str, float]], top: int) -> str:
    total = sum(d for _, d in durations)
    rows = sorted(durations, key=lambda r: r[1], reverse=True)[:top]
    lines = [f"[gate-timing] {len(durations)} stanza(s), {total / 60:.1f} min in all; "
             f"slowest {len(rows)}:"]
    for header, d in rows:
        share = 100 * d / total if total else 0.0
        lines.append(f"  {d:8.1f} s  {share:5.1f}%  {header[:110]}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--log", help="also write the gate's output to this file")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="the command after --, e.g. -- bash run_all_tests.sh")
    args = ap.parse_args(argv)
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        ap.error("give the gate command after --")

    env = dict(os.environ, PYTHONUNBUFFERED="1")
    timed: list[tuple[float, str]] = []
    log = open(args.log, "w", encoding="utf-8") if args.log else None
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env, text=True, encoding="utf-8", errors="replace",
                                bufsize=1)
        assert proc.stdout is not None
        for line in proc.stdout:
            timed.append((time.monotonic(), line))
            sys.stdout.write(line)
            if log:
                log.write(line)
        rc = proc.wait()
    finally:
        if log:
            log.close()
    print(report(stanza_durations(timed, time.monotonic()), args.top))
    return rc


if __name__ == "__main__":
    sys.exit(main())
