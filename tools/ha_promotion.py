"""Time a Redis Sentinel promotion from the host: `docker kill` of the master to Sentinel's `+switch-master`.

The two HA host tools (tools/sentinel_failover_live.py, tools/chaos_failover_test.py) each kill the current
master. README row cap-ha (docs/claims.yml) says the promotion takes 5-7 s; the 2026-10-23 recorded runs
counted it in whole seconds by polling. This module reads it from Sentinel's own log instead: the Docker
daemon stamps every log line (`docker logs --timestamps`) with its clock, and on a Linux host (the CI job
ha-live) that is the clock `time.time()` reads just before the kill. On Docker Desktop the daemon runs in a
VM whose clock can drift from the host's, so a laptop measurement is less exact.

Bound: 5.0 <= seconds < 8.0, which is "5-7 s" counted in whole seconds as the recorded runs did. Under 5 s
cannot happen with the profile's down-after-milliseconds of 5000, so it means the config or the measurement
changed; 8 s or more means the claim no longer holds.
"""
from __future__ import annotations

import datetime as _dt
import re
import subprocess
import time
from typing import Callable, Iterable

SENTINELS = ("siem-sentinel-ha-1", "siem-sentinel-ha-2", "siem-sentinel-ha-3")
BOUND_S = (5.0, 8.0)

# `docker logs -t` prefix (RFC 3339, nanoseconds, UTC "Z"), then Sentinel's own line, e.g.
# 2026-12-15T18:00:06.123456789Z 1:X 15 Dec 2026 18:00:06.120 # +switch-master mymaster 172.28.0.11 6379 ...
_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z\s.*\+switch-master\s")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def switch_times(text: str) -> list[float]:
    """Epoch seconds of every `+switch-master` line in `docker logs -t` output."""
    out = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        base = _dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc)
        frac = float("0." + m.group(2)) if m.group(2) else 0.0
        out.append(base.timestamp() + frac)
    return out


def first_switch_after(kill_epoch: float, logs: Iterable[str]) -> float | None:
    """Seconds from the kill to the earliest `+switch-master` at or after it, across all Sentinel logs."""
    times = [t for text in logs for t in switch_times(text) if t >= kill_epoch]
    return min(times) - kill_epoch if times else None


def in_bound(seconds: float) -> bool:
    return BOUND_S[0] <= seconds < BOUND_S[1]


def measure(kill_epoch: float, wait_s: float = 30.0, run: Runner = subprocess.run,
            sleep: Callable[[float], None] = time.sleep) -> float | None:
    """Promotion time for the kill at `kill_epoch`, or None if no Sentinel logged a switch within `wait_s`."""
    since = f"{kill_epoch - 1:.3f}"
    deadline = time.monotonic() + wait_s
    while True:
        logs = []
        for name in SENTINELS:
            r = run(["docker", "logs", "--timestamps", "--since", since, name],
                    capture_output=True, text=True, timeout=30)
            logs.append((r.stdout or "") + "\n" + (r.stderr or ""))  # redis logs to stdout; keep stderr too
        seconds = first_switch_after(kill_epoch, logs)
        if seconds is not None or time.monotonic() >= deadline:
            return seconds
        sleep(1)


def report(kill_epoch: float, run: Runner = subprocess.run) -> int:
    """Print the measured promotion and its verdict; 0 when inside BOUND_S, 1 otherwise."""
    seconds = measure(kill_epoch, run=run)
    lo, hi = BOUND_S
    if seconds is None:
        print("[FAIL] promotion time: no Sentinel logged +switch-master after the kill, so it could not be "
              "timed (README row cap-ha claims 5-7 s).")
        return 1
    if not in_bound(seconds):
        print(f"[FAIL] promotion took {seconds:.2f} s (kill to +switch-master); README row cap-ha claims 5-7 s "
              f"(pass bound {lo:.0f} <= t < {hi:.0f} s).")
        return 1
    print(f"[OK] promotion took {seconds:.2f} s (kill to +switch-master), inside the claimed 5-7 s.")
    return 0
