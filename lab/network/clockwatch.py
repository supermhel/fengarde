#!/usr/bin/env python3
"""Did the machine pause, or its clock jump, while a run was recorded?

    python lab/network/clockwatch.py lab/network/runs/<run>     what the clocks said, in numbers

``start.py`` reads the machine's own clocks every second and an outside clock (the ``Date`` header of a public web
server) every 30 s, from before the recorder starts until after it stopped, into ``raw/clock.jsonl``. ``check.py``
compares them before a run can become complete. The limits were fixed on 2026-12-24, before the first recording:

  * no two readings more than ``EVERY_S + LATE_S`` apart on any clock: a pause that a clock of the machine counts;
  * wall clock and boot clock stay within ``DRIFT_S`` of the monotonic clock: a jump, or a pause only one of them counts;
  * wall clock against the outside clock stays within ``OUTSIDE_S``: a pause that no clock of the machine counts.

What can slip through: a pause of up to 3 s that the clocks count, and one of up to about 3 s that none counts, because
a ``Date`` header is exact to one second only. Neither is hidden from the plan: a client step more than 2 s late fails.
The requests leave through the host's own network, never through the lab's.
"""
from __future__ import annotations

import contextlib
import http.client
import json
import sys
import threading
import time
import urllib.request
from email.utils import parsedate_to_datetime
from pathlib import Path

FILE = "clock.jsonl"
OUTSIDE_URL = "https://pypi.org/"
EVERY_S, OUTSIDE_EVERY_S = 1.0, 30.0
LATE_S, DRIFT_S, OUTSIDE_S = 2.0, 0.5, 2.0
ROUND_TRIP_S = 1.0   # a slower answer says too little about the time and is not used
_CLOCKS = {name: getattr(time, f"CLOCK_{name}") for name in ("MONOTONIC_RAW", "BOOTTIME") if hasattr(time, f"CLOCK_{name}")}


def machine() -> dict:
    return {"wall": time.time(), "MONOTONIC": time.monotonic(), **{n: time.clock_gettime(c) for n, c in _CLOCKS.items()}}


def outside() -> dict:
    """The outside clock between two looks at ours, or ``{}`` when it does not answer."""
    try:
        before = time.time()
        with urllib.request.urlopen(urllib.request.Request(OUTSIDE_URL, method="HEAD"), timeout=8) as r:
            date = r.headers["Date"]
        return {"before": before, "after": time.time(), "date": parsedate_to_datetime(date).timestamp()}
    except (OSError, ValueError, TypeError, http.client.HTTPException):
        return {}


def _usable(row: dict) -> bool:
    return "date" in row and 0 <= row["after"] - row["before"] <= ROUND_TRIP_S


@contextlib.contextmanager
def watching(path: Path, every: float = EVERY_S, ask=outside, ask_every: float = OUTSIDE_EVERY_S, tries: int = 10):
    """Read the clocks into ``path`` until the block ends; the last thing written is a fresh outside reading."""
    done, lock = threading.Event(), threading.Lock()
    with path.open("x", encoding="ascii", newline="\n", buffering=1) as f:
        def write(row: dict) -> None:
            if row:
                with lock:
                    f.write(json.dumps(row) + "\n")

        def own() -> None:
            start, n = time.monotonic(), 0
            while True:
                write(machine())
                if done.is_set():
                    return
                n = max(n + 1, int((time.monotonic() - start) / every))
                done.wait(max(0.0, start + n * every - time.monotonic()))

        asked = threading.Event()

        def other() -> None:
            while not asked.is_set():
                write(ask())
                asked.wait(ask_every)

        threads = [threading.Thread(target=t, daemon=True) for t in (own, other)]
        for t in threads:
            t.start()
        try:
            yield
        finally:
            asked.set()
            threads[1].join()
            for _ in range(tries):
                write(row := ask())
                if _usable(row):
                    break
                time.sleep(min(every, 1.0) * 3)
            done.set()
            threads[0].join()


def read(path: Path) -> tuple:
    """``(readings of the machine's clocks, usable outside readings)``."""
    rows = [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]
    return [r for r in rows if "wall" in r], [r for r in rows if _usable(r)]


def figures(own: list, out: list) -> dict:
    """The numbers the limits are put against, in seconds."""
    names = list(own[0])
    drift = {k: [r[k] - r["MONOTONIC"] for r in own] for k in names if k in ("wall", "BOOTTIME")}
    shift = [(r["before"] + r["after"]) / 2 - r["date"] - 0.5 for r in out]
    return {"longest gap": {k: max(b[k] - a[k] for a, b in zip(own, own[1:])) for k in names},
            "shortest gap": {k: min(b[k] - a[k] for a, b in zip(own, own[1:])) for k in names},
            "drift against the monotonic clock": {k: max(v) - min(v) for k, v in drift.items()},
            "wall minus outside": (min(shift), max(shift)) if shift else None}


def problems(path: Path, first_s: float, last_s: float) -> list:
    """Why the clocks do not vouch for a recording with packets from ``first_s`` to ``last_s``; ``[]`` if they do."""
    try:
        own, out = read(path)
        if len(own) < 2 or own[0]["wall"] > first_s or own[-1]["wall"] < last_s:
            return ["clock watch: it does not cover the whole recording"]
        fig = figures(own, out)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"clock watch: {FILE} cannot be read ({type(exc).__name__})"]
    bad = [f"clock watch: {gap:.1f} s between two readings on the clock {k}, the machine paused or the clock jumped"
           for k, gap in fig["longest gap"].items() if gap > EVERY_S + LATE_S]
    bad += [f"clock watch: the clock {k} went back" for k, gap in fig["shortest gap"].items() if gap < 0]
    bad += [f"clock watch: the clock {k} moved {d:.1f} s against the monotonic clock"
            for k, d in fig["drift against the monotonic clock"].items() if d > DRIFT_S]
    if not any(r["after"] <= first_s for r in out) or not any(r["before"] >= last_s for r in out):
        bad.append("clock watch: no usable outside reading before the first packet, or none after the last")
    elif (moved := fig["wall minus outside"][1] - fig["wall minus outside"][0]) > OUTSIDE_S:
        bad.append(f"clock watch: the wall clock moved {moved:.1f} s against the outside clock")
    return bad


def main(argv: list) -> int:
    if len(argv) != 1 or not (Path(argv[0]) / "raw" / FILE).is_file():
        print("usage: clockwatch.py <run folder>", file=sys.stderr)
        return 2
    own, out = read(Path(argv[0]) / "raw" / FILE)
    print(json.dumps({"readings": len(own), "seconds": own[-1]["wall"] - own[0]["wall"], "usable outside readings": len(out),
                      **figures(own, out)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
