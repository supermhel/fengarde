#!/usr/bin/env python3
"""Run the network capture lab once: record, then read the packet file with Zeek and Suricata, then check.

    python lab/network/start.py trial      about 17 minutes, never gradable as the capture
    python lab/network/start.py capture    about 40 minutes
    python lab/network/start.py sensors <run>    read a good recording again, without recording again

Every attempt goes into ``runs/attempts.log``.
It pulls nothing and starts no Docker engine. The containers stay until ``remove.py``; the run folder always stays.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "traffic"))

import check  # noqa: E402
import plan  # noqa: E402

PROJECT = "fengarde-fblab-net"
IMAGE_KEYS = ("ZEEK_IMAGE", "SURICATA_IMAGE", "NETSHOOT_IMAGE", "BIND9_IMAGE")
_PINNED = re.compile(r"[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}")


def images(path: Path = HERE / "images.env") -> dict:
    """The four images, each pinned by version and digest, or ``ValueError``."""
    out = dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines()
               if line.strip() and not line.startswith("#"))
    bad = [k for k in IMAGE_KEYS if "FILL_IN" in out.get(k, "FILL_IN") or not _PINNED.fullmatch(out[k].strip())]
    if bad:
        raise ValueError(f"{path.name}: fill in version and digest of {', '.join(bad)}")
    return {k: out[k].strip() for k in IMAGE_KEYS}


def compose(env: dict, *args: str, **kw) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "-p", PROJECT, "-f", str(HERE / "compose.yml"),
           "--profile", "traffic", "--profile", "sensors", *args]
    return subprocess.run(cmd, env={**os.environ, **env}, check=kw.pop("check", True), **kw)


def output(env: dict, *args: str) -> str:
    return compose(env, *args, capture_output=True, text=True).stdout


def record(env: dict, run: Path, mode: str) -> None:
    raw = run / "raw"
    compose(env, "up", "-d", "recorder", "dns1", "dns2")
    for _ in range(30):
        log = raw / "tcpdump.log"
        if log.is_file() and "listening on" in log.read_text(encoding="utf-8", errors="replace"):
            break
        time.sleep(1)
    else:
        raise RuntimeError("the recorder did not start; see raw/tcpdump.log")
    time.sleep(5)
    running = output(env, "ps", "--services", "--status", "running").split()
    if not {"recorder", "dns1", "dns2"} <= set(running):
        raise RuntimeError("a DNS server or the recorder stopped; see docker compose logs")
    now = int(output(env, "exec", "-T", "recorder", "date", "+%s").strip())   # the clock that stamps the packets
    t0 = (now + 90) // 60 * 60 + 60
    env["T0"] = str(t0)
    (raw / "metadata.json").write_text(json.dumps({
        "mode": mode, "t0": t0, "label": "real recording, own lab, not independent",
        "images": {k: env[k] for k in IMAGE_KEYS}, "plan_sha256": check.plan_sha256()}, indent=1) + "\n", encoding="utf-8")
    roles = sorted({p["role"] for p in plan.conversations(mode)})
    print(f"T0 {datetime.fromtimestamp(t0, timezone.utc):%H:%M} UTC, traffic for {plan.end_ms(mode) // 60_000} minutes. "
          "Keep the PC awake.", flush=True)
    compose(env, "up", "-d", "--no-deps", *roles)
    try:
        compose(env, "wait", *roles, check=False, timeout=plan.end_ms(mode) / 1000 + 600)
        time.sleep(10)
    finally:
        (raw / "clients.log").write_text(output(env, "logs", "--no-color", *roles), encoding="utf-8")
        compose(env, "stop", "recorder")


def log_attempt(text: str, runs: Path = HERE / "runs") -> None:
    runs.mkdir(exist_ok=True)
    with (runs / "attempts.log").open("a", encoding="utf-8", newline="\n") as f:
        f.write(f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} {text}\n")


def read_sensors(env: dict, run: Path, which: tuple) -> Path:
    """One sensor pass in a new folder: every exit code is stored, then the checksums, once."""
    n = 1 + max((int(p.name) for p in (run / "sensors").glob("*") if p.name.isdigit()), default=0)
    pas = run / "sensors" / str(n)
    env["PASS"] = str(n)
    for sensor in which:
        (pas / sensor).mkdir(parents=True)
    for sensor in which:   # one at a time: little RAM
        image = env[check.IMAGE_KEY[sensor]]
        (pas / f"{sensor}.image").write_text(f"{image}\n", encoding="utf-8")
        log_attempt(f"{run.name} sensors/{n} {sensor} image {image}", run.parent)
        code = compose(env, "run", "--rm", "--no-deps", sensor, check=False).returncode
        (pas / f"{sensor}.exit").write_text(f"{code}\n", encoding="ascii")
    check.seal_pass(pas)
    return pas


def _started(run: Path) -> tuple:
    """``(mode, start in epoch seconds)`` as the run itself recorded it: ``t0``, else the UTC stamp of its name."""
    try:
        meta = json.loads((run / "raw" / "metadata.json").read_text(encoding="utf-8"))
        return meta["mode"], float(meta["t0"])
    except (OSError, ValueError, KeyError, TypeError):
        stamp, _, mode = run.name.partition("-")
        try:
            at = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            at = float("inf")   # unknown counts as later
        return mode, at


def later_captures(run: Path) -> list:
    """The captures beside ``run`` that started after it; trials do not count."""
    mine = _started(run)[1]
    return sorted(other.name for other in run.parent.iterdir()
                  if other.is_dir() and other != run and _started(other)[0] == "capture" and _started(other)[1] > mine)


def sensors_again(env: dict, run: Path) -> tuple:
    """``(sensors to read again, "")`` or ``((), why it is refused)``."""
    if not (run / check.RAW_SUMS).is_file() or check.recording_problems(run)[0]:
        return (), "no good recording there"
    recorded = json.loads((run / "raw" / "metadata.json").read_text(encoding="utf-8")).get("images", {})
    other = [k for k in check.IMAGE_KEY.values() if recorded.get(k) != env[k]]
    if other:
        return (), f"images.env differs from metadata.json of the run: {', '.join(other)}"
    which = tuple(s for s in check.SENSORS if check.reading(run, s)[0] is None)
    if not which:
        return which, "both sensors already have a sound reading"
    if "zeek" in which and _started(run)[0] == "capture" and (later := later_captures(run)):
        why = (f"Zeek is not read again: a later capture was started ({', '.join(later)}), "
               "and nobody may choose which run counts with the results in view")
        which = tuple(s for s in which if s != "zeek")
        if not which:
            return which, why
        print(why, file=sys.stderr)
    return which, ""


def main(argv: list) -> int:
    again = len(argv) == 2 and argv[0] == "sensors"
    if not again and (len(argv) != 1 or argv[0] not in plan.MODES):
        print("usage: start.py trial|capture|sensors <run>", file=sys.stderr)
        return 2
    try:
        env = images()
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    if subprocess.run(["docker", "version"], capture_output=True).returncode != 0:
        print("Docker does not answer. Start Docker Desktop, then run this again.", file=sys.stderr)
        return 1
    env.update(MODE="trial" if again else argv[0], T0="0", RUN_ID="none")
    missing = [env[k] for k in IMAGE_KEYS
               if subprocess.run(["docker", "image", "inspect", env[k]], capture_output=True).returncode != 0]
    if missing:
        print("not on this machine (the recipe pulls nothing):\n" + "\n".join(missing), file=sys.stderr)
        return 1
    if again:
        run = HERE / "runs" / Path(argv[1]).name
        which, why = sensors_again(env, run)
        if why:
            print(f"refused: {why}", file=sys.stderr)
            return 1
        env["RUN_ID"] = run.name
        log_attempt(f"{run.name} sensors again: {' '.join(which)}")
        read_sensors(env, run, which)
    else:
        if output(env, "ps", "-a", "-q").strip():
            print("containers of an earlier run exist: python lab/network/remove.py", file=sys.stderr)
            return 1
        stamp = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{argv[0]}"
        env["RUN_ID"] = stamp
        run = HERE / "runs" / stamp
        (run / "raw").mkdir(parents=True)
        if argv[0] == "capture":
            (run / f"{stamp}-zeek").mkdir()   # even a stopped attempt has a folder the grader can list
        log_attempt(f"{stamp} started")
        print(f"attempt {stamp}", flush=True)
        try:
            record(env, run, argv[0])
            check.seal_raw(run)
            read_sensors(env, run, check.SENSORS)
        except BaseException as exc:
            why = f"the run stopped: {type(exc).__name__}: {exc}"
            if not (run / check.RAW_SUMS).is_file():
                (run / "INCOMPLETE.txt").write_text(why + "\n", encoding="utf-8")
            log_attempt(f"{stamp} {why.splitlines()[0]}")
            raise
    code = check.report(run, *check.check(run))
    log_attempt(f"{run.name} {'INCOMPLETE' if code else 'complete'}")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
