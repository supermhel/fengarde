#!/usr/bin/env python3
"""Run the network capture lab once: record, then read the packet file with Zeek and Suricata, then check.

    python lab/network/start.py trial      about 17 minutes, never gradable as the capture
    python lab/network/start.py capture    about 40 minutes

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
        "images": {k: env[k] for k in IMAGE_KEYS}}, indent=1) + "\n", encoding="utf-8")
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


def main(argv: list) -> int:
    if len(argv) != 1 or argv[0] not in plan.MODES:
        print("usage: start.py trial|capture", file=sys.stderr)
        return 2
    try:
        env = images()
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    if subprocess.run(["docker", "version"], capture_output=True).returncode != 0:
        print("Docker does not answer. Start Docker Desktop, then run this again.", file=sys.stderr)
        return 1
    env.update(MODE=argv[0], T0="0", RUN_ID="none")
    if output(env, "ps", "-a", "-q").strip():
        print("containers of an earlier run exist: python lab/network/remove.py", file=sys.stderr)
        return 1
    missing = [env[k] for k in IMAGE_KEYS
               if subprocess.run(["docker", "image", "inspect", env[k]], capture_output=True).returncode != 0]
    if missing:
        print("not on this machine (the recipe pulls nothing):\n" + "\n".join(missing), file=sys.stderr)
        return 1
    stamp = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{argv[0]}"
    env["RUN_ID"] = stamp
    run = HERE / "runs" / stamp
    for sub in ("raw", "zeek-out", "suricata-out"):
        (run / sub).mkdir(parents=True)
    if argv[0] == "capture":
        (run / f"{stamp}-zeek").mkdir()   # even a stopped attempt has a folder the grader can list
    print(f"attempt {stamp}: list it in your notes, whatever happens", flush=True)
    try:
        record(env, run, argv[0])
        for sensor in ("zeek", "suricata"):   # one at a time: little RAM
            compose(env, "run", "--rm", "--no-deps", sensor, check=False)
        problems = check.check(run)
    except BaseException as exc:
        (run / "INCOMPLETE.txt").write_text(f"the run stopped: {type(exc).__name__}: {exc}\n", encoding="utf-8")
        raise
    for p in problems:
        print(f"- {p}")
    print("INCOMPLETE" if problems else "complete", run)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
