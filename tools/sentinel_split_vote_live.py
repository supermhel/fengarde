"""How often does a Sentinel election split, and how long is the promotion then? Many master kills, counted from the logs.

A split vote: all three Sentinels become candidates before any of them hears another's request, each votes for
itself, nobody reaches two votes, and every one logs `-failover-abort-not-elected`; the next election starts only after
2 x failover-timeout (40 s). infra/redis-sentinel-entrypoint.sh explains why one later Sentinel prevents it.

Runs on the Redis and Sentinel containers of the HA profile (nothing else of the stack is needed):

  export REDIS_PASSWORD=... COMPOSE_PROFILES=ha
  docker compose -f infra/docker-compose.yml -f infra/docker-compose.ha.yml up -d redis-sentinel-1 redis-sentinel-2 redis-sentinel-3
  python tools/sentinel_split_vote_live.py --kills 100 --late 5000 7000 --out result.jsonl

`--late` takes one or more down-after values for Sentinel 3. With several, they take turns kill by kill, so a
machine that gets slower or faster hits all of them alike. Sentinels 1 and 2 keep what they run with. `--kills` is
per value. `--load N` runs N busy-loop containers and N/4 writers that sync every block, for the whole run.

`--count-loss IMAGE` also writes during every kill and counts acknowledged entries that the new master does not have
(tools/ha_loss_writer.py). IMAGE needs Python with redis-py, for example infra-ws4-detection.

`--cut-replicas S` also takes both replicas off the network S seconds before the kill and puts them back right after it: it
shows what the master still acknowledges while nobody copies it.

Every kill is one JSON line, also one that failed. No kill is repeated. Exit 1 when a round could not be measured or the
cluster did not come back; a split vote is a result, not an error. It kills containers: never point it at a stack in use.
"""
from __future__ import annotations

import argparse
import functools
import json
import os
import random
import statistics
import subprocess
import sys
import time
from collections.abc import Callable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ha_promotion  # noqa: E402

REDIS = ("siem-bus-ha-1", "siem-bus-ha-2", "siem-bus-ha-3")
MASTER = "mymaster"
LOAD = "sentinel-split-load"
WRITER = "sentinel-split-writer"


def sh(*cmd: str, timeout: int = 60) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def ask(node: str, *args: str) -> str:
    """redis-cli inside `node`, with the operator's login; as user `admin` where the stack has one user per service."""
    return sh("docker", "exec", node, "sh", "-c",
              'if [ -n "$REDIS_HEALTH_PASSWORD" ]; then set -- --user admin "$@"; fi; '
              'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --no-auth-warning "$@"', "sh", *args)


def sentinel(name: str, *args: str) -> list[str]:
    # A Sentinel without users answers a login with one line of its own; it is not part of the answer.
    return [ln for ln in ask(name, "-p", "26379", "sentinel", *args).splitlines() if ln and not ln.startswith("AUTH failed")]


def fields(lines: list[str]) -> dict[str, str]:
    return dict(zip(lines[::2], lines[1::2]))


def addresses() -> dict[str, str]:
    """IP -> container of the three data nodes."""
    out = {}
    for name in REDIS:
        for ip in sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", name).split():
            out[ip] = name
    return out


def ready(ips: dict[str, str], wait_s: float = 120.0) -> str | None:
    """Container of the master once all Sentinels agree on it, see every peer and replica up, and it has two online
    replicas; None when that does not happen in time."""
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        views = [fields(sentinel(s, "master", MASTER)) for s in ha_promotion.SENTINELS]
        ip = views[0].get("ip")
        if (ip in ips and all(v.get("ip") == ip and v.get("flags") == "master" and v.get("num-slaves") == "2"
                              and v.get("num-other-sentinels") == "2" for v in views)):
            info = ask(ips[ip], "info", "replication")
            replicas = [sentinel(s, "replicas", MASTER) for s in ha_promotion.SENTINELS]
            if info.count("state=online") == 2 and not any("down" in line or "disconnected" in line
                                                           for r in replicas for line in r if "slave" in line):
                return ips[ip]
        time.sleep(0.5)
    return None


def one_kill(master: str, after_kill: Callable[[], None] | None = None) -> dict:
    sh("docker", "kill", master)
    if after_kill:
        after_kill()
    start = ha_promotion.killed_at(master)
    if start is None:
        return {"error": "container exit time unreadable"}
    seconds = ha_promotion.measure(start, wait_s=150)
    time.sleep(1.5)  # let the slower Sentinels write their lines
    events = {s: ha_promotion.election_events(ha_promotion.logs_since(s, start), start) for s in ha_promotion.SENTINELS}
    return {"promotion_s": None if seconds is None else round(seconds, 3),
            "split": ha_promotion.is_split(events), "events": {k[-1]: v for k, v in events.items()}}


def cut(net: str, nodes: list[str]) -> None:
    for node in nodes:
        sh("docker", "network", "disconnect", net, node)


def join(net: str, nodes: list[str], ips: dict[str, str]) -> None:
    for ip, node in ips.items():
        if node in nodes:
            sh("docker", "network", "connect", "--ip", ip, net, node)


def network_of(node: str) -> str:
    return sh("docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", node).split()[0]


def start_writer(image: str, master: str, ips: dict[str, str]) -> None:
    """Start the writer next to the cluster and return once it writes."""
    sh("docker", "rm", "-f", WRITER)
    net = network_of(master)
    order = sorted(ips, key=lambda ip: ips[ip] != master)  # the master first
    env = [x for k in ("REDIS_PASSWORD", "REDIS_HEALTH_PASSWORD") if os.getenv(k) for x in ("-e", k)]
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ha_loss_writer.py")
    sh("docker", "create", "--name", WRITER, "--network", net, *env, "--entrypoint", "python", image, "/tmp/w.py", *order)
    sh("docker", "cp", src, f"{WRITER}:/tmp/w.py")
    sh("docker", "start", WRITER)
    for _ in range(100):
        if "WRITING" in sh("docker", "logs", WRITER):
            return
        time.sleep(0.1)


def writer_result(wait_s: float = 60.0) -> dict:
    deadline = time.monotonic() + wait_s
    log = ""
    while time.monotonic() < deadline:
        log = sh("docker", "logs", WRITER)
        for line in log.splitlines():
            if line.startswith("RESULT "):
                return json.loads(line[len("RESULT "):])
        time.sleep(0.5)
    return {"error": log[-400:]}


def summary(rows: list[dict]) -> dict:
    t = sorted(r["promotion_s"] for r in rows if r.get("promotion_s") is not None)
    clean = sorted(r["promotion_s"] for r in rows if r.get("promotion_s") is not None and not r["split"])
    tries = [sum(1 for e in r["events"].values() if "+try-failover" in e) for r in rows if "events" in r]
    return {"kills": len(rows), "measured": len(t), "split_votes": sum(1 for r in rows if r.get("split")),
            "split_times_s": [r["promotion_s"] for r in rows if r.get("split")],
            "candidates_1_2_3": [tries.count(n) for n in (1, 2, 3)],
            "sentinel_3_was_candidate": sum(1 for r in rows if "+try-failover" in r.get("events", {}).get("3", {})),
            "min": t[0] if t else None, "median": round(statistics.median(t), 2) if t else None,
            "max_without_split": clean[-1] if clean else None, "max": t[-1] if t else None,
            "at_or_over_8_s": sum(1 for x in t if x >= ha_promotion.FAIL_AT_S)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kills", type=int, default=20, help="per --late value")
    ap.add_argument("--late", type=int, nargs="+", help="down-after-milliseconds of Sentinel 3 (default: as it runs)")
    ap.add_argument("--stop", type=int, choices=(1, 2, 3), help="run with this Sentinel stopped")
    ap.add_argument("--load", type=int, default=0)
    ap.add_argument("--count-loss", metavar="IMAGE", help="also count acknowledged writes the new master lacks")
    ap.add_argument("--cut-replicas", type=float, metavar="S", help="take both replicas off the network S seconds before the kill")
    ap.add_argument("--label", default="")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    ips = addresses()
    values = a.late or [None]
    print(f"plan: {a.kills} kills for each of {values}, load {a.load}, {a.label}", flush=True)
    rows: list[dict] = []
    loads = [f"{LOAD}-{i}" for i in range(a.load + a.load // 4)]
    failed = False
    try:
        for i, name in enumerate(loads):
            job = ("while :; do :; done" if i < a.load
                   else "while :; do dd if=/dev/zero of=/f bs=4k count=2000 oflag=dsync 2>/dev/null; done")
            sh("docker", "run", "-d", "--rm", "--name", name, "redis:7-alpine", "sh", "-c", job)
        with open(a.out, "a", encoding="utf-8") as out:
            for n in range(a.kills * len(values)):
                late = values[n % len(values)]
                if a.stop:
                    sh("docker", "start", ha_promotion.SENTINELS[a.stop - 1])
                master = ready(ips)
                if master is None:
                    print(f"[FAIL] kill {n + 1}: the cluster did not come back", flush=True)
                    failed = True
                    break
                if late is not None:
                    sentinel(ha_promotion.SENTINELS[2], "set", MASTER, "down-after-milliseconds", str(late))
                if a.stop:
                    sh("docker", "stop", "-t", "2", ha_promotion.SENTINELS[a.stop - 1])
                if a.count_loss:
                    start_writer(a.count_loss, master, ips)
                time.sleep(2 + random.random())  # a kill at a random point of the 1 s ping period
                after = None
                if a.cut_replicas:
                    net, others = network_of(master), [c for c in REDIS if c != master]
                    cut(net, others)
                    time.sleep(a.cut_replicas)
                    after = functools.partial(join, net, others, ips)
                row = {"n": n + 1, "label": a.label, "load": a.load, "late_ms": late, "stopped": a.stop,
                       "killed": master, "cut_replicas_s": a.cut_replicas, **one_kill(master, after)}
                sh("docker", "start", master)
                if a.count_loss:
                    row["writes"] = writer_result()
                rows.append(row)
                out.write(json.dumps(row) + "\n")
                out.flush()
                failed = failed or row.get("promotion_s") is None
                print(f"{n + 1} late={late} {row.get('promotion_s')} s{' SPLIT' if row.get('split') else ''}", flush=True)
    finally:
        if a.count_loss:
            sh("docker", "rm", "-f", WRITER)
        if loads:
            sh("docker", "rm", "-f", *loads, timeout=120)
    if a.count_loss:
        done = [r["writes"] for r in rows if "xadd" in r.get("writes", {})]
        for m in ("xadd", "wait1", "wait2"):
            print(f"LOSS {m}: {sum(w[m]['lost'] for w in done)} of {sum(w[m]['acked'] for w in done)} acknowledged, "
                  f"in {sum(1 for w in done if w[m]['lost'])} of {len(done)} kills")
    for late in values:
        print("SUMMARY " + json.dumps({"late_ms": late, **summary([r for r in rows if r["late_ms"] == late])}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
