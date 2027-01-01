"""Which acknowledged writes does a Redis failover lose? The writer half of `tools/sentinel_split_vote_live.py --count-loss`.

Runs in a container on the HA network. Twelve connections write numbered entries, each to a stream of its own: four with
plain XADD (what services/shared/bus.py does), four that count an entry as acknowledged only after `WAIT 1`, four after
`WAIT 2`. When the master dies it reads the last entry of every stream on both replicas (they still answer), waits for
the promotion, reads the new master, and prints one JSON line. An entry was acknowledged and lost when the new master's
stream ends before it; within a stream nothing can be missing in the middle, because replication keeps the order.
"""
from __future__ import annotations

import json
import os
import statistics
import sys
import threading
import time
import uuid

import redis

MODES = {"xadd": 0, "wait1": 1, "wait2": 2}
PER_MODE = 4
WAIT_MS = 500


def connect(ip: str) -> redis.Redis:
    user = "admin" if os.getenv("REDIS_HEALTH_PASSWORD") else None
    return redis.Redis(host=ip, port=6379, username=user, password=os.environ["REDIS_PASSWORD"], socket_timeout=2,
                       socket_connect_timeout=1, decode_responses=True)


def last(client: redis.Redis, stream: str) -> int:
    deadline = time.monotonic() + 15
    while True:
        try:
            rows = client.xrevrange(stream, count=1)
            return int((rows[0][1] or {})["n"]) if rows else 0
        except redis.RedisError:  # with --cut-replicas a replica is back a moment after the kill
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def main() -> int:
    master, replicas = sys.argv[1], sys.argv[2:]
    run = uuid.uuid4().hex[:8]
    streams = {f"losstest.{run}.{m}.{i}": k for m, k in MODES.items() for i in range(PER_MODE)}
    acked = dict.fromkeys(streams, 0)
    short = dict.fromkeys(streams, 0)
    took: dict[str, list[float]] = {s: [] for s in streams}

    def write(stream: str, copies: int) -> None:
        client, n = connect(master), 0
        try:
            while True:
                n += 1
                t0 = time.perf_counter()
                client.xadd(stream, {"n": n}, maxlen=100000, approximate=True)
                if copies and client.wait(copies, WAIT_MS) < copies:
                    short[stream] += 1  # written, but not acknowledged by enough replicas: a producer would try again
                else:
                    acked[stream] = n
                took[stream].append(time.perf_counter() - t0)
                time.sleep(0.001)
        except redis.RedisError:
            return  # the master is gone

    threads = [threading.Thread(target=write, args=(s, k), daemon=True) for s, k in streams.items()]
    for t in threads:
        t.start()
    print("WRITING", flush=True)
    for t in threads:
        t.join(120)
    clients = {ip: connect(ip) for ip in replicas}
    have = {ip: {s: last(c, s) for s in streams} for ip, c in clients.items()}
    promoted = None
    deadline = time.monotonic() + 150
    while promoted is None and time.monotonic() < deadline:
        time.sleep(0.2)
        for ip, c in clients.items():
            try:
                if c.execute_command("ROLE")[0] in ("master", b"master"):
                    promoted = ip
            except redis.RedisError:
                pass
    out: dict = {"run": run, "promoted": promoted}
    if promoted:
        kept = {s: last(clients[promoted], s) for s in streams}
        out["lost"] = [{"stream": s, "acked": acked[s], "new_master": kept[s],
                        "replicas_before_promotion": {ip: have[ip][s] for ip in replicas}}
                       for s in streams if acked[s] > kept[s]]
        for m in MODES:
            mine = [s for s in streams if f".{m}." in s]
            ms = sorted(1000 * x for s in mine for x in took[s])
            out[m] = {"acked": sum(acked[s] - short[s] for s in mine), "lost": sum(max(0, acked[s] - kept[s]) for s in mine),
                      "too_few_copies": sum(short[s] for s in mine), "median_ms": round(statistics.median(ms), 3),
                      "p99_ms": round(ms[int(0.99 * (len(ms) - 1))], 3)}
        behind = [sum(have[ip][s] for s in streams) for ip in replicas]
        out["replicas_differ_by"] = abs(behind[0] - behind[-1])
        for _ in range(100):
            try:
                clients[promoted].delete(*streams)
                break
            except redis.RedisError:  # refused until a replica is attached again
                time.sleep(0.5)
    print("RESULT " + json.dumps(out), flush=True)
    return 0 if promoted else 1


if __name__ == "__main__":
    sys.exit(main())
