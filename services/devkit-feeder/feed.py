"""DX2-live: in-stack auto-feeder.

On `docker compose up`, inject a realistic SSH brute-force burst into the LIVE
pipeline (Redis stream `raw.events`) so the dashboard shows a REAL alert with no
manual step.

It mirrors exactly how the pipeline expects raw events:
  - bus write shape: shared.bus._RedisBus.produce ->
        XADD raw.events {"key": <ip>, "payload": json.dumps(event)}
  - raw SSH event shape: tools/demo_e2e.py ssh_fail()

>=10 failed logins from one attacker IP within a 60s window trip
common_bruteforce.yml (threshold 10, window 60s, group_by src_endpoint.ip),
which fires a 'brute-force' alert with score 70 that lands in alerts-*.

Time: the burst lies in the last complete minute, so the console shows its alert in
every time range (it shows at most the last 30 days). Each run is a new burst with
its own event ids and its own alert. For a replay that is the same every time, set
FEEDER_BASE_S to a fixed epoch second: the indexer then stores the events and the
alert once, however often the feeder runs.
One-shot: produces the burst, then exits 0.
"""
from __future__ import annotations

import json
import os
import sys
import time

import redis

ATTACKER_IP = os.getenv("FEEDER_ATTACKER_IP", "198.51.100.23")
COUNT = min(int(os.getenv("FEEDER_COUNT", "12")), 59)  # >= threshold (10); cap at 59 (stay inside one minute)
TOPIC = "raw.events"


def base_s(now: float) -> int:
    """Epoch second of the first event: FEEDER_BASE_S, or the start of the last complete
    minute. A whole minute, because the rule's alert id counts in minutes: a burst across
    two of them gives two alerts. A past one, because WS-4 does not count events that lie
    in the future."""
    fixed = os.getenv("FEEDER_BASE_S", "").strip()
    return int(fixed) if fixed else (int(now) // 60 - 1) * 60


def ssh_fail(i: int, base: int) -> dict:
    """One raw 'Failed password' syslog line from the attacker IP, +i seconds.

    Same shape and meta fields as tools/demo_e2e.py ssh_fail()."""
    t = time.gmtime(base + i)
    stamp = f"{time.strftime('%b', t)} {t.tm_mday:2d} {time.strftime('%H:%M:%S', t)}"
    return {
        "source_type": "linux_ssh",
        "raw": (f"{stamp} db01 sshd[2154]: "
                f"Failed password for invalid user admin from {ATTACKER_IP} port 51000 ssh2"),
        "meta": {"received_at": base + i, "ingest_id": f"ssh-{ATTACKER_IP}-{base}-{i}"},
    }


def burst(now: float, count: int = COUNT) -> "list[dict]":
    base = base_s(now)
    return [ssh_fail(i, base) for i in range(count)]


def main() -> int:
    url = os.getenv("REDIS_URL", "redis://redis:6379/0")
    # depends_on waits for the redis healthcheck, but keep a short retry loop so a
    # cold start (redis accepting pings before fully ready) can't flake the feed.
    r = redis.Redis.from_url(url, decode_responses=True)
    for attempt in range(30):
        try:
            r.ping()
            break
        except Exception as e:  # noqa: BLE001
            print(f"[feeder] redis not ready ({e}); retry {attempt + 1}/30", flush=True)
            time.sleep(2)
    else:
        print("[feeder] redis never became reachable; giving up", file=sys.stderr)
        return 1

    print(f"[feeder] producing {COUNT} failed-SSH events for {ATTACKER_IP} "
          f"to {TOPIC} within a 60s window", flush=True)
    for ev in burst(time.time()):
        # Mirror _RedisBus.produce exactly: fields {key, payload(json)}.
        r.xadd(TOPIC, {"key": ATTACKER_IP, "payload": json.dumps(ev)})

    print(f"[feeder] done. {COUNT} events queued. The brute-force rule "
          f"(threshold 10/60s) should fire and a score-70 alert should land in "
          f"alerts-*.",
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
