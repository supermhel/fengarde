#!/usr/bin/env python3
"""Live check that an attack which returns gets an incident of its own: real Redis, real OpenSearch, several ws8.

    CORRELATION_HORIZON_SECONDS=60 for ws8, then
    python tools/ws8_returning_attack_live.py --horizon 60 [--kill <ws8 container>]

Sends made-up alerts of one actor to the topic `alerts` (as WS-4 does), waits longer than the horizon until Redis
has expired the track, then sends other alerts of the same actor with the same event times: what a log uploaded in
two parts, or a device clock that stands still, looks like. Compares in OpenSearch:

  old     the first incident, its graph and its member records are byte for byte what they were
  new     the second incident has another id, and its list plus its records are its own alerts
  again   every alert of the second part delivered once more makes no third incident

`--horizon` must be the value ws8 runs with. `--kill` stops that replica in the middle of both parts (it is
started again in between). `--short-first` waits for a moment in which the first incident gets the short id (its
time bucket), needs a horizon above 600. Not part of the gate. Needs the stack and the package `redis`.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

from ws8_member_records_live import TACTICS, Bus, Recorder, check_track, redis, search, unread

FAMILIES = ("incidents-*", "incident-graphs-*", "incident-members-*")


def send(args, actor: str, part: str, base_ms: int, kill: bool) -> list:
    bus, ids, started = Bus(), [], time.monotonic()
    for i in range(args.alerts):
        aid = f"{actor}-{part}-{i:05d}"
        bus.produce("alerts", key=aid, payload={
            "alert_id": aid, "event_ids": [f"e-{aid}"], "tenant_id": "default", "rule_id": "live_check",
            "title": "live check", "level": "high", "score": 10, "time": base_ms + i,
            "mitre": {"tactic": TACTICS[i % len(TACTICS)]}, "actor": {"user": {"name": actor}}})
        ids.append(aid)
        if kill and i == args.alerts // 2:
            subprocess.run(["docker", "kill", args.kill], check=True, capture_output=True)
            print(f"   part {part}: killed {args.kill} after {i + 1} alerts")
        time.sleep(max(0.0, started + (i + 1) / args.rate - time.monotonic()))
    return ids


def settle(r) -> None:
    deadline, quiet = time.monotonic() + 300, 0
    while quiet < 3:
        if time.monotonic() > deadline:
            raise SystemExit(f"[FAIL] still unread after 300 s: {unread(r)}")
        quiet = quiet + 1 if unread(r) == 0 else 0
        time.sleep(1)


def stored(incident_id: str) -> dict:
    """{index family: {index/document id: document as text}} of one incident."""
    return {f: {f"{h['_index']}/{h['_id']}": json.dumps(h["_source"], sort_keys=True)
                for h in search(f, {"term": {"incident_id": incident_id}})} for f in FAMILIES}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--horizon", type=int, required=True, help="CORRELATION_HORIZON_SECONDS of the running ws8")
    ap.add_argument("--alerts", type=int, default=300, help="alerts per part")
    ap.add_argument("--rate", type=float, default=30.0, help="alerts per second")
    ap.add_argument("--kill", help="ws8 container to kill (SIGKILL) in the middle of each part")
    ap.add_argument("--short-first", action="store_true")
    args = ap.parse_args()
    r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    if args.short_first:
        into = time.time() % args.horizon
        if into > args.horizon - 660:
            print(f"   waiting {args.horizon - into:.0f} s for the next time bucket")
            time.sleep(args.horizon - into + 1)
    rec = Recorder(r)
    rec.start()
    actor, base = f"back{int(time.time())}", int(time.time() * 1000)
    meta = f"ws8:state:meta:default:actor:{actor}"
    fails: list = []

    def part(name: str) -> str:
        ids = send(args, actor, name, base, bool(args.kill))
        settle(r)
        time.sleep(1)
        bad, row = check_track(r, rec.seen, "actor", actor, ids)
        fails.extend(f"part {name}: {b}" for b in bad)
        got = {p["incident_id"] for _t, p in rec.seen["incidents"] if p["entity_value"] == actor
               and set(p["member_alert_ids"]) & set(ids)}
        if len(got) != 1:
            raise SystemExit(f"[FAIL] part {name}: {len(got)} incident ids: {sorted(got)}")
        print(f"   part {name}: {got} " + ", ".join(f"{k} {row.get(k)}" for k in ("alerts", "listed", "left",
                                                                                    "records stored", "messages")))
        return got.pop()

    first = part("a")
    before = stored(first)
    if args.kill:
        subprocess.run(["docker", "start", args.kill], check=True, capture_output=True)
    started = time.monotonic()
    while r.exists(meta):
        if time.monotonic() - started > args.horizon + 30:
            raise SystemExit(f"[FAIL] {meta} still lives: is --horizon the value ws8 runs with?")
        time.sleep(1)
    print(f"   Redis expired the track {time.monotonic() - started:.0f} s after the check of part a")
    second = part("b")
    after = stored(first)
    if first == second:
        fails.append(f"the second incident has the id of the first: {first}")
    for family in FAMILIES:
        changed = [k for k, v in before[family].items() if after[family].get(k) != v]
        if changed or len(after[family]) != len(before[family]) or not before[family]:
            fails.append(f"{family}: {len(before[family])} documents of the first incident, {len(changed)} of them "
                         f"changed or gone, {len(after[family])} now")
    print("   first incident: " + ", ".join(f"{len(v)} {f}" for f, v in before.items()))

    kill, args.kill = args.kill, None
    own = stored(second)
    send(args, actor, "b", base, False)                     # delivered again
    settle(r)
    time.sleep(1)
    ids = {h["_source"]["incident_id"] for h in search("incidents-*", {"term": {"entity_value": actor}})}
    if ids != {first, second}:
        fails.append(f"after the second delivery the incidents are {sorted(ids)}")
    if set(stored(second)["incidents-*"]) != set(own["incidents-*"]) or stored(first) != before:
        fails.append("the second delivery stored another document, or changed the first incident")
    if kill:
        subprocess.run(["docker", "start", kill], check=True, capture_output=True)
    rec.stop.set()
    rec.join()
    if fails:
        print(f"[FAIL] {len(fails)} problem(s)", *fails[:10], sep="\n   - ")
        return 1
    print("[OK] two incidents with ids of their own, the first one unchanged with its graph and its records, "
          "no third one after a second delivery")
    return 0


if __name__ == "__main__":
    sys.exit(main())
