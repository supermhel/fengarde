#!/usr/bin/env python3
"""Live check of the incident member records: real Redis, real OpenSearch, several ws8 replicas, WS-3 storing.

    docker compose -f infra/docker-compose.yml up -d --scale ws8-correlation=3     # after `provision` has finished
    python tools/ws8_member_records_live.py --alerts 600 --rate 20
    python tools/ws8_member_records_live.py --alerts 600 --rate 20 --kill <ws8 container> --kill-at 300
    python tools/ws8_member_records_live.py --alerts 300 --actors 5 --late 100

Sends made-up alerts to the topic `alerts` (as WS-4 does), waits until everything is read, then compares per track
what was sent, what Redis holds and what OpenSearch stored:

  records   every alert that left the incident's list has exactly one record, and list + records are all alerts
  newest    the stored incident is the last message on the bus and lists the members Redis holds now
  waiting   every alert sends an incident message, so none is held back. Printed: how long an alert waited for the
            first message that lists it (queueing included), and the longest silence between two messages
  one       each incident is stored once, also when a late alert moves its first_seen to an earlier day (--late)

The tenant is `default`; each run uses new actor names, so runs do not mix. Not part of the gate: it needs the stack,
and `--kill` stops a container. Needs the package `redis`.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))
os.environ.setdefault("BUS_BACKEND", "redis")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:6379/0")

import redis  # noqa: E402
from shared.bus import Bus  # noqa: E402

OS_URL = os.getenv("OPENSEARCH_URL", "http://127.0.0.1:9200")
TOPICS = ("alerts", "incidents", "incident.members")
TACTICS = ("TA0043", "TA0006", "TA0008")
HEAD = 5        # so many alerts may come before the incident exists (one per replica that saw one tactic only)


def search(index: str, query: dict, size: int = 10_000) -> list:
    """All hits. More than one page would be silently cut, so that is an error."""
    def call(path, body=None):
        req = urllib.request.Request(f"{OS_URL}/{path}", data=json.dumps(body).encode() if body else b"",
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    call(f"{index}/_refresh?ignore_unavailable=true")
    hits = call(f"{index}/_search?ignore_unavailable=true", {"size": size, "query": query})["hits"]["hits"]
    if len(hits) >= size:
        raise SystemExit(f"{index}: {size} hits or more, use fewer alerts")
    return hits


class Recorder(threading.Thread):
    """Reads the three topics beside the consumer groups: WS-3 trims what every group has read."""

    def __init__(self, r):
        super().__init__(daemon=True)
        self.r, self.seen, self.stop = r, {t: [] for t in TOPICS}, threading.Event()
        self.at = {t: (r.xinfo_stream(t)["last-generated-id"] if r.exists(t) else "0") for t in TOPICS}

    def run(self):
        while not self.stop.is_set():
            for topic, entries in self.r.xread(self.at, block=200, count=1000) or ():
                for eid, fields in entries:
                    self.at[topic] = eid
                    self.seen[topic].append((int(eid.split("-")[0]), json.loads(fields["payload"])))


def unread(r) -> int:
    """Messages that WS-8 (alerts) and WS-3 (all three topics) have not finished with."""
    n = 0
    for topic, groups in {"alerts": ("cg-correlate", "cg-index"), "incidents": ("cg-index",),
                          "incident.members": ("cg-index",)}.items():
        if r.exists(topic):
            for g in r.xinfo_groups(topic):
                if g["name"] in groups:
                    n += g["pending"] + (g.get("lag") or 0)
    return n


def in_dead_hands(r) -> int:
    """Alerts held by a consumer that has asked for nothing in the last 8 s: a killed replica's (a living one asks
    every second, or is through with its 100 alerts long before). The others get them after 60 s."""
    return sum(c["pending"] for c in r.xinfo_consumers("alerts", "cg-correlate") if c["idle"] > 8_000)


def ip_of(run: str, n: int) -> str:
    """An address of 198.18.0.0/15 (reserved for benchmarks) that differs from run to run."""
    k = (int(run[4:]) * 7 + n) % (1 << 17)
    return f"198.{18 + (k >> 16)}.{k >> 8 & 255}.{k & 255}"


def send(r, args, run: str) -> dict:
    bus, n = Bus(), 0
    sent: dict[str, list[str]] = {}
    started = time.monotonic()
    for i in range(args.alerts):
        for a in range(args.actors):
            actor = f"{run}-u{a}"
            aid = f"{actor}-{i:05d}"
            alert = {"alert_id": aid, "event_ids": [f"e-{aid}"], "tenant_id": "default", "rule_id": "live_check",
                     "title": "live check", "level": "high", "score": 10, "time": int(time.time() * 1000),
                     "mitre": {"tactic": TACTICS[i % len(TACTICS)]}, "actor": {"user": {"name": actor}}}
            if args.late and i == args.late:
                alert["time"] -= 86_400_000
            if args.ip:
                alert["src_endpoint"] = {"ip": ip_of(run, a)}
            bus.produce("alerts", key=aid, payload=alert)
            sent.setdefault(actor, []).append(aid)
            n += 1
            if args.rate:
                time.sleep(max(0.0, started + n / args.rate - time.monotonic()))
        if args.kill and i == args.kill_at:
            subprocess.run(["docker", "kill", args.kill], check=True, capture_output=True)
            print(f"   killed {args.kill} after {n} alerts")
            threading.Timer(10, lambda: print(f"   10 s later the dead replica still holds {in_dead_hands(r)} "
                                              "alerts it had not finished")).start()
    print(f"   sent {n} alerts in {time.monotonic() - started:.1f} s")
    return sent


def check_track(r, seen, entity: str, value: str, ids: list) -> "tuple[list, dict]":
    fails, sent = [], set(ids)
    msgs = [(t, p) for t, p in seen["incidents"] if p["entity_type"] == entity and p["entity_value"] == value]
    if not msgs:
        return [f"{entity}:{value}: no incident message"], {}
    key = f"default:{entity}:{value}"
    last, iid = msgs[-1][1], msgs[-1][1]["incident_id"]
    found = search("incidents-*", {"term": {"incident_id": iid}})
    docs = [h["_source"] for h in found]
    records = Counter(h["_source"]["alert_id"] for h in search("incident-members-*", {"term": {"incident_id": iid}}))
    if len(docs) != 1:
        return [f"{key}: {len(docs)} stored incidents, not 1: {sorted(h['_index'] for h in found)}"], {}
    doc = docs[0]
    listed, held = set(doc["member_alert_ids"]), set(r.hkeys(f"ws8:state:side:{key}"))
    left = sent - listed
    for what, bad in (("left without a record", [a for a in left if not records[a]]),
                      ("have more than one record", [a for a, n in records.items() if n > 1]),
                      ("have a record but are still listed", [a for a in records if a in listed]),
                      ("were never sent", list((set(records) | listed) - sent))):
        if bad:
            fails.append(f"{key}: {len(bad)} alerts {what}: {sorted(bad)[:3]}")
    if {k: doc.get(k) for k in last} != last:
        fails.append(f"{key}: the stored incident is not the last message on the bus")
    if listed != held:
        fails.append(f"{key}: the stored incident lists {len(listed)}, Redis holds {len(held)}, "
                     f"{len(listed ^ held)} differ")
    if doc.get("members_recorded") is not True or doc.get("members_left") is not bool(left):
        fails.append(f"{key}: members_recorded {doc.get('members_recorded')}, members_left {doc.get('members_left')}")
    if len(msgs) < len(ids) - HEAD:
        fails.append(f"{key}: {len(msgs)} incident messages for {len(ids)} alerts: incidents were held back")
    # waiting: Redis stamps both messages, so one clock
    first: dict = {}
    for at, p in msgs:
        for a in p["member_alert_ids"]:
            first.setdefault(a, at)
    begun = {p["alert_id"]: at for at, p in seen["alerts"] if p["alert_id"] in sent}
    waits = sorted(first[a] - begun[a] for a in ids[1:] if a in first)      # the first alert alone is no incident
    never = [a for a in ids if a not in first]
    if never:
        # possible for an alert that is evicted before its message is built; its record must exist (checked above)
        print(f"   {key}: {len(never)} alerts were in no incident message")
    times = [at for at, _p in msgs]
    end = max(begun.values())
    silence = max((b - a for a, b in zip(times, times[1:]) if a < end), default=0)
    on_bus = Counter(p["alert_id"] for _t, p in seen["incident.members"] if p["incident_id"] == iid)
    return fails, {"alerts": len(ids), "listed": len(listed), "left": len(left), "records stored": len(records),
                   "records on the bus": sum(on_bus.values()), "messages": len(msgs), "messages per alert":
                   round(len(msgs) / len(ids), 2), "wait ms p50": waits[len(waits) // 2],
                   "p99": waits[len(waits) * 99 // 100], "max": waits[-1], "longest silence ms": silence}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--alerts", type=int, default=600, help="alerts per actor")
    ap.add_argument("--actors", type=int, default=1)
    ap.add_argument("--rate", type=float, default=20.0, help="alerts per second in all, 0 = as fast as possible")
    ap.add_argument("--ip", action="store_true", help="give every alert an ip too: a second track per actor")
    ap.add_argument("--late", type=int, default=0, help="this alert of every actor has a time one day earlier")
    ap.add_argument("--kill", help="container to kill (SIGKILL) while alerts are sent")
    ap.add_argument("--kill-at", type=int, default=0, help="after this alert")
    ap.add_argument("--wait", type=float, default=300.0, help="seconds to wait until everything is read")
    args = ap.parse_args()
    r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    dead = {t: (r.xlen(f"{t}.deadletter") if r.exists(f"{t}.deadletter") else 0) for t in TOPICS}
    rec = Recorder(r)
    rec.start()
    run = f"live{int(time.time())}"
    sent = send(r, args, run)
    deadline, quiet = time.monotonic() + args.wait, 0
    while quiet < 3:
        if time.monotonic() > deadline:
            print(f"[FAIL] still unread after {args.wait:.0f} s: {unread(r)}")
            return 1
        quiet = quiet + 1 if unread(r) == 0 else 0
        time.sleep(1)
    rec.stop.set()
    rec.join()
    fails, rows = [], []
    for n, (actor, ids) in enumerate(sent.items()):
        for entity, value in (("actor", actor), *([("ip", ip_of(run, n))] if args.ip else [])):
            bad, row = check_track(r, rec.seen, entity, value, ids)
            fails += bad
            rows.append((entity, row))
    rows = [(entity, row) for entity, row in rows if row]       # none for an incident that is not stored once
    for entity, row in rows[:4]:
        print(f"   {entity}: " + ", ".join(f"{k} {v}" for k, v in row.items()))
    if len(rows) > 4:
        per = sorted(row["messages per alert"] for _e, row in rows)
        print(f"   ... {len(rows)} tracks, messages per alert {per[0]} to {per[-1]}")
    for t, before in dead.items():
        now = r.xlen(f"{t}.deadletter") if r.exists(f"{t}.deadletter") else 0
        if now != before:
            fails.append(f"{now - before} new messages in {t}.deadletter")
    if fails:
        print(f"[FAIL] {len(fails)} problem(s)", *fails[:10], sep="\n   - ")
        return 1
    print(f"[OK] {len(rows)} track(s), each stored once: one record for every alert that left, nothing lost, the "
          "stored incident is the newest state, no message held back")
    return 0


if __name__ == "__main__":
    sys.exit(main())
