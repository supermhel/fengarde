"""Fill the homelab profile's Redis while OpenSearch is down, and record what one event takes there.

Used for claim row homelab-outage-buffer; the steps are in run.sh, the result in
docs/reports/live-claims-2026-12-25-cloud.md. Needs the `redis` package and a running stack.

  fill    send syslog lines over TCP at a fixed rate, stop OpenSearch after --before-s, go on until Redis refuses
          writes and (with --until lost) until ws1 loses lines, or for --max-s. One JSON line per sample.
  watch   samples only, no lines sent (the catch-up afterwards). Ends when nothing waits any more, or after --max-s.
  verify  read every stored event back from OpenSearch and list which sent lines are missing.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import redis

STREAMS = ["raw.events", "normalized.events", "scored.events", "alerts", "ai.requests", "entity.updates",
           "seal.leaves"]
WORDS = [f"{random.Random(i).getrandbits(28):07x}" for i in range(4096)]


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120).stdout.strip()


def container(project: str, service: str) -> str:
    return docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}",
                  "--filter", f"label=com.docker.compose.service={service}").split("\n")[0]


def ip_of(cid: str) -> str:
    return docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid)


class Probe:
    def __init__(self, a):
        self.r = redis.Redis(host="127.0.0.1", port=a.redis_port, decode_responses=True,
                             password=os.getenv("REDIS_PASSWORD") or None, username="admin" if os.getenv("REDIS_PASSWORD") else None)
        self.ws1 = f"http://{ip_of(container(a.project, 'ws1-collectors'))}:8001/metrics"
        self.redis_cid = container(a.project, "redis")

    def light(self) -> dict:
        m = self.r.info("memory")
        err = self.r.info("errorstats")
        oom = err.get("errorstat_OOM", {})
        out = {"used_memory": m["used_memory"], "maxmemory": m["maxmemory"], "rss": m["used_memory_rss"],
               "oom_errors": oom.get("count", 0) if isinstance(oom, dict) else oom}
        try:
            with urllib.request.urlopen(self.ws1, timeout=5) as f:
                e = json.load(f)["extra"]
            out["ws1"] = {k: e.get(k) for k in ("events_produced", "events_spooled", "events_lost", "events_dropped",
                                                "events_shed", "events_queue_full")}
        except OSError as exc:
            out["ws1_error"] = str(exc)
        return out

    def full(self) -> dict:
        out = self.light()
        out["streams"] = {}
        for s in STREAMS:
            if not self.r.exists(s):
                continue
            groups = {g["name"]: {"lag": g.get("lag"), "pending": g["pending"]} for g in self.r.xinfo_groups(s)}
            out["streams"][s] = {"len": self.r.xlen(s), "bytes": self.r.memory_usage(s, samples=0) or 0,
                                 "groups": groups}
        out["oom_killed"] = docker("inspect", "-f", "{{.State.OOMKilled}} {{.RestartCount}}", self.redis_cid)
        return out


def line(seq: int, run: str, mean_chars: int) -> bytes:
    """One RFC 3164 line, message length evenly spread between half and one and a half times the mean."""
    rng = random.Random(seq)
    want = rng.randint(mean_chars // 2, mean_chars * 3 // 2)
    text = f"run={run} seq={seq} "
    while len(text) < want:
        text += WORDS[rng.getrandbits(12)] + " "
    text = text[:max(want, len(f"run={run} seq={seq}"))].rstrip()
    stamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
    return f"<30>{stamp} host{seq % 20:02d} app{seq % 7}[{100 + seq % 50}]: {text}\n".encode()


def fill(a) -> None:
    p = Probe(a)
    sink = open(a.out, "a", encoding="utf-8")
    state = {"sent": 0, "stop": False}
    t0 = time.monotonic()
    down: dict = {"t": None, "sent": None}

    def note(kind: str, **kw) -> None:
        now = time.monotonic()
        sink.write(json.dumps({"kind": kind, "utc": time.strftime("%H:%M:%S", time.gmtime()), "t": round(now - t0, 1),
                               "since_down": round(now - down["t"], 1) if down["t"] else None,
                               "sent": state["sent"], **kw}) + "\n")
        sink.flush()

    def feeder() -> None:
        s = socket.create_connection(("127.0.0.1", a.syslog_port))
        start, n = time.monotonic(), 0
        while not state["stop"]:
            due = int((time.monotonic() - start) * a.rate)
            if n < due:
                batch = min(due - n, 200)
                s.sendall(b"".join(line(a.first_seq + n + i, a.run, a.chars) for i in range(batch)))
                n += batch
                state["sent"] = n
            else:
                time.sleep(min(0.02, 1 / a.rate))
        s.shutdown(socket.SHUT_WR)
        time.sleep(2)
        s.close()

    note("start", args={k: v for k, v in vars(a).items() if k != "fn"}, sample=p.full())
    th = threading.Thread(target=feeder)
    th.start()
    base, first_refusal, first_loss, next_full = None, None, None, 0.0
    try:
        while True:
            now = time.monotonic()
            if down["t"] is None and now - t0 >= a.before_s:
                docker("stop", container(a.project, a.stop))
                down.update(t=time.monotonic(), sent=state["sent"])
                note(a.stop + "_stopped")
                base = p.light()["oom_errors"]
            if now >= next_full:
                note("sample", **p.full())
                next_full = now + a.sample_s
            s = p.light()
            w = s.get("ws1", {})
            if down["t"] and first_refusal is None and (s["oom_errors"] > (base or 0) or w.get("events_spooled")):
                first_refusal = time.monotonic()
                note("first_refusal", sent_since_down=state["sent"] - down["sent"], **p.full())
            if first_loss is None and (w.get("events_lost") or 0) + (w.get("events_dropped") or 0) > 0:
                first_loss = time.monotonic()
                note("first_loss", **p.full())
            if first_loss and time.monotonic() - first_loss > a.after_s:
                break
            if a.until == "refused" and first_refusal and time.monotonic() - first_refusal > a.after_s:
                break
            if now - t0 > a.max_s:
                break
            time.sleep(1)
    finally:
        state["stop"] = True
        th.join()
        time.sleep(3)
        note("end", **p.full())


def watch(a) -> None:
    p, t0, quiet = Probe(a), time.monotonic(), 0
    with open(a.out, "a", encoding="utf-8") as sink:
        while time.monotonic() - t0 < a.max_s:
            s = p.full()
            sink.write(json.dumps({"kind": a.label, "utc": time.strftime("%H:%M:%S", time.gmtime()),
                                   "t": round(time.monotonic() - t0, 1), **s}) + "\n")
            sink.flush()
            waiting = sum((g["lag"] or 0) + g["pending"] for st in s["streams"].values()
                          for name, g in st["groups"].items() if a.only in ("", name))
            quiet = quiet + 1 if waiting == 0 else 0
            if quiet >= 3:
                break
            time.sleep(a.sample_s)


def verify(a) -> None:
    base = f"http://127.0.0.1:{a.os_port}"

    def call(path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json"},
                                     method="POST" if body is not None or path.endswith("_refresh") else "GET")
        with urllib.request.urlopen(req, timeout=120) as f:
            return json.load(f)

    def everything(index: str, fields):
        call(f"/{index}/_refresh")
        page = call(f"/{index}/_search?scroll=5m", {"size": 5000, "_source": fields, "sort": ["_doc"]})
        while page["hits"]["hits"]:
            yield from (h["_source"] for h in page["hits"]["hits"])
            page = call("/_search/scroll", {"scroll": "5m", "scroll_id": page["_scroll_id"]})

    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "services"))
    from shared import sealing
    receipts = {bytes.fromhex(r["sha256"]) for r in everything("seal-receipts-*", ["sha256"])}
    seen: dict = {}
    pat, docs, unsealed = re.compile(rf"run={re.escape(a.run)} seq=(\d+)"), 0, 0
    for doc in everything("events-*", True):
        m = pat.search(doc.get("message", ""))
        if m:
            docs += 1
            seen[int(m[1])] = seen.get(int(m[1]), 0) + 1
            unsealed += bytes.fromhex(sealing.doc_sha256({k: v for k, v in doc.items() if k != "triage"})) not in receipts
    want = range(a.first_seq, a.first_seq + a.sent)
    missing = [i for i in want if i not in seen]
    spans, lo = [], None
    for i, x in enumerate(missing):
        lo = x if lo is None else lo
        if i + 1 == len(missing) or missing[i + 1] != x + 1:
            spans.append([lo, x])
            lo = None
    print(json.dumps({"run": a.run, "sent": a.sent, "documents": docs, "distinct_lines_stored": len(seen),
                      "stored_twice": docs - len(seen), "stored_without_receipt": unsealed, "missing": len(missing), "missing_ranges": len(spans),
                      "first_ranges": spans[:5]}))


ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
sub = ap.add_subparsers(required=True)
for name, fn in (("fill", fill), ("watch", watch), ("verify", verify)):
    q = sub.add_parser(name)
    q.set_defaults(fn=fn)
    q.add_argument("--project", default="infra")
    q.add_argument("--redis-port", type=int, default=6379)
    q.add_argument("--syslog-port", type=int, default=5515)
    q.add_argument("--os-port", type=int, default=9200)
    q.add_argument("--out")
    q.add_argument("--run", default="r")
    q.add_argument("--first-seq", type=int, default=0)
    q.add_argument("--rate", type=float, default=50)
    q.add_argument("--chars", type=int, default=245, help="mean length of the message text")
    q.add_argument("--before-s", type=float, default=60)
    q.add_argument("--after-s", type=float, default=30)
    q.add_argument("--until", choices=("refused", "lost"), default="refused")
    q.add_argument("--stop", default="opensearch", help="the service that is down")
    q.add_argument("--max-s", type=float, default=36000)
    q.add_argument("--sample-s", type=float, default=30)
    q.add_argument("--label", default="watch")
    q.add_argument("--only", default="", help="watch: the one consumer group that has to catch up")
    q.add_argument("--sent", type=int, default=0)
if __name__ == "__main__":
    args = ap.parse_args()
    args.fn(args)
