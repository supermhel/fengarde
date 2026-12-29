"""WS-8 drain rate in the FULL stack: put N alerts on `alerts` in one go while every service runs, and follow every
consumer group of the stream (lag + pending) until all are idle. Rate = N / (idle time - injection start).

  spread  each alert its own actor, one tactic   (1-member tracks, no incident)
  pairs   two alerts per actor, two tactics      (every second alert promotes an incident + graph)
  hot     one actor, two tactics alternating     (one track at the member cap)
  replay  a recorded list of WS-4 alerts (--file), actor/ip/host values and ids made unique per run
"""
import argparse, json, subprocess, threading, time, uuid
import redis
ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, default=16379); ap.add_argument("--project", default="fglc")
ap.add_argument("--alerts", type=int, default=3000); ap.add_argument("--runs", type=int, default=5)
ap.add_argument("--modes", default="spread,pairs,hot"); ap.add_argument("--file"); ap.add_argument("--limit-s", type=int, default=600)
ap.add_argument("--out", required=True)
a = ap.parse_args()
r = redis.Redis(port=a.port, decode_responses=True)


def build(mode, tag, n):
    now = int(time.time() * 1000) - 5000
    if mode == "replay":
        src = [json.loads(x) for x in open(a.file)][:n]
        shift = now - max(x["time"] for x in src)
        out = []
        for i, x in enumerate(src):
            x = json.loads(json.dumps(x)); x["alert_id"] = f"{tag}-{x['alert_id']}"; x["time"] += shift
            se = x.get("src_endpoint") or {}
            if se.get("ip"):
                o = se["ip"].split("."); se["ip"] = f"10.{(int(tag[-2:], 16))}.{o[2]}.{o[3]}" if len(o) == 4 else se["ip"]
            for k in ("hostname",):
                if se.get(k):
                    se[k] = f"{tag}-{se[k]}"
            u = (x.get("actor") or {}).get("user")
            if isinstance(u, dict) and u.get("name"):
                u["name"] = f"{tag}-{u['name']}"
            out.append(x)
        return out
    out = []
    for i in range(n):
        actor = {"spread": f"{tag}-u{i}", "pairs": f"{tag}-u{i // 2}", "hot": f"{tag}-hot"}[mode]
        out.append({"alert_id": f"{tag}-{i}", "tenant_id": "default", "time": now + i, "rule_id": "bench", "rule_title": "bench",
                    "level": "high", "score": 10, "mitre": {"tactic": "TA0006" if (mode == "spread" or i % 2 == 0) else "TA0008"},
                    "actor": {"user": {"name": actor}}})
    return out


def groups():
    return {g["name"]: (g["lag"], g["pending"], g["entries-read"]) for g in r.xinfo_groups("alerts")}


def total_backlog():
    t = 0
    for s in ("raw.events", "normalized.events", "scored.events", "alerts", "incidents", "incident.graph", "entity.updates", "seal.leaves"):
        try:
            t += sum((g["lag"] or 0) + g["pending"] for g in r.xinfo_groups(s))
        except redis.ResponseError:
            pass
    return t


def settle(limit=600):
    t0 = time.time(); ok = 0
    while time.time() - t0 < limit:
        ok = ok + 1 if total_backlog() == 0 else 0
        if ok >= 5:
            return round(time.time() - t0, 1)
        time.sleep(0.4)
    return None


def cpu_sampler(stop, sink):
    while not stop.is_set():
        p = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.CPUPerc}}"], capture_output=True, text=True)
        sink.append({x.split()[0].replace(a.project + "-", "").rsplit("-", 1)[0]: float(x.split()[1].rstrip("%"))
                     for x in p.stdout.splitlines() if x.startswith(a.project)})


out = open(a.out, "a", buffering=1)
for run in range(1, a.runs + 1):
    for mode in a.modes.split(","):
        settled = settle()
        tag = f"d{mode[:2]}{uuid.uuid4().hex[:6]}"
        msgs = build(mode, tag, a.alerts)
        inc0 = r.xlen("incidents"); cpus = []; stop = threading.Event()
        th = threading.Thread(target=cpu_sampler, args=(stop, cpus)); th.start()
        t0 = time.time()
        for lo in range(0, len(msgs), 500):
            p = r.pipeline(transaction=False)
            for m in msgs[lo:lo + 500]:
                p.xadd("alerts", {"key": m["alert_id"], "payload": json.dumps(m)})
            p.execute()
        inj = time.time() - t0
        done = {}
        while time.time() - t0 < a.limit_s:
            g = groups(); t = time.time() - t0
            for name, (lag, pend, _rd) in g.items():
                if name not in done and lag == 0 and pend == 0:
                    done[name] = round(t, 2)
            if len(done) == len(g):
                break
            time.sleep(0.1)
        stop.set(); th.join()
        c = {k: round(sum(x.get(k, 0) for x in cpus) / len(cpus), 1) for k in cpus[0]} if cpus else {}
        ws8 = done.get("cg-correlate")
        rec = {"utc": time.strftime("%FT%TZ", time.gmtime()), "run": run, "mode": mode, "alerts": len(msgs), "inject_s": round(inj, 2),
               "settled_after_s": settled, "idle_s": done, "ws8_alerts_per_s": round(len(msgs) / ws8, 1) if ws8 else None,
               "incident_msgs": r.xlen("incidents") - inc0, "cpu_mean_pct": c}
        out.write(json.dumps(rec) + "\n")
        print({k: rec[k] for k in ("run", "mode", "ws8_alerts_per_s", "idle_s", "incident_msgs")}, flush=True)
