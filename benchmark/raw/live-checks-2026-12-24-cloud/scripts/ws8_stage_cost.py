"""Where one alert's time goes in WS-8 on Redis shared state. Runs INSIDE a ws8 container (real Correlator, window
counter, track state and bus; no consumer loop), so nothing else competes for the track.

  python - stages  <prefill> <alerts> <runs>   per-stage milliseconds with <prefill> alerts already on the track
  python - plain   <prefill> <alerts> <runs>   the same loop without the per-stage timers
  python - profile <prefill> <alerts>          cProfile of the same loop, top functions by own time

<prefill> is 1 (a fresh track) up to 200 (a track at the default member cap). Alerts alternate two tactics, like
tools/ws8_hot_track_cost.py. Used for docs/reports/live-checks-2026-12-24-correlation-cloud.md section 1.
"""
import cProfile, io, json, os, pstats, sys, time, uuid
sys.path[:0] = ["/app/ws8-correlation", "/app"]
import main as ws8
from shared.bus import Bus

mode, window, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
assert 1 <= window <= 200
runs = int(sys.argv[4]) if len(sys.argv) > 4 else 1
bus = Bus()
r = bus.r


def alert(tag, i, now):
    return {"alert_id": f"{tag}-{i}", "tenant_id": tag, "time": now + i, "rule_id": "r", "level": "high", "score": 10,
            "mitre": {"tactic": "TA0006" if i % 2 == 0 else "TA0008"}, "actor": {"user": {"name": f"{tag}-hot"}}}


def timed(acc, name, fn):
    def w(*a, **k):
        t = time.perf_counter()
        try:
            return fn(*a, **k)
        finally:
            acc[name] = acc.get(name, 0.0) + time.perf_counter() - t
    return w


def cmdstats():
    return {k[8:]: (v["calls"], v["usec"]) for k, v in r.info("commandstats").items()}


def one(run, instrument=True):
    tag = f"st{uuid.uuid4().hex[:6]}"
    c = ws8.make_correlator()
    now = int(time.time() * 1000) - 3_600_000
    for i in range(window):
        c.ingest_alert(alert(tag, i, now))
    acc = {}
    if instrument:
        for obj, names in ((c.window_counter, ("hit", "members")),
                           (c.state, ("record", "snapshot", "prune", "mark_truncated", "bind_incident_id", "claim_incident")),
                           (c, ("_register_causal_keys", "_graph_signature", "_build_incident_graph_v2", "incident_graph"))):
            for nm in names:
                setattr(obj, nm, timed(acc, nm, getattr(obj, nm)))
        raw = bus.produce
        bus_p = lambda topic, key, payload: timed(acc, "produce " + topic, raw)(topic, key=key, payload=payload)  # noqa: E731
    else:
        bus_p = bus.produce

    class B:
        produce = staticmethod(lambda topic, key, payload: bus_p(topic, key=key, payload=payload))
    h = ws8.make_handler(B, c)
    batch = [alert(tag, window + i, now) for i in range(n)]
    s0 = cmdstats(); cpu0 = time.process_time(); t0 = time.perf_counter()
    for a in batch:
        h(a)
    wall = time.perf_counter() - t0; cpu = time.process_time() - cpu0; s1 = cmdstats()
    out = {"run": run, "prefill": window, "alerts": n, "ms_per_alert": round(1000 * wall / n, 3),
           "python_cpu_ms_per_alert": round(1000 * cpu / n, 3),
           "redis_exec_ms_per_alert": {k: round((v[1] - s0.get(k, (0, 0))[1]) / 1000 / n, 4) for k, v in s1.items()
                                       if v[1] - s0.get(k, (0, 0))[1] > 0 and k not in ("info",)}}
    if instrument:
        st = {k: round(1000 * v / n, 3) for k, v in sorted(acc.items(), key=lambda kv: -kv[1])}
        st["other"] = round(out["ms_per_alert"] - sum(st.values()), 3)
        out["stage_ms_per_alert"] = st
    for k in r.scan_iter(f"*{tag}*", count=5000):
        r.delete(k)
    return out


if mode == "stages":
    for i in range(runs):
        print(json.dumps(one(i + 1)), flush=True)
elif mode == "plain":
    for i in range(runs):
        print(json.dumps(one(i + 1, instrument=False)), flush=True)
else:
    p = cProfile.Profile(); p.enable(); one(1, instrument=False); p.disable()
    s = io.StringIO(); pstats.Stats(p, stream=s).sort_stats("tottime").print_stats(25); print(s.getvalue())
r.delete("incidents", "incident.graph")
