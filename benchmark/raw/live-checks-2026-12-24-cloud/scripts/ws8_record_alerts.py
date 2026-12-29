import json, sys, time, redis, collections
sys.path.insert(0, "tools")
import fengarde_loadtest_live as lt
r = redis.Redis(port=16379, decode_responses=True)
last = (r.xrevrange("alerts", count=1) or [("0-0", {})])[0][0]
n = 12000
for lo in range(0, n, 500):
    p = r.pipeline(transaction=False)
    for e in lt.make_chunk(lo, 500, "cap"): p.xadd("raw.events", {"key": e["meta"]["ingest_id"], "payload": json.dumps(e)})
    p.execute()
t0 = time.time()
while time.time() - t0 < 100:
    g = {t: sum((x["lag"] or 0) + x["pending"] for x in r.xinfo_groups(t)) for t in ("raw.events", "normalized.events")}
    if not any(g.values()): break
    time.sleep(1)
print("ws2+ws4 idle after", round(time.time() - t0, 1), g)
al = [json.loads(f["payload"]) for _i, f in r.xrange("alerts", min="(" + last)]
al = [a for a in al if a.get("rule_id")]
open(sys.argv[1], "w").write("".join(json.dumps(a) + "\n" for a in al))
print(len(al), "alert messages,", len({a["alert_id"] for a in al}), "distinct ids")
print(collections.Counter((a.get("rule_title"), str(a.get("mitre", {}).get("tactic"))) for a in al).most_common(6))
print(collections.Counter(tuple(sorted(k for k in ("actor", "src_endpoint") if a.get(k))) for a in al), "bytes/alert", sum(len(json.dumps(a)) for a in al) // max(1, len(al)))
