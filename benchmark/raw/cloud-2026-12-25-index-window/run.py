"""The run behind docs/reports/index-window-2026-12-25-cloud.md, as it was used (a one-off, not a test).
Needs the project c17 of overlay.yml with provision, ws2-normalization and ws3-indexer up, on empty volumes, and
redis-py. It stops and restarts containers of that project and moves files of its OpenSearch volume."""
import json, os, subprocess, sys, time, urllib.request, urllib.error
from pathlib import Path
from datetime import datetime, timezone
os.environ.update(BUS_BACKEND="redis", REDIS_URL="redis://127.0.0.1:6379/0")
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "services"))
from shared.bus import Bus
import redis
R = redis.Redis(decode_responses=True); BUS = Bus()
DAY = 86400
NOW = int(time.time()); MID = NOW // DAY * DAY
name = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y.%m.%d")
iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
def os_(method, path, body=None):
    q = urllib.request.Request("http://127.0.0.1:9200" + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json"})
    try: return json.load(urllib.request.urlopen(q))
    except urllib.error.HTTPError as e: return {"http": e.code, "body": e.read().decode()[:300]}
def zeek(tenant, iid, own, received, n=1):
    return {"source_type": "zeek_json", "raw": {"ts": float(own), "uid": f"C{iid}{n}", "id.orig_h": "10.16.1.11", "id.orig_p": 53679,
            "id.resp_h": "10.16.1.1", "id.resp_p": 53, "proto": "udp", "query": "example.com", "qtype_name": "A", "_path": "dns"},
            "meta": {"tenant_id": tenant, "ingest_id": iid, "received_at": received}}
def nodate(tenant, iid, received):
    return {"source_type": "cisco_asa", "raw": "%ASA-4-106023: Deny tcp src outside:203.0.113.5/51000 dst inside:10.0.0.10/22 by access-group acl_out",
            "meta": {"tenant_id": tenant, "ingest_id": iid, "received_at": received}}
def raw(x): BUS.produce("raw.events", key="k", payload=x)
def alert(tenant, aid, own, v):
    BUS.produce("alerts", key="k", payload={"alert_id": aid, "time": own * 1000, "score": 80, "tenant_id": tenant, "rule_id": "live", "title": v})
def pend(topic): return [(p["times_delivered"], p["message_id"]) for p in R.xpending_range(topic, "cg-index", "-", "+", 100)]
def docs(family, tenant):
    os_("POST", f"/{family}-{tenant}-*/_refresh")
    r = os_("POST", f"/{family}-{tenant}-*/_search?size=50", {"query": {"match_all": {}}})
    return [(h["_index"], h["_id"], h["_source"].get("title") or iso(h["_source"]["time"] / 1000)) for h in r["hits"]["hits"]], r["_shards"]
def quiet():
    time.sleep(12)
    for _ in range(30):
        if not R.xpending("raw.events", "cg-normalize")["pending"] and not pend("normalized.events") and not pend("alerts"): return
        time.sleep(1)
def show(title, family, tenant):
    d, sh = docs(family, tenant)
    print(f"\n## {title}\n   documents {len(d)}, indices {len({x[0] for x in d})}, shards {sh['successful']}/{sh['total']}")
    for x in sorted(d): print("  ", *x)
    sys.stdout.flush()
def dead(): return {k: R.xlen(k) for k in R.keys("*.deadletter")}
def sh_(cmd): 
    r = subprocess.run(["docker", "exec", "siem-store", "sh", "-c", cmd], capture_output=True, text=True); return (r.stdout + r.stderr).strip()
def shard(index, there):
    """Move the shard's files away (its only copy) or back. OpenSearch only looks for them again after a restart."""
    uuid = os_("GET", f"/_cat/indices/{index}?format=json&h=uuid&expand_wildcards=all")[0]["uuid"]
    d = f"/usr/share/opensearch/data/nodes/0/indices/{uuid}"
    if there:
        out = sh_(f"rm -rf {d}/0 && mv /tmp/{uuid} {d}/0"); subprocess.run(["docker", "restart", "siem-store"], capture_output=True)
        while True:
            time.sleep(1)
            try:
                if os_("GET", "/_cat/shards/" + index + "?format=json")[0]["state"] == "STARTED": break
            except Exception: pass
    else:
        os_("POST", f"/{index}/_flush"); os_("POST", f"/{index}/_close?wait_for_active_shards=0"); time.sleep(2)
        out = sh_(f"mv {d}/0 /tmp/{uuid}"); os_("POST", f"/{index}/_open?wait_for_active_shards=0"); time.sleep(2)
    print("  ", "shard back (OpenSearch restarted):" if there else "shard away:", out, [(x["prirep"], x["state"]) for x in os_("GET", f"/_cat/shards/{index}?format=json")])
print("run at", iso(NOW))
raw(zeek("old30", "o1", NOW - 30 * DAY, NOW)); raw(zeek("ahead2", "a1", NOW + 2 * DAY, NOW))
quiet()
show("1 event dated 30 days ago, received now", "events-common", "old30")
show("2 event dated 2 days ahead, received now", "events-common", "ahead2")
raw(zeek("edge", "e1", MID - 9 * DAY + DAY // 2, NOW - 3 * DAY)); raw(zeek("mid", "m1", NOW - 30 * DAY, MID - 60)); raw(nodate("nodate", "n1", MID - 60))
alert("almid", "al1", MID - 60, "first")
quiet()
raw(zeek("edge", "e1", MID - 9 * DAY + DAY // 2, NOW)); raw(zeek("mid", "m1", NOW - 30 * DAY, MID + 60)); raw(nodate("nodate", "n1", MID + 60))
alert("almid", "al1", MID + 60, "second")
quiet()
show("3a event dated 9 days ago, received 3 days ago (inside) and again now (outside)", "events-common", "edge")
show("3b event dated 30 days ago, received at 23:59 and again at 00:01", "events-common", "mid")
show("3c alert, two versions dated 23:59 and 00:01", "alerts", "almid")
show("3d event WITHOUT a date of its own, received at 23:59 and again at 00:01 (documented exception)", "events-common", "nodate")
print("   dead letters:", dead())

def missing(tenant, back_after):
    idx = f"alerts-{tenant}-{name(NOW - 3 * DAY)}"
    alert(tenant, tenant + "-known", NOW - 3 * DAY, "v1"); quiet()
    for n in range(1): alert(tenant, tenant + "-other", NOW - DAY, "v1")
    quiet()
    subprocess.run(["docker", "restart", "c17-ws3-indexer-1"], capture_output=True)   # empties the 300 s memory of places
    time.sleep(15); shard(idx, False); time.sleep(2)
    _, sh = docs("alerts", tenant); print("   search now answers with shards", sh)
    t0 = time.time(); alert(tenant, tenant + "-known", NOW, "v2"); alert(tenant, tenant + "-new", NOW, "v1")
    done, back, most = None, False, 0
    while time.time() - t0 < 200:
        p = pend("alerts"); most = max([most, *(n for n, _ in p)])
        if back_after and not back and time.time() - t0 >= back_after:
            shard(idx, True); back = True; print(f'   shard started again after {round(time.time() - t0)} s')
        if time.time() - t0 > 3 and not p: done = time.time() - t0; break
        time.sleep(1)
    print(f"   both alerts processed after {done and round(done)} s; highest delivery count seen {most}; dead letters {dead()}")
    show(f"one shard missing for {back_after or 'good'}: after the messages were stored", "alerts", tenant)
    if not back: shard(idx, True); time.sleep(5); show("   ... and when the shard is back", "alerts", tenant)
print("\n# 4a shard missing for 50 s"); missing("shorta", 50)
print("\n# 4b shard missing for good"); missing("longa", 0)
print("\n# totals"); print("  ", [i["index"] + ":" + i["docs.count"] for i in os_("GET", "/_cat/indices/events-*,alerts-*?format=json&s=index")])
print("   dead letters:", dead(), "pending:", len(pend("alerts")), len(pend("normalized.events")))
