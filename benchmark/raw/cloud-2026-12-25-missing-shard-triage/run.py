"""The run behind "A triaged alert on the missing shard" in docs/reports/index-window-2026-12-25-cloud.md, as it was
used (a one-off, not a test). argv: checkout, tag, and "A" for case A alone. Needs the containers c17-os (OpenSearch 2.13.0
on 127.0.0.1:19200, provisioned) and c17-redis (127.0.0.1:16379). It restarts c17-os and moves files of its data."""
import json,os,subprocess,sys,time,urllib.request,urllib.error,contextlib
from datetime import datetime,timezone
REPO,TAG=sys.argv[1:3]
OS_="http://127.0.0.1:19200"
os.environ.update(BUS_BACKEND="redis",REDIS_URL="redis://127.0.0.1:16379/0",OPENSEARCH_URL=OS_)
sys.path[:0]=[REPO+"/services/ws3-indexer",REPO+"/services"]
NOW=int(time.time()*1000); DAY=86400000
nm=lambda ms:datetime.fromtimestamp(ms/1000,timezone.utc).strftime("%Y.%m.%d")
def q(m,p,b=None,base=OS_):
    r=urllib.request.Request(base+p,method=m,data=json.dumps(b).encode() if b is not None else None,headers={"Content-Type":"application/json"})
    try: return json.load(urllib.request.urlopen(r,timeout=30))
    except urllib.error.HTTPError as e: return {"http":e.code,"body":e.read().decode()[:200]}
def sh(c): r=subprocess.run(["docker","exec","-u","0","c17-os","sh","-c",c],capture_output=True,text=True); return (r.stdout+r.stderr).strip()
def away(i):
    u=q("GET",f"/_cat/indices/{i}?format=json&h=uuid")[0]["uuid"]; d=f"/usr/share/opensearch/data/nodes/0/indices/{u}"
    q("POST",f"/{i}/_flush"); q("POST",f"/{i}/_close?wait_for_active_shards=0"); time.sleep(2)
    out=sh(f"mv {d}/0 /tmp/{u}"); q("POST",f"/{i}/_open?wait_for_active_shards=0"); time.sleep(3)
    print("   shard away",out,[x["state"] for x in q("GET",f"/_cat/shards/{i}?format=json")]); return u
def back(i,u):
    d=f"/usr/share/opensearch/data/nodes/0/indices/{u}"; out=sh(f"rm -rf {d}/0 && mv /tmp/{u} {d}/0")
    subprocess.run(["docker","restart","c17-os"],capture_output=True)
    while True:
        time.sleep(1)
        with contextlib.suppress(Exception):
            if q("GET",f"/_cat/shards/{i}?format=json")[0]["state"]=="STARTED": break
    print("   shard back",out)
def alert(t,aid,ms,v): return {"alert_id":aid,"time":ms,"score":80,"tenant_id":t,"rule_id":"live","rule_title":v,"triage":{"status":"new"}}
def docs(t):
    time.sleep(1.5)
    return sorted((h["_index"],h["_source"]["rule_title"],h["_source"]["triage"]["status"]) for h in q("POST",f"/alerts-{t}-*/_search?size=20",{"query":{"match_all":{}}})["hits"]["hits"])
def caseA():
    from shared.bus import Bus
    bus=Bus(); t=TAG+"a"; aid=t+"-1"; old=f"alerts-{t}-{nm(NOW-3*DAY)}"; api="http://127.0.0.1:18013"
    p=[None]
    def ws3():
        if p[0]: p[0].terminate(); p[0].wait()
        p[0]=subprocess.Popen([sys.executable,"main.py"],cwd=REPO+"/services/ws3-indexer",env={**os.environ,"STORAGE_BACKEND":"opensearch","TRIAGE_PORT":"18013","FENGARDE_AUDIT_LOG":"/tmp/audit.jsonl"},stdout=open(LOG,"a"),stderr=subprocess.STDOUT); time.sleep(12)
    try:
        q("PUT",f"/alerts-{t}-{nm(NOW-DAY)}/_doc/other",alert(t,"other",NOW-DAY,"other"))
        ws3(); bus.produce("alerts",key="k",payload=alert(t,aid,NOW-3*DAY,"v1"))
        for _ in range(60):
            time.sleep(1)
            if len(docs(t))==2: break
        print("   closed by the analyst:",q("POST",f"/alerts/{aid}/triage",{"status":"closed"},api).get("status")); ws3()
        u=away(old); t0=time.time(); bus.produce("alerts",key="k",payload=alert(t,aid,NOW,"v2"))
        while len(docs(t))<2 and time.time()-t0<260: time.sleep(2)
        print(f"   v2 stored after {time.time()-t0:.0f} s, seen now:",docs(t)); print("   API triage while away:",q("GET",f"/alerts/{aid}/triage",None,api).get("status"))
        back(old,u); time.sleep(3)
        print("   both copies:",docs(t)); print("   API triage once back:",q("GET",f"/alerts/{aid}/triage",None,api).get("status"))
        print("   GET /alerts:",[(a["rule_title"],a["triage"]["status"]) for a in (lambda r:r if isinstance(r,list) else r.get("alerts") or r.get("items") or [])(q("GET",f"/alerts?tenant_id={t}",None,api))])
        tw=q("POST","/alerts-*/_search",{"size":0,"aggs":{"twice":{"terms":{"field":"alert_id","min_doc_count":2,"size":1000}}}})["aggregations"]["twice"]["buckets"]
        print("   operator's query:",[b["key"] for b in tw if b["key"]==aid])
        print("   waiting 300 s: the memory of places ends without a restart"); time.sleep(max(0,305-(time.time()-t0-128)))
        bus.produce("alerts",key="k",payload=alert(t,aid,NOW,"v3")); time.sleep(12); print("   v3:",docs(t))
    finally: p[0].terminate(); p[0].wait()
def caseB():
    import main as ws3; from storage.opensearch import OpenSearchStore; from shared.bus import Bus
    os.environ["BUS_BACKEND"]="memory"; import seal
    t=TAG+"b"; aid=t+"-1"; old=f"alerts-{t}-{nm(NOW-3*DAY)}"
    class Returns(OpenSearchStore):
        u=None
        def locate_dated(self,base,ids):
            r=super().locate_dated(base,ids)          # raises until the two minutes are over
            if self.u: print("   the lookup went on without the shard:",r); back(old,self.u); type(self).u=None
            return r
    s=Returns(OS_); s.index(old,aid,{**alert(t,aid,NOW-3*DAY,"v1"),"triage":{"status":"closed","updated_at":NOW}})
    q("PUT",f"/alerts-{t}-{nm(NOW-DAY)}/_doc/other",alert(t,"other",NOW-DAY,"other")); Returns.u=away(old); bus=Bus(); h=ws3.BatchIndexHandler(s,leaves=seal.LeafPublisher(bus)); t0=time.time()
    while True:
        r=h.handle_batch([alert(t,aid,NOW,"v2")])
        if r==[None]: break
        time.sleep(10)
    print(f"   v2 acked after {time.time()-t0:.0f} s:",docs(t))
    r=h.handle_batch([alert(t,aid,NOW,"v3")]); print("   v3 at once:",r,docs(t),"leaves",len(list(bus.consume("seal.leaves",group="x"))))
LOG=f"/tmp/ws3-{TAG}.log"
if len(sys.argv)<4: print("# B: shard returns between lookup and write"); caseB()
os.environ["BUS_BACKEND"]="redis"
print("# A: shard away for the write too"); caseA()
