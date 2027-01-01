"""peak memory (MiB) of: one checkpoint over N unsigned leaves; then the full start check of that log. args: repo N [older dir]"""
import sys,tempfile,threading,time,hashlib
sys.path[:0]=sys.argv[3:4]+[sys.argv[1]+"/services/ws10-sealer",sys.argv[1]+"/services"]
import service as svc, test_tile_store as t; from pathlib import Path
N=int(sys.argv[2]); top=[0,0]
def mem():
    d=dict(l.split(":") for l in open("/proc/self/status") if l.startswith(("VmRSS","RssAnon"))); return [int(d[k].split()[0])//1024 for k in ("RssAnon","VmRSS")]
def w():
    while True: m=mem(); top[:]=[max(a,b) for a,b in zip(top,m)]; time.sleep(.005)
threading.Thread(target=w,daemon=True).start(); c=[t.T0]
class B: produce=lambda *a,**k:None
with tempfile.TemporaryDirectory() as d:
    s=svc.SealerService(t.fresh(Path(d)),B(),clock=lambda:c[0])
    for a in range(0,N,1000): s.handle_batch([dict(t._leaf_msg(i),doc_id=f"events-common-2026.12.24/lt-{i//2}-{i%2}") for i in range(a,a+1000)])
    print("appended",N,"anon,total peak",top,flush=True); top[:]=[0,0]; c[0]+=61000; t0=time.time(); s.tick(); [s.tick() for _ in iter(lambda: s.sealer.pending("t1"), 0)]
    print("one checkpoint",len(s.sealer.tenant("t1").checkpoints),"peak",top,f"{time.time()-t0:.0f}s",flush=True); s=None; top[:]=[0,0]; t0=time.time(); l=t.fresh(Path(d)).tenant("t1"); print("start check",l.size,"peak",top,f"{time.time()-t0:.0f}s",flush=True)
