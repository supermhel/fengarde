"""N old leaves without stored inputs, then their catch-up through the real timer while RATE new leaves a second arrive."""
import sys,time,threading,hashlib,tempfile; from pathlib import Path
R="SCRATCH/wt-fix/services"; sys.path[:0]=[R+"/ws10-sealer",R]
import log_store, main as m, service as svc, fault_disk, test_checkpoint_limit as t; from shared import seal_tiles as st
N,RATE=int(sys.argv[1]),int(sys.argv[2]); T=time.time(); now=lambda: int(time.time()*1000)
def say(*a): print(f"{time.time()-T:6.0f}s",*a,flush=True)
class B: produce=lambda *a,**k:None
anon=lambda: int([l for l in open("/proc/self/status") if l.startswith("RssAnon")][0].split()[1])//1024
with tempfile.TemporaryDirectory(dir="SCRATCH") as d:
    d=Path(d); s=t.fresh(d)
    for a in range(0,N,5000): s.append("t1",[t.doc(i) for i in range(a,a+5000)],now())
    s.tenant("t1").sync(); (log_store.tenant_dir(d,"t1")/st.INPUTS).unlink(); fault_disk.accept(d,t.sl.KeyMap(t.K1,t.its.verifier(t.K1)))
    service=svc.SealerService(t.fresh(d),B(),clock=now); s=service.sealer; service.tick(); say("old log ready",s.tenant("t1").size,s.pending("t1"))
    stop=threading.Event(); threading.Thread(target=m.tick_loop,args=(service,stop,5.0),daemon=True).start(); t0=time.time(); top=0; late=[0.0]
    def feed():
        k=0
        while not stop.is_set():
            a=time.time()
            with service.lock: s.append("t1",[t.doc(f"n{k+i}") for i in range(RATE)],now())
            k+=RATE; late[0]=max(late[0],time.time()-a); time.sleep(max(0,1-(time.time()-a)))
    threading.Thread(target=feed,daemon=True).start(); a=N
    while a:
        b=max(0,a-1000); recs=[(i,t.doc(i)) for i in range(a-1,b-1,-1)]
        with service.lock: assert set(s.add_catchup("t1",recs,now()))=={"accepted"}
        a=b; top=max(top,anon())
        if a%200000==0: say("lines taken",N-a,"still to apply",s.tenant("t1").catchup_waiting())
    while s.tenant("t1").catchup_waiting():
        time.sleep(1); top=max(top,anon())
    say("DONE",N,"catch-up lines applied in",round(time.time()-t0),"s, checkpoints",len(s.tenant("t1").checkpoints),"new leaves",s.tenant("t1").size-N,"longest wait of a batch of new leaves",round(late[0],1),"s, anon peak MB",top); stop.set(); time.sleep(6)
