"""Live stack in the homelab profile: N leaves wait on the bus, then the sealer (256 MiB) starts, seals and signs them, is restarted, checks its
whole log and signs again. args: name image N leaves_per_checkpoint(0=as shipped) [--again M: M more leaves wait at the restart]"""
import hashlib, json, os, subprocess, sys, threading, time, redis
S="SCRATCH"; name,img,N,per=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4]); again=int(sys.argv[6]) if "--again" in sys.argv else 1
os.chdir(S+"/wt-old"); env=dict(os.environ,COMPOSE_PROJECT_NAME="fgloadtest",LT_REDIS_PORT="16379",LT_OS_PORT="19200",FENGARDE_HOMELAB_VOL_PREFIX="fgloadtest-homelab")
ov=S+f"/wait/{name}.yml"; svc={"mem_limit":os.environ.get("LIMIT","256m")}
if per: svc.update(environment=[f"SEAL_TICK_S={0.25 if per<5000 else 1}"],command=["python","-c",f"import sys,sealer; f=sealer.Sealer.__init__; f.__kwdefaults__['every_leaves']={per}; import main; sys.exit(main.main())"])
json.dump({"services":{"ws10-sealer":svc}},open(ov,"w"))
L=["docker","compose","-f","infra/docker-compose.yml","-f","infra/docker-compose.homelab.yml","-f","infra/docker-compose.loadtest.yml","-f","REPO/benchmark/raw/cloud-2026-12-24-d5206c32/no-memlock.yml","-f",ov]
def sh(*a,ok=True): r=subprocess.run(a,env=env,capture_output=True,text=True); assert not ok or r.returncode==0,(a,r.stderr[-600:]); return r.stdout
out=open(S+f"/wait/{name}.txt","w"); T0=time.time()
def say(*a): print(f"{time.time()-T0:6.0f}s",*a,file=out,flush=True)
sh("docker","tag",img,"fgloadtest-ws10-sealer"); sh(*L,"down","-v","--remove-orphans")
sh(*L,"up","-d","--no-build","redis","opensearch","provision","ws3-indexer","ws10-seal-keygen"); time.sleep(20)
r=redis.Redis(port=16379); n=0
def fill(k,limit=690e6):
    global n
    p=r.pipeline(transaction=False); end=n+k
    while n<end:
        for i in range(n,min(end,n+2000)):
            p.xadd("seal.leaves",{"key":"default","payload":json.dumps({"v":1,"tenant_id":"default","doc_type":"event","doc_id":f"events-common-2026.12.24/lt-{i//2}-{i%2}","doc_sha256":hashlib.sha256(b"%d"%i).hexdigest(),"recorded_at_ms":1766600000000})})
        p.execute(); n=min(end,n+2000)
        while r.info("memory")["used_memory"]>limit:
            if not started: return
            time.sleep(1)
started=False; r.xgroup_create("seal.leaves","cg-seal",id="0",mkstream=True); fill(N); say("waiting before the start",r.xlen("seal.leaves"),"redis MB",r.info("memory")["used_memory"]//10**6)
sh(*L,"up","-d","--no-build","--no-deps","ws10-sealer"); C=sh(*L,"ps","-q","ws10-sealer").strip(); say(sh("docker","inspect","-f","limit={{.HostConfig.Memory}} image={{.Image}}",C).strip()); started=True
threading.Thread(target=lambda: fill(N-n),daemon=True).start() if n<N else None
top=[0,0]; stop=False; rate=int(os.environ.get("STEADY","0"))
def steady():
    i=10**8; q=redis.Redis(port=16379)
    while not stop:
        t=time.time(); p=q.pipeline(transaction=False)
        for i in range(i,i+rate): p.xadd("seal.leaves",{"key":"default","payload":json.dumps({"v":1,"tenant_id":"default","doc_type":"event","doc_id":f"events-common-2026.12.24/s-{i}","doc_sha256":hashlib.sha256(b"%d"%i).hexdigest(),"recorded_at_ms":1766600000000})})
        i+=1; p.execute(); time.sleep(max(0,1-(time.time()-t)))
if rate: threading.Thread(target=steady,daemon=True).start()
def watch():
    while not stop:
        try:
            pid=sh("docker","inspect","-f","{{.State.Pid}}",C).strip(); cid=C
            while True:
                d=dict(l.split(":") for l in open(f"/proc/{pid}/status") if l.startswith(("RssAnon","VmRSS"))); v=[int(d[k].split()[0])//1024 for k in ("RssAnon","VmRSS")]; top[:]=[max(a,b) for a,b in zip(top,v)]; time.sleep(.05)
        except Exception: time.sleep(.3)
threading.Thread(target=watch,daemon=True).start()
def metrics():
    try: return json.loads([l for l in sh("docker","exec",C,"python","-c","import urllib.request as u;print(u.urlopen('http://127.0.0.1:8010/metrics',timeout=5).read().decode())",ok=False).splitlines() if l.startswith("{")][0])["extra"]
    except Exception: return {}
def phase(what,want,maxs):
    t=time.time(); last=0; r0=int(sh("docker","inspect","-f","{{.RestartCount}}",C)); m={}
    while time.time()-t<maxs:
        m=metrics(); rc=int(sh("docker","inspect","-f","{{.RestartCount}}",C))-r0
        done=m.get("tenants_unvouched")==0 and (m.get("leaves_total") or 0)>=want and (m["leaves_pending_checkpoint"]<10000 if rate else m["leaves_pending_checkpoint"]==0)
        if time.time()-last>30 or done or rc>=8: last=time.time(); say(what,"leaves",m.get("leaves_total"),"unsigned",m.get("leaves_pending_checkpoint"),"checkpoints",m.get("checkpoints_written"),"unchecked logs",m.get("tenants_unvouched"),"kills",rc,"peak anon/total MB",top)
        if done or rc>=8: break
        time.sleep(2)
    say(">>",what,"DONE" if done else "NOT DONE",f"in {time.time()-t:.0f}s, kills {rc}, peak anon/total MB {top}"); return done
ok=phase("seal the backlog",N,2400)
if ok:
    sh("docker","stop",C); top[:]=[0,0]; k=n; fill(again); say("stopped; more leaves waiting:",n-k); sh("docker","start",C); ok=phase("check all after a restart and sign the rest",n,2400)
say("pending on the bus",[(g["name"],g["pending"],g["lag"]) for g in r.xinfo_groups("seal.leaves")]); say("log",[l for l in subprocess.run(["docker","logs",C],capture_output=True,text=True).stdout.splitlines() if "verified in full" in l or '"error"' in l][-3:])
cp=sh("docker","run","--rm","-v","fgloadtest-homelab-seal-log:/s:ro","--entrypoint","sh","busybox:1.36","-c","cat /s/*/checkpoints.jsonl")
sz=[json.loads(json.loads(l)["body"])["tree_size"] for l in cp.splitlines()]; st=[b-a for a,b in zip([0]+sz,sz)]; say("checkpoints",len(sz),"cover",sz[-1:],"leaves per checkpoint: median",sorted(st)[len(st)//2] if st else None,"max",max(st,default=None))
stop=True; sh(*L,"down","-v","--remove-orphans"); say("WAIT-DONE")
