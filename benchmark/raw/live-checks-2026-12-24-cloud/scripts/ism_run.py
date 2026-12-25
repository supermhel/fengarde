"""ISM delete by age with FENGARDE's own policies, shortened the documented way (docs/guides/homelab.md "Retention"):
edit min_index_age in contracts/opensearch-mappings/ism-*.json, then `docker compose run --rm provision`.
Groups: A = indices that were already managed before the edit; B = created after it; control = a name no policy matches."""
import json, os, pathlib, re, subprocess, sys, time, urllib.request, urllib.error
S = os.environ["WORK"]; REPO = pathlib.Path(S + "/ismc/fengarde"); OS = "http://127.0.0.1:19200"
COMPOSE = ["docker", "compose", "-p", "fgism", "-f", "infra/docker-compose.yml", "-f", S + "/ca/nomemlock.yml", "-f", S + "/ca/noports.yml", "-f", S + "/ca/os19200.yml"]
AGE = "5m"; FAM = ["events-common", "events-dc", "events-bank", "alerts", "incidents", "reports", "entities", "incident-graphs", "seal-checkpoints", "seal-receipts"]
log = open(S + "/raw/g2/ism/timeline.txt", "a", buffering=1); T0 = time.time()
def say(*a):
    s = time.strftime("%H:%M:%SZ", time.gmtime()) + f" +{time.time()-T0:6.0f}s " + " ".join(str(x) for x in a); print(s, flush=True); log.write(s + "\n")
def call(m, p, b=None):
    q = urllib.request.Request(OS + p, method=m, data=None if b is None else json.dumps(b).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(q, timeout=20) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
def explain():
    d = call("GET", "/_plugins/_ism/explain/*")[1]; return {k: v for k, v in d.items() if isinstance(v, dict) and not k.startswith(".")}
def pid(v): return v.get("policy_id") or v.get("index.plugins.index_state_management.policy_id")
def make(day):
    for f in FAM: say("create", f"{f}-{day}", call("POST", f"/{f}-{day}/_doc?refresh=true", {"tenant_id": "default", "note": "live check"})[0])
def state():
    return {k: (pid(v), (v.get("state") or {}).get("name"), v.get("policy_seq_no"), (v.get("info") or {}).get("message")) for k, v in explain().items()}
def names(): return {x["index"] for x in call("GET", "/_cat/indices?format=json&h=index")[1] if not x["index"].startswith(".")}
def watch(until, stop_when=None):
    seen = names()
    while time.time() < until:
        now = names()
        for g in sorted(seen - now): say("DELETED", g, f"age {time.time()-born[g]:.0f}s" if g in born else "")
        for g in sorted(now - seen): say("new index", g)
        seen = now
        if stop_when and stop_when(now): return now
        time.sleep(5)
    return seen
say("cluster", call("GET", "/_cluster/health")[1]["status"]); say("job interval 5 -> 1 min (test only)", call("PUT", "/_cluster/settings", {"persistent": {"plugins.index_state_management.job_interval": 1}})[0])
born = {}
# can an index be given an old creation date, so that the shipped ages themselves can be tested?
old = int((time.time() - 91 * 86400) * 1000)
say("create index with a creation date 91 days ago:", json.dumps(call("PUT", "/events-common-2026.09.24", {"settings": {"index.creation_date": old}}))[:300])
make("2026.01.01")
say("waiting until ISM manages group A under the shipped policies")
for _ in range(40):
    st = {k: v for k, v in state().items() if k.endswith("2026.01.01")}
    if len(st) == len(FAM) and all(v[1] == "hot" for v in st.values()): break
    time.sleep(6)
for k, v in sorted(state().items()): say("  before edit:", k, v)
json.dump(call("GET", "/_plugins/_ism/explain/*?show_policy=true")[1], open(S + "/raw/g2/ism/explain-shipped.json", "w"), indent=1)
for p in sorted((REPO / "contracts/opensearch-mappings").glob("ism-*.json")):
    t = p.read_text(); new, n = re.subn(r'("min_index_age":\s*")\d+d(")', rf"\g<1>{AGE}\g<2>", t); p.write_text(new); say("edited", p.name, re.findall(r'min_index_age":\s*"(\w+)"', t), "->", AGE, f"({n})")
r = subprocess.run(COMPOSE + ["run", "--rm", "provision"], cwd=REPO, capture_output=True, text=True); say("run --rm provision: exit", r.returncode, "|", " ; ".join(x.strip() for x in r.stdout.splitlines() if "policy" in x))
t_edit = time.time(); make("2026.01.02"); [born.__setitem__(f"{f}-2026.01.02", t_edit) for f in FAM]
say("create control", call("POST", "/zz-control-2026.01.02/_doc", {"note": "no policy"})[0])
now = watch(t_edit + 900, lambda n: not any(x.endswith("2026.01.02") and not x.startswith("zz") for x in n))
say("group B left:", sorted(x for x in now if x.endswith("2026.01.02")))
for k, v in sorted(state().items()): say("  after B:", k, v)
watch(time.time() + 120)
say("group A still there:", sorted(x for x in explain() if x.endswith("2026.01.01")))
json.dump(call("GET", "/_plugins/_ism/explain/*?show_policy=true")[1], open(S + "/raw/g2/ism/explain-after-edit.json", "w"), indent=1)
for f, pol in {"events-common": "events-common-90d", "events-dc": "events-90d", "events-bank": "events-400d-pci", "alerts": "alerts-365d", "incidents": "incidents-365d", "reports": "reports-365d", "entities": "entities-365d", "incident-graphs": "incident-graphs-365d", "seal-checkpoints": "seal-400d", "seal-receipts": "seal-400d"}.items():
    say("change_policy", f, json.dumps(call("POST", f"/_plugins/_ism/change_policy/{f}-*", {"policy_id": pol}))[:200])
now = watch(time.time() + 600, lambda n: not any(x.endswith("2026.01.01") for x in n))
say("group A left after change_policy:", sorted(x for x in now if x.endswith("2026.01.01"))); say("everything left:", sorted(now)); say("DONE")
