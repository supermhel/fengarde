"""Writes what the setup installs and what is stored, in a form that can be compared: dump.py <file>.
Policies and templates without their version counters; those are listed apart. Documents: id -> hash per index."""
import hashlib, json, sys, urllib.request
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
def g(p, body=None):
    return json.load(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9200" + p, data=json.dumps(body).encode() if body else None, headers={"Content-Type": "application/json"})))
g("/_refresh")
out = {"policies": {}, "policy_versions": {}, "templates": {}, "indices": {}, "docs": {}}
for p in g("/_plugins/_ism/policies?size=100")["policies"]:
    out["policy_versions"][p["_id"]] = p["_seq_no"]; b = p["policy"]; b.pop("last_updated_time", None)
    for t in b.get("ism_template") or []: t.pop("last_updated_time", None)
    out["policies"][p["_id"]] = b
for t in g("/_index_template")["index_templates"]: out["templates"][t["name"]] = t["index_template"]
m, st, ex = g("/_all/_mapping"), g("/_all/_settings"), g("/_plugins/_ism/explain/*")
for i in sorted(m):
    if i.startswith("."): continue
    out["indices"][i] = {"uuid": st[i]["settings"]["index"]["uuid"], "mapping": m[i], "policy": ex[i].get("policy_id")}
    out["docs"][i] = {h["_id"]: hashlib.sha256(json.dumps(h["_source"], sort_keys=True).encode()).hexdigest() for h in g(f"/{i}/_search", {"size": 10000})["hits"]["hits"]}
json.dump(out, open(sys.argv[1], "w"), sort_keys=True)
