"""Is every stored event and alert in the sealer's log? Runs in the ws3-indexer image, beside the stack, before it is taken down.

Reads every document of events-* and alerts* from OpenSearch, computes the leaf WS-3 publishes for it (`seal.LeafPublisher.leaf_for`) and looks
it up in the tenant's inputs.log. Also: leaves.bin and inputs.log have the same number of leaves, each leaf is the hash of its
input, the last checkpoint covers all of them and its root is recomputed from leaves.bin."""
import collections, hashlib, json, os, sys, urllib.request
from pathlib import Path
sys.path[:0] = ["/app", "/app/ws3-indexer"]
import seal
from shared import seal_tiles as st, sealing
OS, STORE = "http://opensearch:9200", Path("/var/lib/fengarde/seal-tiles")
def call(path, body):
    return json.load(urllib.request.urlopen(urllib.request.Request(OS + path, json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=120))
h16 = lambda s: hashlib.sha256(s.encode()).digest()[:8]                                 # 8 bytes per key: 1e6 records, chance of a false hit about 1e-7
sealed, out = set(), {}
for d in sorted(p for p in STORE.iterdir() if p.is_dir() and (p / "leaves.bin").exists()):
    tenant, leaves = (d / "tenant").read_text().strip(), (d / "leaves.bin").read_bytes()
    n = bad = 0; seen = collections.Counter()
    log = sealing.MerkleLog.from_leaf_hashes([leaves[i:i + 32] for i in range(0, len(leaves), 32)])
    with open(d / "inputs.log", "rb") as f:
        for line in f:
            try: i, x = st.parse_input_line(line[:-1])
            except ValueError: continue                                              # the header line
            n += 1; bad += sealing.leaf_hash(x) != leaves[32 * i:32 * i + 32]
            k = h16(x.decode()); seen[k] += 1; sealed.add(k)
    cp = json.loads((d / "checkpoints.jsonl").read_bytes().splitlines()[-1]); cp = json.loads(cp["body"])
    out[tenant] = {"leaves": len(leaves) // 32, "input lines": n, "inputs that do not match their leaf": bad,
                   "leaves sealed twice": n - len(seen), "last checkpoint covers": cp["tree_size"],
                   "its root recomputed": log.root().hex() == cp["root_hash"] if log.size == cp["tree_size"] else "sizes differ",
                   "torn files": [p.name for p in d.glob("*.torn-*")], "halted": (d / "HALT").exists()}
print(json.dumps(out, indent=1))
pub, res = seal.LeafPublisher(None), collections.Counter()
call("/events-*,alerts*/_refresh", {})
page = call("/events-*,alerts*/_search?scroll=5m", {"size": 5000, "sort": ["_doc"]})
while page["hits"]["hits"]:
    for hit in page["hits"]["hits"]:
        leaf = pub.leaf_for(hit["_source"])
        if leaf is None: res["not a sealed kind"] += 1; continue
        x = sealing.sealable_doc_leaf_input(leaf["tenant_id"], leaf["doc_type"], leaf["doc_id"], leaf["doc_sha256"]).decode()
        ok = h16(x) in sealed; res[leaf["doc_type"] + (" sealed" if ok else " MISSING")] += 1
        if not ok and res["shown"] < 3: res["shown"] += 1; print("missing:", hit["_index"], leaf["doc_id"])
    page = call("/_search/scroll", {"scroll": "5m", "scroll_id": page["_scroll_id"]})
print("stored documents:", dict(res))
