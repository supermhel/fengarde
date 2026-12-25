"""Seals one fixed workload and prints a digest per stored file and one over every message sent.

usage: python same_bytes.py <repo> <seed> [folder with older seal_index.py and tile_store.py]
Two code versions seal the same bytes if the output is equal: new documents, new versions of old ones, duplicates, two tenants,
uneven batches, a restart in the middle, and a log that began before the document index and gets its inputs by catch-up."""
import hashlib, json, random, sys, tempfile
from pathlib import Path
repo, seed = Path(sys.argv[1]), int(sys.argv[2])
sys.path[:0] = sys.argv[3:4] + [str(repo / "services" / "ws10-sealer"), str(repo / "services")]
import seal_index, service as svc, test_tile_store as t, tile_store
from shared import sealing
print("code", "older" if sys.argv[3:] else "repo", hasattr(tile_store, "_mth"), file=sys.stderr)
sent = hashlib.sha256()
class Out:
    def produce(self, topic, key=None, payload=None): sent.update(json.dumps([topic, key, payload], sort_keys=True).encode())
rnd, clock = random.Random(seed), [t.T0]
def msg(tenant, i, v): return {"v": 1, "tenant_id": tenant, "doc_type": "event", "doc_id": f"d{i}", "recorded_at_ms": t.T0, "doc_sha256": hashlib.sha256(f"{tenant}/{i}/{v}".encode()).hexdigest()}
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "store"
    old = [sealing.sealable_doc_leaf_input("t3", "event", f"d{i}", hashlib.sha256(b"%d" % i).hexdigest()) for i in range(700)]
    s = t.fresh(root); s.tenant("t3").append([sealing.leaf_hash(x) for x in old]); s.checkpoint("t3", t.T0)
    past = []
    for part in range(2):
        s = svc.SealerService(t.fresh(root), Out(), clock=lambda: clock[0])
        for n in range(60):
            for tenant in ("t1", "t2", "t3"):
                batch = [msg(tenant, rnd.randrange(3000), rnd.randrange(4)) for _ in range(rnd.randrange(1, 400))] + [p for p in rnd.sample(past, min(20, len(past))) if p["tenant_id"] == tenant]
                assert not any(s.handle_batch(batch)); past = (past + batch)[-2000:]
            if part and n < 35:
                hi = 700 - 20 * n
                assert not any(s.handle_catchup_batch([{"v": 1, "tenant_id": "t3", "leaf_index": i, "doc_type": "event", "doc_id": f"d{i}", "doc_sha256": hashlib.sha256(b"%d" % i).hexdigest()} for i in range(hi - 1, hi - 21, -1)]))
            clock[0] += rnd.choice((5_000, 30_000, 61_000)); s.tick()
        print(dict((k, v) for k, v in s.counters.items() if v), {x: len(s.sealer.tenant(x).checkpoints) for x in ("t1", "t2", "t3")})
    for f in sorted(p for p in root.rglob("*") if p.is_file()): print(hashlib.sha256(f.read_bytes()).hexdigest(), f.stat().st_size, f.relative_to(root))
print("messages", sent.hexdigest())
