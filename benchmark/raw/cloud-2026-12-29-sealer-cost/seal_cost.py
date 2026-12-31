"""CPU time WS-10 needs to seal leaves, for one source tree: python seal_cost.py TREE NAME [LEAVES]

The real SealerService without Docker or Redis: messages in batches of 200, a clock that runs as at 860 leaves a second (a
checkpoint every 10,000 leaves), two leaves per document, no second copy, a test signer. It compares two trees; it is not a capacity
figure. The rest of the time (building the messages) is the same in both and is not counted.
"""
import hashlib
import json
import resource
import sys
import tempfile
import time
from pathlib import Path

tree, name, n = Path(sys.argv[1]).resolve(), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 200_000
sys.path[:0] = [str(tree / "services/ws10-sealer"), str(tree / "services")]
import service  # noqa: E402
import test_deferred_verify as t  # noqa: E402


class NoBus:
    def produce(self, *args, **kwargs):
        pass


now, spent, slowest = [t.T0], 0.0, 0.0
with tempfile.TemporaryDirectory() as tmp:
    sealer = t.sl.Sealer(Path(tmp) / "store", t.keys(), allow_test_signer=True)
    s = service.SealerService(sealer, NoBus(), clock=lambda: now[0], dedupe_window=100_000)
    for first in range(0, n, 200):
        batch = [{"v": 1, "tenant_id": "acme", "doc_type": "event", "doc_id": f"events-common-2026.12.29/lt-{i // 2}-{i % 2}",
                  "doc_sha256": hashlib.sha256(str(i).encode()).hexdigest(), "recorded_at_ms": t.T0} for i in range(first, first + 200)]
        start = time.process_time()
        refused = s.handle_batch(batch)
        now[0] += 200_000 // 860
        if first % 1000 == 800:
            s.tick()
        took = time.process_time() - start
        spent, slowest = spent + took, max(slowest, took)
        assert not any(refused), refused[:1]
    log = s.sealer.tenant("acme")
    print(json.dumps({"tree": name, "leaves": log.size, "checkpoints": len(log.checkpoints), "seal_cpu_s": round(spent, 2),
                      "slowest_batch_cpu_s": round(slowest, 2), "peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024}))
