"""CPU time WS-10 needs to seal leaves that arrive in small batches, for one source tree: python seal_small.py TREE NAME [LEAVES]

As ../cloud-2026-12-29-sealer-cost/seal_cost.py, but 20 messages a batch and a clock that runs as at 200 leaves a second (about
100 events/s with two leaves each), so what WS-10 does once per batch weighs ten times as much. Not a capacity figure.
"""
import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path

tree, name, n = Path(sys.argv[1]).resolve(), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 60_000
sys.path[:0] = [str(tree / "services/ws10-sealer"), str(tree / "services")]
import service  # noqa: E402
import test_deferred_verify as t  # noqa: E402


class NoBus:
    def produce(self, *args, **kwargs):
        pass


now, spent = [t.T0], 0.0
with tempfile.TemporaryDirectory() as tmp:
    sealer = t.sl.Sealer(Path(tmp) / "store", t.keys(), allow_test_signer=True)
    s = service.SealerService(sealer, NoBus(), clock=lambda: now[0], dedupe_window=100_000)
    for first in range(0, n, 20):
        batch = [{"v": 1, "tenant_id": "acme", "doc_type": "event", "doc_id": f"events-common-2026.12.29/lt-{i // 2}-{i % 2}",
                  "doc_sha256": hashlib.sha256(str(i).encode()).hexdigest(), "recorded_at_ms": t.T0} for i in range(first, first + 20)]
        start = time.process_time()
        refused = s.handle_batch(batch)
        now[0] += 100
        if first % 200 == 180:
            s.tick()
        spent += time.process_time() - start
        assert not any(refused), refused[:1]
    log = s.sealer.tenant("acme")
    print(json.dumps({"tree": name, "small_leaves": log.size, "checkpoints": len(log.checkpoints), "seal_cpu_s": round(spent, 2)}))
