"""Memory of the real SealerService while leaves arrive, without Docker, Redis or a runner.
usage: python mem.py <repo> <leaves> [--trace] [--window N] [--thread] [--rate leaves/s] [--collect] [--what]
--collect: a full garbage collection after each checkpoint. --what: list what only the collector can free after one."""
import ctypes, gc, hashlib, sys, tempfile, threading, time, tracemalloc
from pathlib import Path
repo, n = Path(sys.argv[1]), int(sys.argv[2]); arg = lambda k, d: type(d)(sys.argv[sys.argv.index(k) + 1]) if k in sys.argv else d
sys.path[:0] = [str(repo / "services" / "ws10-sealer"), str(repo / "services")]
import service as svc, test_deferred_verify as t
class Null:
    def produce(self, *a, **k): pass
class Clock:
    ms = t.T0
    def __call__(self): return self.ms
def mem():
    d = dict(l.split(":") for l in open("/proc/self/status") if l.startswith(("VmRSS", "RssAnon", "RssFile")))
    return {k: int(v.split()[0]) // 1024 for k, v in d.items()}
clock, rate = Clock(), arg("--rate", 860)
with tempfile.TemporaryDirectory() as tmp:
    s = svc.SealerService(t.sl.Sealer(Path(tmp) / "store", t.keys(), allow_test_signer=True), Null(), clock=clock, dedupe_window=arg("--window", 100_000))
    if "--trace" in sys.argv: tracemalloc.start(8)
    runs = []; gc.callbacks.append(lambda ph, i: ph == "stop" and i["generation"] == 2 and runs.append(i["collected"]))
    base, t0, done = mem(), time.time(), 0; print("start", base, flush=True)
    while done < n:
        r = s.handle_batch([{"v": 1, "tenant_id": "acme", "doc_type": "event", "doc_id": f"events-common-2026.12.24/lt-{i // 2}-{i % 2}",
                             "doc_sha256": hashlib.sha256(str(i).encode()).hexdigest(), "recorded_at_ms": t.T0} for i in range(done, done + 200)])
        assert not any(r), r[:1]
        done += 200; clock.ms += int(200_000 / rate)
        if done % 1000 == 0:
            if "--thread" in sys.argv: th = threading.Thread(target=s.tick); th.start(); th.join()
            else:
                k = len(s.sealer.tenant("acme").checkpoints); s.tick()
                if "--collect" in sys.argv and len(s.sealer.tenant("acme").checkpoints) > k: gc.collect()
        if done % (n // 10) == 0:
            log = s.sealer.tenant("acme")
            print(done, mem(), "checkpoints", len(log.checkpoints), "full gc runs", len(runs), "dedupe", len(s._dedupe["acme"]), f"{time.time() - t0:.0f}s",
                  ("traced MB %.1f" % (tracemalloc.get_traced_memory()[0] / 1e6)) if "--trace" in sys.argv else "", flush=True)
    if "--trace" in sys.argv:
        for x in tracemalloc.take_snapshot().statistics("lineno")[:8]: print("  ", x)
    if "--what" in sys.argv:
        gc.collect(); gc.set_debug(gc.DEBUG_SAVEALL); clock.ms += 60_000
        s.handle_batch([{"v": 1, "tenant_id": "acme", "doc_type": "event", "doc_id": f"x-{i}", "doc_sha256": hashlib.sha256(str(i).encode()).hexdigest(), "recorded_at_ms": t.T0} for i in range(200)]); clock.ms += 60_000; s.tick(); gc.collect(); gc.set_debug(0)
        for o in gc.garbage:
            if isinstance(o, list) and len(o) > 20 and isinstance(o[0], bytes): print("list of", len(o), "bytes objects,", sum(map(len, o)), "bytes")
            if hasattr(o, "__qualname__") and "<locals>" in o.__qualname__: print("closure", o.__qualname__, o.__code__.co_filename.rsplit("/", 1)[1], o.__code__.co_firstlineno, o.__code__.co_freevars)
    print("peak", [l.split()[1] for l in open("/proc/self/status") if l.startswith("VmHWM")]); print("gc freed", gc.collect(), mem()); ctypes.CDLL("libc.so.6").malloc_trim(0); print("after malloc_trim", mem())
