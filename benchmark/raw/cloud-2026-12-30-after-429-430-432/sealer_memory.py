"""The memory and CPU time of WS-10 for one checkpoint and for the full check, for one source tree:

    python sealer_memory.py TREE NAME sign LEAVES            one checkpoint over LEAVES waiting leaves
    python sealer_memory.py TREE NAME build STORE SIZE...    a log for `check`, one checkpoint per SIZE leaves; 190x1000: 190 of them
    python sealer_memory.py TREE NAME check STORE            the full check of that log in a fresh process

`own` is the process's own memory (RssAnon), which counts against a limit; `total` also counts mapped file pages, which the
kernel can take back. Both are the highest value of a thread that reads /proc every 5 ms. No Docker, a test signer, two leaves
per document, or as many as `--versions N` says at the end.
"""
import hashlib
import json
import sys
import tempfile
import threading
import time
from pathlib import Path

versions = int(sys.argv.pop()) if sys.argv[-2] == "--versions" else 2
if sys.argv[-1] == "--versions":
    sys.argv.pop()
tree, name, mode = Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3]
sys.path[:0] = [str(tree / "services/ws10-sealer"), str(tree / "services")]
import test_tile_store as t  # noqa: E402

peak = {"RssAnon": 0, "VmRSS": 0}


def memory():
    d = dict(line.split(":") for line in open("/proc/self/status") if line.startswith(("VmRSS", "RssAnon")))
    return {k: int(v.split()[0]) for k, v in d.items()}


def watch():
    while True:
        for k, v in memory().items():
            peak[k] = max(peak[k], v)
        time.sleep(0.005)


def measured(what, fn, **more):
    peak.update(RssAnon=0, VmRSS=0)
    before, cpu = memory(), time.process_time()
    result = fn()
    time.sleep(0.02)
    print(json.dumps({"tree": name, "what": what, **more, "cpu_s": round(time.process_time() - cpu, 1),
                      "own_before_mb": before["RssAnon"] // 1024, "own_peak_mb": peak["RssAnon"] // 1024,
                      "total_peak_mb": peak["VmRSS"] // 1024}), flush=True)
    return result


def docs(first, last):
    return [t.sealing.doc_leaf_input("t1", "event", f"{i // versions:036d}", hashlib.sha256(b"%d" % i).hexdigest())
            for i in range(first, last)]


def fill(root, sizes, sign=lambda f: f()):
    s, done = t.fresh(root), 0
    for size in sizes:
        for b in range(done, done + size, 1000):
            s.append("t1", docs(b, min(b + 1000, done + size)), t.T0 + b)
        done += size
        sign(lambda: s.checkpoint("t1", t.T0 + done))


def check(root):
    log = t.log_store.TenantLog(root, "t1", t.its.verifier(t.K1), lambda: t.K1, fast=True)
    result = measured("check", lambda: log.verify_files(log.verify_job()), leaves=log.size, checkpoints=len(log.checkpoints))
    assert result.ok, result


threading.Thread(target=watch, daemon=True).start()
if mode == "sign":
    n = int(sys.argv[4])
    with tempfile.TemporaryDirectory() as tmp:
        fill(Path(tmp), [n], lambda f: measured("sign one checkpoint", f, leaves=n, leaves_per_document=versions))
elif mode == "build":
    parts = [a.split("x") for a in sys.argv[5:]]
    fill(Path(sys.argv[4]), [int(p[-1]) for p in parts for _ in range(int(p[0]) if len(p) == 2 else 1)])
else:
    check(Path(sys.argv[4]))
