"""Asks the console's API (which runs in ws3-indexer) every 100 ms and prints every change of the answer and every
request that took longer than 300 ms. Usage: poll.py <seconds>.
Last line: the longest time from the end of one good answer to the end of the next one (about 0.1 s when nothing happens)."""
import sys, time, urllib.request
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
def ts(t): return f"{time.strftime('%H:%M:%S', time.gmtime(t))}.{int(t % 1 * 1000):03d}"
end, last, good, worst = time.time() + float(sys.argv[1]), None, None, 0.0
while time.time() < end:
    t = time.time()
    try:
        with urllib.request.urlopen("http://127.0.0.1:8080/api/incidents", timeout=30) as r:
            c = r.status; r.read()
    except Exception as e:  # noqa: BLE001
        c = getattr(e, "code", type(e).__name__)
    d = time.time()
    if c != last or d - t > 0.3:
        print(f"  asked {ts(t)}, answered {ts(d)}: {c}", flush=True); last = c
    if c == 200:
        if good: worst = max(worst, d - good)
        good = d
    time.sleep(0.1)
print(f"  longest gap between two good answers: {worst:.2f} s")
