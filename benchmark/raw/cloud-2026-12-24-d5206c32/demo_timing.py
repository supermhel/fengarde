"""Time `docker compose up -d` until the demo alert is in OpenSearch and in the console (cloud runs, 2026-12-24).

Same method as docs/reports/live-checks-2026-12-11.md section 4 (start `up -d`, then once a second read
`docker compose ps` and `GET alerts-*/_search`), plus the console itself: its API through nginx once a second and
a real browser (console_watch.mjs). Compose output goes to a file, never a pipe (see live-verification-2026-12-02.md).

Usage: python demo_timing.py --repo <checkout> --project <name> --out <prefix> [--overlay f.yml ...] [--watch-after 60]
"""
import argparse
import json
import os
import signal
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return json.loads(r.read())
    except Exception:  # noqa: BLE001 - not up yet
        return {}


def hits(url):
    return get(url).get("hits", {}).get("hits", [])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--project", required=True)
    ap.add_argument("--overlay", action="append", default=[])
    ap.add_argument("--out", required=True)
    ap.add_argument("--watch-after", type=float, default=60, help="seconds to keep watching the console after OpenSearch has the alert")
    ap.add_argument("--timeout", type=float, default=600)
    ap.add_argument("--no-alert-after", type=float, default=120, help="give up this many seconds after `up` returned without an alert")
    a = ap.parse_args()
    compose = ["docker", "compose", "-p", a.project, "-f", f"{a.repo}/infra/docker-compose.yml"]
    for o in a.overlay:
        compose += ["-f", o]
    marks, services, stop = {}, {}, threading.Event()
    t0 = time.time()

    def mark(name, **extra):
        if name not in marks:
            marks[name] = {"s": round(time.time() - t0, 1), **extra}
            print(f"{marks[name]['s']:7.1f}  {name} {extra or ''}", flush=True)

    def every_second(fn):
        def loop():
            while not stop.is_set():
                n = time.time()
                fn()
                stop.wait(max(0.0, 1 - (time.time() - n)))
        threading.Thread(target=loop, daemon=True).start()

    def ps():
        p = subprocess.run([*compose, "ps", "-a", "--format", "{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}"],
                           capture_output=True, text=True)
        for line in p.stdout.splitlines():
            svc, state, health, code = line.split("|")
            if svc not in services and (health == "healthy" or (state == "exited" and code == "0")):
                services[svc] = round(time.time() - t0, 1)

    def opensearch():
        h = hits("http://127.0.0.1:9200/alerts-*/_search")
        if h:
            s = h[0]["_source"]
            mark("alert-in-opensearch", index=h[0]["_index"], alert_id=s["alert_id"], score=s.get("score"), time_ms=s["time"])

    def console_api():
        if hits("http://127.0.0.1:8080/api/alerts?gte=0"):
            mark("alert-in-console-api-any-date")
        if hits(f"http://127.0.0.1:8080/api/alerts?gte={int(time.time() * 1000) - 86400000}"):
            mark("alert-in-console-api-last-24h")

    print(f"T0 {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t0))} project={a.project}", flush=True)
    watch_log = open(f"{a.out}.console.jsonl", "w", encoding="utf-8")
    watch = subprocess.Popen(["node", str(HERE / "console_watch.mjs")], stdout=watch_log, stderr=subprocess.STDOUT)
    up_log = open(f"{a.out}.up.log", "w", encoding="utf-8")
    up = subprocess.Popen([*compose, "up", "-d"], stdout=up_log, stderr=subprocess.STDOUT)
    for fn in (ps, opensearch, console_api):
        every_second(fn)
    while time.time() - t0 < a.timeout:
        time.sleep(0.2)
        if up.poll() is not None:
            mark("up-returned", exit=up.returncode)
            if up.returncode:
                break
        seen = marks.get("alert-in-opensearch")
        if not seen and "up-returned" in marks and time.time() - t0 > marks["up-returned"]["s"] + a.no_alert_after:
            mark("gave-up-no-alert")
            break
        if seen and (watch.poll() is not None or time.time() - t0 > seen["s"] + a.watch_after):
            break
    time.sleep(1.5)  # last ps pass
    stop.set()
    t1 = time.time()
    if watch.poll() is None:
        watch.send_signal(signal.SIGTERM)
        watch.wait(15)
    console = []
    for line in Path(f"{a.out}.console.jsonl").read_text(encoding="utf-8").splitlines():
        if line.startswith("{"):
            e = json.loads(line)
            console.append({"s": round(e.pop("t") / 1000 - t0, 1), **e})
        else:
            console.append({"raw": line})
    result = {"project": a.project, "t0_epoch": round(t0, 1), "t0_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0)),
              "watched_s": round(t1 - t0, 1), "overlays": [os.path.basename(o) for o in a.overlay], "marks": marks,
              "first_ready_s": dict(sorted(services.items(), key=lambda kv: kv[1])), "console": console}
    Path(f"{a.out}.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    for e in console:
        print("   console", json.dumps(e)[:230])


main()
