"""N timed starts of the FENGARDE demo on this PC, project fengarde-pcdemo only.

make is not installed, so `make demo` runs as its two parts: preflight, then `docker compose up -d`.
The clock of demo_timing.py (unchanged cloud method) starts at `up -d`; preflight is timed separately.
Each run starts on fresh volumes; the project is taken down with its volumes at the end.
Usage: python run_series.py N [--trial]
"""
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC, OUT = HERE / "src", HERE / "runs"
P = "fengarde-pcdemo"
COMPOSE = ["docker", "compose", "-p", P, "-f", str(SRC / "infra/docker-compose.yml")]
SH = next((s for s in (r"C:\Program Files\Git\bin\sh.exe", shutil.which("sh")) if s and Path(s).exists()), "sh")
TCP = [6379, 9200, 5601, 8000, 8080, 8554, 5515]


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def down():
    r = run([*COMPOSE, "down", "-v"])
    if r.returncode:
        sys.exit("down failed: " + r.stderr)


def taken_ports():
    bad = []
    for port, kind, host in [(p, socket.SOCK_STREAM, "127.0.0.1") for p in TCP] + [(5514, socket.SOCK_DGRAM, "0.0.0.0")]:
        with socket.socket(socket.AF_INET, kind) as s:
            try:
                s.bind((host, port))
            except OSError:
                bad.append(port)
    return bad


def host_load():
    ps = ("$o=Get-CimInstance Win32_OperatingSystem; $c=(1..5|%{(Get-CimInstance Win32_Processor|"
          "Measure-Object LoadPercentage -Average).Average; Start-Sleep 1}|Measure-Object -Average).Average; "
          "\"$($o.FreePhysicalMemory) $($o.TotalVisibleMemorySize) $c\"")
    free, total, cpu = run(["powershell", "-NoProfile", "-Command", ps]).stdout.split()
    return {"free_mem_gb": round(int(free) / 1048576, 2), "total_mem_gb": round(int(total) / 1048576, 2),
            "cpu_load_pct": round(float(cpu.replace(",", ".")))}


def stack_mem():
    ids = run([*COMPOSE, "ps", "-q"]).stdout.split()
    if not ids:
        return {}
    out = run(["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.MemUsage}}", *ids]).stdout
    unit = {"B": 1 / 1048576, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}
    per = {}
    for line in out.splitlines():
        name, use = line.split("|")
        v = use.split("/")[0].strip()
        u = next(x for x in ("KiB", "MiB", "GiB", "B") if v.endswith(x))
        per[name] = round(float(v[:-len(u)]) * unit[u], 1)
    return {"total_mib": round(sum(per.values())), "per_container_mib": per}


def main():
    n, trial = int(sys.argv[1]), "--trial" in sys.argv
    OUT.mkdir(exist_ok=True)
    series = time.strftime("%Y%m%dT%H%M%S")
    log = OUT / f"series-{series}.jsonl"
    try:
        for i in range(1, n + 1):
            down()
            time.sleep(5)
            if taken_ports():
                sys.exit(f"ports taken, nothing stopped: {taken_ports()}")
            load = host_load()
            t = time.time()
            pre = run([SH, "infra/preflight.sh"], cwd=SRC)
            pre_s = round(time.time() - t, 1)
            if pre.returncode:
                sys.exit("preflight failed:\n" + pre.stdout)
            prefix = OUT / f"{series}-run{i}"
            p = subprocess.run([sys.executable, str(HERE / "demo_timing.py"), "--repo", str(SRC), "--project", P,
                                "--out", str(prefix), "--watch-after", "60", "--no-alert-after", "300", "--timeout", "900"])
            res = Path(f"{prefix}.json")
            if p.returncode or not res.exists():
                sys.exit(f"demo_timing failed on run {i}")
            r = json.loads(res.read_text(encoding="utf-8"))
            def s(k):
                return r["marks"].get(k, {}).get("s")

            ev = {e["ev"]: e["s"] for e in r["console"] if "ev" in e}
            ready = r["first_ready_s"]
            all_services = set(run([*COMPOSE, "config", "--services"]).stdout.split()) - {"dashboards"}  # no healthcheck
            line = {"run": i, "trial": trial, "t0_utc": r["t0_utc"], **load, "preflight_s": pre_s,
                    "up_returned_s": s("up-returned"), "up_exit": r["marks"].get("up-returned", {}).get("exit"),
                    "all_ready_s": max(ready.values()) if ready and not all_services - set(ready) else None,
                    "never_ready": sorted(all_services - set(ready)),
                    "alert_in_store_s": s("alert-in-opensearch"), "alert_in_console_api_s": s("alert-in-console-api-last-24h"),
                    "console_page_opened_on_alert_s": ev.get("opened-alarm-row"),
                    "console_page_left_open_s": ev.get("left-open-alarm-row"),
                    "arrived_in_console": "opened-alarm-row" in ev or "left-open-alarm-row" in ev,
                    "stack_mem": stack_mem()}
            with log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(line) + "\n")
            print(json.dumps(line), flush=True)
    finally:
        down()
    print("results:", log)


main()
