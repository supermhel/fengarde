"""Runs one command and samples /proc every 5 s, from 60 s before it to 60 s after it.

    python record.py HOST.jsonl python tools/fengarde_loadtest.py --repeat 3 --max-events 20000 --out RUN.json

busy and steal are percent of all CPUs. top_other: every process outside the command's own tree above 0.03 cores in
that sample, by name. The kernel counts busy time by sampling, so short paced bursts are miscounted (loadtest section 10).
"""
import json
import os
import subprocess
import sys
import time

HZ, NCPU, STEP = os.sysconf("SC_CLK_TCK"), os.cpu_count(), 5.0


def cpu():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    return sum(v), v[3], v[4], v[7]


def procs():
    out = {}
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            name, rest = open(f"/proc/{p}/stat").read().split("(", 1)[1].rsplit(")", 1)
        except (OSError, IndexError):
            continue
        f = rest.split()
        out[int(p)] = (name, int(f[1]), int(f[11]) + int(f[12]))
    return out


def in_tree(pid, ps, root):
    while pid in ps:
        if pid == root:
            return True
        pid = ps[pid][1]
    return False


def main():
    out, cmd = open(sys.argv[1], "w"), sys.argv[2:]

    def put(**row):
        out.write(json.dumps(row) + "\n")
        out.flush()
    put(kind="start", utc=time.strftime("%FT%TZ", time.gmtime()), cmd=cmd, step_s=STEP, ncpu=NCPU,
        uptime_s=float(open("/proc/uptime").read().split()[0]), cpu=next(l for l in open("/proc/cpuinfo") if "model name" in l).split(":")[1].strip())
    child, phase, t0, code = None, "before", time.time(), None
    last, seen, t_last = cpu(), procs(), time.time()
    while True:
        time.sleep(STEP)
        now, ps, t = cpu(), procs(), time.time()
        total = (now[0] - last[0]) or 1
        other = []
        for pid, (name, _, ticks) in ps.items():
            cores = (ticks - (seen[pid][2] if pid in seen else 0)) / HZ / (t - t_last)
            if cores > 0.03 and pid != os.getpid() and not (child and in_tree(pid, ps, child.pid)):
                other.append([name, round(cores, 2)])
        mem = next(int(l.split()[1]) // 1024 for l in open("/proc/meminfo") if l.startswith("MemAvailable"))
        put(kind="sample", phase=phase, utc=time.strftime("%TZ", time.gmtime()), load1=os.getloadavg()[0],
            cpu_busy_pct=round(100 * (1 - (now[1] - last[1] + now[2] - last[2]) / total), 1),
            steal_pct=round(100 * (now[3] - last[3]) / total, 2), mem_available_mb=mem, top_other=other)
        last, seen, t_last = now, ps, t
        if phase == "before" and t - t0 >= 60:
            phase, child = "during", subprocess.Popen(cmd)
        elif phase == "during" and child.poll() is not None:
            phase, code, t0 = "after", child.returncode, t
        elif phase == "after" and t - t0 >= 60:
            break
    put(kind="end", utc=time.strftime("%FT%TZ", time.gmtime()), exit_code=code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
