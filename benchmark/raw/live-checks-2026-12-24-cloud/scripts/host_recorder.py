"""Host recorder: one CSV line every 5 s. cpu columns are percent of all vCPUs over the interval."""
import sys, time
out = open(sys.argv[1], "a", buffering=1)
def st():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    return v
def mem():
    d = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
    return d["MemAvailable"] // 1024, d["MemFree"] // 1024
if out.tell() == 0:
    out.write("utc,load1,load5,cpu_busy_pct,cpu_steal_pct,cpu_iowait_pct,mem_available_mb,mem_free_mb\n")
a = st()
while True:
    time.sleep(5)
    b = st(); d = [y - x for x, y in zip(a, b)]; a = b; t = sum(d) or 1
    l = open("/proc/loadavg").read().split(); m = mem()
    out.write("%s,%s,%s,%.1f,%.2f,%.1f,%d,%d\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), l[0], l[1],
              100 * (t - d[3] - d[4]) / t, 100 * d[7] / t, 100 * d[4] / t, *m))
