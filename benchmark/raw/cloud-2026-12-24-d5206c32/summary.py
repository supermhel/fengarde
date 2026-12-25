"""Demo starts: seconds from the demo command (preflight + compose up) to the alarm row in the console, per run."""
import glob, json, os, statistics as st
os.chdir(os.path.dirname(os.path.abspath(__file__)))
pre = {l.split()[0]: float(l.split("preflight_s=")[1].split()[0]) for l in open("preflight.txt")}
groups = {}
for f in sorted(glob.glob("clone[0-9].json") + glob.glob("cold[0-9]*.json") + glob.glob("warm[0-9].json")):
    d = json.load(open(f)); n = f[:-5]; c = {}
    for e in d["console"]: c.setdefault(e.get("ev"), e["s"])
    r = (pre[n] + c["opened-alarm-row"], pre[n] + c["left-open-alarm-row"], d["marks"]["alert-in-opensearch"]["s"], pre[n])
    print(f"| {n} | {r[3]:.1f} | {r[2]:.1f} | **{r[0]:.1f}** | {r[1]:.1f} |"); groups.setdefault(n.rstrip("0123456789"), []).append(r)
for g, v in groups.items():
    for i, w in ((0, "opened when the alert is there"), (1, "left open since ~14 s, never reloaded")):
        x = [r[i] for r in v]; print(g, len(x), w, "median", round(st.median(x), 1), "slowest", round(max(x), 1))
