"""Writes what a load run ran on INTO its raw file, read from the running containers.

Usage: python context.py snap <project> <repo> <state.json> <start|end>   one snapshot ("start" begins a new state file)
       python context.py merge <state.json> <run.json>                   put both snapshots under "context"
"""
import json
import subprocess
import sys
import time
from pathlib import Path

RULES = """
import json
from main import Detector
d = Detector()
off = [r.id for r in d.rules if (r.raw.get('siem') or {}).get('default_enabled') is False]
print('CTX' + json.dumps({'rules_loaded': len(d.rules), 'of_these_off_by_default': len(off), 'rules_dir': str(d.rules_dir)}))
"""


def sh(*cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return p.stdout.strip() or p.stderr.strip()[-300:]


def containers(project, service):
    return sh("docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
              "--filter", f"label=com.docker.compose.service={service}").split()


def get(cid, url):
    return sh("docker", "exec", cid, "python", "-c", f"import urllib.request as u;print(u.urlopen('{url}').read().decode())")


def rss_mb(cid):
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", cid)
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS"):
            return round(int(line.split()[1]) / 1024, 1)


def snap(project, repo, when):
    out = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    seal = containers(project, "ws10-sealer")[0]
    out["sealer"] = {"process_rss_mb": rss_mb(seal),
                     "started_at": sh("docker", "inspect", "-f", "{{.State.StartedAt}}", seal),
                     "metrics": [ln for ln in get(seal, "http://127.0.0.1:8010/metrics").splitlines()
                                 if ln and not ln.startswith("#") and ("leaves" in ln or "vouch" in ln)]}
    if when == "end":
        return out
    out["commit"] = sh("git", "-C", repo, "rev-parse", "HEAD")
    out["code_differs_from_commit"] = sh("git", "-C", repo, "status", "--porcelain", "--", "services", "contracts", "infra", "tools")
    ws4 = []
    for c in containers(project, "ws4-detection"):
        r = sh("docker", "exec", "-i", c, "python", "-", input=RULES)
        line = [x for x in r.splitlines() if x.startswith("CTX")]
        ws4.append({"container": sh("docker", "inspect", "-f", "{{.Name}}", c),
                    **(json.loads(line[0][3:]) if line else {"error": r[-300:]}),
                    "main_py_sha256": sh("docker", "exec", c, "sha256sum", "main.py").split()[0]})
    out["ws4"] = ws4
    out["ws4_how"] = ("The service does not report its rule count. Its own Detector class was started once more inside each running "
                      "container, with that container's files and environment, and the rules it loaded were counted.")
    out["ws4_main_py_sha256_in_commit"] = sh("sha256sum", f"{repo}/services/ws4-detection/main.py").split()[0]
    out["replicas"] = {s: len(containers(project, s)) for s in ("ws2-normalization", "ws3-indexer", "ws4-detection", "ws5-ai",
                                                                "ws8-correlation", "ws9-resolver", "ws10-sealer")}
    out["ws3_seal_leaves_env"] = sh("docker", "exec", containers(project, "ws3-indexer")[0], "printenv", "WS3_SEAL_LEAVES")
    nodes = json.loads(sh("docker", "exec", containers(project, "opensearch")[0], "curl", "-s",
                          "localhost:9200/_nodes?filter_path=nodes.*.name,nodes.*.version,nodes.*.process.mlockall"))
    out["opensearch"] = {"nodes": list(nodes["nodes"].values()), "note": "mlockall false = it runs without its memory lock"}
    out["images"] = sh("docker", "ps", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.Names}} {{.Image}}").splitlines()
    return out


if sys.argv[1] == "snap":
    _, _, project, repo, state, when = sys.argv
    p = Path(state)
    d = {} if when == "start" else json.loads(p.read_text())
    d[when] = snap(project, repo, when)
    p.write_text(json.dumps(d, indent=1))
    print(json.dumps(d[when], indent=1))
else:
    run = Path(sys.argv[3])
    d = json.loads(run.read_text())
    run.write_text(json.dumps({"context": json.loads(Path(sys.argv[2]).read_text()), **d}, indent=1) + "\n")
