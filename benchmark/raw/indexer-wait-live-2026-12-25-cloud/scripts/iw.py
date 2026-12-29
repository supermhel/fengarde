"""Measuring tool of the indexer-wait live run (standard library only; talks to the local stack).

  iw.py send <marker> <ips>   12 failed SSH log-ins for each of <ips> source addresses over TCP syslog (port 5515).
                              Each line has its own user name <marker>-<ip>-<n>, so that every event can be found again.
  iw.py count <marker> <ips>  how many of those events are stored in OpenSearch, how often, and the alerts per address.
  iw.py snap <label>          containers, setup job, index mappings, policies, evidence export of every incident.
"""
import collections, datetime, json, os, socket, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

# The HA profile does not publish OpenSearch on the host: IW_OS names the node's address there.
OS, UI = os.getenv("IW_OS", "http://127.0.0.1:9200"), "http://127.0.0.1:8080"
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
WANT = {"tenant_id": "keyword", "leaf_kind": "keyword", "doc_type": "keyword", "doc_id": "keyword",
        "sha256": "keyword", "leaf_index": "long", "tree_size": "long"}


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3]


def get(url, body=None, timeout=20):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:  # noqa: BLE001
        return 0, repr(e).encode()


def js(url, body=None):
    c, b = get(url, body)
    try:
        return c, json.loads(b)
    except ValueError:
        return c, {"_raw": b[:300].decode(errors="replace")}


def ip(marker, k):
    base = sum(marker.encode()) % 200
    return f"198.18.{base}.{k + 1}"


def send(marker, ips):
    s = socket.create_connection(("127.0.0.1", 5515), 10)
    n = 0
    for k in range(ips):
        for i in range(12):
            t = time.strftime("%b %d %H:%M:%S", time.gmtime()).replace(" 0", "  ", 1)
            s.sendall(f"<38>{t} lab-01 sshd[{4000 + i}]: Failed password for invalid user {marker}-{k}-{i} "
                      f"from {ip(marker, k)} port {50000 + i} ssh2\n".encode())
            n += 1
    s.shutdown(socket.SHUT_WR)
    time.sleep(1)
    s.close()
    print(f"{now()} sent marker={marker} events={n} addresses={ips}")


def search(index, body):
    c, d = js(f"{OS}/{index}/_search?ignore_unavailable=true", {"size": 10000, **body})
    return d.get("hits", {}).get("hits", []) if c == 200 else []


def count(marker, ips):
    get(f"{OS}/_refresh", {})
    seen = collections.Counter(h["_source"].get("actor", {}).get("user", {}).get("name", "")
                               for h in search("events-*", {"_source": ["actor.user.name"]}))
    want = {f"{marker}-{k}-{i}" for k in range(ips) for i in range(12)}
    got = {u: c for u, c in seen.items() if u in want}
    al = collections.Counter()
    blob = [json.dumps(h["_source"]) for h in search("alerts-*", {})]
    for k in range(ips):
        al[ip(marker, k)] = sum(f'"{ip(marker, k)}"' in b for b in blob)
    print(f"{now()} count marker={marker} sent={len(want)} stored={len(got)} missing={len(want) - len(got)} "
          f"doubled={sum(c > 1 for c in got.values())} addresses_with_alert={sum(v > 0 for v in al.values())}/{ips} "
          f"alerts={sum(al.values())}")
    return len(got) == len(want)


def inspect(name):
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}}|{{.State.StartedAt}}|{{.State.FinishedAt}}|"
                        "{{.State.ExitCode}}|{{.RestartCount}}|{{.Id}}|{{.Image}}|{{.Created}}", name], capture_output=True, text=True)
    if r.returncode:
        return None
    return dict(zip("status started finished exit restarts id image created".split(), r.stdout.strip().split("|")))


def containers():
    names = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
    prov = next((n for n in names if "provision" in n), None)
    ws3 = next((n for n in names if n.endswith("ws3-indexer-1")), None)
    out = {}
    for role, n in (("provision", prov), ("ws3", ws3)):
        c = inspect(n) if n else None
        out[role] = c
        print(f"  {role:9} {n}: " + (f"{c['status']} started={c['started'][:23]} finished={c['finished'][:23]} "
              f"exit={c['exit']} restarts={c['restarts']} container={c['id'][:12]} created={c['created'][:23]}" if c else "none"))
    return out


def snap(label):
    print(f"{now()} snap {label}")
    c = containers()
    p, w = c["provision"], c["ws3"]
    after = bool(p and w and p["status"] == "exited" and p["exit"] == "0" and w["started"][:4] != "0001"
                 and w["started"] > p["finished"])
    print(f"  indexer started after the setup had ended with 0: {after}")
    code, m = js(f"{OS}/_all/_mapping")
    right = None
    if code != 200:
        print(f"  OpenSearch not readable at {OS}: {code} {m}")
    if code == 200:
        for idx in sorted(i for i in m if i.startswith("seal-receipts")):
            props = m[idx]["mappings"].get("properties", {})
            types = {k: props.get(k, {}).get("type") for k in WANT}
            right = types == WANT and right is not False
            print(f"  {idx}: {'right' if types == WANT else 'WRONG'} {types}")
    code, ex = js(f"{OS}/_plugins/_ism/explain/*")
    names = [i for i in ex if isinstance(ex[i], dict) and not i.startswith(".")]
    nopol = sorted(i for i in names if not ex[i].get("policy_id") and not ex[i].get("index.plugins.index_state_management.policy_id"))
    print(f"  data indices: {len(names)}, without a deletion policy: {nopol}")
    code, idx = js(f"{OS}/_cat/indices?format=json&h=index,docs.count,creation.date.string,uuid&s=index")
    for i in idx if isinstance(idx, list) else []:
        if not i["index"].startswith("."):
            print(f"    {i['index']} docs={i['docs.count']} created={i['creation.date.string']} uuid={i['uuid']}")
    code, inc = js(f"{UI}/api/incidents")
    codes = []
    for one in inc.get("incidents", []) if code == 200 else []:
        c2, ev = js(f"{UI}/api/incidents/{urllib.parse.quote(one['incident_id'], safe=':')}/evidence")
        st = collections.Counter(b["seal"].get("status") for b in ev.get("blocks", []) if isinstance(b.get("seal"), dict))
        codes.append(c2)
        print(f"  evidence {one['incident_id']}: HTTP {c2} blocks={dict(st)}" + ("" if c2 == 200 else f" body={json.dumps(ev)[:400]}"))
    print(f"  GET /api/incidents: HTTP {code}, incidents={len(codes)}")
    print("SUMMARY " + json.dumps({"label": label, "indexer_after_setup": after, "receipt_types_right": right,
                                   "evidence_http": codes, "indices_without_policy": nopol}))


if __name__ == "__main__":
    a = sys.argv
    if a[1] == "send":
        send(a[2], int(a[3]))
    elif a[1] == "count":
        sys.exit(0 if count(a[2], int(a[3])) else 1)
    elif a[1] == "snap":
        snap(a[2])
