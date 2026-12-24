"""Rollback check helper, against the running stack through its public doors only (syslog 5514, console 8080, OpenSearch 9200 for counts).
rb_probe.py write <tag> : user viewer-<tag>, one asset (lower-case MAC), a login burst from 203.0.113.<n>, then waits for the alert
rb_probe.py read        : what is there: service versions, logins, assets, alerts and events per phase"""
import http.cookiejar, json, os, socket, subprocess, sys, time, urllib.request, urllib.error
B = "http://127.0.0.1:8080"; PW = os.environ["FENGARDE_ADMIN_PASSWORD"]; PHASE = {"before": (31, "aa:bb:cc:00:00:01"), "after": (32, "aa:bb:cc:00:00:02"), "rolled": (33, "aa:bb:cc:00:00:01"), "restored": (34, "aa:bb:cc:00:00:04")}
def client():
    j = http.cookiejar.CookieJar(); return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(j))
def call(o, m, p, b=None, h=None, base=B):
    q = urllib.request.Request(base + p, method=m, data=None if b is None else json.dumps(b).encode(), headers={"Content-Type": "application/json", **(h or {})})
    try:
        with o.open(q, timeout=15) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        t = e.read()
        try: return e.code, json.loads(t)
        except ValueError: return e.code, t[:120].decode("utf-8", "replace")
    except (OSError, ValueError) as e: return 0, repr(e)[:120]
def login(u, p):
    o = client(); c, b = call(o, "POST", "/api/auth/login", {"username": u, "password": p}); return o, c, (b.get("csrf_token") if isinstance(b, dict) else None)
def os_count(idx, q): return call(client(), "GET", f"/{idx}/_count?q={q}", base="http://127.0.0.1:9200")[1].get("count")
def write(tag):
    n, mac = PHASE[tag]; o, c, tok = login("admin", PW); print("login admin", c)
    print("create user", call(o, "POST", "/api/triage/users", {"username": f"viewer-{tag}", "password": PW + "-" + tag, "role": "read_only"}, {"X-CSRF-Token": tok or ""}))
    # the asset goes the way ws2's asset observations go: a message on the bus topic ws6 consumes
    code = ("import time;from shared.bus import Bus;Bus().produce('assets.updates','%s',{'mac':'%s','ip':'10.0.0.%d','hostname':'host-%s','tenant_id':'default','seen_at':time.time()})" % (mac, mac, n, tag))
    r = subprocess.run(["docker", "exec", "infra-ws2-normalization-1", "python", "-c", code], capture_output=True, text=True); print("asset", mac, "exit", r.returncode, r.stderr[-300:])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(12):
        s.sendto(f"<38>{time.strftime('%b %e %H:%M:%S', time.gmtime())} db01 sshd[2154]: Failed password for invalid user admin from 203.0.113.{n} port 51000 ssh2".encode(), ("127.0.0.1", 5514))
    t0 = time.time()
    while time.time() - t0 < 30 and not os_count("alerts-*", f"src_endpoint.ip:%22203.0.113.{n}%22"): time.sleep(0.5)
    print("burst 203.0.113.%d: alerts in OpenSearch %s after %.1f s" % (n, os_count("alerts-*", f"src_endpoint.ip:%22203.0.113.{n}%22"), time.time() - t0))
def read():
    o, c, _ = login("admin", PW); print("login admin", c, "| logins:", {t: login(f"viewer-{t}", PW + "-" + t)[1] for t in PHASE})
    c, b = call(o, "GET", "/api/inventory/assets"); a = b.get("assets", b) if isinstance(b, dict) else b
    print("assets", c, [(x.get("mac"), x.get("hostname"), x.get("ip_current")) for x in a] if isinstance(a, list) else a)
    c, b = call(o, "GET", "/api/alerts?gte=0"); hits = [h["_source"] for h in b["hits"]["hits"]] if isinstance(b, dict) and "hits" in b else b
    print("console alerts", c, sorted({(h.get("src_endpoint") or {}).get("ip") for h in hits}, key=str) if isinstance(hits, list) else hits)
    print("events in OpenSearch per phase", {t: os_count("events-*", f"src_endpoint.ip:%22203.0.113.{n}%22") for t, (n, _) in PHASE.items()})
    print("health", {w: call(o, "GET", f"/api/ops/{w}")[0] for w in ("ws1", "ws2", "ws3", "ws4", "ws5", "ws8")})
{"write": lambda: write(sys.argv[2]), "read": read}[sys.argv[1]]()
