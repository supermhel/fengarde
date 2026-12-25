"""Live check: every route with an id in its path finds exactly that id, straight to ws3 and through nginx.

An id holds what the log's author wrote (an AWS ARN, a user name typed at a login prompt), so it can hold `/`, `%`,
`?`, `#`, a dot segment or non-ASCII. This runs the real ws3 image with a memory store and two tenants, the real
nginx image with the shipped template, and asks both over HTTP. Rules of the contract: contracts/triage-api.yaml,
"Ids in the path". Opt-in, needs Docker (the CI job `docker-build` runs it after the image build):

    docker build -t fengarde-ws3 -f services/ws3-indexer/Dockerfile .
    python services/ws7-dashboard/live_id_routes_check.py [--table] [--console] [--ws3 IMAGE] [--ws7 IMAGE]

--table prints what each id answers instead of checking. --ws7 takes a built console image instead of the plain
nginx image with the template mounted. --console (needs --ws7, Node and `npm ci` in tools/console_e2e) also opens
every incident and its alert in a browser (tools/console_e2e/ids.mjs).
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote, urlencode

from live_nginx_check import ENV, NGINX, TEMPLATE, docker

HERE = Path(__file__).resolve().parent
ARN = "acme:actor:arn:aws:iam::123456789012:user/alice:27400000"
#: What a log's author can put into an id. Each one is stored once, for the tenant acme.
IDS = (
    "acme:actor:plain:1", ARN, "x/graph", "x/triage", "a%2Fb", "a%252Fb", "a%zz", "q?limit=1&id=other", "h#fragment",
    "two words", "acme:actor:müller/漢字:1", "semi;colon", "plus+plus", "back\\slash", "quote\"'<b>", "two//slashes",
    "/leading", "trailing/", "-", "one/./dot", "one/../up", "acme:actor:x/../../../../../../auth/check", "..", ".",
    "../globex-secret",
)
#: Stored for the tenant globex: nobody of acme may ever read it, however the path is written.
FOREIGN = "globex-secret"
USERS = {"acme_analyst": ("analyst", "acme"), "acme_reader": ("read_only", "acme"), "root_admin": ("admin", "default"),
         "corp/bob": ("analyst", "acme"), "one/../bob": ("analyst", "acme")}
PASSWORD = "Live-check-1-long-enough"

SERVER = r'''
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path[:0] = ["/app/ws3-indexer", "/app"]
import triage_api
from router import route
from shared.users import UserStore
from storage.memory import MemoryStore
cfg = json.loads(sys.argv[1])
store, users, t = MemoryStore(), UserStore(":memory:"), int(time.time() * 1000)
for tenant, ids in (("acme", cfg["ids"]), ("globex", [cfg["foreign"]])):
    for i in ids:
        for doc in (
            {"alert_id": i, "tenant_id": tenant, "time": t, "level": "high", "rule_title": "r", "score": 70,
             "event_ids": [], "triage": {"status": "new", "note": "note of " + i}},
            {"incident_id": i, "tenant_id": tenant, "first_seen": t, "last_seen": t, "member_alert_ids": [i],
             "entity_type": "actor", "entity_value": i, "member_count": 1, "severity": 70, "tactics": ["TA0006"]},
            {"version": 2, "incident_id": i, "tenant_id": tenant, "nodes": [], "edges": [], "tactic_sources": []},
            {"entity_id": i, "entity_type": "actor", "tenant_id": tenant, "entity_value": i, "first_seen_ms": t,
             "last_seen_ms": t, "attributes": {}}):
            index, doc_id = route(doc)
            store.index(index, doc_id, doc)
for name, (role, tenant) in cfg["users"].items():
    users.create_user(name, cfg["password"], role=role, tenant_id=tenant)
class Ws6(BaseHTTPRequestHandler):  # a stand-in: says which path nginx asked ws6 for
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"ws6": self.path}).encode())
threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 8000), Ws6).serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 8013), triage_api.make_handler(store, users_db=users)).serve_forever()
'''

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def ask(port: int, method: str, target: str, headers: dict | None = None, body=None):
    """The request target goes out byte for byte: urllib and requests would tidy it up."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    c._validate_path = lambda *_: None  # type: ignore[attr-defined]  # raw non-ASCII bytes are part of the check
    c._encode_request = lambda r: r.encode("utf-8")  # type: ignore[attr-defined]
    c.request(method, target, body=None if body is None else json.dumps(body), headers=headers or {})
    r = c.getresponse()
    raw, cookie = r.read().decode("utf-8", "replace"), r.getheader("Set-Cookie")
    c.close()
    try:
        return r.status, json.loads(raw), cookie
    except ValueError:
        return r.status, {"text": raw[:80]}, cookie


def path_form(before: str, i: str, after: str, query: dict | None = None) -> str:
    return f"{before}/{quote(i, safe='')}{after}" + (f"?{urlencode(query)}" if query else "")


def query_form(before: str, i: str, after: str, query: dict | None = None) -> str:
    return f"{before}/-{after}?{urlencode({'id': i, **(query or {})})}"


#: (method, path before the id, path after it, body, what the answer says about which record it is)
ROUTES = (
    ("GET", "/alerts", "/triage", None, lambda b: str(b.get("note", "")).removeprefix("note of ")),
    ("POST", "/alerts", "/triage", {"status": "triaged"}, lambda b: str(b.get("note", "")).removeprefix("note of ")),
    ("POST", "/alerts", "/report", None, lambda b: b.get("alert_id")),
    ("GET", "/alerts", "/report", None, lambda b: b.get("alert_id")),
    ("GET", "/incidents", "/graph", None, lambda b: b.get("incident_id")),
    ("GET", "/incidents", "/evidence", None, lambda b: (b.get("incident") or b).get("incident_id")),
    ("POST", "/incidents", "/report", None, lambda b: str(b.get("report_id", "")).removesuffix(":incident-report")),
    ("GET", "/entities", "", None, lambda b: b.get("entity_id")),
)


def through_nginx(before: str) -> str:
    return "/api/triage" + before if before in ("/alerts", "/users", "/rules") else "/api" + before


def login(port: int, prefix: str, name: str) -> dict:
    code, body, cookie = ask(port, "POST", prefix + "/auth/login", {"Content-Type": "application/json"},
                             {"username": name, "password": PASSWORD})
    if code != 200:
        raise RuntimeError(f"login {name}: {code} {body}")
    return {"Cookie": cookie.split(";")[0], "X-CSRF-Token": body["csrf_token"], "Content-Type": "application/json"}


def table(ways) -> None:
    for i in IDS:
        for way, port, front in ways:
            row = []
            for method, before, after, body, said in ROUTES:
                code, b, _ = ask(port, method, path_form(front(before), i, after), way_login[way], body)
                row.append("ok" if code == 200 and said(b) == i else f"{code}" + ("!" if code == 200 else ""))
            print(f"{i[:44]!r:48} {way:6} {' '.join(f'{c:>5}' for c in row)}")


way_login: dict[str, dict] = {}


def main() -> None:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--table", action="store_true")
    ap.add_argument("--console", action="store_true")
    ap.add_argument("--ws3", default="fengarde-ws3")
    ap.add_argument("--ws7", default="")
    args = ap.parse_args()
    if args.console and not args.ws7:
        ap.error("--console needs --ws7: the plain nginx image has no console")
    net, containers = "fgid-" + secrets.token_hex(4), []
    docker("network", "create", net)
    try:
        cfg = json.dumps({"ids": IDS, "foreign": FOREIGN, "users": USERS, "password": PASSWORD})
        ws3 = docker("run", "-d", "--rm", "--network", net, "--network-alias", "ws3-indexer", "--network-alias", "ws6-inventory",
                     "-p", "127.0.0.1::8013",
                     "-e", "FENGARDE_REQUIRE_ADMIN_MFA=0", args.ws3, "python", "-c", SERVER, cfg)
        containers.append(ws3)
        env = [x for k, v in ENV.items() for x in ("-e", f"{k}={v}")]
        mount = [] if args.ws7 else ["-v", f"{TEMPLATE}:/etc/nginx/templates/default.conf.template:ro"]
        nginx = docker("run", "-d", "--rm", "--network", net, "-p", "127.0.0.1::80", *mount, *env, args.ws7 or NGINX)
        containers.append(nginx)

        def port_of(cid: str, inner: str) -> int:
            return int(docker("port", cid, inner).splitlines()[0].rsplit(":", 1)[1])

        direct, front = port_of(ws3, "8013/tcp"), port_of(nginx, "80/tcp")
        for _ in range(100):
            try:
                if ask(front, "GET", "/api/auth/me")[0] == 401:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.2)
        ways = (("direct", direct, lambda b: b), ("nginx", front, through_nginx))
        way_login.update({"direct": login(direct, "", "acme_analyst"), "nginx": login(front, "/api", "acme_analyst")})
        if args.table:
            return table(ways)
        if args.console:
            open_in_console(front)
        run_checks(ways)
    finally:
        for c in containers:
            docker("rm", "-f", c, check_rc=False)
        docker("network", "rm", net, check_rc=False)


def open_in_console(port: int) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        accounts = Path(tmp) / "accounts"
        accounts.write_text("".join(f"FENGARDE_TEST_{k}_USER={u}\nFENGARDE_TEST_{k}_PASSWORD={PASSWORD}\n" for k, u in (
            ("ADMIN", "root_admin"), ("ANALYST", "acme_analyst"), ("READONLY", "acme_reader"))), encoding="utf-8")
        env = {**os.environ, "FENGARDE_URL": f"http://127.0.0.1:{port}", "FENGARDE_ENV_FILE": str(accounts),
               "FENGARDE_E2E_IDS": json.dumps(IDS)}
        rc = subprocess.run(["node", str(HERE.parents[1] / "tools" / "console_e2e" / "ids.mjs")], env=env).returncode
    check(rc == 0, "the console could not open every incident and alert, see above")


def run_checks(ways) -> None:
    for way, port, front in ways:
        me = way_login[way]
        # 1. Every id, on every route, answers with its own record: in the query always, in the path too, except that
        #    nginx may refuse one with a dot segment, which it resolves before any rule of the template.
        for i in IDS:
            dots = way == "nginx" and any(part in (".", "..") for part in i.split("/"))
            for form in (path_form, query_form):
                for method, before, after, body, said in ROUTES:
                    target = form(front(before), i, after)
                    code, b, _ = ask(port, method, target, me, body)
                    check((code, said(b)) == (200, i) or (form is path_form and dots and code in (400, 404)),
                          f"{way} {method} {target}: {code} {said(b)!r}")
        code, b, _ = ask(port, "GET", front("/entities") + "/acme:actor:müller%2F漢字:1", me)
        check(b.get("entity_id") == "acme:actor:müller/漢字:1", f"{way}: unencoded UTF-8 in the path: {code} {b}")
        code, b, _ = ask(port, "POST", path_form(front("/incidents"), ARN, "/report", {"lang": "en"}), me)
        check(code == 200 and "Draft" in json.dumps(b), f"{way}: ?lang= must survive next to an id with a slash: {code}")

        # 2. The other customer's record stays closed, however the path is written.
        for method, before, after, body, _ in ROUTES:
            base = front(before)
            for target in (path_form(base, FOREIGN, after), query_form(base, FOREIGN, after),
                           f"{base}/x%2F..%2F{FOREIGN}{after}", f"{base}/x/../{FOREIGN}{after}",
                           f"{base}/x%252F..%252F{FOREIGN}{after}", f"{base}/%67lobex-secret{after}",
                           f"{base}/{ARN.replace('/', '%2F')}%2F..%2F{FOREIGN}{after}?id={FOREIGN}",
                           f"{base}/-{after}?id={FOREIGN}&tenant_id=globex", f"{base}/{FOREIGN}%00{after}"):
                code, b, _ = ask(port, method, target, me, body)
                check(code in (400, 404) and "globex" not in json.dumps(b), f"{way} {method} {target}: {code} {b}")
        code, b, _ = ask(port, "GET", f"{front('/alerts')}/-/triage?id=x%2Fgraph&id={FOREIGN}", me)
        check(code == 400, f"{way}: two ids must be refused: {code} {b}")
        code, b, _ = ask(port, "GET", f"{front('/alerts')}/%ff/triage", me)
        check(code == 400, f"{way}: an id that is not UTF-8 must be refused: {code} {b}")

        # 3. A decoded slash is never a route. These would be another route if any side split after decoding.
        api = "/api/triage" if way == "nginx" else ""
        for target in ("/alerts/x%2Fgraph%2Ftriage", "/incidents%2Fx%252Fgraph%2Fgraph", "/incidents/x%2Fgraph%2Fgraph",
                       "/alerts%2F-%2Ftriage", "/entities%2F-", "/users%2Froot", "/%61udit%2F", "/auth%2Fcheck",
                       "/alerts/x%2F..%2F..%2Faudit", "/x%2F..%2Falerts", "/x/..%2Falerts", "/api%2Fv1%2Falerts"):
            code, b, _ = ask(port, "GET", api + target, me)
            check(code in (400, 404), f"{way} GET {target}: {code} {str(b)[:80]}, expected no route")

        # 4. Login, role and enrolment checks sit on the same path: nothing below may answer 200 (or 5xx).
        reader = login(port, "/api" if way == "nginx" else "", "acme_reader")
        for i in (ARN, "x/graph", "one/../up"):
            for form in (path_form, query_form):
                for method, before, after, body, _ in ROUTES:
                    target = form(front(before), i, after)
                    code, _, _ = ask(port, method, target, None, body)
                    check(code in (400, 401, 404), f"{way} anonymous {method} {target}: {code}")
                    if method == "POST":
                        code, _, _ = ask(port, method, target, {"Cookie": me["Cookie"]}, body)
                        check(code in (400, 403, 404), f"{way} {method} {target} without the CSRF token: {code}")
                        code, _, _ = ask(port, method, target, reader, body)
                        check(code in (400, 404), f"{way} read_only {method} {target}: {code}")
        for method, target in (("PATCH", "/users/-?id=acme_reader"), ("PATCH", "/users/acme%5Freader"),
                               ("GET", "/alerts/x%2F..%2F..%2Fusers"), ("GET", "/audit"), ("GET", "/users")):
            code, _, _ = ask(port, method, api + target, me, {"role": "admin"} if method == "PATCH" else None)
            check(code in (400, 404), f"{way} analyst {method} {target}: {code}")

        # 5. The admin's own id routes.
        admin = login(port, "/api" if way == "nginx" else "", "root_admin")
        for target in (path_form(api + "/users", "corp/bob", ""), query_form(api + "/users", "one/../bob", "")):
            code, b, _ = ask(port, "PATCH", target, admin, {"role": "read_only"})
            check(code == 200 and b.get("username", "").endswith("bob"), f"{way} PATCH {target}: {code} {b}")
        code, b, _ = ask(port, "PUT", path_form(api + "/rules", "no/such rule", "/enabled"), admin, {"enabled": False})
        check((code, b.get("error")) == (404, "rule not found"), f"{way} PUT rule: {code} {b}")

        # 6. Device records: ws6 gets the path as sent, and only for a caller with a session.
        if way == "nginx":
            for target, asked in (("/api/inventory/assets/AA%3ABB", "/assets/AA%3ABB"),
                                  ("/api/inventory/assets/a%2Fb?x=1", "/assets/a%2Fb?x=1"),
                                  ("/api/inventory/assets/..%2Fkeys", "/assets/..%2Fkeys"),
                                  ("/api/triage/..%2Finventory/keys", None), ("/api%2Finventory/keys", None)):
                code, b, _ = ask(port, "GET", target, me)
                check((code, b.get("ws6")) == (200 if asked else 404, asked), f"{way} {target}: {code} {b}")
                code, b, _ = ask(port, "GET", target)
                check(code == (401 if asked else 404), f"{way} anonymous {target}: {code} {b}")

    if FAILS:
        print(f"[FAIL] live id routes: {len(FAILS)} problem(s)")
        for f in FAILS[:40]:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] live id routes: {len(IDS)} ids on {len(ROUTES)} routes, straight to ws3 and through the shipped nginx "
          "configuration, each answer its own record; no decoded slash reaches another route, another customer or "
          "past a login, CSRF or role check")


if __name__ == "__main__":
    main()
