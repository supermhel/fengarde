"""M4.2 RBAC HTTP-level tests: login/logout/me, role enforcement, tenant
scoping -- all through REAL HTTP requests against a real ThreadingHTTPServer,
same harness pattern as test_auth.py.

Run: python services/ws3-indexer/test_rbac_api.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from router import route  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
from shared.users import UserStore  # noqa: E402
import triage_api  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _serve(store, users_db):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store, users_db=users_db))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _request(port, method, path, body=None, cookie=None, csrf=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    if csrf is not None:
        headers["X-CSRF-Token"] = csrf
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                  method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # 20s: loaded-host flake
            set_cookie = resp.headers.get("Set-Cookie")
            return resp.status, json.loads(resp.read().decode()), set_cookie
    except urllib.error.HTTPError as e:
        set_cookie = e.headers.get("Set-Cookie")
        return e.code, json.loads(e.read().decode()), set_cookie


def _cookie_value(set_cookie_header: str) -> str:
    # "fengarde_session=abc123; HttpOnly; Path=/; SameSite=Strict" -> "fengarde_session=abc123"
    return set_cookie_header.split(";")[0]


def _make_store_and_users():
    store = MemoryStore()
    store.index("alerts-acme-2026.07.16", "a1",
                {"alert_id": "a1", "tenant_id": "acme", "rule_title": "test rule"})
    store.index("alerts-globex-2026.07.16", "g1",
                {"alert_id": "g1", "tenant_id": "globex", "rule_title": "test rule"})

    users = UserStore(":memory:")
    users.create_user("acme_analyst", "pw-acme-1", role="analyst", tenant_id="acme")
    users.create_user("acme_readonly", "pw-acme-2", role="read_only", tenant_id="acme")
    users.create_user("admin_user", "pw-admin-1", role="admin", tenant_id="default")
    return store, users


def test_login_success_and_failure():
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        code, body, set_cookie = _request(port, "POST", "/auth/login",
                                           {"username": "acme_analyst", "password": "pw-acme-1"})
        check(code == 200, f"correct login must succeed, got {code}")
        check(body.get("role") == "analyst", "login response must carry the role")
        check(body.get("tenant_id") == "acme", "login response must carry the tenant")
        check(set_cookie is not None, "login must set a session cookie")
        check(bool(body.get("csrf_token")), "login response must carry a csrf_token")

        code2, body2, _ = _request(port, "POST", "/auth/login",
                                    {"username": "acme_analyst", "password": "wrong"})
        check(code2 == 401, f"wrong password must be 401, got {code2}")

        code3, _, _ = _request(port, "POST", "/auth/login",
                                {"username": "nobody", "password": "whatever"})
        check(code3 == 401, f"unknown username must be 401 (same as wrong password), got {code3}")
    finally:
        srv.shutdown(); srv.server_close()


def test_me_requires_session():
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        code, _, _ = _request(port, "GET", "/auth/me")
        check(code == 401, f"/auth/me with no session must be 401, got {code}")

        _, _, set_cookie = _request(port, "POST", "/auth/login",
                                     {"username": "acme_analyst", "password": "pw-acme-1"})
        cookie = _cookie_value(set_cookie)
        code2, body2, _ = _request(port, "GET", "/auth/me", cookie=cookie)
        check(code2 == 200, "with a valid session, /auth/me must succeed")
        check(body2.get("username") == "acme_analyst", "/auth/me must reflect the logged-in user")
        check(bool(body2.get("csrf_token")), "/auth/me must also carry a csrf_token (page-reload recovery)")
    finally:
        srv.shutdown(); srv.server_close()


def test_logout_invalidates_session():
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "acme_analyst", "password": "pw-acme-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        check(_request(port, "GET", "/auth/me", cookie=cookie)[0] == 200, "session must work before logout")

        _request(port, "POST", "/auth/logout", cookie=cookie, csrf=csrf)
        code, _, _ = _request(port, "GET", "/auth/me", cookie=cookie)
        check(code == 401, f"session must be dead after logout, got {code}")
    finally:
        srv.shutdown(); srv.server_close()


def test_role_enforcement_read_only_cannot_write():
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "acme_readonly", "password": "pw-acme-2"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]

        code_get, _, _ = _request(port, "GET", "/alerts/a1/triage", cookie=cookie)
        check(code_get == 200, f"read_only must be able to GET their own tenant's alert, got {code_get}")

        code_post, body_post, _ = _request(port, "POST", "/alerts/a1/triage",
                                            {"status": "triaged"}, cookie=cookie, csrf=csrf)
        check(code_post == 404,
              f"read_only must NOT be able to POST (write) a triage update, got {code_post}")
    finally:
        srv.shutdown(); srv.server_close()


def test_analyst_can_write_own_tenant():
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "acme_analyst", "password": "pw-acme-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        code, body, _ = _request(port, "POST", "/alerts/a1/triage",
                                  {"status": "triaged", "note": "looked into it"},
                                  cookie=cookie, csrf=csrf)
        check(code == 200, f"analyst must be able to write their own tenant's alert, got {code}")
        check(body.get("status") == "triaged", "write must actually persist the new status")
    finally:
        srv.shutdown(); srv.server_close()


def test_tenant_isolation_cross_tenant_404():
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "acme_analyst", "password": "pw-acme-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]

        # acme_analyst tries to read/write GLOBEX's alert (g1) -- must be 404,
        # not 403 (never confirm the alert exists to an out-of-tenant caller).
        code_get, _, _ = _request(port, "GET", "/alerts/g1/triage", cookie=cookie)
        check(code_get == 404, f"cross-tenant GET must be 404, got {code_get}")

        code_post, _, _ = _request(port, "POST", "/alerts/g1/triage",
                                    {"status": "triaged"}, cookie=cookie, csrf=csrf)
        check(code_post == 404, f"cross-tenant POST must be 404, got {code_post}")
    finally:
        srv.shutdown(); srv.server_close()


# Every route that takes an id, with a valid body where the route reads one. An id of another tenant must get the
# same answer as an id that does not exist; the contract check below keeps this table complete.
_ID_ROUTES = [
    ("GET", "/alerts/{}/triage", None), ("POST", "/alerts/{}/triage", {"status": "closed"}),
    ("GET", "/alerts/{}/report", None), ("POST", "/alerts/{}/report", None),
    ("GET", "/entities/{}", None), ("GET", "/incidents/{}", None), ("GET", "/incidents/{}/graph", None),
    ("GET", "/incidents/{}/evidence", None), ("POST", "/incidents/{}/report", None),
    ("PATCH", "/users/{}", {"disabled": True}), ("PUT", "/rules/{}/enabled", {"enabled": False}),
]


class _AuditList:
    """Audit log in a list, so a test can compare what a request left behind."""

    def __init__(self):
        self.entries: list[dict] = []

    def record(self, **entry):
        self.entries.append(entry)


def _raw(port, method, path, body, cookie, csrf):
    """(status, headers without Date, body bytes): everything the caller can compare."""
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Cookie": cookie, "X-CSRF-Token": csrf})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            status, headers, payload = resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        status, headers, payload = e.code, e.headers, e.read()
    return status, sorted((k, v) for k, v in headers.items() if k != "Date"), payload


def _seed_one_of_each(store, tenant, tag):
    """Alert with report, report whose alert is gone, incident with graph and evidence, entity; all named by `tag`."""
    for doc in (
        {"alert_id": tag, "tenant_id": tenant, "time": 1750000000000, "level": "high", "rule_title": "t",
         "score": 70, "event_ids": []},
        {"incident_id": tag, "tenant_id": tenant, "first_seen": 1750000000000, "last_seen": 1750000001000,
         "member_alert_ids": [tag], "entity_type": "actor", "entity_value": "admin"},
        {"version": 2, "incident_id": tag, "tenant_id": tenant, "nodes": [], "edges": [], "tactic_sources": []},
        {"entity_id": tag, "entity_type": "actor", "tenant_id": tenant, "entity_value": "admin",
         "first_seen_ms": 1, "last_seen_ms": 2, "attributes": {}},
    ):
        index, doc_id = route(doc)
        store.index(index, doc_id, doc)
    for alert_id in (tag, f"{tag}-gone"):
        store.index("reports-2026.07.16", f"{alert_id}:report",
                    {"report_id": f"{alert_id}:report", "alert_id": alert_id, "generated_at": 1})


def test_foreign_id_is_answered_like_an_absent_one():
    store, users = _make_store_and_users()
    _seed_one_of_each(store, "acme", "own")
    _seed_one_of_each(store, "globex", "foreign")
    users.create_user("foreign", "pw-globex-1", role="read_only", tenant_id="globex")
    rule_id = triage_api.rules_view.list_rule_summaries(None)[0]["id"]
    audit_log = _AuditList()
    srv = ThreadingHTTPServer(("127.0.0.1", 0),
                              triage_api.make_handler(store, users_db=users, audit_log=audit_log))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    def login(user, password):
        _, body, set_cookie = _request(port, "POST", "/auth/login", {"username": user, "password": password})
        return _cookie_value(set_cookie), body["csrf_token"]

    def ask(who, method, path, body):
        before = len(audit_log.entries)
        return _raw(port, method, path, body, *who), audit_log.entries[before:]

    try:
        admin = login("admin_user", "pw-admin-1")
        analyst = login("acme_analyst", "pw-acme-1")
        reader = login("acme_readonly", "pw-acme-2")
        # controls: what the comparison calls foreign exists, and the caller does see its own
        for path in ("/alerts/{}/triage", "/alerts/{}/report", "/alerts/{}-gone/report", "/entities/{}",
                     "/incidents/{}", "/incidents/{}/graph", "/incidents/{}/evidence"):
            status = ask(admin, "GET", path.format("foreign"), None)[0][0]
            check(status == 200, f"control: admin GET {path.format('foreign')} must be 200, got {status}")
            if "-gone" not in path:
                status = ask(analyst, "GET", path.format("own"), None)[0][0]
                check(status == 200, f"control: own GET {path.format('own')} must be 200, got {status}")
        for role, who in (("analyst", analyst), ("read_only", reader)):
            for method, path, body in _ID_ROUTES:
                absent = ask(who, method, path.format("absent"), body)
                check(absent[0][0] == 404, f"{role} {method} {path}: an absent id must be 404, got {absent[0]}")
                known = [rule_id] if path.startswith("/rules") else ["foreign"]
                if path == "/alerts/{}/report":
                    known.append("foreign-gone")
                for name in known:
                    got = ask(who, method, path.format(name), body)
                    check(got == absent, f"{role} {method} {path}: {name} is answered {got}, an absent id {absent}")
    finally:
        srv.shutdown(); srv.server_close()


class _LookupStore(MemoryStore):
    """Notes every find_* call by name; `broken` names lookups that fail."""

    def __init__(self):
        super().__init__()
        self.calls: list[str] = []
        self.broken: set[str] = set()

    def __getattribute__(self, name):
        attr = super().__getattribute__(name)
        if not name.startswith("find_"):
            return attr

        def lookup(*args, **kwargs):
            self.calls.append(name)
            if name in self.broken:
                raise RuntimeError(f"{name} failed")
            return attr(*args, **kwargs)
        return lookup


def test_foreign_id_costs_the_same_lookups_as_an_absent_one():
    """Same lookups on every id route, and so the same answer when one of them fails."""
    store = _LookupStore()
    _, users = _make_store_and_users()
    _seed_one_of_each(store, "acme", "own")
    _seed_one_of_each(store, "globex", "foreign")
    srv, port = _serve(store, users)

    def ask(method, path, body):
        store.calls.clear()
        return _raw(port, method, path, body, *who), sorted(store.calls)

    try:
        _, login, set_cookie = _request(port, "POST", "/auth/login",
                                        {"username": "acme_analyst", "password": "pw-acme-1"})
        who = _cookie_value(set_cookie), login["csrf_token"]
        for method, path, body in _ID_ROUTES:
            names = ["foreign", "foreign-gone"] if path == "/alerts/{}/report" else ["foreign"]
            store.broken = set()
            absent = ask(method, path.format("absent"), body)
            for name in names:
                got = ask(method, path.format(name), body)
                check(got == absent, f"{method} {path}: {name} gives {got}, an absent id {absent}")
            for lookup in sorted({"find_alert", "find_report", *absent[1]}):
                store.broken = {lookup}
                absent_err = ask(method, path.format("absent"), body)
                for name in names:
                    got = ask(method, path.format(name), body)
                    check(got == absent_err,
                          f"{method} {path}, {lookup} fails: {name} gives {got}, an absent id {absent_err}")
        store.broken = {"find_alert"}
        status = ask("GET", "/alerts/own/report", None)[0][0]
        check(status == 500, f"control: a failing alert lookup must reach the route, got {status}")
    finally:
        srv.shutdown(); srv.server_close()


def test_id_route_table_covers_the_contract():
    """A new route with an id in the contract must be added to _ID_ROUTES."""
    spec = (HERE.parents[1] / "contracts" / "triage-api.yaml").read_text(encoding="utf-8")
    paths = {re.sub(r"\{[^}]+\}", "{}", p) for p in re.findall(r"^  /api/v1(/\S*\{\S*):", spec, re.M)}
    check(len(paths) >= 2, f"sanity: the contract lists id routes, got {paths}")
    missing = paths - {path for _, path, _ in _ID_ROUTES}
    check(not missing, f"id routes of the contract without a foreign-id check: {sorted(missing)}")


def test_csrf_required_for_writes_when_session_active():
    """New: a POST riding on a real session cookie but with NO X-CSRF-Token
    header must be rejected (403) -- BEFORE role/tenant enforcement even
    runs, so this can't be confused with the 404s above. A wrong/stale
    token must fail the same way; the correct token (already exercised by
    every write test above) must succeed."""
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "acme_analyst", "password": "pw-acme-1"})
        cookie = _cookie_value(set_cookie)
        real_csrf = login_body["csrf_token"]

        code_missing, _, _ = _request(port, "POST", "/alerts/a1/triage",
                                       {"status": "triaged"}, cookie=cookie)  # no csrf at all
        check(code_missing == 403, f"write with no CSRF token must be 403, got {code_missing}")

        code_wrong, _, _ = _request(port, "POST", "/alerts/a1/triage",
                                     {"status": "triaged"}, cookie=cookie, csrf="not-the-real-token")
        check(code_wrong == 403, f"write with a wrong CSRF token must be 403, got {code_wrong}")

        code_report_missing, _, _ = _request(port, "POST", "/alerts/a1/report", cookie=cookie)
        check(code_report_missing == 403,
              f"report generation with no CSRF token must also be 403, got {code_report_missing}")

        code_ok, _, _ = _request(port, "POST", "/alerts/a1/triage",
                                  {"status": "triaged"}, cookie=cookie, csrf=real_csrf)
        check(code_ok == 200, f"write with the correct CSRF token must succeed, got {code_ok}")
    finally:
        srv.shutdown(); srv.server_close()


def test_csrf_not_required_when_rbac_off_or_no_session():
    """CSRF enforcement must be a true no-op outside an active session --
    RBAC off (pure API-key mode, no cookie in play at all) is already
    covered by test_rbac_off_by_default_no_auth_routes' 404 on /auth/login,
    but this proves a POST with RBAC on and NO session cookie at all still
    gets its normal 401 (not a 403 that would mask the real reason)."""
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        code, _, _ = _request(port, "POST", "/alerts/a1/triage", {"status": "triaged"})  # no cookie
        check(code == 401, f"a write with RBAC on but no session at all must be 401, got {code}")
    finally:
        srv.shutdown(); srv.server_close()


def test_admin_can_access_any_tenant():
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        _, _, set_cookie = _request(port, "POST", "/auth/login",
                                     {"username": "admin_user", "password": "pw-admin-1"})
        cookie = _cookie_value(set_cookie)

        code_acme, _, _ = _request(port, "GET", "/alerts/a1/triage", cookie=cookie)
        code_globex, _, _ = _request(port, "GET", "/alerts/g1/triage", cookie=cookie)
        check(code_acme == 200, f"admin must access acme's alert, got {code_acme}")
        check(code_globex == 200, f"admin must access globex's alert too, got {code_globex}")
    finally:
        srv.shutdown(); srv.server_close()


def test_rbac_off_by_default_no_auth_routes():
    """When users_db is not passed (the default, pre-M4.2 behavior),
    /auth/* routes don't exist at all and the pre-existing API-key-only
    check applies -- proven already by test_auth.py; this just confirms
    /auth/login 404s rather than being silently interpreted as a triage path."""
    store = MemoryStore()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        code, _, _ = _request(port, "POST", "/auth/login", {"username": "x", "password": "y"})
        check(code == 404, f"RBAC off: /auth/login must not exist (404), got {code}")
    finally:
        srv.shutdown(); srv.server_close()


def test_auth_check_accepts_session():
    """WP-6.1: /auth/check (the nginx auth_request guard) must accept an
    RBAC SESSION -- that is the whole browser path under option C (sessions
    only). The OpenSearch/ops/prom routes are gated by auth_request to this
    endpoint, and a logged-in browser presents only its session cookie.

    The API key is set here to also cover the key-or-session case. The
    key-unset case (anonymous must be 401 when RBAC is on) is covered by
    test_auth_check_anonymous_401_when_rbac_on_key_unset."""
    store, users = _make_store_and_users()
    os.environ["FENGARDE_API_KEY"] = "s3cr3t-option-c"
    try:
        srv, port = _serve(store, users)
        try:
            code, _, _ = _request(port, "GET", "/auth/check")
            check(code == 401, f"/auth/check with no session and no key must be 401, got {code}")

            _, _, set_cookie = _request(port, "POST", "/auth/login",
                                        {"username": "acme_analyst", "password": "pw-acme-1"})
            cookie = _cookie_value(set_cookie)
            code2, body2, _ = _request(port, "GET", "/auth/check", cookie=cookie)
            check(code2 == 200, f"/auth/check with a valid session (no key header) must be 200, got {code2}")
            check(body2.get("ok") is True, "/auth/check must carry ok:true")
        finally:
            srv.shutdown(); srv.server_close()
    finally:
        os.environ.pop("FENGARDE_API_KEY", None)


def test_auth_check_anonymous_401_when_rbac_on_key_unset():
    """Review F165-1 regression: sessions-only deployment (RBAC on,
    FENGARDE_API_KEY unset). An anonymous /auth/check used to return 200
    (the old docstring called it 'the zero-config contract'), so nginx's
    auth_request let anyone read /api/alerts, /events, /ops/*, /prom. It must
    be 401 with no session; a valid session still gets 200."""
    os.environ.pop("FENGARDE_API_KEY", None)
    store, users = _make_store_and_users()
    srv, port = _serve(store, users)
    try:
        code, _, _ = _request(port, "GET", "/auth/check")
        check(code == 401, f"anonymous /auth/check (RBAC on, key unset) must be 401, got {code}")
        code, _, _ = _request(port, "GET", "/auth/check", cookie="fengarde_session=bogus")
        check(code == 401, f"bogus-cookie /auth/check must be 401, got {code}")
        _, _, set_cookie = _request(port, "POST", "/auth/login",
                                    {"username": "acme_analyst", "password": "pw-acme-1"})
        cookie = _cookie_value(set_cookie)
        code, _, _ = _request(port, "GET", "/auth/check", cookie=cookie)
        check(code == 200, f"/auth/check with a valid session must be 200, got {code}")
    finally:
        srv.shutdown(); srv.server_close()


def test_auth_check_open_only_when_auth_fully_disabled():
    """RBAC off + key unset = auth fully disabled (documented default) -> 200.
    RBAC off + key set -> needs the matching X-Api-Key."""
    os.environ.pop("FENGARDE_API_KEY", None)
    store = MemoryStore()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store))
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        code, _, _ = _request(port, "GET", "/auth/check")
        check(code == 200, f"RBAC off + key unset is open by design, got {code}")
    finally:
        srv.shutdown(); srv.server_close()
    os.environ["FENGARDE_API_KEY"] = "k-1"
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store))
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            code, _, _ = _request(port, "GET", "/auth/check")
            check(code == 401, f"RBAC off + key set, no key header -> 401, got {code}")
        finally:
            srv.shutdown(); srv.server_close()
    finally:
        os.environ.pop("FENGARDE_API_KEY", None)


def test_login_cookie_secure_flag_opt_in():
    """Session cookie has no Secure flag by default (plain-HTTP nginx);
    FENGARDE_COOKIE_SECURE=1 adds it for TLS-terminated deployments."""
    store, users = _make_store_and_users()
    creds = {"username": "acme_analyst", "password": "pw-acme-1"}
    srv, port = _serve(store, users)
    try:
        _, _, sc = _request(port, "POST", "/auth/login", creds)
        check("secure" not in sc.lower(), f"default cookie must not be Secure: {sc}")
    finally:
        srv.shutdown(); srv.server_close()
    os.environ["FENGARDE_COOKIE_SECURE"] = "1"
    try:
        store, users = _make_store_and_users()
        srv, port = _serve(store, users)
        try:
            _, _, sc = _request(port, "POST", "/auth/login", creds)
            check("secure" in sc.lower() and "httponly" in sc.lower(), f"opt-in cookie must be Secure+HttpOnly: {sc}")
        finally:
            srv.shutdown(); srv.server_close()
    finally:
        os.environ.pop("FENGARDE_COOKIE_SECURE", None)


def test_session_suffices_when_api_key_also_set():
    """Gap-hunt 2026-09-04: with BOTH FENGARDE_RBAC_DB and FENGARDE_API_KEY
    configured, a valid RBAC session must be sufficient on its own -- the
    documented contract ("triage/report endpoints require a logged-in
    SESSION, not the API key") and _require_role's own comment both say so.
    Previously _check_auth() required the API key unconditionally, so a
    logged-in browser session with no X-Api-Key header got 401'd here even
    though it would pass every route's own _require_role/_tenant_gate check.
    Untested before this: no existing test in this file sends X-Api-Key, so
    this exact combination had zero coverage."""
    store, users = _make_store_and_users()
    os.environ["FENGARDE_API_KEY"] = "s3cr3t-unrelated-to-the-session"
    try:
        srv, port = _serve(store, users)
        try:
            code, body, set_cookie = _request(port, "POST", "/auth/login",
                                               {"username": "acme_analyst", "password": "pw-acme-1"})
            check(code == 200, f"login must still succeed with API key also configured, got {code}")
            cookie = _cookie_value(set_cookie)

            # The actual regression: a valid session, NO X-Api-Key header, a
            # route this session's role is entitled to.
            code2, body2, _ = _request(port, "GET", "/alerts", cookie=cookie)
            check(code2 == 200,
                  f"a valid RBAC session must be sufficient even when "
                  f"FENGARDE_API_KEY is also set (no X-Api-Key header sent), "
                  f"got {code2}: {body2}")

            # Negative control: neither a session nor the API key must still
            # be rejected -- the fix must not have made the gate a no-op.
            code3, _, _ = _request(port, "GET", "/alerts")
            check(code3 == 401,
                  f"no session AND no API key must still 401, got {code3}")
        finally:
            srv.shutdown(); srv.server_close()
    finally:
        os.environ.pop("FENGARDE_API_KEY", None)


def main():
    test_login_success_and_failure()
    test_me_requires_session()
    test_logout_invalidates_session()
    test_role_enforcement_read_only_cannot_write()
    test_analyst_can_write_own_tenant()
    test_tenant_isolation_cross_tenant_404()
    test_foreign_id_is_answered_like_an_absent_one()
    test_foreign_id_costs_the_same_lookups_as_an_absent_one()
    test_id_route_table_covers_the_contract()
    test_admin_can_access_any_tenant()
    test_rbac_off_by_default_no_auth_routes()
    test_csrf_required_for_writes_when_session_active()
    test_csrf_not_required_when_rbac_off_or_no_session()
    test_auth_check_accepts_session()
    test_auth_check_anonymous_401_when_rbac_on_key_unset()
    test_auth_check_open_only_when_auth_fully_disabled()
    test_login_cookie_secure_flag_opt_in()
    test_session_suffices_when_api_key_also_set()

    if FAILS:
        print(f"[FAIL] rbac api: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] M4.2 RBAC HTTP API: login/logout/me, role enforcement "
          "(read_only blocked from writes), tenant isolation (cross-tenant 404, "
          "a foreign id answered like an absent one on every id route, "
          "admin bypasses), RBAC-off default preserved, CSRF token required for "
          "every session-authenticated write -- all real HTTP requests")


if __name__ == "__main__":
    main()
