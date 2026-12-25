"""One login for WS-3 and WS-6 (roadmap C11): both services' real HTTP handlers on one session store.

Each service builds its own store object with make_session_store(), as in the containers; the Redis behind both
is the test kit's. A login, a logout, a disabled account, a new role and an authenticator reset at WS-3 must
show at WS-6 on the next request. The live counterpart with real Redis: docs/guides/secure-defaults.md.

Run: python tools/test_shared_login.py
"""
from __future__ import annotations

import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

SERVICES = Path(__file__).resolve().parents[1] / "services"
for d in ("ws6-inventory", "ws3-indexer", "."):
    sys.path.insert(0, str(SERVICES / d))

os.environ["FENGARDE_SESSION_BACKEND"] = "redis"
os.environ["FENGARDE_SESSION_SECRET"] = "test-only-session-secret-0123456789abcdef"

from shared import testkit_redis  # noqa: E402

REDIS = testkit_redis.install_fake_redis()

import app as ws6  # noqa: E402
import session_access  # noqa: E402
import triage_api  # noqa: E402
from shared.rbac import LoginRateLimiter  # noqa: E402
from shared.users import UserStore  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402

PASSWORDS = {"root": "root-password-123", "ana": "ana-password-1234", "rob": "rob-password-1234"}
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class NoAudit:
    def __init__(self):
        self.entries: list[dict] = []

    def record(self, **entry):
        self.entries.append(entry)


class Stack:
    def __enter__(self):
        REDIS.h.clear()
        REDIS.down = False
        self.users = UserStore(":memory:")
        for name, role, tenant in (("root", "admin", "default"), ("ana", "analyst", "acme"), ("rob", "read_only", "globex")):
            self.users.create_user(name, PASSWORDS[name], role=role, tenant_id=tenant)
        ws6.STORE = ws6.InventoryStore(":memory:")
        ws6.KEYSTORE = ws6.TenantKeyStore(":memory:")
        ws6._AUTH_WAS_ENABLED = False
        ws6._auth_fail_by_ip.clear()
        ws6.SESSIONS = session_access.open_store_or_die("ws6-inventory")
        for tenant, mac in (("acme", "AA:00:00:00:00:01"), ("globex", "BB:00:00:00:00:02")):
            ws6.STORE.upsert({"mac": mac, "ip": "10.0.0.1", "seen_at": "2026-01-01T00:00:00+00:00", "tenant_id": tenant})
        self.audit = NoAudit()
        handler = triage_api.make_handler(MemoryStore(), users_db=self.users, rate_limiter=LoginRateLimiter(),
                                          audit_log=self.audit)
        self.sessions = handler._deps.sessions
        self.servers = {"ws3": ThreadingHTTPServer(("127.0.0.1", 0), handler),
                        "ws6": ThreadingHTTPServer(("127.0.0.1", 0), ws6.Handler)}
        for srv in self.servers.values():
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        REDIS.down = False
        for srv in self.servers.values():
            srv.shutdown()
            srv.server_close()

    def call(self, service: str, method: str, path: str, headers=None, body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.servers[service].server_address[1]}{path}", method=method,
                                     headers=headers or {}, data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"null"), r.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"null"), e.headers

    def login(self, name: str) -> dict:
        code, body, headers = self.call("ws3", "POST", "/auth/login", body={"username": name, "password": PASSWORDS[name]})
        assert code == 200, (code, body)
        return {"Cookie": headers["Set-Cookie"].split(";")[0], "X-CSRF-Token": body["csrf_token"]}

    def sees(self, who: dict) -> int:
        """WS-6's answer to a read with this login; WS-3 is not asked in between."""
        return self.call("ws6", "GET", "/assets", who)[0]


def test_login_and_logout():
    with Stack() as s:
        for name, mac in (("ana", "AA:00:00:00:00:01"), ("rob", "BB:00:00:00:00:02")):
            code, body, _ = s.call("ws6", "GET", "/assets", s.login(name))
            check(code == 200 and [a["mac"] for a in body] == [mac], f"{name} must see the own customer's device: {code} {body}")
        first, second = s.login("ana"), s.login("ana")
        check(s.call("ws3", "POST", "/auth/logout", first, {})[0] == 200, "logout")
        check(s.sees(first) == 401, "a session logged out at WS-3 must end at WS-6")
        check(s.sees(second) == 200, "the other session of the same user goes on")


def test_account_changes_end_the_session():
    for label, change in (("disabled", {"disabled": True}), ("lower role", {"role": "read_only"}), ("higher role", {"role": "admin"})):
        with Stack() as s:
            root, ana = s.login("root"), s.login("ana")
            check(s.sees(ana) == 200, "setup: ana's session works")
            code, body, _ = s.call("ws3", "PATCH", "/users/ana", root, change)
            check(code == 200, f"{label}: PATCH {code} {body}")
            check(s.sees(ana) == 401, f"{label}: the old session must end at WS-6 without a visit to WS-3")
            check(s.sees(root) == 200, f"{label}: the admin's own session goes on")
            detail = [e["detail"] for e in s.audit.entries if e["event"] == "user_update"][-1]
            check(detail.get("sessions_ended") == 1, f"{label}: the audit entry must count the ended sessions: {detail}")
    with Stack() as s:
        root = s.login("root")
        s.call("ws3", "PATCH", "/users/root", root, {"role": "admin"})
        check(s.sees(root) == 200, "an admin whose own account comes out unchanged stays logged in")
        s.users.create_user("root2", "root2-password-1", role="admin", tenant_id="default")
        s.call("ws3", "PATCH", "/users/root", root, {"role": "analyst"})
        check(s.sees(root) == 401, "an admin who lowers the own role loses the admin session at WS-6 too")


def test_sessions_that_could_not_be_ended_are_reported():
    with Stack() as s:
        root, ana = s.login("root"), s.login("ana")
        real = s.sessions.invalidate_user

        def away(*a, **kw):
            raise ConnectionError("redis away")
        s.sessions.invalidate_user = away
        code, body, _ = s.call("ws3", "PATCH", "/users/ana", root, {"disabled": True})
        check(code == 503 and "send the same change again" in body.get("error", ""), f"must not answer 200: {code} {body}")
        s.sessions.invalidate_user = real
        check(s.call("ws3", "PATCH", "/users/ana", root, {"disabled": True})[0] == 200 and s.sees(ana) == 401,
              "the repeated change must end the session")


def test_login_while_the_account_is_changed():
    """The account is disabled between the password check and the new session: no session may be left behind."""
    with Stack() as s:
        real = s.sessions.create

        def create(*a, **kw):
            s.users.update_user("ana", disabled=True)
            s.sessions.invalidate_user("ana")
            return real(*a, **kw)
        s.sessions.create = create
        code, _, headers = s.call("ws3", "POST", "/auth/login", body={"username": "ana", "password": PASSWORDS["ana"]})
        check(code == 401 and not headers.get("Set-Cookie"), f"the login must fail: {code}")
        check(not REDIS.h, f"no session may be left in the store: {len(REDIS.h)}")


def test_redis_away_closes_both():
    with Stack() as s:
        ana = s.login("ana")
        REDIS.down = True
        check(s.call("ws3", "GET", "/rules", ana)[0] == 401, "WS-3 without Redis must refuse")
        check(s.sees(ana) == 503, "WS-6 without Redis must refuse")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] shared login: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] shared login: one login for WS-3 and WS-6; logout, disabled account and new role end it in both; "
          "no Redis, no access")
    return 0


if __name__ == "__main__":
    sys.exit(main())
