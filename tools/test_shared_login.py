"""One login for WS-3 and WS-6 (roadmap C11, ADR-014): both services' real HTTP handlers, WS-6 asking WS-3.

A login, a logout, a disabled account, a new role and an authenticator reset at WS-3 must show at WS-6 on the next
request, with WS-3's sessions in its own memory (the default). Prints what the question to WS-3 costs per request.

Run: python tools/test_shared_login.py
"""
from __future__ import annotations

import json
import os
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

SERVICES = Path(__file__).resolve().parents[1] / "services"
for d in ("ws6-inventory", "ws3-indexer", "."):
    sys.path.insert(0, str(SERVICES / d))

import app as ws6  # noqa: E402
import session_access  # noqa: E402
import triage_api  # noqa: E402
from shared.rbac import LoginRateLimiter  # noqa: E402
from shared.sessions import SessionStore  # noqa: E402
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
    def __init__(self, rbac: bool = True):
        self.rbac = rbac
        self.mfa_rule = triage_api._admin_mfa_required

    def __enter__(self):
        self.users = UserStore(":memory:")
        for name, role, tenant in (("root", "admin", "default"), ("ana", "analyst", "acme"), ("rob", "read_only", "globex")):
            self.users.create_user(name, PASSWORDS[name], role=role, tenant_id=tenant)
        ws6.STORE = ws6.InventoryStore(":memory:")
        ws6.KEYSTORE = ws6.TenantKeyStore(":memory:")
        ws6._AUTH_WAS_ENABLED = False
        ws6._auth_fail_by_ip.clear()
        for tenant, mac in (("acme", "AA:00:00:00:00:01"), ("globex", "BB:00:00:00:00:02")):
            ws6.STORE.upsert({"mac": mac, "ip": "10.0.0.1", "seen_at": "2026-01-01T00:00:00+00:00", "tenant_id": tenant})
        self.audit = NoAudit()
        self.sessions = SessionStore()
        handler = triage_api.make_handler(MemoryStore(), users_db=self.users if self.rbac else None, sessions=self.sessions,
                                          rate_limiter=LoginRateLimiter(), audit_log=self.audit)
        self.servers = {"ws3": ThreadingHTTPServer(("127.0.0.1", 0), handler),
                        "ws6": ThreadingHTTPServer(("127.0.0.1", 0), ws6.Handler)}
        ws6.LOGINS = session_access.LoginService(f"http://127.0.0.1:{self.servers['ws3'].server_address[1]}")
        for srv in self.servers.values():
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        ws6.LOGINS = None
        triage_api._admin_mfa_required = self.mfa_rule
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

    def url(self, service: str) -> str:
        return f"http://127.0.0.1:{self.servers[service].server_address[1]}"

    def login(self, name: str) -> dict:
        code, body, headers = self.call("ws3", "POST", "/auth/login", body={"username": name, "password": PASSWORDS[name]})
        assert code == 200, (code, body)
        return {"Cookie": headers["Set-Cookie"].split(";")[0], "X-CSRF-Token": body["csrf_token"]}

    def sees(self, who: dict) -> int:
        """WS-6's answer to a read with this login; the caller does not visit WS-3 in between."""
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
    for label, change in (("disabled", {"disabled": True}), ("lower role", {"role": "read_only"}), ("higher role", {"role": "admin"}),
                          ("new password", {"password": "ana-password-5678"})):
        with Stack() as s:
            root, ana = s.login("root"), s.login("ana")
            check(s.sees(ana) == 200, "setup: ana's session works")
            code, body, _ = s.call("ws3", "PATCH", "/users/ana", root, change)
            check(code == 200, f"{label}: PATCH {code} {body}")
            check(s.sees(ana) == 401, f"{label}: the old session must end at WS-6 without a visit to WS-3")
            check(s.sees(root) == 200, f"{label}: the admin's own session goes on")
    with Stack() as s:
        root = s.login("root")
        s.call("ws3", "PATCH", "/users/root", root, {"role": "admin"})
        check(s.sees(root) == 200, "an admin whose own account comes out unchanged stays logged in")
        s.users.create_user("root2", "root2-password-1", role="admin", tenant_id="default")
        s.call("ws3", "PATCH", "/users/root", root, {"role": "analyst"})
        check(s.sees(root) == 401, "an admin who lowers the own role loses the admin session at WS-6 too")


def test_a_change_taken_back_does_not_bring_the_session_back():
    with Stack() as s:
        root, ana = s.login("root"), s.login("ana")
        for change in ({"disabled": True}, {"disabled": False}):
            check(s.call("ws3", "PATCH", "/users/ana", root, change)[0] == 200, f"setup: {change}")
        check(s.sees(ana) == 401, "disabled and enabled again: the old session stays ended at WS-6")
        check(s.sees(s.login("ana")) == 200, "a new login works")


def test_an_admins_own_new_password():
    with Stack() as s:
        here, elsewhere = s.login("root"), s.login("root")
        check(s.call("ws3", "PATCH", "/users/root", here, {"password": "root-password-456"})[0] == 200, "setup")
        check(s.sees(here) == 200, "the session in use goes on")
        check(s.sees(elsewhere) == 401, "the admin's other session ends at WS-6 too")


def test_account_changed_in_the_user_store():
    """Also a change that does not go through WS-3's API counts on the next request."""
    with Stack() as s:
        ana = s.login("ana")
        check(s.sees(ana) == 200, "setup")
        rob = s.login("rob")
        with s.users.locked():
            s.users.db.execute("UPDATE users SET tenant_id = 'acme' WHERE username = 'rob'")
            s.users.db.commit()
        check(s.sees(rob) == 401, "a session of another customer than the account's has ended")
        s.users.update_user("ana", disabled=True)
        check(s.sees(ana) == 401, "an account disabled in the store must be refused on the next request")


def test_writes_and_second_factor():
    device = {"mac": "CC:00:00:00:00:03", "ip": "10.0.0.3", "seen_at": "2026-01-01T00:00:00+00:00"}
    with Stack() as s:
        root, ana = s.login("root"), s.login("ana")
        check(s.call("ws6", "POST", "/assets/upsert", ana, device)[0] == 403, "an analyst may not write")
        check(s.call("ws6", "POST", "/assets/upsert", {"Cookie": root["Cookie"]}, device)[0] == 403, "no CSRF token")
        check(s.call("ws6", "POST", "/assets/upsert", root, {**device, "tenant_id": "acme"})[0] == 200, "an admin writes")
        code, body, _ = s.call("ws6", "GET", "/assets?tenant_id=acme", root)
        check(code == 200 and len(body) == 2, f"an admin reads another customer's list: {code} {body}")
        triage_api._admin_mfa_required = lambda: True
        code, body, _ = s.call("ws6", "GET", "/assets", root)
        check(code == 403 and body["error"] == "mfa_setup_required", f"an admin without the second factor: {code} {body}")
        check(s.sees(ana) == 200, "the rule is for admins only")


def test_ws3_without_users_keeps_the_demo():
    with Stack(rbac=False) as s:
        check(s.call("ws3", "GET", "/auth/me")[:2] == (404, {"error": "no such path"}), "WS-3's answer without users")
        check(s.sees({}) == 200, "no users, no keys: the demo stays open")
        ws6.KEYSTORE.provision("acme", "acme-key")
        check(s.sees({}) == 401 and s.sees({"X-Api-Key": "acme-key"}) == 200, "no users, one key: the key is needed")


def test_a_device_added_in_the_console():
    """WS-3 writes with the server's inventory key: a 200 means that the named customer has the device."""
    def add(s, who, tenant):
        with mock.patch.dict(os.environ, {"INVENTORY_URL": s.url("ws6"), "INVENTORY_API_KEY": "the-key"}):
            body = {"mac": "CC:00:00:00:00:03", **({"tenant_id": tenant} if tenant else {})}
            return s.call("ws3", "POST", "/inventory/assets", who, body)[:2]

    for key_for, tenant, want in (("default", "acme", 502), ("default", None, 200), ("*", "acme", 200)):
        with Stack() as s:
            with mock.patch.dict(os.environ, {"FENGARDE_API_KEY": "the-key", "FENGARDE_API_KEYS": ""}):
                if key_for == "*":
                    ws6.KEYSTORE.provision("*", "the-key")
                else:       # as WS-6 takes the shared key over at its first start
                    ws6.ensure_legacy_keys_migrated(ws6.KEYSTORE)
            code, body = add(s, s.login("root"), tenant)
            where = [t for t in ("default", "acme", "globex") if ws6.STORE.get("CC:00:00:00:00:03", tenant_id=t)]
            audited = [e["tenant_id"] for e in s.audit.entries if e.get("event") == "inventory_asset_upsert"]
            expected = [tenant or "default"] if want == 200 else []
            check(code == want, f"key for {key_for}, device for {tenant}: {code} {body}")
            check(where == expected and audited == expected, f"key for {key_for}, device for {tenant}: stored {where},"
                  f" audited {audited}")
            check(want == 200 or "INVENTORY_API_KEY" in body["error"] and "acme" in body["error"],
                  f"the refusal says what to do: {body}")


def test_session_store_away():
    """WS-3 cannot look a session up (its Redis is away): nobody is logged out, nobody gets in, keys still work."""
    device = {"mac": "CC:00:00:00:00:03", "ip": "10.0.0.3", "seen_at": "2026-01-01T00:00:00+00:00"}
    with Stack() as s:
        ana, root = s.login("ana"), s.login("root")
        ws6.KEYSTORE.provision("acme", "acme-key")

        def away(token):
            raise ConnectionError("no session store")

        with mock.patch.object(s.sessions, "resolve", away):
            check(s.sees(ana) == 503, f"a read while the session store is away: {s.sees(ana)}, not 503")
            check(s.call("ws6", "POST", "/assets/upsert", root, device)[0] == 503, "a write while it is away")
            check(s.sees({"X-Api-Key": "acme-key"}) == 200, "a key does not need it")
        check(len(ws6.STORE.list(tenant_id="default")) == 0, "a refused write must store nothing")
        check(s.sees(ana) == 200, "the same login goes on when it is back")


def test_ws3_down():
    with Stack() as s:
        ana = s.login("ana")
        s.servers["ws3"].shutdown()
        s.servers["ws3"].server_close()
        check(s.sees(ana) == 503, "WS-3 down: WS-6 must refuse")


def cost() -> str:
    """The time one GET /assets takes with a session (WS-3 asked) and with a key (not asked)."""
    with Stack() as s:
        ana = s.login("ana")
        ws6.KEYSTORE.provision("acme", "acme-key")
        times: dict[str, list[float]] = {"session": [], "key": []}
        for i in range(330):
            for name, headers in (("session", ana), ("key", {"X-Api-Key": "acme-key"})):
                begin = time.perf_counter()
                s.sees(headers)
                if i >= 30:
                    times[name].append((time.perf_counter() - begin) * 1000)
    with_session, with_key = (statistics.median(times[n]) for n in ("session", "key"))
    return f"median per request {with_session:.2f} ms with a session, {with_key:.2f} ms with a key"


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] shared login: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] shared login: one login for WS-3 and WS-6; logout, new password, disabled account and new role end it in both; "
          f"WS-3 down, no access; {cost()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
