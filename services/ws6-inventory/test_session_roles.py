"""WS-6: the console's login session on the inventory API (roadmap C11), over real HTTP.

Sessions are written by the shared store the way WS-3's login writes them; WS-6 reads them through its own
store object on the same (fake) Redis. tools/test_shared_login.py runs both services together.

Run: python services/ws6-inventory/test_session_roles.py
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

SECRET = "test-only-session-secret-0123456789abcdef"
os.environ["FENGARDE_SESSION_SECRET"] = SECRET
os.environ["FENGARDE_SESSION_BACKEND"] = "redis"

from shared import testkit_redis  # noqa: E402

REDIS = testkit_redis.install_fake_redis()

import app as ws6  # noqa: E402
import session_access  # noqa: E402
from shared.sessions import make_session_store  # noqa: E402

FAILS: list[str] = []
MAC_A, MAC_B = "AA:00:00:00:00:01", "BB:00:00:00:00:02"
AT = "2026-01-01T00:00:00+00:00"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class Service:
    """A fresh WS-6 with one device each for acme and globex, and one key each."""

    def __init__(self, keys: bool = True):
        REDIS.h.clear()
        REDIS.down = False
        ws6.STORE = ws6.InventoryStore(":memory:")
        ws6.KEYSTORE = ws6.TenantKeyStore(":memory:")
        ws6._AUTH_WAS_ENABLED = False
        ws6._auth_fail_by_ip.clear()
        ws6.SESSIONS = session_access.open_store_or_die("ws6-inventory")
        self.login_store = make_session_store()     # WS-3's side
        for tenant, mac, ip in (("acme", MAC_A, "10.0.0.1"), ("globex", MAC_B, "10.0.0.2")):
            ws6.STORE.upsert({"mac": mac, "ip": ip, "seen_at": AT, "hostname": f"host-{tenant}", "tenant_id": tenant})
            if keys:
                ws6.KEYSTORE.provision(tenant, f"{tenant}-key")
        if keys:
            ws6.KEYSTORE.provision("acme", "acme-ro-key", scope="read_only")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), ws6.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()
        ws6.SESSIONS = None

    def login(self, role: str, tenant: str, mfa: bool = False) -> dict:
        token = self.login_store.create(f"{role}-{tenant}", role, tenant, mfa=mfa)
        return {"Cookie": f"fengarde_session={token}", "X-CSRF-Token": self.login_store.resolve(token).csrf_token}

    def call(self, path: str, headers: dict | None = None, body: dict | None = None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}", headers=headers or {},
                                     data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())


@contextlib.contextmanager
def right(name: str, role: str):
    """The rights table with another smallest role, to test the customer rule apart from the role rule."""
    old = session_access.RIGHTS[name]
    session_access.RIGHTS[name] = role
    try:
        yield
    finally:
        session_access.RIGHTS[name] = old


def device(mac: str, **more) -> dict:
    return {"mac": mac, "ip": "10.0.0.9", "seen_at": "2026-01-02T00:00:00+00:00", **more}


def stored(tenant: str) -> list[str]:
    return sorted(a["mac"] for a in ws6.STORE.list(tenant_id=tenant))


def test_reads_stay_in_the_customer():
    with Service() as s:
        for role in ("read_only", "analyst"):
            me = s.login(role, "acme")
            for wish in ("", "?tenant_id=acme", "?tenant_id=globex", "?tenant_id=nobody", "?tenant_id=NOT%20AN%20ID"):
                code, body = s.call("/assets" + wish, me)
                check(code == 200 and [a["mac"] for a in body] == [MAC_A], f"{role} GET /assets{wish}: {code} {body}")
            for wish in ("", "?tenant_id=globex"):
                check(s.call(f"/assets/{MAC_A}{wish}", me)[0] == 200, f"{role} own device{wish} must be 200")
                code, body = s.call(f"/assets/{MAC_B}{wish}", me)
                check((code, body) == (404, {"error": "not found"}), f"{role} foreign device{wish}: {code} {body}")
            foreign, missing = s.call(f"/assets/{MAC_B}", me), s.call("/assets/CC:00:00:00:00:03", me)
            check(foreign == missing, f"a foreign device must look like a missing one: {foreign} {missing}")
            check(s.call("/assets/not-a-mac", me)[0] == 404, f"{role} a wrong id must be 404")
            at = "at=2026-01-01T00:00:00%2B00:00"
            check(s.call(f"/assets/resolve?ip=10.0.0.1&{at}", me)[0] == 200, f"{role} resolve own ip")
            for wish in ("", "&tenant_id=globex"):
                check(s.call(f"/assets/resolve?ip=10.0.0.2&{at}{wish}", me)[0] == 404, f"{role} resolve foreign ip{wish}")
            code, body = s.call("/keys?tenant_id=globex", me)
            check(code == 200 and {k["tenant_id"] for k in body["keys"]} == {"acme"}, f"{role} /keys: {code} {body}")


def test_admin_reads_every_customer():
    with Service() as s:
        me = s.login("admin", "acme")
        check([a["mac"] for a in s.call("/assets", me)[1]] == [MAC_A], "admin without a wish: the own customer")
        check([a["mac"] for a in s.call("/assets?tenant_id=globex", me)[1]] == [MAC_B], "admin names a customer")
        check(s.call("/assets?tenant_id=NOT%20AN%20ID", me)[0] == 400, "admin with a malformed customer: 400")
        check({k["tenant_id"] for k in s.call("/keys", me)[1]["keys"]} == {"acme", "globex"}, "admin sees every key's data")


def test_writes_need_the_right():
    with Service() as s:
        for role in ("read_only", "analyst"):
            for tenant in ({}, {"tenant_id": "acme"}, {"tenant_id": "globex"}):
                code, _ = s.call("/assets/upsert", s.login(role, "acme"), device("CC:00:00:00:00:03", **tenant))
                check(code == 403, f"{role} write {tenant} must be 403, got {code}")
        check(stored("acme") == [MAC_A] and stored("globex") == [MAC_B], "a refused write must store nothing")
        admin = s.login("admin", "acme")
        code, body = s.call("/assets/upsert", admin, device("CC:00:00:00:00:03"))
        check(code == 200 and body["tenant_id"] == "acme", f"admin write without a customer: {code} {body}")
        code, body = s.call("/assets/upsert", admin, device("CC:00:00:00:00:04", tenant_id="globex"))
        check(code == 200 and body["tenant_id"] == "globex", f"admin write for a customer: {code} {body}")
        check(s.call("/assets/upsert", admin, device("CC:00:00:00:00:05", tenant_id="Not An Id"))[0] == 400,
              "admin write with a malformed customer: 400")
        check(s.call("/assets/upsert", admin, device("not-a-mac"))[0] == 400, "admin write with a wrong id: 400")


def test_device_and_customer_are_two_rights():
    """The table can give analysts the device right without giving them another customer's devices."""
    with Service() as s, right(session_access.CHANGE_DEVICE, "analyst"):
        me = s.login("analyst", "acme")
        for tenant in ({}, {"tenant_id": ""}, {"tenant_id": None}, {"tenant_id": "acme"}):
            code, body = s.call("/assets/upsert", me, device("CC:00:00:00:00:03", **tenant))
            check(code == 200 and body["tenant_id"] == "acme", f"analyst own write {tenant}: {code} {body}")
        for wish in ("globex", "nobody", "NOT AN ID", 5, ["globex"]):
            code, _ = s.call("/assets/upsert", me, device("CC:00:00:00:00:04", tenant_id=wish))
            check(code == 403, f"analyst write for {wish!r} must be 403, got {code}")
        # the same device id at the other customer: the own record changes, the other one does not
        s.call("/assets/upsert", me, device(MAC_B, hostname="mine"))
        check(ws6.STORE.get(MAC_B, tenant_id="globex")["hostname"] == "host-globex", "the other customer's record changed")
        with right(session_access.CHANGE_CUSTOMER, "analyst"):
            code, _ = s.call("/assets/upsert", me, device("CC:00:00:00:00:04", tenant_id="globex"))
            check(code == 403, f"the customer rule must hold whatever the table says, got {code}")
        check(s.call("/assets/upsert", s.login("read_only", "acme"), device(MAC_A))[0] == 403, "read_only still may not write")
        check("CC:00:00:00:00:04" not in stored("globex"), "a refused write must store nothing")


def test_writes_need_the_csrf_token():
    with Service() as s:
        me, other = s.login("admin", "acme"), s.login("admin", "acme")
        for label, token in (("no", None), ("an empty", ""), ("a wrong", "x"), ("another session's", other["X-CSRF-Token"]),
                             ("a non-ASCII", "\u00e9")):
            headers = {"Cookie": me["Cookie"], **({} if token is None else {"X-CSRF-Token": token})}
            code, _ = s.call("/assets/upsert", headers, device("CC:00:00:00:00:03"))
            check(code == 403, f"write with {label} CSRF token must be 403, got {code}")
        check(stored("acme") == [MAC_A], "a refused write must store nothing")


def test_no_valid_session_no_access():
    for keys in (True, False):      # False: the empty keystore that means "open" while sessions are off
        with Service(keys=keys) as s:
            real = s.login("admin", "acme")
            forged = "fengarde_session=forged-token"
            from shared.sessions import _redis_key
            REDIS.h[_redis_key("forged-token")] = {"username": "x", "role": "admin", "tenant_id": "acme", "mfa": "1",
                                                   "expires_at": "9999999999", "csrf_token": "c", "sig": "0" * 64}
            for label, headers in (("no credential", {}), ("unknown token", {"Cookie": "fengarde_session=nope"}),
                                   ("unsigned row", {"Cookie": forged, "X-CSRF-Token": "c"}),
                                   ("other cookie", {"Cookie": "a=b"}), ("a wrong key beside a session",
                                                                         {**real, "X-Api-Key": "wrong"})):
                for path, body in (("/assets", None), (f"/assets/{MAC_A}", None), ("/keys", None),
                                   ("/assets/resolve?ip=10.0.0.1&at=2026-01-01", None), ("/assets/upsert", device(MAC_A))):
                    code, _ = s.call(path, headers, body)
                    check(code in (401, 429), f"keys={keys} {label} on {path} must be refused, got {code}")
            for role, tenant in (("superuser", "acme"), ("", "acme"), ("analyst", ""), ("admin", "Not An Id")):
                code, _ = s.call("/assets", s.login(role, tenant))
                check(code == 403, f"a session with role {role!r} and customer {tenant!r} must be 403, got {code}")


def test_redis_away_means_no_access():
    for keys in (True, False):
        with Service(keys=keys) as s:
            me = s.login("admin", "acme")
            check(s.call("/assets", me)[0] == 200, "setup: the session works")
            REDIS.down = True
            for path, body in (("/assets", None), (f"/assets/{MAC_A}", None), ("/keys", None), ("/assets/upsert", device(MAC_A))):
                code, answer = s.call(path, me, body)
                check((code, answer) == (503, {"error": "session store unavailable"}), f"{path} without Redis: {code} {answer}")
            check(s.call("/assets")[0] == 401, "no credential without Redis must be 401")
            if keys:
                check(s.call("/assets", {"X-Api-Key": "acme-key"})[0] == 200, "an API key does not need the session store")
            REDIS.down = False
            check(s.call("/assets", me)[0] == 200, "the session works again once Redis is back")


def test_api_keys_work_as_before():
    with Service() as s:
        key, ro = {"X-Api-Key": "acme-key"}, {"X-Api-Key": "acme-ro-key"}
        check([a["mac"] for a in s.call("/assets?tenant_id=globex", key)[1]] == [MAC_A], "a key stays in its customer")
        code, body = s.call("/assets/upsert", key, device("CC:00:00:00:00:03", tenant_id="globex"))
        check(code == 200 and body["tenant_id"] == "acme", f"a key's write needs no CSRF token: {code} {body}")
        check(s.call("/assets/upsert", ro, device(MAC_A)) == (403, {"error": "this key is read-only"}), "read-only key")
        # a key beside a session: the key decides, so an admin's cookie does not widen it
        both = {**s.login("admin", "globex"), **key}
        check({a["tenant_id"] for a in s.call("/assets?tenant_id=globex", both)[1]} == {"acme"}, "the key decides, not the cookie")
    # sessions off: an empty keystore is the open demo, and a cookie changes nothing
    with Service(keys=False) as s:
        me = s.login("read_only", "acme")
        ws6.SESSIONS = None
        check(s.call("/assets")[0] == 200, "sessions off, no key: the demo stays open")
        check([a["mac"] for a in s.call("/assets?tenant_id=globex", me)[1]] == [MAC_B], "sessions off: the cookie is ignored")


def test_admin_second_factor():
    with Service() as s:
        os.environ["FENGARDE_REQUIRE_ADMIN_MFA"] = "true"
        try:
            for path, body in (("/assets", None), ("/keys", None), ("/assets/upsert", device(MAC_A))):
                code, answer = s.call(path, s.login("admin", "acme"), body)
                check(code == 403 and answer.get("error") == "mfa_setup_required", f"password-only admin on {path}: {code}")
            check(s.call("/assets", s.login("admin", "acme", mfa=True))[0] == 200, "an admin with the second factor")
            check(s.call("/assets", s.login("analyst", "acme"))[0] == 200, "the rule is for admins only")
        finally:
            del os.environ["FENGARDE_REQUIRE_ADMIN_MFA"]


def start(**env) -> tuple[int, str]:
    """`serve()` in its own process with these settings; the fake Redis stands in unless `real` is set."""
    code = ("import sys; sys.path[:0] = ['.', '..']\n"
            + ("" if env.pop("real", False) else "from shared import testkit_redis; testkit_redis.install_fake_redis()\n")
            + "import app; app.ThreadingHTTPServer = lambda *a: type('S', (), {'serve_forever': lambda s: print('SERVING')})()\n"
              "app.serve(port=0)")
    base = {k: v for k, v in os.environ.items() if not k.startswith(("FENGARDE_", "REDIS_", "BUS_"))}
    r = subprocess.run([sys.executable, "-c", code], cwd=HERE, env={**base, **env}, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


def test_start():
    key, pw = "k" * 24, "r" * 16
    prod = {"FENGARDE_PROFILE": "prod", "FENGARDE_API_KEY": key, "BUS_BACKEND": "redis", "REDIS_PASSWORD": pw,
            "REDIS_URL": f"redis://:{pw}@127.0.0.1:1/0", "FENGARDE_SESSION_BACKEND": "redis", "FENGARDE_SESSION_SECRET": SECRET}
    rc, out = start(**prod)
    check(rc == 0 and "SERVING" in out, f"prod with everything set must start: {rc} {out[-400:]}")
    for label, change, needle in (
            ("no backend", {"FENGARDE_SESSION_BACKEND": ""}, "FENGARDE_SESSION_BACKEND is not redis"),
            ("memory backend", {"FENGARDE_SESSION_BACKEND": "memory"}, "FENGARDE_SESSION_BACKEND is not redis"),
            ("no secret", {"FENGARDE_SESSION_SECRET": ""}, "FENGARDE_SESSION_SECRET is not set"),
            ("short secret", {"FENGARDE_SESSION_SECRET": "s" * 31}, "shorter than the 32-character minimum"),
            ("secret = API key", {"FENGARDE_API_KEY": SECRET}, "must be a value of its own")):
        rc, out = start(**{**prod, **change})
        check(rc == 1 and needle in out and "SERVING" not in out, f"prod, {label}: {rc} {out[-400:]}")
        check(SECRET not in out and pw not in out, f"prod, {label}: the refusal must not print a secret")
    for label, env in (("nothing set", {}), ("variables passed empty by Compose", {
            "FENGARDE_PROFILE": "", "FENGARDE_SESSION_BACKEND": "", "FENGARDE_SESSION_SECRET": ""})):
        rc, out = start(**env)
        check(rc == 0 and "SERVING" in out, f"demo, {label}, must start as before: {rc} {out[-400:]}")
    for label, env in (("no secret", {"FENGARDE_SESSION_BACKEND": "redis"}),
                       ("an unknown backend", {"FENGARDE_SESSION_BACKEND": "reddis", "FENGARDE_SESSION_SECRET": SECRET}),
                       ("Redis away", {"FENGARDE_SESSION_BACKEND": "redis", "FENGARDE_SESSION_SECRET": SECRET, "real": True,
                                       "REDIS_URL": "redis://:hidden-password@127.0.0.1:1/0"})):
        rc, out = start(**env)
        check(rc == 1 and "shared session store cannot be used" in out and "SERVING" not in out,
              f"{label}: must refuse to start with the sentence: {rc} {out[-400:]}")
        check("hidden-password" not in out and SECRET not in out, f"{label}: the refusal must not print a secret")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] ws6 session roles: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws6 session roles: customer and role on every route, CSRF, second factor, no access without Redis or a "
          "credential, keys as before, prod refusals and demo start")
    return 0


if __name__ == "__main__":
    sys.exit(main())
