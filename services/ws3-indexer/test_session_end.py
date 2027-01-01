"""A change of an account ends its open sessions (INTERFACE.md, admin routes), in both session stores.

Every case runs over real HTTP with the in-process store and with RedisSessionStore on the test kit's Redis. A
session has ended when the store no longer knows it: another service on the same store has nothing else to go by.

Run: python services/ws3-indexer/test_session_end.py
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
from typing import Any, cast

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
os.environ["FENGARDE_SESSION_SECRET"] = "test-only-session-secret-0123456789abcdef"

from storage.memory import MemoryStore  # noqa: E402
from shared.rbac import LoginRateLimiter  # noqa: E402
from shared.sessions import RedisSessionStore, SessionStore  # noqa: E402
from shared.testkit_redis import FakeSessionRedis  # noqa: E402
from shared import mfa, users as users_mod  # noqa: E402
from shared.users import UserStore  # noqa: E402
import triage_api  # noqa: E402

users_mod._SCRYPT_N = 2 ** 4      # the strength of the hash is not tested here, and every case logs in

PASSWORDS = {"root": "root-password-123", "ana": "ana-password-1234", "rob": "rob-password-1234"}
NEW_PASSWORD = "another-password-1"
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class _Audit:
    def __init__(self):
        self.entries: list[tuple[str, dict]] = []

    def record(self, event, actor, tenant_id=None, detail=None):
        self.entries.append((event, detail or {}))


def _redis_store() -> RedisSessionStore:
    st = object.__new__(RedisSessionStore)
    st.ttl_s, st.r = 3600, FakeSessionRedis()
    return st


class World:
    def __init__(self, store_name: str):
        self.sessions = SessionStore() if store_name == "memory" else _redis_store()
        self.users = UserStore(":memory:")
        for name, role, tenant in (("root", "admin", "default"), ("ana", "analyst", "acme"), ("rob", "read_only", "acme")):
            self.users.create_user(name, PASSWORDS[name], role=role, tenant_id=tenant)
        self.audit, self.store, self.limiter = _Audit(), MemoryStore(), LoginRateLimiter()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(
            self.store, users_db=self.users, sessions=self.sessions, rate_limiter=self.limiter,
            audit_log=cast(Any, self.audit)))
        threading.Thread(target=self.srv.serve_forever, args=(0.01,), daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()

    def call(self, method: str, path: str, who: dict | None = None, body: dict | None = None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode(), headers={
                                         "Content-Type": "application/json",
                                         **{k: v for k, v in (who or {}).items() if k != "token"}})
        for attempt in range(5):
            try:
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return r.status, json.loads(r.read()), r.headers
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read()), e.headers
            except (urllib.error.URLError, ConnectionError) as e:
                # WS-3 refuses some requests without reading the body; Windows may then drop the answer.
                if attempt == 4 or not isinstance(getattr(e, "reason", e), ConnectionError):
                    raise
        raise AssertionError("unreachable")

    def login(self, name: str, password: str = "") -> dict:
        code, body, headers = self.call("POST", "/auth/login", body={"username": name, "password": password or PASSWORDS[name]})
        assert code == 200, (code, body)
        cookie = headers["Set-Cookie"].split(";")[0]
        return {"Cookie": cookie, "X-CSRF-Token": body["csrf_token"], "token": cookie.split("=", 1)[1]}

    def open(self, who: dict) -> bool:
        """Asks the store, not WS-3: WS-3 compares some fields with the account on every request."""
        return self.sessions.resolve(who["token"]) is not None

    def set_account(self, name: str, column: str, value) -> None:
        """A change made in the user database itself, past every route."""
        with self.users._write_lock:
            self.users.db.execute(f"UPDATE users SET {column} = ? WHERE username = ?", (value, name))
            self.users.db.commit()


CHANGES = {"password": {"password": NEW_PASSWORD}, "role": {"role": "read_only"}, "disabled": {"disabled": True}}


def test_a_change_by_an_admin_ends_every_session_of_the_account(store):
    for label, change in CHANGES.items():
        with World(store) as w:
            root, rob, first, second = w.login("root"), w.login("rob"), w.login("ana"), w.login("ana")
            code, body, _ = w.call("PATCH", "/users/ana", root, change)
            check(code == 200, f"{store}/{label}: PATCH {code} {body}")
            check(not w.open(first) and not w.open(second), f"{store}/{label}: both sessions of the account must end")
            check(w.call("GET", "/auth/me", first)[0] == 401, f"{store}/{label}: the ended session must get 401")
            check(w.open(root) and w.open(rob), f"{store}/{label}: sessions of other accounts go on")
            detail = [d for e, d in w.audit.entries if e == "user_update"][-1]
            check(detail.get("sessions_ended") == 2, f"{store}/{label}: the audit entry counts the ended sessions: {detail}")


def test_a_change_that_is_taken_back_leaves_no_session_open(store):
    for label, there, back in (("role", {"role": "read_only"}, {"role": "analyst"}),
                               ("disabled", {"disabled": True}, {"disabled": False})):
        with World(store) as w:
            root, ana = w.login("root"), w.login("ana")
            for change in (there, back):
                check(w.call("PATCH", "/users/ana", root, change)[0] == 200, f"{store}/{label}: PATCH")
            check(w.call("GET", "/auth/me", ana)[0] == 401, f"{store}/{label}: changed and changed back: the session has ended")


def test_the_own_password_keeps_only_the_session_in_use(store):
    with World(store) as w:
        here, there = w.login("root"), w.login("root")
        code, body, _ = w.call("PATCH", "/users/root", here, {"password": NEW_PASSWORD})
        check(code == 200, f"{store}: own password: PATCH {code} {body}")
        check(w.open(here) and w.call("GET", "/users", here)[0] == 200, f"{store}: the session in use stays")
        check(not w.open(there), f"{store}: the other session of the same admin must end")
        check(w.open(w.login("root", NEW_PASSWORD)), f"{store}: the new password works")
        w.users.create_user("root2", NEW_PASSWORD, role="admin", tenant_id="default")
        check(w.call("PATCH", "/users/root", here, {"role": "analyst"})[0] == 200 and not w.open(here),
              f"{store}: an admin who gives up the role loses the session in use too")


def test_a_second_factor_change_ends_the_other_sessions(store):
    with World(store) as w:
        here, there, ana = w.login("root"), w.login("root"), w.login("ana")
        code, body, _ = w.call("POST", "/auth/mfa/enable", here, {"password": PASSWORDS["root"]})
        check(code == 200 and w.open(here) and not w.open(there), f"{store}: own second factor: only the session in use stays")
        w.users.provision_totp("ana")
        w.set_account("ana", "totp_active", 1)
        code, body, _ = w.call("POST", "/auth/mfa/enable", here, {"password": PASSWORDS["root"], "username": "ana", "reset": True})
        check(code == 200 and not w.open(ana), f"{store}: a reset by an admin ends the user's session: {code} {body}")


def test_an_admin_who_disables_the_own_account_keeps_no_session(store):
    with World(store) as w:
        w.users.create_user("root2", NEW_PASSWORD, role="admin", tenant_id="default")
        here = w.login("root")
        code = w.call("PATCH", "/users/root", here, {"disabled": True})[0]
        check(code == 200 and not w.open(here), f"{store}: disabled the own account: the session in use must end, {code}")


def _authenticator(w: World, name: str) -> str:
    """An active second factor; returns its secret."""
    secret = mfa.generate_secret()
    w.users.enable_totp(name, secret)
    w.set_account(name, "totp_active", 1)
    return secret


def test_a_login_with_the_authenticator_that_was_just_reset(store):
    """The reset comes after WS-3 read the old secret, or after it accepted the code."""
    for when in ("code compared", "code accepted", "before the session"):
        with World(store) as w:
            secret = _authenticator(w, "ana")
            owner: Any
            owner, name = {"code compared": (users_mod._mfa, "verify_code_returning_counter"),
                           "code accepted": (w.users, "verify_totp"), "before the session": (w.sessions, "create")}[when]
            real = getattr(owner, name)

            def then_reset(*a, **kw):
                setattr(owner, name, real)
                result = None if when == "before the session" else real(*a, **kw)
                w.users.provision_totp("ana")
                w.sessions.invalidate_user("ana")
                if when == "before the session":      # and the user has set up the new one already
                    w.set_account("ana", "totp_active", 1)
                    return real(*a, **kw)
                return result
            setattr(owner, name, then_reset)
            try:
                code, _, headers = w.call("POST", "/auth/login", body={
                    "username": "ana", "password": PASSWORDS["ana"], "totp_code": mfa.generate_code(secret)})
            finally:
                setattr(owner, name, real)
            check(code == 401 and not headers.get("Set-Cookie") and w.sessions.count() == 0,
                  f"{store}/{when}: the old authenticator must give no session: {code}")
            check(when == "before the session" or not w.users.is_totp_enabled("ana"),
                  f"{store}/{when}: the new secret is active only after a code from it")
    w2 = UserStore(":memory:")
    w2.create_user("ana", NEW_PASSWORD, role="analyst", tenant_id="acme")
    secret = mfa.generate_secret()
    w2.enable_totp("ana", secret)
    real = users_mod._mfa.verify_code_returning_counter

    def other_secret(*a):
        w2.provision_totp("ana")
        return real(*a)
    users_mod._mfa.verify_code_returning_counter = other_secret
    try:
        check(not w2.confirm_totp("ana", mfa.generate_code(secret)) and not w2.is_totp_enabled("ana"),
              "confirm_totp: a code of the former secret must not activate the new one")
    finally:
        users_mod._mfa.verify_code_returning_counter = real


def test_another_customer_in_the_user_database_ends_the_session(store):
    """No route moves an account to another customer; the session must not go on with the former one."""
    with World(store) as w:
        ana = w.login("ana")
        w.set_account("ana", "tenant_id", "globex")
        check(w.call("GET", "/auth/me", ana)[0] == 401 and not w.open(ana), f"{store}: the session of the former customer must end")
        check(w.call("GET", "/auth/me", w.login("ana"))[1].get("tenant_id") == "globex", f"{store}: a new login has the new customer")


def test_no_session_from_a_login_that_the_change_overtook(store):
    """The account changes after the password check and before the session exists."""
    for column, value in (("password_hash", "scrypt$other"), ("role", "read_only"), ("disabled", 1), ("tenant_id", "globex"),
                          ("totp_active", 1)):
        with World(store) as w:
            real = w.sessions.create

            def create(*a, **kw):
                w.set_account("ana", column, value)
                w.sessions.invalidate_user("ana")
                return real(*a, **kw)
            w.sessions.create = create
            code, _, headers = w.call("POST", "/auth/login", body={"username": "ana", "password": PASSWORDS["ana"]})
            check(code == 401 and not headers.get("Set-Cookie"), f"{store}/{column}: the login must fail, got {code}")
            check(w.sessions.count() == 0, f"{store}/{column}: no session may be left in the store")


def test_sessions_that_could_not_be_ended_are_reported(store):
    with World(store) as w:
        root, ana = w.login("root"), w.login("ana")
        real = w.sessions.invalidate_user

        def away(*a, **kw):
            raise ConnectionError("store away")
        w.sessions.invalidate_user = away
        code, body, _ = w.call("PATCH", "/users/ana", root, {"password": NEW_PASSWORD})
        check(code == 503 and "send the same change again" in body.get("error", ""), f"{store}: must not answer 200: {code} {body}")
        w.sessions.invalidate_user = real
        check(w.call("PATCH", "/users/ana", root, {"password": NEW_PASSWORD})[0] == 200 and not w.open(ana),
              f"{store}: the repeated change ends the session")


def test_a_second_factor_change_that_could_not_end_the_sessions(store):
    """enable and reset can be repeated: 503. verify used up its code: 200 with a warning."""
    for name, extra in (("root", {}), ("ana", {"username": "ana", "reset": True})):
        with World(store) as w:
            here, other = w.login("root"), w.login(name)
            if name == "ana":
                _authenticator(w, "ana")
            body = {"password": PASSWORDS["root"], **extra}
            real = w.sessions.invalidate_user

            def away(*a, **kw):
                raise ConnectionError("store away")
            w.sessions.invalidate_user = away
            code, answer, _ = w.call("POST", "/auth/mfa/enable", here, body)
            check(code == 503 and "send the same request again" in answer.get("error", "") and "otpauth_uri" not in answer,
                  f"{store}/{name}: must not answer 200: {code}")
            w.sessions.invalidate_user = real
            code, answer, _ = w.call("POST", "/auth/mfa/enable", here, body)
            check(code == 200 and not w.open(other) and w.open(here), f"{store}/{name}: the repeated request ends the session: {code}")
            row = w.users.get_user(name)
            assert row is not None
            verify = {"password": PASSWORDS["root"], "username": name, "totp_code": mfa.generate_code(row["totp_secret"])}
            w.sessions.invalidate_user = away
            code, answer, _ = w.call("POST", "/auth/mfa/verify", here, verify)
            check(code == 200 and answer.get("mfa_active") is True and "could not be ended" in answer.get("warning", ""),
                  f"{store}/{name}: verify must say that sessions go on: {code} {answer}")
            entry = [d for e, d in w.audit.entries if e == "mfa_verify_success"][-1]
            check(entry.get("sessions_ended") == -1, f"{store}/{name}: the audit entry says it too: {entry}")


def test_a_session_store_that_is_away_logs_nobody_out(store):
    with World(store) as w:
        ana = w.login("ana")
        real = w.sessions.resolve

        def away(*a):
            raise ConnectionError("store away")
        w.sessions.resolve = away
        check(w.call("GET", "/auth/me", ana)[0] == 503, f"{store}: /auth/me: nobody knows, so not 401")
        check(w.call("GET", "/rules", ana)[0] == 401, f"{store}: no other route opens without an answer of the store")
        check(w.call("GET", "/auth/me")[0] == 401, f"{store}: no cookie, no question")
        w.sessions.resolve = real
        check(w.call("GET", "/auth/me", ana)[0] == 200, f"{store}: the session goes on afterwards")


def test_a_refused_change_ends_nothing(store):
    with World(store) as w:
        root, ana = w.login("root"), w.login("ana")
        for path, who, body, want in (("/users/ana", root, {"password": "short"}, 400),
                                      ("/users/nobody", root, {"role": "analyst"}, 404),
                                      ("/users/root", root, {"disabled": True}, 409),
                                      ("/users/root", ana, {"password": NEW_PASSWORD}, 404)):
            code = w.call("PATCH", path, who, body)[0]
            check(code == want and w.open(root) and w.open(ana),
                  f"{store}: {path} {sorted(body)}: {code}, want {want}, sessions go on")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            for store in ("memory", "redis"):
                fn(store)
    if FAILS:
        print(f"[FAIL] session end: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] session end: a new password, role, second factor or customer and a disabled account end the open "
          "sessions in both stores; the own session stays on an own password change; a failure is reported")
    return 0


if __name__ == "__main__":
    sys.exit(main())
