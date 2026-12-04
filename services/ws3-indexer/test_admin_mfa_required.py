"""S3b (c): FENGARDE_REQUIRE_ADMIN_MFA forces TOTP on admin accounts.

What must hold, against the real HTTP handler (memory store, in-memory user store):

- setting off (default): nothing changes; an admin without TOTP uses the API normally and
  login/me report mfa_setup_required=false;
- setting on, admin without active TOTP: login succeeds and says mfa_setup_required=true;
  that session reaches only /auth/me, /auth/logout and /auth/mfa/{enable,verify} for itself;
  every other route answers 403 mfa_setup_required, including the nginx auth_request gates
  /auth/check and /auth/check-admin and the PATCH/PUT admin routes;
- after the admin verifies a TOTP code, the SAME session works (the check runs per request),
  and the next login needs the code (the existing E3 rule);
- the second factor is per SESSION: a password-only session is never upgraded when the account
  enrols elsewhere (review of #258, blocker 1). Verify ends every other session of the account,
  and a password-only session minted after enrolment stays enrolment-only; a login with a code
  is full;
- while TOTP is active, re-provisioning is refused: one's own needs a current code, another
  user's needs an explicit "reset" by a full admin; both end the target's other sessions;
- wrong enrolment codes are locked out per target (a correct password does not clear that);
- the Redis session store signs the per-session flag (a forged flag does not resolve);
- non-admin roles and machine-key callers are not affected;
- a user-store error while checking counts as "not enrolled" (fail closed).

Run: python services/ws3-indexer/test_admin_mfa_required.py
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

HERE = Path(__file__).resolve().parent
for _p in (str(HERE), str(HERE.parent), str(HERE.parent / "shared")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import time  # noqa: E402

import triage_api  # noqa: E402
import mfa  # noqa: E402
import sessions as sessions_mod  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
from shared.users import UserStore  # noqa: E402

FAILS: list[str] = []
ENV = "FENGARDE_REQUIRE_ADMIN_MFA"


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def _fresh():
    store = MemoryStore()
    store.index("alerts-acme-2026.12.03", "a1", {"alert_id": "a1", "tenant_id": "acme", "rule_title": "test"})
    users = UserStore(":memory:")
    users.create_user("root", "pw-root-1", role="admin", tenant_id="default")
    users.create_user("alice", "pw-alice-1", role="analyst", tenant_id="acme")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store, users_db=users))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1], users


def _req(port, method, path, body=None, cookie=None, csrf=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json", **(headers or {})}
    if cookie:
        h["Cookie"] = cookie
    if csrf is not None:
        h["X-CSRF-Token"] = csrf
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}"), resp.headers.get("Set-Cookie")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {}
        return e.code, parsed, e.headers.get("Set-Cookie")


def _login(port, user, pw, code=None):
    body = {"username": user, "password": pw, **({"totp_code": code} if code else {})}
    status, data, set_cookie = _req(port, "POST", "/auth/login", body)
    cookie = set_cookie.split(";")[0] if set_cookie else None
    return status, data, cookie


def _blocked(port, cookie, csrf):
    """Status of each non-enrolment route for this session."""
    return {
        "GET /alerts": _req(port, "GET", "/alerts", cookie=cookie)[0],
        "GET /auth/check": _req(port, "GET", "/auth/check", cookie=cookie)[0],
        "GET /auth/check-admin": _req(port, "GET", "/auth/check-admin", cookie=cookie)[0],
        "GET /users": _req(port, "GET", "/users", cookie=cookie)[0],
        "GET /api/v1/audit": _req(port, "GET", "/api/v1/audit", cookie=cookie)[0],
        "POST /alerts/a1/triage": _req(port, "POST", "/alerts/a1/triage", {"status": "ack"},
                                       cookie=cookie, csrf=csrf)[0],
        "POST /users": _req(port, "POST", "/users", {"username": "eve", "password": "pw-eve-123456", "role": "admin"},
                            cookie=cookie, csrf=csrf)[0],
        "PATCH /users/alice": _req(port, "PATCH", "/users/alice", {"role": "admin"}, cookie=cookie, csrf=csrf)[0],
    }


def test_off_by_default() -> None:
    os.environ.pop(ENV, None)
    srv, port, _users = _fresh()
    try:
        status, data, cookie = _login(port, "root", "pw-root-1")
        check(status == 200 and data.get("mfa_setup_required") is False, f"setting off: login flag false, got {data}")
        check(_req(port, "GET", "/auth/check-admin", cookie=cookie)[0] == 200, "setting off: admin passes check-admin")
        check(_req(port, "GET", "/users", cookie=cookie)[0] == 200, "setting off: admin lists users")
    finally:
        srv.shutdown()


def test_enforced_admin_enrolment_only() -> None:
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        status, data, cookie = _login(port, "root", "pw-root-1")
        check(status == 200, f"an admin without TOTP may still log in to enrol, got {status}")
        check(data.get("mfa_setup_required") is True, f"login must say mfa_setup_required, got {data}")
        csrf = data.get("csrf_token")
        me = _req(port, "GET", "/auth/me", cookie=cookie)
        check(me[0] == 200 and me[1].get("mfa_setup_required") is True, f"/auth/me reports the flag, got {me[:2]}")

        blocked = _blocked(port, cookie, csrf)
        check(all(code == 403 for code in blocked.values()), f"every other route must be 403, got {blocked}")
        status, body, _ = _req(port, "GET", "/alerts", cookie=cookie)
        check(body.get("error") == "mfa_setup_required", f"the 403 names the reason, got {body}")
        check(users.get_user("eve") is None, "a blocked POST /users must not create the account")
        check(users.get_user("alice")["role"] == "analyst", "a blocked PATCH must not change the role")

        # Enrolling someone else is refused while the admin is not enrolled.
        other = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1", "username": "alice"},
                     cookie=cookie, csrf=csrf)
        check(other[0] == 403, f"an enrolling admin may not set up another user's TOTP, got {other[0]}")

        # Own enrolment works with the same session.
        status, enable, _ = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1"}, cookie=cookie, csrf=csrf)
        check(status == 200, f"own enable must work, got {status} {enable}")
        secret = dict(p.split("=", 1) for p in enable["otpauth_uri"].split("?", 1)[1].split("&"))["secret"]
        status, _, _ = _req(port, "POST", "/auth/mfa/verify",
                            {"password": "pw-root-1", "totp_code": mfa.generate_code(secret)}, cookie=cookie, csrf=csrf)
        check(status == 200, f"own verify must work, got {status}")

        # The same session is now a full admin session.
        check(_req(port, "GET", "/auth/check-admin", cookie=cookie)[0] == 200, "after enrolment: check-admin 200")
        check(_req(port, "GET", "/users", cookie=cookie)[0] == 200, "after enrolment: /users 200")
        me = _req(port, "GET", "/auth/me", cookie=cookie)
        check(me[1].get("mfa_setup_required") is False, "after enrolment the flag is false")

        # And the next login needs the code (E3), with the flag false.
        check(_login(port, "root", "pw-root-1")[0] == 401, "after enrolment a login without code is 401")

        # Logout stays reachable for an enrolling admin.
        users.create_user("root2", "pw-root2-1", role="admin", tenant_id="default")
        _s, d2, c2 = _login(port, "root2", "pw-root2-1")
        check(d2.get("mfa_setup_required") is True, "a second admin is also enrolment-only")
        check(_req(port, "POST", "/auth/logout", {}, cookie=c2, csrf=d2.get("csrf_token"))[0] == 200,
              "logout works while enrolling")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


def test_enforced_leaves_others_alone() -> None:
    os.environ[ENV] = "true"
    os.environ["FENGARDE_API_KEY"] = "test-only-machine-key-0123456789"
    srv, port, _users = _fresh()
    try:
        status, data, cookie = _login(port, "alice", "pw-alice-1")
        check(status == 200 and data.get("mfa_setup_required") is False, f"an analyst is not affected, got {data}")
        check(_req(port, "GET", "/auth/check", cookie=cookie)[0] == 200, "analyst session passes /auth/check")
        key = {"X-Api-Key": "test-only-machine-key-0123456789"}
        check(_req(port, "GET", "/auth/check-admin", headers=key)[0] == 200, "the machine key is not affected")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)
        os.environ.pop("FENGARDE_API_KEY", None)


def test_fail_closed_on_store_error() -> None:
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        _s, data, cookie = _login(port, "root", "pw-root-1")
        _enrol(port, cookie, data.get("csrf_token"), "pw-root-1")
        check(_req(port, "GET", "/auth/check-admin", cookie=cookie)[0] == 200, "setup: a full admin session")

        def broken(_name: str) -> bool:
            raise RuntimeError("user store down")

        users.is_totp_enabled = broken  # type: ignore[method-assign]
        check(_req(port, "GET", "/auth/check-admin", cookie=cookie)[0] == 403,
              "a user-store error must count as not enrolled, even for a session that presented a code")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


def test_enable_fails_closed_on_store_error() -> None:
    """Re-review of #258 (SF-A): one failed is_totp_enabled at enable must not read as "no TOTP"."""
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        _s, data, cookie = _login(port, "root", "pw-root-1")
        csrf = data.get("csrf_token")
        secret = _enrol(port, cookie, csrf, "pw-root-1")
        _s, _d, other = _login(port, "root", "pw-root-1", mfa.generate_code(secret, at=time.time() + 30))
        check(_req(port, "GET", "/users", cookie=other)[0] == 200, "setup: a second full admin session")
        real = users.is_totp_enabled
        calls = {"n": 0}

        def flaky(name: str) -> bool:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("user store hiccup")
            return real(name)

        users.is_totp_enabled = flaky  # type: ignore[method-assign]
        status = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1"}, cookie=cookie, csrf=csrf)[0]
        users.is_totp_enabled = real  # type: ignore[method-assign]
        check(calls["n"] >= 1, "setup: the store was asked")
        check(status == 503, f"enable on a store error: 503 (fail closed), got {status}")
        check(users.is_totp_enabled("root"), "the active TOTP stays active")
        check(_req(port, "GET", "/users", cookie=other)[0] == 200, "the account's other sessions are not ended")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


def _enrol(port, cookie, csrf, password, username=None, at=None):
    """enable + verify; returns the secret."""
    body = {"password": password, **({"username": username} if username else {})}
    status, enable, _ = _req(port, "POST", "/auth/mfa/enable", body, cookie=cookie, csrf=csrf)
    check(status == 200, f"enable for {username or 'self'}: {status} {enable}")
    secret = dict(p.split("=", 1) for p in enable["otpauth_uri"].split("?", 1)[1].split("&"))["secret"]
    status, out, _ = _req(port, "POST", "/auth/mfa/verify",
                          {**body, "totp_code": mfa.generate_code(secret, at=at)}, cookie=cookie, csrf=csrf)
    check(status == 200, f"verify for {username or 'self'}: {status} {out}")
    return secret


def _cookie_for(srv, username: str, role: str = "admin", mfa_flag: bool = False) -> str:
    """A session minted straight in the handler's store (what a login without a code produces)."""
    tok = srv.RequestHandlerClass._deps.sessions.create(username, role, "default", mfa=mfa_flag)
    return f"{triage_api._SESSION_COOKIE}={tok}"


def test_password_session_not_upgraded() -> None:
    """Blocker 1 of the #258 review: an attacker's password-only session opened before enrolment
    must not become a full admin session when the real admin enrols."""
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        _s, d1, attacker = _login(port, "root", "pw-root-1")
        _s, d2, admin = _login(port, "root", "pw-root-1")
        check(d1.get("mfa_setup_required") and d2.get("mfa_setup_required"), "both start enrolment-only")
        check(_req(port, "GET", "/auth/me", cookie=admin)[1].get("mfa_active") is False, "/auth/me: TOTP not active yet")
        secret = _enrol(port, admin, d2.get("csrf_token"), "pw-root-1")
        check(_req(port, "GET", "/users", cookie=admin)[0] == 200, "the session that verified is full")
        check(_req(port, "GET", "/auth/me", cookie=admin)[1].get("mfa_active") is True, "/auth/me: TOTP active")
        # the attacker's session: ended, and in no case a full admin
        check(_req(port, "GET", "/auth/me", cookie=attacker)[0] == 401, "verify ends the account's other sessions")
        for path in ("/users", "/auth/check-admin"):
            check(_req(port, "GET", path, cookie=attacker)[0] in (401, 403), f"attacker session must not reach {path}")
        status = _req(port, "POST", "/users", {"username": "eve", "password": "pw-eve-123456", "role": "admin"},
                      cookie=attacker, csrf=d1.get("csrf_token"))[0]
        check(status != 201 and users.get_user("eve") is None, f"attacker must not create an admin, got {status}")
        # an attacker who logs in between the admin's enable and verify: ended by the verify
        users.create_user("root3", "pw-root3-1", role="admin", tenant_id="default")
        _s, d4, admin3 = _login(port, "root3", "pw-root3-1")
        csrf3 = d4.get("csrf_token")
        _s, enable, _ = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root3-1"}, cookie=admin3, csrf=csrf3)
        secret3 = dict(p.split("=", 1) for p in enable["otpauth_uri"].split("?", 1)[1].split("&"))["secret"]
        _s, _d, late = _login(port, "root3", "pw-root3-1")
        check(_req(port, "GET", "/auth/me", cookie=late)[0] == 200, "setup: a session opened between enable and verify")
        check(_req(port, "POST", "/auth/mfa/verify", {"password": "pw-root3-1", "totp_code": mfa.generate_code(secret3)},
                   cookie=admin3, csrf=csrf3)[0] == 200, "setup: root3 verifies")
        check(_req(port, "GET", "/auth/me", cookie=late)[0] == 401, "verify ends a session opened after the enable")
        # per session, independent of the invalidation: a password-only session minted after enrolment
        pw_only = _cookie_for(srv, "root")
        blocked = _blocked(port, pw_only, None)
        check(all(code == 403 for code in blocked.values()),
              f"a password-only admin session stays enrolment-only while TOTP is active, got {blocked}")
        check(_req(port, "GET", "/auth/me", cookie=pw_only)[1].get("mfa_setup_required") is True,
              "/auth/me says so for that session")
        # a login that presents the code is full
        status, d3, full = _login(port, "root", "pw-root-1", mfa.generate_code(secret, at=time.time() + 30))
        check(status == 200 and d3.get("mfa_setup_required") is False, f"login with a code: {status} {d3}")
        check(_req(port, "GET", "/users", cookie=full)[0] == 200, "a login with a code gives a full admin session")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


def test_reprovision_while_active() -> None:
    """Should-fix 3 of the #258 review: re-provisioning switched an active TOTP off."""
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        users.create_user("root2", "pw-root2-1", role="admin", tenant_id="default")
        _s, d, s1 = _login(port, "root", "pw-root-1")
        csrf = d.get("csrf_token")
        secret = _enrol(port, s1, csrf, "pw-root-1")
        _s, d2, s2 = _login(port, "root2", "pw-root2-1")
        _enrol(port, s2, d2.get("csrf_token"), "pw-root2-1")
        check(_req(port, "GET", "/users", cookie=s2)[0] == 200, "setup: root2 full")

        own = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1"}, cookie=s1, csrf=csrf)
        check(own[0] == 409 and users.is_totp_enabled("root"), f"own re-provision without a code: 409, got {own[:2]}")
        own = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1", "totp_code": "000000"}, cookie=s1, csrf=csrf)
        check(own[0] == 409 and users.is_totp_enabled("root"), f"own re-provision with a wrong code: 409, got {own[0]}")

        other = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1", "username": "root2"}, cookie=s1, csrf=csrf)
        check(other[0] == 409 and users.is_totp_enabled("root2"), f"another admin's active TOTP: 409, got {other[:2]}")
        check(_req(port, "GET", "/users", cookie=s2)[0] == 200, "root2 unaffected by the refused attempt")
        reset = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1", "username": "root2", "reset": True},
                     cookie=s1, csrf=csrf)
        check(reset[0] == 200 and not users.is_totp_enabled("root2"), f"explicit reset works: {reset[:2]}")
        check(_req(port, "GET", "/auth/me", cookie=s2)[0] == 401, "a reset ends the target's sessions")
        entries = srv.RequestHandlerClass._deps.audit.recent(50)
        check(any(e.get("action") == "mfa_reset" or e.get("event") == "mfa_reset" for e in entries),
              "the reset is audited as mfa_reset")

        own = _req(port, "POST", "/auth/mfa/enable",
                   {"password": "pw-root-1", "totp_code": mfa.generate_code(secret, at=time.time() + 30)},
                   cookie=s1, csrf=csrf)
        check(own[0] == 200, f"own re-provision with a current code works, got {own[:2]}")
        check(_req(port, "GET", "/users", cookie=s1)[0] == 403,
              "until the new code verifies, the session is enrolment-only again")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


def test_enrolment_code_lockout() -> None:
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        _s, d, s1 = _login(port, "root", "pw-root-1")
        csrf = d.get("csrf_token")
        status, enable, _ = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1"}, cookie=s1, csrf=csrf)
        secret = dict(p.split("=", 1) for p in enable["otpauth_uri"].split("?", 1)[1].split("&"))["secret"]
        codes = []
        for _ in range(10):
            codes.append(_req(port, "POST", "/auth/mfa/verify", {"password": "pw-root-1", "totp_code": "000000"},
                              cookie=s1, csrf=csrf)[0])
            if codes[-1] == 429:
                break
        check(codes[-1] == 429 and len(codes) <= 6, f"wrong enrolment codes must lock out, got {codes}")
        right = _req(port, "POST", "/auth/mfa/verify", {"password": "pw-root-1", "totp_code": mfa.generate_code(secret)},
                     cookie=s1, csrf=csrf)
        check(right[0] == 429 and not users.is_totp_enabled("root"), f"locked out even with the right code: {right[0]}")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


_LIMIT = 5  # LoginRateLimiter default (rbac.py): 5 failures per 5-minute window


def test_replace_code_throttle() -> None:
    """#258 security review (should-fix): replacing an ACTIVE TOTP with a code is throttled per target.
    _LIMIT wrong current codes lock the replace path (429), the right code is refused too, and the
    active TOTP stays as it was."""
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        _s, d, s1 = _login(port, "root", "pw-root-1")
        csrf = d.get("csrf_token")
        secret = _enrol(port, s1, csrf, "pw-root-1")
        before = users.get_user("root")["totp_secret"]
        wrong = [_req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1", "totp_code": "000000"},
                      cookie=s1, csrf=csrf)[0] for _ in range(_LIMIT)]
        check(wrong == [409] * _LIMIT, f"{_LIMIT} wrong replace codes: 409 each, got {wrong}")
        locked = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1", "totp_code": "000000"},
                      cookie=s1, csrf=csrf)[0]
        check(locked == 429, f"after {_LIMIT} wrong replace codes the replace path is locked: 429, got {locked}")
        right = _req(port, "POST", "/auth/mfa/enable",
                     {"password": "pw-root-1", "totp_code": mfa.generate_code(secret, at=time.time() + 30)},
                     cookie=s1, csrf=csrf)[0]
        check(right == 429, f"locked out even with the right code: 429, got {right}")
        check(users.is_totp_enabled("root") and users.get_user("root")["totp_secret"] == before,
              "a locked replace leaves the active TOTP active and unchanged")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


def test_code_bucket_keyed_by_target() -> None:
    """#258 security review (N8): wrong codes an admin sends for another user's enrolment count in
    that user's code bucket, not the admin's own."""
    os.environ[ENV] = "true"
    srv, port, users = _fresh()
    try:
        _s, d, s1 = _login(port, "root", "pw-root-1")
        csrf = d.get("csrf_token")
        root_secret = _enrol(port, s1, csrf, "pw-root-1")
        status, enable, _ = _req(port, "POST", "/auth/mfa/enable", {"password": "pw-root-1", "username": "alice"},
                                 cookie=s1, csrf=csrf)
        check(status == 200, f"setup: root provisions alice's TOTP, got {status} {enable}")
        alice_secret = dict(p.split("=", 1) for p in enable["otpauth_uri"].split("?", 1)[1].split("&"))["secret"]
        codes = [_req(port, "POST", "/auth/mfa/verify",
                      {"password": "pw-root-1", "username": "alice", "totp_code": "000000"},
                      cookie=s1, csrf=csrf)[0] for _ in range(_LIMIT + 1)]
        check(codes == [401] * _LIMIT + [429], f"root's wrong codes for alice: 401 x {_LIMIT}, then 429, got {codes}")
        _s, da, sa = _login(port, "alice", "pw-alice-1")
        own = _req(port, "POST", "/auth/mfa/verify", {"password": "pw-alice-1", "totp_code": mfa.generate_code(alice_secret)},
                   cookie=sa, csrf=da.get("csrf_token"))[0]
        check(own == 429 and not users.is_totp_enabled("alice"),
              f"alice's own verify is locked by the codes sent for her (bucket keyed by target): 429, got {own}")
        mine = _req(port, "POST", "/auth/mfa/enable",
                    {"password": "pw-root-1", "totp_code": mfa.generate_code(root_secret, at=time.time() + 30)},
                    cookie=s1, csrf=csrf)[0]
        check(mine == 200, f"root's own code bucket is untouched: replacing its own TOTP with a current code works, got {mine}")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


class _FakeRedis:
    """Just the calls RedisSessionStore makes (no fakeredis dependency)."""

    def __init__(self):
        self.h: dict[str, dict[str, str]] = {}

    def hset(self, key, mapping):
        self.h.setdefault(key, {}).update({k: str(v) for k, v in mapping.items()})

    def hgetall(self, key):
        return dict(self.h.get(key, {}))

    def hget(self, key, field):
        return self.h.get(key, {}).get(field)

    def delete(self, key):
        self.h.pop(key, None)

    def expire(self, key, ttl):
        return True

    def scan_iter(self, match="*", count=100):
        prefix = match.rstrip("*")
        return [k for k in list(self.h) if k.startswith(prefix)]

    def pipeline(self):
        return self

    def execute(self):
        return []

    def eval(self, script, numkeys, key, old_sig, new_sig):
        """Only mark_mfa's compare-and-set (sessions._MARK_MFA_LUA), run as one step like Redis does."""
        assert script == sessions_mod._MARK_MFA_LUA and numkeys == 1
        row = self.h.get(key)
        if row is None or row.get("sig") != old_sig:
            return 0
        row.update({"mfa": "1", "sig": new_sig})
        return 1


class _DeletedMidway(_FakeRedis):
    """A logout or invalidate_user lands between mark_mfa's read and its write."""

    def hgetall(self, key):
        data = super().hgetall(key)
        self.h.pop(key, None)
        return data


def test_redis_store_flag() -> None:
    saved = os.environ.get("FENGARDE_SESSION_SECRET")
    os.environ["FENGARDE_SESSION_SECRET"] = "test-only-session-secret"
    try:
        st = object.__new__(sessions_mod.RedisSessionStore)
        st.ttl_s, st.r = 3600, _FakeRedis()
        a = st.create("root", "admin", "default")
        b = st.create("root", "admin", "default", mfa=True)
        c = st.create("alice", "analyst", "acme")
        check(st.resolve(a).mfa is False and st.resolve(b).mfa is True, "redis: create stores the flag")
        check(st.mark_mfa(a) and st.resolve(a).mfa is True, "redis: mark_mfa sets it and re-signs the row")
        race = object.__new__(sessions_mod.RedisSessionStore)
        race.ttl_s, race.r = 3600, _DeletedMidway()
        gone = race.create("root", "admin", "default")
        check(not race.mark_mfa(gone) and not race.r.h,
              "redis: a row deleted while mark_mfa runs is not brought back (N1)")
        key = sessions_mod._REDIS_KEY_PREFIX + c
        st.r.h[key]["mfa"] = "1"
        check(st.resolve(c) is None, "redis: a flag written without the key does not resolve")
        legacy = {k: v for k, v in st.r.h[sessions_mod._REDIS_KEY_PREFIX + b].items() if k not in ("mfa", "sig")}
        legacy["sig"] = sessions_mod._sign(legacy)
        st.r.h[sessions_mod._REDIS_KEY_PREFIX + "legacy"] = legacy
        check(st.resolve("legacy").mfa is False, "redis: a row from before the flag is password-only")
        n = st.invalidate_user("root", keep=a)
        check(n == 2 and st.resolve(a) is not None and st.resolve(b) is None and st.resolve("legacy") is None,
              f"redis: invalidate_user ends the others, keeps one (ended {n})")
        mem = sessions_mod.SessionStore()
        x, y = mem.create("root", "admin", "default"), mem.create("root", "admin", "default")
        check(mem.mark_mfa(x) and mem.resolve(x).mfa and not mem.resolve(y).mfa, "memory: mark_mfa is per token")
        check(mem.invalidate_user("root", keep=x) == 1 and mem.resolve(y) is None, "memory: invalidate_user")
    finally:
        if saved is None:
            os.environ.pop("FENGARDE_SESSION_SECRET", None)
        else:
            os.environ["FENGARDE_SESSION_SECRET"] = saved


def main() -> None:
    for fn in (test_off_by_default, test_enforced_admin_enrolment_only, test_enforced_leaves_others_alone,
               test_fail_closed_on_store_error, test_enable_fails_closed_on_store_error,
               test_password_session_not_upgraded, test_reprovision_while_active,
               test_enrolment_code_lockout, test_replace_code_throttle, test_code_bucket_keyed_by_target,
               test_redis_store_flag):
        fn()
    if FAILS:
        print(f"[FAIL] admin MFA enforcement: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] S3b admin MFA: off by default; when on, an admin without TOTP gets an enrolment-only session "
          "(403 mfa_setup_required elsewhere, auth_request gates included), the session that verified works, "
          "the second factor is per session (a password-only session is never upgraded; verify ends the "
          "others), re-provisioning an active TOTP needs a code or an explicit reset, wrong enrolment and "
          "replace codes lock out per target, others and the machine key unaffected, store errors fail closed")


if __name__ == "__main__":
    main()
