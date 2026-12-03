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

import triage_api  # noqa: E402
import mfa  # noqa: E402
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

        def broken(_name: str) -> bool:
            raise RuntimeError("user store down")

        users.is_totp_enabled = broken  # type: ignore[method-assign]
        check(_req(port, "GET", "/auth/check-admin", cookie=cookie)[0] == 403,
              "a user-store error must count as not enrolled")
    finally:
        srv.shutdown()
        os.environ.pop(ENV, None)


def main() -> None:
    for fn in (test_off_by_default, test_enforced_admin_enrolment_only, test_enforced_leaves_others_alone,
               test_fail_closed_on_store_error):
        fn()
    if FAILS:
        print(f"[FAIL] admin MFA enforcement: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] S3b admin MFA: off by default; when on, an admin without TOTP gets an enrolment-only session "
          "(403 mfa_setup_required elsewhere, auth_request gates included), the same session works after "
          "verify, others and the machine key unaffected, store errors fail closed")


if __name__ == "__main__":
    main()
