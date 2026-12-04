"""FENGARDE E3 MFA/TOTP tests.

Covers, against REAL code paths:

  1. stdlib TOTP primitive (mfa.py): generate/verify a 6-digit code at a
     fixed time, the +/-1-step clock-skew window, malformed-input fail-closed,
     and otpauth:// URI shape.
  2. user-store enable flow: provision stores a secret (inactive), verify_totp
     marks it active only on a valid code.
  3. login: once a user's TOTP is ACTIVE, /auth/login REQUIRES a valid
     `totp_code` (rejects with 401 when missing/invalid).
  3b. re-auth (2026-08-06): /auth/mfa/enable and /auth/mfa/verify require the
      acting user's own current password in the body -- a session cookie
      alone cannot touch MFA config -- and are rate-limited per username in
      their own namespace.
  3c. wrong TOTP codes count toward the per-user lockout at /auth/login exactly
      like wrong passwords, and at /auth/mfa/verify in the target's own code
      bucket (S3b c: mfa-code:<target>, locked out with 429); each count is
      cleared only after a valid code (never by a right password alone, so not
      by /auth/mfa/enable); login and MFA count in separate limiter namespaces.
  4. backward compatibility: a user who never enabled TOTP logs in with
     password alone -- byte-for-byte the pre-E3 path.

Run: python services/ws3-indexer/test_fix_mfa.py
"""
from __future__ import annotations

import json
import sys
import threading
import time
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


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _serve(store, users):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store, users_db=users))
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
            return resp.status, json.loads(resp.read().decode()), resp.headers.get("Set-Cookie")
    except urllib.error.HTTPError as e:
        err = e.read().decode()
        try:
            bodyp = json.loads(err)
        except (ValueError, json.JSONDecodeError):
            bodyp = {}
        return e.code, bodyp, e.headers.get("Set-Cookie")


def _cookie_value(set_cookie_header: str) -> str:
    return set_cookie_header.split(";")[0]


def _fresh():
    store = MemoryStore()
    store.index("alerts-acme-2026.07.16", "a1",
                {"alert_id": "a1", "tenant_id": "acme", "rule_title": "test"})
    users = UserStore(":memory:")
    users.create_user("alice", "pw-alice-1", role="analyst", tenant_id="acme")
    users.create_user("bob", "pw-bob-1", role="analyst", tenant_id="acme")
    users.create_user("root", "pw-root-1", role="admin", tenant_id="default")
    return store, users


# -- 1. TOTP primitive -------------------------------------------------------

def test_totp_generate_and_verify():
    secret = mfa.generate_secret()
    check(secret and isinstance(secret, str) and len(secret) >= 16,
          "generate_secret must return a non-empty base32 string")

    fixed = 1_700_000_000  # an exact 30s boundary
    code = mfa.generate_code(secret, at=fixed)
    check(len(code) == 6 and code.isdigit(), f"code must be 6 digits, got {code!r}")
    check(mfa.verify_code(secret, code, at=fixed), "the code must verify at its own time step")

    # Wrong code / wrong secret must not verify.
    check(not mfa.verify_code(secret, "000000", at=fixed), "a random code must fail")
    other = mfa.generate_secret()
    if other != secret:
        check(not mfa.verify_code(other, mfa.generate_code(secret, at=fixed), at=fixed),
              "the same code must fail against a different secret")


def test_totp_clock_skew_window():
    secret = mfa.generate_secret()
    at = 1_700_000_000
    # A code from one step ago and one step ahead must both pass (window=1).
    check(mfa.verify_code(secret, mfa.generate_code(secret, at=at - 30), at=at),
          "code from the previous 30s step must pass (skew tolerance)")
    check(mfa.verify_code(secret, mfa.generate_code(secret, at=at + 30), at=at),
          "code from the next 30s step must pass (skew tolerance)")
    # Two steps out must be rejected.
    check(not mfa.verify_code(secret, mfa.generate_code(secret, at=at - 60), at=at),
          "code two steps old must be rejected")


def test_totp_malformed_input_fails_closed():
    secret = mfa.generate_secret()
    real = mfa.generate_code(secret)
    check(not mfa.verify_code(secret, ""), "empty code must fail")
    check(not mfa.verify_code(secret, "12345"), "5-digit code must fail")
    check(not mfa.verify_code(secret, "1234567"), "7-digit code must fail")
    check(not mfa.verify_code(secret, "abcdef"), "non-numeric code must fail")
    check(not mfa.verify_code(secret, None), "None code must fail closed, not raise")
    check(not mfa.verify_code(secret, real + " "), "whitespace/extra chars must fail")


def test_otpauth_uri_shape():
    secret = mfa.generate_secret()
    uri = mfa.otpauth_uri(secret, label="alice", issuer="FENGARDE")
    check(uri.startswith("otpauth://totp/"), f"URI must be otpauth://totp/, got {uri}")
    check(f"secret={secret}" in uri, "URI must carry the secret param")
    check("issuer=FENGARDE" in uri, "URI must carry the issuer param")
    check("period=30" in uri and "digits=6" in uri, "URI must pin period=30&digits=6")


# -- 2. user-store enable flow ------------------------------------------------

def test_user_store_enable_then_verify_activates():
    store, users = _fresh()
    check(not users.is_totp_enabled("alice"), "a fresh account must NOT have TOTP active")

    uri = users.provision_totp("alice")  # step one: store secret (pending)
    check(uri.startswith("otpauth://totp/"), f"provision_totp must return a URI, got {uri}")
    # Secret is stored but NOT active yet.
    row = users.get_user("alice")
    check(bool(row["totp_secret"]), "provisioning must store the secret")
    check(not users.is_totp_enabled("alice"), "stored-but-unverified secret must NOT be active")

    # A wrong code must not activate and password-only login still works.
    check(not users.verify_totp("alice", "000000"), "wrong code must not activate")
    check(not users.is_totp_enabled("alice"), "wrong code must leave MFA inactive")

    # The real code (computed RFC-style against the STORED secret) activates it.
    secret = row["totp_secret"]
    good_code = mfa.generate_code(secret)
    check(users.verify_totp("alice", good_code), "valid code must verify and activate")
    check(users.is_totp_enabled("alice"), "after a valid code the account must be MFA-active")

    # Unknown user / no secret -> fail closed.
    check(not users.verify_totp("ghost", good_code), "unknown user must fail closed")


# -- 3. login requires code when TOTP active ---------------------------------

def test_login_requires_code_when_totp_enabled():
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        # Bob never enables TOTP -> login with password alone works (control).
        code_ctl, _, _ = _request(port, "POST", "/auth/login",
                                   {"username": "bob", "password": "pw-bob-1"})
        check(code_ctl == 200, f"control: no-TOTP user logs in with password alone, got {code_ctl}")

        # Alice enables TOTP and confirms it.
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        _, enable_body, _ = _request(port, "POST", "/auth/mfa/enable",
                                     {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        # Enable returns an otpauth URI carrying the secret -> derive the real code.
        uri_params = enable_body["otpauth_uri"].split("?", 1)[1]
        secret = dict(p.split("=", 1) for p in uri_params.split("&"))["secret"]
        code = mfa.generate_code(secret)
        _request(port, "POST", "/auth/mfa/verify",
                {"password": "pw-alice-1", "totp_code": code}, cookie=cookie, csrf=csrf)

        # Now: missing code -> 401; wrong code -> 401.
        code_no, _, _ = _request(port, "POST", "/auth/login",
                                  {"username": "alice", "password": "pw-alice-1"})
        check(code_no == 401, f"login without totp_code must be 401 once MFA active, got {code_no}")
        code_wrong, _, _ = _request(port, "POST", "/auth/login",
                                     {"username": "alice", "password": "pw-alice-1",
                                      "totp_code": "000000"})
        check(code_wrong == 401, f"login with a wrong totp_code must be 401, got {code_wrong}")

        # Correct code + password -> 200. Replay protection at the HTTP
        # layer: the EXACT same code that /auth/mfa/verify already consumed
        # must be rejected here too (not just silently accepted a second time).
        code_replay, _, _ = _request(port, "POST", "/auth/login",
                                     {"username": "alice", "password": "pw-alice-1",
                                      "totp_code": code})
        check(code_replay == 401,
              f"replay of the enrollment code at /auth/login must be 401, got {code_replay}")

        # A different step's code (the +30s branch below already existed) must
        # still succeed -- proves the counter is per-step, not a hard lockout.
        code_ok, body_ok, _ = _request(port, "POST", "/auth/login",
                                       {"username": "alice", "password": "pw-alice-1",
                                        "totp_code": mfa.generate_code(secret, at=time.time() + 30)})
        check(code_ok == 200, f"login with correct totp_code must succeed, got {code_ok}")
        check(body_ok.get("username") == "alice", "successful MFA login must create a session")
    finally:
        srv.shutdown(); srv.server_close()


# -- 3b. mfa/enable + mfa/verify require re-auth (2026-08-06) ----------------
# A stolen session cookie alone must NOT be enough to touch MFA config:
# enable_totp() unconditionally resets totp_active to 0, so without a
# re-auth gate, one POST /auth/mfa/enable with just the cookie would
# silently disarm an account's MFA. Both routes now require the ACTING
# user's own current password in the body.

def test_mfa_enable_requires_password_reauth():
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]

        # Cookie alone, no password in body -> rejected, MFA state untouched.
        code_none, _, _ = _request(port, "POST", "/auth/mfa/enable", {},
                                   cookie=cookie, csrf=csrf)
        check(code_none == 401,
              f"mfa/enable with no password must be 401 (cookie theft must not "
              f"be enough to touch MFA config), got {code_none}")

        # Wrong password -> also rejected.
        code_wrong, _, _ = _request(port, "POST", "/auth/mfa/enable",
                                    {"password": "not-the-password"},
                                    cookie=cookie, csrf=csrf)
        check(code_wrong == 401,
              f"mfa/enable with a wrong password must be 401, got {code_wrong}")

        check(not users.is_totp_enabled("alice"),
              "a rejected reauth must not have touched totp state")
        row = users.get_user("alice")
        check(row["totp_secret"] is None,
              "a rejected reauth must not have provisioned a secret")

        # Correct password -> succeeds and returns a provisioning URI.
        code_ok, body_ok, _ = _request(port, "POST", "/auth/mfa/enable",
                                       {"password": "pw-alice-1"},
                                       cookie=cookie, csrf=csrf)
        check(code_ok == 200 and body_ok.get("otpauth_uri", "").startswith("otpauth://"),
              f"mfa/enable with the correct password must succeed, got {code_ok} {body_ok}")
    finally:
        srv.shutdown(); srv.server_close()


def test_mfa_verify_requires_password_reauth():
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        _, enable_body, _ = _request(port, "POST", "/auth/mfa/enable",
                                     {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        uri_params = enable_body["otpauth_uri"].split("?", 1)[1]
        secret = dict(p.split("=", 1) for p in uri_params.split("&"))["secret"]
        real_code = mfa.generate_code(secret)

        # Right TOTP code, but no password -> rejected, MFA stays inactive.
        code_none, _, _ = _request(port, "POST", "/auth/mfa/verify",
                                   {"totp_code": real_code}, cookie=cookie, csrf=csrf)
        check(code_none == 401,
              f"mfa/verify with no password must be 401 even with a valid "
              f"totp_code, got {code_none}")
        check(not users.is_totp_enabled("alice"),
              "a reauth-rejected verify must not have activated MFA")

        # Right password + right code -> activates.
        code_ok, body_ok, _ = _request(port, "POST", "/auth/mfa/verify",
                                       {"password": "pw-alice-1", "totp_code": real_code},
                                       cookie=cookie, csrf=csrf)
        check(code_ok == 200 and body_ok.get("mfa_active") is True,
              f"mfa/verify with password + valid code must activate, got {code_ok} {body_ok}")
        check(users.is_totp_enabled("alice"), "MFA must be active after a successful verify")
    finally:
        srv.shutdown(); srv.server_close()


def test_mfa_reauth_rate_limited():
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]

        # LoginRateLimiter's default is 5 failures / 5min window (rbac.py).
        # Hammer mfa/enable with a wrong password past that and confirm the
        # account gets locked out of MFA re-auth (not just the last attempt
        # rejected on credentials).
        codes = []
        for _ in range(7):
            c, _, _ = _request(port, "POST", "/auth/mfa/enable",
                               {"password": "wrong"}, cookie=cookie, csrf=csrf)
            codes.append(c)
        check(all(c == 401 for c in codes), f"every failed reauth must be 401, got {codes}")

        # Even the CORRECT password is now rejected -- the reauth gate itself
        # is locked out, same posture as LoginRateLimiter on /auth/login.
        code_locked, _, _ = _request(port, "POST", "/auth/mfa/enable",
                                     {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        check(code_locked == 401,
              f"mfa reauth must stay locked out even with the correct password "
              f"once the attempt budget is exhausted, got {code_locked}")
    finally:
        srv.shutdown(); srv.server_close()


# -- 3c. TOTP guesses count toward the per-user lockout ----------------------
# The login route used to clear the per-user failure count right after the
# password check, BEFORE the TOTP check. Each request with the right password
# reset the count, so wrong codes never reached the lockout. The count is now
# cleared only after the whole login passed. Same for /auth/mfa/verify, where a
# bad code recorded no failure and the right password reset the count.

_LIMIT = 5  # LoginRateLimiter default (rbac.py): 5 failures per 5-minute window


def _activate_totp(users, username):
    """Provision + activate TOTP directly in the store, consuming the PREVIOUS
    30 s step so the current and next steps stay usable for login."""
    users.provision_totp(username)
    secret = users.get_user(username)["totp_secret"]
    check(users.verify_totp(username, mfa.generate_code(secret, at=time.time() - 30)),
          f"setup: activating {username}'s TOTP must succeed")
    return secret


def _login(port, username, password, code=None):
    body = {"username": username, "password": password}
    if code is not None:
        body["totp_code"] = code
    status, _, _ = _request(port, "POST", "/auth/login", body)
    return status


def test_login_wrong_totp_codes_lock_out_like_wrong_passwords():
    store, users = _fresh()
    secret = _activate_totp(users, "alice")
    srv, port = _serve(store, users)
    try:
        # Wrong codes with the RIGHT password, well past the limit.
        codes = [_login(port, "alice", "pw-alice-1", "000000") for _ in range(_LIMIT * 5)]
        check(all(c == 401 for c in codes), f"every wrong-code login must be 401, got {codes}")
        # Locked: the right password AND a valid fresh code are refused too.
        locked = _login(port, "alice", "pw-alice-1", mfa.generate_code(secret))
        check(locked == 401, f"after {_LIMIT * 5} wrong TOTP codes the account must be locked out, even for the "
                             f"correct code, got {locked}")
        check(users.verify_totp("alice", mfa.generate_code(secret)),
              "control: that code was valid and unused, so only the lockout refused it")

        # Parity: exactly _LIMIT wrong codes lock out exactly like _LIMIT wrong passwords (bob, no TOTP).
        store2, users2 = _fresh()
        secret2 = _activate_totp(users2, "alice")
        srv2, port2 = _serve(store2, users2)
        try:
            for _ in range(_LIMIT):
                _login(port2, "alice", "pw-alice-1", "000000")
                _login(port2, "bob", "wrong-password")
            code_alice = _login(port2, "alice", "pw-alice-1", mfa.generate_code(secret2))
            code_bob = _login(port2, "bob", "pw-bob-1")
            check(code_alice == 401 and code_bob == 401,
                  f"{_LIMIT} wrong codes must lock out like {_LIMIT} wrong passwords: alice (codes) {code_alice}, "
                  f"bob (passwords) {code_bob}")
        finally:
            srv2.shutdown(); srv2.server_close()
    finally:
        srv.shutdown(); srv.server_close()


def test_login_success_clears_count_only_after_totp():
    """Positive control: below the limit, a full login (password + valid code)
    still succeeds and clears the count, so normal users are not punished for
    earlier typos."""
    store, users = _fresh()
    secret = _activate_totp(users, "alice")
    srv, port = _serve(store, users)
    try:
        for _ in range(_LIMIT - 1):
            _login(port, "alice", "pw-alice-1", "000000")
        ok1 = _login(port, "alice", "pw-alice-1", mfa.generate_code(secret))
        check(ok1 == 200, f"{_LIMIT - 1} wrong codes stay under the limit; the full login must succeed, got {ok1}")
        for _ in range(_LIMIT - 1):
            _login(port, "alice", "pw-alice-1", "000000")
        ok2 = _login(port, "alice", "pw-alice-1", mfa.generate_code(secret, at=time.time() + 30))
        check(ok2 == 200, f"the earlier full login must have cleared the count ({_LIMIT - 1} + {_LIMIT - 1} wrong "
                          f"codes would otherwise lock out), got {ok2}")
    finally:
        srv.shutdown(); srv.server_close()


def test_mfa_verify_wrong_codes_lock_out():
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        _, enable_body, _ = _request(port, "POST", "/auth/mfa/enable",
                                     {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        uri_params = enable_body["otpauth_uri"].split("?", 1)[1]
        secret = dict(p.split("=", 1) for p in uri_params.split("&"))["secret"]

        codes = []
        for _ in range(_LIMIT * 5):
            c, _, _ = _request(port, "POST", "/auth/mfa/verify",
                               {"password": "pw-alice-1", "totp_code": "000000"}, cookie=cookie, csrf=csrf)
            codes.append(c)
        # S3b (c): the first _LIMIT wrong codes are 401; from then on the target's code bucket is locked (429).
        check(codes[:_LIMIT] == [401] * _LIMIT and all(c == 429 for c in codes[_LIMIT:]),
              f"wrong-code mfa/verify must be 401 up to the limit, then 429 (locked), got {codes}")
        locked, _, _ = _request(port, "POST", "/auth/mfa/verify",
                                {"password": "pw-alice-1", "totp_code": mfa.generate_code(secret)},
                                cookie=cookie, csrf=csrf)
        check(locked == 429, f"after {_LIMIT * 5} wrong codes mfa/verify must be locked out, even for the right "
                             f"password and code, got {locked}")
        check(not users.is_totp_enabled("alice"), "a locked-out mfa/verify must not activate MFA")
    finally:
        srv.shutdown(); srv.server_close()


def test_mfa_verify_success_clears_count():
    """Positive control for mfa/verify: under the limit, a valid code activates
    MFA and clears the count."""
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        _, enable_body, _ = _request(port, "POST", "/auth/mfa/enable",
                                     {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        uri_params = enable_body["otpauth_uri"].split("?", 1)[1]
        secret = dict(p.split("=", 1) for p in uri_params.split("&"))["secret"]
        for _ in range(_LIMIT - 1):
            _request(port, "POST", "/auth/mfa/verify",
                     {"password": "pw-alice-1", "totp_code": "000000"}, cookie=cookie, csrf=csrf)
        ok, body_ok, _ = _request(port, "POST", "/auth/mfa/verify",
                                  {"password": "pw-alice-1", "totp_code": mfa.generate_code(secret)},
                                  cookie=cookie, csrf=csrf)
        check(ok == 200 and body_ok.get("mfa_active") is True,
              f"{_LIMIT - 1} wrong codes stay under the limit; a valid code must activate, got {ok} {body_ok}")
        for _ in range(_LIMIT - 1):
            _request(port, "POST", "/auth/mfa/verify",
                     {"password": "pw-alice-1", "totp_code": "000000"}, cookie=cookie, csrf=csrf)
        # S3b (c): MFA is active now, so re-provisioning needs a current code (the verify used this step).
        again, _, _ = _request(port, "POST", "/auth/mfa/enable",
                               {"password": "pw-alice-1", "totp_code": mfa.generate_code(secret, at=time.time() + 30)},
                               cookie=cookie, csrf=csrf)
        check(again == 200, f"the successful verify must have cleared the mfa count ({_LIMIT - 1} + {_LIMIT - 1} "
                            f"wrong codes would otherwise lock out), got {again}")
    finally:
        srv.shutdown(); srv.server_close()


def _secret_of(enable_body):
    uri_params = enable_body["otpauth_uri"].split("?", 1)[1]
    return dict(p.split("=", 1) for p in uri_params.split("&"))["secret"]


def test_mfa_enable_does_not_clear_count_between_bad_codes():
    """A successful /auth/mfa/enable (right password) must not reset the MFA
    failure count: enable rounds interleaved with wrong verify codes still lock
    out at the 5th failure."""
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        rounds = []
        secret = None
        for _ in range(_LIMIT):
            c_en, en_body, _ = _request(port, "POST", "/auth/mfa/enable",
                                        {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
            if c_en == 200:
                secret = _secret_of(en_body)
            c_ver, _, _ = _request(port, "POST", "/auth/mfa/verify",
                                   {"password": "pw-alice-1", "totp_code": "000000"}, cookie=cookie, csrf=csrf)
            rounds.append((c_en, c_ver))
        check(rounds == [(200, 401)] * _LIMIT,
              f"{_LIMIT} rounds of enable (right password) + verify (wrong code) must give (200, 401) each, "
              f"got {rounds}")
        locked_en, _, _ = _request(port, "POST", "/auth/mfa/enable",
                                   {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        locked_ver, _, _ = _request(port, "POST", "/auth/mfa/verify",
                                    {"password": "pw-alice-1",
                                     "totp_code": mfa.generate_code(secret) if secret else "000000"},
                                    cookie=cookie, csrf=csrf)
        # S3b (c): wrong codes count in the target's code bucket, not the re-auth password bucket, so enable
        # (right password, nothing active to replace) still answers; verify stays locked (429).
        check(locked_en == 200 and locked_ver == 429,
              f"after {_LIMIT} wrong codes interleaved with successful enables, verify must stay locked: "
              f"enable {locked_en} (200 expected), verify with the right code {locked_ver} (429 expected)")
        check(not users.is_totp_enabled("alice"), "a locked-out verify must not activate MFA")
    finally:
        srv.shutdown(); srv.server_close()


def test_mfa_verify_valid_code_clears_reauth_password_count():
    """Wrong codes count per target (S3b c), so the only thing that clears the acting user's re-auth
    password count is a valid code at /auth/mfa/verify (a right password never does, #261)."""
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        for _ in range(_LIMIT - 1):
            _request(port, "POST", "/auth/mfa/enable", {"password": "wrong"}, cookie=cookie, csrf=csrf)
        c_en, en_body, _ = _request(port, "POST", "/auth/mfa/enable",
                                    {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        check(c_en == 200, f"{_LIMIT - 1} wrong re-auth passwords stay under the limit, got {c_en}")
        secret = _secret_of(en_body)
        ok, _, _ = _request(port, "POST", "/auth/mfa/verify",
                            {"password": "pw-alice-1", "totp_code": mfa.generate_code(secret)},
                            cookie=cookie, csrf=csrf)
        check(ok == 200, f"a valid code must activate, got {ok}")
        for _ in range(_LIMIT - 1):
            _request(port, "POST", "/auth/mfa/enable", {"password": "wrong"}, cookie=cookie, csrf=csrf)
        again, _, _ = _request(port, "POST", "/auth/mfa/enable",
                               {"password": "pw-alice-1", "totp_code": mfa.generate_code(secret, at=time.time() + 30)},
                               cookie=cookie, csrf=csrf)
        check(again == 200, f"the valid verify code must have cleared the re-auth count ({_LIMIT - 1} + "
                            f"{_LIMIT - 1} wrong passwords would otherwise lock out), got {again}")
    finally:
        srv.shutdown(); srv.server_close()


def test_login_and_mfa_limiter_namespaces_are_separate():
    """Failed logins for the username "mfa:alice" must not lock alice's MFA
    routes, and alice's MFA failures must not lock her login."""
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        _, login_body, set_cookie = _request(port, "POST", "/auth/login",
                                              {"username": "alice", "password": "pw-alice-1"})
        cookie = _cookie_value(set_cookie)
        csrf = login_body["csrf_token"]
        sprayed = [_login(port, "mfa:alice", "x") for _ in range(_LIMIT * 2)]
        check(all(c == 401 for c in sprayed), f"logins as 'mfa:alice' must fail, got {sprayed}")
        c_en, _, _ = _request(port, "POST", "/auth/mfa/enable",
                              {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        check(c_en == 200, f"failed logins as 'mfa:alice' must not lock alice's /auth/mfa/enable, got {c_en}")

        for _ in range(_LIMIT):
            _request(port, "POST", "/auth/mfa/enable", {"password": "wrong"}, cookie=cookie, csrf=csrf)
        c_locked, _, _ = _request(port, "POST", "/auth/mfa/enable",
                                  {"password": "pw-alice-1"}, cookie=cookie, csrf=csrf)
        check(c_locked == 401, f"control: {_LIMIT} wrong re-auth passwords lock alice's MFA routes, got {c_locked}")
        c_login = _login(port, "alice", "pw-alice-1")
        check(c_login == 200, f"alice's MFA lockout must not lock her login, got {c_login}")
    finally:
        srv.shutdown(); srv.server_close()


# -- 4. backward compatible when disabled ------------------------------------

def test_login_backward_compatible_totp_never_enabled():
    store, users = _fresh()
    srv, port = _serve(store, users)
    try:
        # A user who never touched MFA: password-only login identical to pre-E3.
        for uname, pwd in (("alice", "pw-alice-1"), ("bob", "pw-bob-1"), ("root", "pw-root-1")):
            code, body, set_cookie = _request(port, "POST", "/auth/login",
                                               {"username": uname, "password": pwd})
            check(code == 200, f"{uname}: login must work password-only when TOTP disabled, got {code}")
            check(bool(body.get("csrf_token")) and set_cookie,
                  f"{uname}: login response shape must be unchanged (csrf + cookie)")

        # No TOTP column leak: get_user row carries the (null) secret harmlessly.
        row = users.get_user("alice")
        check("totp_secret" in row.keys() and row["totp_secret"] is None,
              "un-provisioned user must have a NULL totp_secret")
    finally:
        srv.shutdown(); srv.server_close()


# -- Gap-hunt finding (2026-08-23): TOTP replay protection -------------------
# verify_totp() used to accept the SAME valid code every time it was
# resubmitted within its ~90s (+/-1-step) validity window -- a captured code
# (sniffed, logged, shoulder-surfed) could open a second session. Fixed via
# a per-account last-accepted-counter (users.py schema v4); these prove it.

def test_totp_replay_is_rejected():
    store, users = _fresh()
    users.provision_totp("alice")
    secret = users.get_user("alice")["totp_secret"]
    code = mfa.generate_code(secret)

    check(users.verify_totp("alice", code), "first use of a fresh code must succeed")
    check(users.is_totp_enabled("alice"), "first valid code activates MFA")
    check(not users.verify_totp("alice", code),
          "REPLAY: the exact same code must be rejected on a second submission")
    check(not users.verify_totp("alice", code),
          "a third replay attempt must also be rejected, not just the second")


def test_totp_next_step_code_still_works_after_a_replay_attempt():
    """Replay protection must reject the REUSED step, not lock the account
    out of MFA entirely -- the next genuinely new code must still work."""
    store, users = _fresh()
    users.provision_totp("bob")
    secret = users.get_user("bob")["totp_secret"]
    now = time.time()
    first_code = mfa.generate_code(secret, at=now)

    check(users.verify_totp("bob", first_code), "first code must succeed")
    check(not users.verify_totp("bob", first_code), "replay of the first code must be rejected")

    next_code = mfa.generate_code(secret, at=now + 30)  # next time-step
    check(users.verify_totp("bob", next_code),
          "a code for a LATER step the account has never used must still succeed")


def test_totp_replay_rejection_is_per_account():
    """One account's replay must not affect a different account's ability
    to use ITS OWN first code -- the counter is per-row, not global."""
    store, users = _fresh()
    users.provision_totp("alice")
    users.provision_totp("root")
    alice_secret = users.get_user("alice")["totp_secret"]
    root_secret = users.get_user("root")["totp_secret"]

    check(users.verify_totp("alice", mfa.generate_code(alice_secret)),
          "alice's first code must succeed")
    check(users.verify_totp("root", mfa.generate_code(root_secret)),
          "root's first code must independently succeed too")


def main():
    test_totp_generate_and_verify()
    test_totp_clock_skew_window()
    test_totp_malformed_input_fails_closed()
    test_otpauth_uri_shape()
    test_user_store_enable_then_verify_activates()
    test_login_requires_code_when_totp_enabled()
    test_mfa_enable_requires_password_reauth()
    test_mfa_verify_requires_password_reauth()
    test_mfa_reauth_rate_limited()
    test_login_wrong_totp_codes_lock_out_like_wrong_passwords()
    test_login_success_clears_count_only_after_totp()
    test_mfa_verify_wrong_codes_lock_out()
    test_mfa_verify_success_clears_count()
    test_mfa_enable_does_not_clear_count_between_bad_codes()
    test_mfa_verify_valid_code_clears_reauth_password_count()
    test_login_and_mfa_limiter_namespaces_are_separate()
    test_login_backward_compatible_totp_never_enabled()
    test_totp_replay_is_rejected()
    test_totp_next_step_code_still_works_after_a_replay_attempt()
    test_totp_replay_rejection_is_per_account()

    if FAILS:
        print(f"[FAIL] MFA/TOTP: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] FENGARDE E3 MFA/TOTP: stdlib generate+verify, +/-1-step skew "
          "window, fail-closed malformed input, provision->verify activation, "
          "login REQUIRES totp_code when active, enable/verify REQUIRE "
          "password reauth (rate-limited), and byte-for-byte backward "
          "compat when TOTP is disabled")


if __name__ == "__main__":
    main()
