"""What every HTTP service that accepts the console's login session must do the same way.

WS-3 issues the session (login) and WS-6 accepts it too when both use the shared Redis session store
(shared/sessions.py, FENGARDE_SESSION_BACKEND=redis). The cookie name, how the token is read, the CSRF
rule and the second-factor rule live here once, so the two services cannot drift apart.
"""
from __future__ import annotations

import hmac
import os
from http.cookies import CookieError, SimpleCookie

SESSION_COOKIE = "fengarde_session"
CSRF_HEADER = "X-CSRF-Token"

MFA_SETUP_BODY = {"error": "mfa_setup_required",
                  "detail": "this admin account must enable two-factor authentication (POST /auth/mfa/enable, "
                            "then /auth/mfa/verify) before anything else"}


def session_token(headers) -> str:
    """The session token of the request's cookie, "" when there is none (or the header is unreadable)."""
    raw = headers.get("Cookie")
    if not raw:
        return ""
    jar: SimpleCookie = SimpleCookie()
    try:
        jar.load(raw)
    except CookieError:
        return ""
    morsel = jar.get(SESSION_COOKIE)
    return morsel.value if morsel else ""


def csrf_ok(headers, session) -> bool:
    """True when the request repeats the session's own CSRF token. Compared as bytes: compare_digest
    raises on a str with non-ASCII characters, which a header may hold."""
    sent = headers.get(CSRF_HEADER) or ""
    return hmac.compare_digest(sent.encode("utf-8", "replace"), session.csrf_token.encode("utf-8"))


def admin_mfa_required() -> bool:
    """S3b (c): FENGARDE_REQUIRE_ADMIN_MFA=true forces TOTP on every admin account."""
    return os.getenv("FENGARDE_REQUIRE_ADMIN_MFA", "").strip().lower() in ("1", "true", "yes")


def second_factor_missing(session) -> bool:
    """True for an admin session that never presented a second factor while one is required."""
    return admin_mfa_required() and session.role == "admin" and not getattr(session, "mfa", False)
