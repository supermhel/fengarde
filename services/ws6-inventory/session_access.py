"""WS-6: the console's login session as a second credential next to the API key (roadmap C11, ADR-014).

WS-6 has no users and holds nothing that could make or read a session. For a request without an API key it asks
WS-3, ``GET /auth/me`` at the fixed address WS3_AUTH_URL, who the caller is, and takes role, customer and CSRF token
from that answer only. Nothing is cached: an account that is blocked, logged out or given another role is refused on
its next request. Before a write WS-3 is asked again once the body is there, which can be long after the headers.
Any answer other than a complete identity or a plain "not logged in" ends in 503, never in data.

This is the one place where WS-6 calls another service (tools/test_bus_only_coupling.py names it). The cookie goes
to that address and nowhere else: http.client follows no redirect and uses no proxy from the environment, and no log
line holds a header. Which role each right needs, and what a request may touch, is decided here.
"""
from __future__ import annotations

import hmac
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import Any, NamedTuple, Optional
from urllib.parse import urlsplit

_SERVICES_DIR = Path(__file__).resolve().parent.parent
if str(_SERVICES_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVICES_DIR))

from shared.envelope import valid_tenant_id  # noqa: E402
from shared.log import get_logger  # noqa: E402
from shared.rbac import can_access_tenant, role_at_least  # noqa: E402

READ, CHANGE_DEVICE, CHANGE_CUSTOMER = "read", "change_device", "change_customer"

# Smallest role per right. Three rights, although two need the same role today: WS-3 lets only an admin add a
# device (POST /inventory/assets), and WS-6 must not be a way around that. CHANGE_CUSTOMER is writing a device
# under a customer other than the session's own; whatever role it names, can_access_tenant still decides
# (only an admin reaches another customer).
RIGHTS = {READ: "read_only", CHANGE_DEVICE: "admin", CHANGE_CUSTOMER: "admin"}

SESSION_COOKIE = "fengarde_session"
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,256}")   # what WS-3 hands out (secrets.token_urlsafe)

# From the connection to the last byte of the answer; stays inside nginx's 5 s on /api/inventory/.
TIMEOUT_S = 2.0
_MAX_ANSWER = 16_384   # /auth/me is a few hundred bytes
UNAVAILABLE = {"error": "cannot check the login: the login service (WS-3) does not answer as expected"}


class Refused(Exception):
    """The request ends here with this status and body."""

    def __init__(self, status: int, body: dict):
        super().__init__(status)
        self.status, self.body = status, body


class Session(NamedTuple):
    """What WS-3 says about the caller."""
    username: str
    role: str
    tenant_id: str
    csrf_token: str
    mfa_setup_required: bool


class NoUsers(Exception):
    """WS-3 runs without users (RBAC off): there are no logins, only API keys count."""


def session_token(headers) -> str:
    """The session token of the request's Cookie header, or "" (none, or not one that WS-3 could have made)."""
    try:
        morsel = SimpleCookie(headers.get("Cookie") or "").get(SESSION_COOKIE)
    except CookieError:
        return ""
    return morsel.value if morsel and _TOKEN.fullmatch(morsel.value) else ""


def _hang_up(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass    # already closed


class LoginService:
    """WS-3's address, checked once at the start."""

    def __init__(self, url: str):
        parts = urlsplit(url)
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password
                or parts.path not in ("", "/") or parts.query or parts.fragment):
            raise ValueError("expected http(s)://host:port")
        self._https, self._host, self._port = parts.scheme == "https", parts.hostname, parts.port

    def _ask(self, token: str) -> tuple[int, bytes]:
        connect = http.client.HTTPSConnection if self._https else http.client.HTTPConnection
        end = time.monotonic() + TIMEOUT_S
        conn = connect(self._host, self._port, timeout=TIMEOUT_S)
        clock = None
        try:
            conn.connect()
            # The socket's own timeout starts again with every byte; this one ends an answer that only trickles.
            clock = threading.Timer(max(0.0, end - time.monotonic()), _hang_up, (conn.sock,))
            clock.daemon = True
            clock.start()
            headers = {"Accept": "application/json"}
            if token:
                headers["Cookie"] = f"{SESSION_COOKIE}={token}"     # this cookie only, whatever else the browser sent
            conn.request("GET", "/auth/me", headers=headers)
            resp = conn.getresponse()
            body = resp.read(_MAX_ANSWER + 1)
            if len(body) > _MAX_ANSWER or resp.length or time.monotonic() > end:   # length: bytes announced, not received
                raise ValueError("answer too long, cut or too slow")
            return resp.status, body
        finally:
            if clock is not None:
                clock.cancel()
            conn.close()

    def who(self, headers) -> Optional[Session]:
        """The caller's session; None when WS-3 says there is none. Raises NoUsers, or Refused(503)."""
        try:
            status, body = self._ask(session_token(headers))
            if status == 401:
                return None
            answer = json.loads(body)
            if status == 404 and answer == {"error": "no such path"}:  # WS-3's own words for "RBAC is off"
                raise NoUsers
            if status != 200:
                raise ValueError(f"HTTP {status}")
            return _session(answer)
        except NoUsers:
            raise
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, the caller is unknown
            # The type only: a message could quote what was sent or received.
            get_logger("ws6-inventory").error("login check at WS-3 failed: request refused", error=type(exc).__name__)
            raise Refused(503, UNAVAILABLE) from None


def _session(answer) -> Session:
    """The answer of /auth/me, complete and of the right types, or ValueError."""
    if not isinstance(answer, dict):
        raise ValueError("not an object")
    values: dict[str, Any] = {name: answer.get(name) for name in Session._fields}
    for name in ("username", "role", "tenant_id", "csrf_token"):
        if not isinstance(values[name], str) or not values[name]:
            raise ValueError(f"no {name}")
    # A tenant that is no valid id must never reach the store, where an empty one means "default".
    if not role_at_least(values["role"], "read_only") or not valid_tenant_id(values["tenant_id"]):
        raise ValueError("unknown role or malformed tenant")
    if not isinstance(values["mfa_setup_required"], bool):
        raise ValueError("no mfa_setup_required")
    return Session(values["username"], values["role"], values["tenant_id"], values["csrf_token"], values["mfa_setup_required"])


def login_service_or_die(service: str) -> Optional[LoginService]:
    """The configured WS-3, or None when WS3_AUTH_URL is unset (API keys only). A wrong value ends the process."""
    url = os.getenv("WS3_AUTH_URL", "").strip()
    if not url:
        return None
    try:
        return LoginService(url)
    except ValueError:
        get_logger(service).error("WS3_AUTH_URL is not an address like http://ws3-indexer:8013; not starting")
        raise SystemExit(1) from None


def require(session, right: str) -> None:
    """Refuse a session whose role does not have `right`, or that may do nothing before its enrolment."""
    if session.mfa_setup_required:
        raise Refused(403, {"error": "mfa_setup_required",
                            "detail": "this admin account must enable two-factor authentication in the console first"})
    if not role_at_least(session.role, RIGHTS[right]):
        raise Refused(403, {"error": "your role does not allow this"})


def require_csrf(session, headers) -> None:
    # As bytes: compare_digest raises on a str with non-ASCII characters, which a header may hold.
    sent = (headers.get("X-CSRF-Token") or "").encode("utf-8", "replace")
    if not hmac.compare_digest(sent, session.csrf_token.encode("utf-8", "replace")):
        raise Refused(403, {"error": "missing or invalid CSRF token"})


def ask_again(logins: LoginService, headers) -> Session:
    """The caller's session now, with everything a write needs, or Refused."""
    try:
        session = logins.who(headers)
    except NoUsers:     # the logins were switched off since the first answer
        session = None
    if session is None:
        raise Refused(401, {"error": "unauthorized"})
    require_csrf(session, headers)
    require(session, CHANGE_DEVICE)
    return session


def read_tenant(session, requested: str | None) -> str:
    """The customer a read is narrowed to: the session's own unless the role may see the requested one. Like an
    API key's tenant, a different wish is overridden without a word, so the answer says nothing about others."""
    if requested and can_access_tenant(session.role, session.tenant_id, requested):
        return requested
    return session.tenant_id


def write_tenant(session, requested) -> str:
    """The customer a write goes to. A write naming a customer this session may not write for is refused, not
    redirected: storing it under the own customer would be a silent wrong result."""
    if requested is None or requested == "" or requested == session.tenant_id:
        return session.tenant_id
    if (not role_at_least(session.role, RIGHTS[CHANGE_CUSTOMER])
            or not can_access_tenant(session.role, session.tenant_id, requested)):
        raise Refused(403, {"error": "your role does not allow another customer's devices"})
    return requested
