"""WS-6: the console's login session as a second credential next to the API key (roadmap C11).

On only with FENGARDE_SESSION_BACKEND=redis: WS-3 writes the session at login into the shared Redis store and
WS-6 reads the same row, so one login counts for both services and a logout in WS-3 ends it here too. The
session store, the roles, the tenant rule, the cookie, the CSRF token and the second-factor rule are the shared
ones (shared/sessions.py, rbac.py, session_http.py); this module holds only what is WS-6's own: which role each
right needs, and what a request may touch.

WS-6 has no user store. It takes role and tenant from the signed session row, and relies on WS-3 to end the
sessions of an account that is disabled or gets another role (ws3-indexer/admin_api.py).
"""
from __future__ import annotations

import sys
from pathlib import Path

_SERVICES_DIR = Path(__file__).resolve().parent.parent
if str(_SERVICES_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVICES_DIR))

from shared import session_http  # noqa: E402
from shared.envelope import valid_tenant_id  # noqa: E402
from shared.log import get_logger  # noqa: E402
from shared.rbac import can_access_tenant, role_at_least  # noqa: E402
from shared.sessions import make_session_store, session_backend  # noqa: E402

READ, CHANGE_DEVICE, CHANGE_CUSTOMER = "read", "change_device", "change_customer"

# Smallest role per right. Three rights, although two need the same role today: WS-3 lets only an admin add a
# device (POST /inventory/assets), and WS-6 must not be a way around that. CHANGE_CUSTOMER is writing a device
# under a customer other than the session's own; whatever role it names, can_access_tenant still decides
# (only an admin reaches another customer).
RIGHTS = {READ: "read_only", CHANGE_DEVICE: "admin", CHANGE_CUSTOMER: "admin"}


class Refused(Exception):
    """The request ends here with this status and body."""

    def __init__(self, status: int, body: dict):
        super().__init__(status)
        self.status, self.body = status, body


def open_store_or_die(service: str):
    """The shared session store, or None when sessions are off (backend unset or "memory": a session in another
    process's memory cannot be seen from here). A store that was asked for and cannot be used ends the process."""
    if session_backend() == "memory":
        return None
    try:
        return make_session_store()
    except Exception as exc:  # noqa: BLE001 - any reason means no usable store
        # The type only: a URL parse error can quote part of the Redis password.
        get_logger(service).error(
            "FENGARDE_SESSION_BACKEND is set but the shared session store cannot be used; not starting. Set it to "
            "redis, FENGARDE_SESSION_SECRET to the value WS-3 has, and check that Redis is reachable "
            "(REDIS_URL, or REDIS_SENTINEL_HOSTS with the HA profile)", error=type(exc).__name__)
        raise SystemExit(1) from None


def current_session(store, headers):
    """The live session of the request, or None (no cookie, unknown, expired, forged). Raises Refused when the
    store does not answer: no access, and the answer says why."""
    token = session_http.session_token(headers)
    if not token:
        return None
    try:
        session = store.resolve(token)
    except Exception as exc:  # noqa: BLE001 - Redis away, or a row that cannot be read
        get_logger("ws6-inventory").error("session store unavailable: request refused", error=type(exc).__name__)
        raise Refused(503, {"error": "session store unavailable"}) from None
    return session


def require(session, right: str) -> None:
    """Refuse a session whose role does not have `right`, or that may do nothing before its enrolment."""
    if session_http.second_factor_missing(session):
        raise Refused(403, session_http.MFA_SETUP_BODY)
    # A tenant that is no valid id must never reach the store, where an empty one means "default".
    if not valid_tenant_id(session.tenant_id) or not role_at_least(session.role, RIGHTS[right]):
        raise Refused(403, {"error": "your role does not allow this"})


def require_csrf(session, headers) -> None:
    if not session_http.csrf_ok(headers, session):
        raise Refused(403, {"error": "missing or invalid CSRF token"})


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
