"""WS-3 Triage HTTP API (v0.3, C1; M4.2 adds opt-in session RBAC).

The dashboard renders alert rows with no way to act on them. This is the
minimal real workflow: a status + analyst note per alert, persisted.

Endpoints:
  GET  /alerts/{alert_id}/triage        -> current triage state (default "new")
  POST /alerts/{alert_id}/triage        -> {status, note?} -> updates + returns it
  GET  /alerts/{alert_id}/report        -> existing report, if generated
  POST /alerts/{alert_id}/report        -> generate + store a draft report
  POST /auth/login   {username,password} -> session cookie + csrf_token (RBAC mode only)
  POST /auth/logout                      -> invalidate the session cookie
  GET  /auth/me                          -> current session identity + csrf_token
  GET/POST /users, PATCH /users/{name}, GET /webhooks, PUT /rules/{id}/enabled,
  POST /inventory/assets                 -> admin-only, RBAC mode only
                                            (admin_api.py, inventory_write.py)

S3b (c), FENGARDE_REQUIRE_ADMIN_MFA=true (the hardened profile sets it): an
admin whose TOTP is not active can still log in, but that session reaches only
GET /auth/me, POST /auth/logout and POST /auth/mfa/{enable,verify} for itself.
Everything else, including the nginx auth_request gates /auth/check and
/auth/check-admin, answers 403 {"error": "mfa_setup_required"} until the
admin's TOTP is verified. The check runs on every request, so the same session
works normally as soon as enrolment completes. Login and /auth/me report
`mfa_setup_required` so the console can open the enrolment page.

Every state-changing (POST) request made with an active session must echo the
session's csrf_token (from /auth/login or /auth/me) back as an `X-CSRF-Token`
header, or it's rejected 403 -- see `_check_csrf`'s docstring. A no-op when
RBAC is off or the request carries no session cookie at all.

M4.3 versioned REST API -- every route above, plus the three below, is also
reachable under an `/api/v1` prefix (e.g. `/api/v1/alerts/{id}/triage`);
both forms hit the exact same handler. The bare (unprefixed) paths are NOT
deprecated -- the dashboard's nginx proxy (services/ws7-dashboard) targets
them directly and that wiring is not being changed by this pass. `/api/v1`
is the documented, versioned surface for new integrations going forward.
See contracts/triage-api.yaml for the full OpenAPI 3.1 spec.

  GET  /alerts   ?tenant_id=&status=&limit=   -> newest-first alert list
  GET  /incidents ?tenant_id=&entity_type=&entity_value=&limit=
                                               -> newest-first (by last_seen)
                                                  correlated-incident list
                                                  (WS-8, 2026-08-18)
  GET  /events    ?family=&tenant_id=&limit=  -> newest-first event list
  GET  /rules                                 -> rule summaries (read-only;
                                                  never exposes a rule's raw
                                                  `condition` -- see
                                                  rules_view.py)

All three are bounded listing, not free-text search (no query DSL is
exposed over HTTP). RBAC (M4.2), when enabled, forces non-admin callers'
`tenant_id` to their own session tenant regardless of what a `tenant_id`
query parameter asks for -- it is silently overridden, not merely checked,
same "never let the caller widen their own scope" posture as the
per-alert 404 gate below.

Mirrors services/ws6-inventory/app.py's stdlib http.server discipline exactly
(input validation, body-size cap, clean 4xx on malformed input, handler thread
never crashes) rather than introducing a new framework/dependency.

Storage: the `triage` field is added to the EXISTING alert document (OCSF-
additive -- an old alert doc without it defaults to status "new", tolerant
reader). Uses `store.find_alert(alert_id)` (added to both MemoryStore and
OpenSearchStore) since the client only holds alert_id, not which daily index
it landed in.

RBAC (M4.2) is OPT-IN, same convention as every other auth layer in this
project (FENGARDE_API_KEY, dashboard basic-auth, Redis AUTH -- all default
off): pass `users_db=None` (the default) and behavior is EXACTLY the pre-M4.2
shared-secret-only auth, unchanged. Pass a real `UserStore` and the
triage/report endpoints require a logged-in SESSION (not the API key -- a
browser session proves more, a shared static key doesn't carry a role or
tenant) with sufficient role, scoped to the alert's own tenant (or any
tenant, for role=admin). A cross-tenant or under-privileged request gets 404
(not 403) so a request never confirms an out-of-scope alert exists.

STRUCTURE (WP-2-I, structural-only refactor -- every route's behavior is
byte-identical to the pre-refactor single 830-line `make_handler` closure):

Each HTTP route is a MODULE-LEVEL function `route_*(self)` (or `mfa_*` for
the two session helpers), where `self` is an object exposing the shared
request helpers (`_send`, `_require_role`, `_tenant_gate`, `_current_session`,
`_read_json_body`, `_audit`, ...) plus a `.deps` attribute that carries the
per-server dependency bundle (store, RBAC session machinery, audit log --
exactly what the old closure captured). `make_handler` is now only a thin
assembler: it builds that `_Deps` bundle, binds it to the module-level
`Handler` class, and returns it. `Handler` keeps only the shared request
helpers and the thin `do_GET`/`do_POST` dispatchers that decode the path and
forward to the per-route function.

The point is per-route testability: a test can build ONE route handler by
calling `make_handler(fake_store)` (or a fake `self`) and exercise a SINGLE
`route_*(self)` function directly -- no live HTTP server required -- while the
existing suite keeps proving the assembled handler via real HTTP. `ROUTE_INVENTORY`
documents the exact (method, path) surface so the pre/post route table can be
compared verbatim (see test_route_decomposition.py).
"""
from __future__ import annotations

import hmac
import json
import os
import re
import sys
import threading
import time
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NoReturn
from urllib.parse import parse_qs, unquote, urlparse

_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE), str(_HERE.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from shared.authz import check_api_key, warn_if_disabled  # noqa: E402
from shared.ip_utils import valid_ip  # noqa: E402
from shared.log import get_logger  # noqa: E402
from shared.rbac import role_at_least, can_access_tenant, LoginRateLimiter  # noqa: E402
from shared.sessions import SessionStore, make_session_store  # noqa: E402

_LOG = get_logger("ws3-indexer-triage")  # noqa: E402 - module-level handler logger

# local sibling modules stay imported here (not in route functions) so the
# functions below are pure and the module keeps one import site.
import reporting  # noqa: E402
import rules_view  # noqa: E402
import nis2_template  # noqa: E402
import audit  # noqa: E402
import evidence_package  # noqa: E402
import evidence_seal  # noqa: E402
from router import DEFAULT_TENANT, route_with_tenant  # noqa: E402
import graph_links  # noqa: E402
import inventory_write  # noqa: E402
import admin_api  # noqa: E402

_MAX_BODY_BYTES = 4096  # a triage update is a status enum + a short note.
_MAX_NOTE_CHARS = 2000
_STATUSES = {"new", "triaged", "closed", "false_positive", "true_positive"}
_CAS_MAX_RETRIES = 5  # optimistic-concurrency retry bound (see route_post_triage)
_SESSION_COOKIE = "fengarde_session"
# What a session is made from: a login does not count when one of these columns changed during it.
_SESSION_BASIS = ("password_hash", "role", "tenant_id", "disabled", "totp_active", "totp_secret")


def _admin_mfa_required() -> bool:
    """S3b (c): FENGARDE_REQUIRE_ADMIN_MFA=true forces TOTP on every admin account."""
    return os.getenv("FENGARDE_REQUIRE_ADMIN_MFA", "").strip().lower() in ("1", "true", "yes")


def mfa_setup_pending(deps, session) -> bool:
    """S3b (c): True for an admin session that may only enrol while FENGARDE_REQUIRE_ADMIN_MFA is
    on. Per SESSION: a full admin session needs both its own second factor (Session.mfa: a login
    with a valid TOTP code, or this session verified the enrolment) and the account's TOTP still
    active. A password-only session stays enrolment-only even after the account enrols elsewhere.
    A user-store error counts as pending (fail closed)."""
    if session is None or session is True or not _admin_mfa_required() or session.role != "admin":
        return False
    if not getattr(session, "mfa", False):
        return True
    try:
        return not deps.users_db.is_totp_enabled(session.username)
    except Exception:  # noqa: BLE001 - fail closed on a broken user store
        return True


def _totp_active(deps, username: str) -> bool:
    """For display only (/auth/me): a store error shows as not active. Gates use _totp_state."""
    return _totp_state(deps, username) is True


def _totp_state(deps, username: str) -> bool | None:
    """True/False from the user store, None when the store fails (the caller must fail closed)."""
    try:
        return bool(deps.users_db.is_totp_enabled(username))
    except Exception:  # noqa: BLE001 - reported to the caller as unknown
        return None


_MFA_SETUP_BODY = {"error": "mfa_setup_required",
                   "detail": "this admin account must enable two-factor authentication (POST /auth/mfa/enable, "
                             "then /auth/mfa/verify) before anything else"}
_FAMILIES = {"bank", "dc", "common"}
_DEFAULT_LIST_LIMIT = 50
_MAX_LIST_LIMIT = 200

# -- FIX L4: optional per-IP token-bucket API rate limiting ------------------
# Off by default (RATE_LIMIT_REQUESTS_PER_MIN unset/0/<=0). When enabled, a
# token bucket per client IP lets `RATE_LIMIT_REQUESTS_PER_MIN` requests per
# minute through and answers 429 (with Retry-After) beyond that. In-memory
# per-process (same scope as LoginRateLimiter); sufficient as a per-instance
# guard, not a cluster-wide one.
def _rate_limit_per_min() -> int:
    raw = os.getenv("RATE_LIMIT_REQUESTS_PER_MIN", "0")
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


_RATE_LIMIT = _rate_limit_per_min()
_rate_buckets: dict[str, "_TokenBucket"] = {}
_rate_lock = threading.Lock()
_rate_calls = 0
_RATE_SWEEP_EVERY = 256  # mirrors shared/rbac.py::LoginRateLimiter's periodic sweep
_RATE_STALE_S = 600  # 10 idle minutes fully refills any bucket -- safe to drop


class _TokenBucket:
    """Leaky/token bucket: `capacity` tokens, refilled at tokens/sec."""

    __slots__ = ("capacity", "tokens", "refill_per_s", "updated")

    def __init__(self, capacity: float, refill_per_s: float):
        self.capacity = max(capacity, 1.0)
        self.tokens = self.capacity
        self.refill_per_s = refill_per_s
        self.updated = time.time()

    def allow(self) -> bool:
        now = time.time()
        self.tokens = min(self.capacity,
                          self.tokens + (now - self.updated) * self.refill_per_s)
        self.updated = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


def _rate_limit_allowed(ip: str) -> bool:
    """True if `ip` may proceed. Always True when rate limiting is off."""
    global _rate_calls
    if _RATE_LIMIT <= 0:
        return True
    refill_per_s = _RATE_LIMIT / 60.0
    with _rate_lock:
        bucket = _rate_buckets.get(ip)
        if bucket is None:
            bucket = _TokenBucket(float(_RATE_LIMIT), refill_per_s)
            _rate_buckets[ip] = bucket
        result = bucket.allow()
        _rate_calls += 1
        if _rate_calls % _RATE_SWEEP_EVERY == 0:
            now = time.time()
            stale = [k for k, b in _rate_buckets.items() if now - b.updated > _RATE_STALE_S]
            for k in stale:
                _rate_buckets.pop(k, None)
        return result


def _strip_api_v1(path: str) -> str:
    """`/api/v1/x` and `/x` route identically -- `/api/v1` is the documented
    versioned surface, the bare path is the pre-existing one the dashboard's
    nginx proxy already targets. Only a path exactly `/api/v1` or starting
    `/api/v1/` is affected; `/api/v1foo` is left alone (not a prefix)."""
    if path == "/api/v1":
        return "/"
    if path.startswith("/api/v1/"):
        return path[len("/api/v1"):]
    return path


class _BadRequest(Exception):
    """Malformed client input; mapped to a 400 by the dispatcher."""


def _parse_limit(raw: list[str] | None) -> int:
    if not raw:
        return _DEFAULT_LIST_LIMIT
    try:
        n = int(raw[0])
    except (TypeError, ValueError):
        raise _BadRequest("limit must be an integer")
    if n < 1:
        raise _BadRequest("limit must be >= 1")
    return min(n, _MAX_LIST_LIMIT)


def _default_triage() -> dict:
    return {"status": "new", "note": "", "updated_at": None}


# ---------------------------------------------------------------------------
# ROUTE INVENTORY (WP-2-I)
#
# The authoritative (method, path, rbac_only) surface this API serves. It is
# checked against a verbatim pre-refactor baseline by test_route_decomposition
# so a decomposition can never silently add/drop a route, and the assembled
# Handler is smoke-tested to actually serve every entry (and nothing else).
# `rbac_only=True` means the route is only reachable when RBAC is enabled
# (config-level 404 otherwise, see Handler.do_GET/do_POST).
# ---------------------------------------------------------------------------
ROUTE_INVENTORY: list[tuple[str, str, bool]] = [
    ("GET", "/auth/me", True),
    ("GET", "/auth/check", False),
    ("GET", "/auth/check-admin", False),
    ("GET", "/dashboard/alerts", False),
    ("GET", "/dashboard/events", False),
    ("GET", "/dashboard/ai-triage", False),
    ("GET", "/alerts", False),
    ("GET", "/incidents", False),
    ("GET", "/events", False),
    ("GET", "/rules", False),
    ("GET", "/audit", False),
    ("GET", "/alerts/{alert_id}/report", False),
    ("GET", "/alerts/{alert_id}/triage", False),
    ("GET", "/entities/{entity_id}", False),
    ("GET", "/incidents/{incident_id}/graph", False),
    ("GET", "/incidents/{incident_id}/evidence", False),
    ("POST", "/incidents/{incident_id}/report", False),
    ("POST", "/auth/login", True),
    ("POST", "/auth/logout", True),
    ("POST", "/auth/mfa/enable", True),
    ("POST", "/auth/mfa/verify", True),
    ("POST", "/alerts/{alert_id}/report", False),
    ("POST", "/alerts/{alert_id}/triage", False),
    # Admin console routes (2026-10-15): session-RBAC only, role=admin.
    ("POST", "/inventory/assets", True),
    ("GET", "/users", True),
    ("POST", "/users", True),
    ("PATCH", "/users/{username}", True),
    ("GET", "/webhooks", True),
    ("PUT", "/rules/{rule_id}/enabled", True),
]


class _Deps:
    """Per-server dependency bundle, bound to `Handler` by make_handler.

    Carries exactly what the original (removed) `make_handler` closure
    captured: the store, the RBAC session machinery, the E1 audit log, and
    whether RBAC is on. Every route function reads its server dependencies
    through `self.deps`; a per-route test supplies a fake `_Deps` (or a fake
    `self`) and exercises exactly one route with no server.
    """

    __slots__ = ("store", "users_db", "sessions", "rate_limiter", "audit", "rbac_enabled")

    def __init__(self, store, users_db, sessions, rate_limiter, audit_log, rbac_enabled):
        self.store = store
        self.users_db = users_db
        self.sessions = sessions
        self.rate_limiter = rate_limiter
        self.audit = audit_log
        self.rbac_enabled = rbac_enabled


# ---------------------------------------------------------------------------
# PER-ROUTE HANDLERS
#
# One module-level function per HTTP route. Each takes `self` (a `Handler`
# instance, or a test double exposing the same helpers + `.deps`) and returns
# whatever the route responds with (usually the result of `self._send(...)`).
# They are pure of server assembly -- the whole point of the decomposition.
# ---------------------------------------------------------------------------

def route_auth_me(self):
    session = self._current_session()
    if session is None and self.session_store_away:
        return self._send(503, {"error": "session store unavailable; try again"})   # nobody knows: not "logged out"
    if session is None:
        return self._send(401, {"error": "not logged in"})
    # csrf_token is included here too so a page reload (JS state
    # lost, session cookie still valid) can recover it without a
    # fresh login.
    return self._send(200, {"username": session.username, "role": session.role,
                             "tenant_id": session.tenant_id, "csrf_token": session.csrf_token,
                             "mfa_setup_required": mfa_setup_pending(self.deps, session),
                             "mfa_active": _totp_active(self.deps, session.username)})


def route_auth_check(self):
    """GET /auth/check -- credential gate for nginx auth_request.

    Returns 200 only when the caller PRESENTS a valid credential:
      * FENGARDE_API_KEY is set and the request carries a matching X-Api-Key
        (machine clients), or
      * RBAC is on and the request carries an active session cookie
        (browsers, WP-6.1 option C).
    Anonymous callers get 401 whenever RBAC is on, EVEN IF FENGARDE_API_KEY is
    unset (review F165-1). The generic dispatch gate (_check_auth) is open
    when the key is unset -- that is the zero-config contract for ws3's own
    routes, which then do per-route session checks -- but this endpoint is the
    ONLY check in front of nginx's OpenSearch-direct, /api/ops and /api/prom
    routes, so it must not inherit that fail-open default. The one remaining
    open state is RBAC off AND key unset (auth fully disabled, documented).
    No tenant/role scoping happens here: any valid credential passes (see
    SECURITY.md, "Dashboard session gate"). Since WP-6.2 nothing in nginx
    uses this any-credential check any more (the OpenSearch-direct routes
    moved to tenant-scoped /dashboard/*; /api/ops and /api/prom use
    /auth/check-admin); it stays as the generic "is there a valid credential"
    probe.
    """
    kind, _ = _principal(self)
    if kind is None:
        return self._send(401, {"error": "unauthorized"})
    return self._send(200, {"ok": True, "auth": kind})


def _principal(self):
    """Who is calling: (kind, session). kind is "api-key" (machine, valid
    FENGARDE_API_KEY), "session" (active RBAC session), "disabled" (RBAC off
    AND key unset: auth fully disabled, documented zero-config demo), or None
    (anonymous / bad credential -> caller must 401). Never open when RBAC is
    on, even with the key unset (review F165-1)."""
    key_set = bool(os.getenv("FENGARDE_API_KEY"))
    if key_set and check_api_key(self.headers):
        return "api-key", None
    if self.deps.rbac_enabled:
        session = self._current_session()
        return ("session", session) if session is not None else (None, None)
    if not key_set:
        return "disabled", None
    return None, None


def route_auth_check_admin(self):
    """GET /auth/check-admin -- admin-only credential gate for nginx
    auth_request in front of /api/ops/* and /api/prom/*. 200 for a machine
    key holder, an admin session, or fully disabled auth; 401 anonymous;
    403 for a valid session of any other role."""
    kind, session = _principal(self)
    if kind is None:
        return self._send(401, {"error": "unauthorized"})
    if kind == "session" and session.role != "admin":
        return self._send(403, {"error": "admin only"})
    return self._send(200, {"ok": True, "auth": kind})


_GTE_RE = re.compile(r"[0-9]{1,15}")


def _dashboard_route(kind: str):
    def route(self):
        """GET /dashboard/{alerts,events,ai-triage}[?gte=<epoch ms>] -- the
        console feeds that nginx used to fetch straight from OpenSearch
        (WP-6.2), same `{"hits":{"hits":[{"_source":..}]}}` body, now
        tenant-scoped: a session is pinned to its own tenant (admin and the
        machine key see every tenant; `tenant_id` can only narrow those two).
        An invalid/absent `gte` means 0, like the old nginx map."""
        who, session = _principal(self)
        if who is None or (session is not None and not role_at_least(session.role, "read_only")):
            return self._send(401, {"error": "unauthorized"})
        q = parse_qs(self._query())
        tenant_id = self._list_tenant_filter(session or True, q.get("tenant_id", [None])[0])
        raw = q.get("gte", ["0"])[0]
        gte = int(raw) if _GTE_RE.fullmatch(raw) else 0
        try:
            docs = self.deps.store.dashboard_hits(kind, tenant_id=tenant_id, gte_ms=gte)
        except NotImplementedError:
            return self._send(501, {"error": "storage adapter has no dashboard feed"})
        return self._send(200, {"hits": {"hits": [{"_source": d} for d in docs]}})
    return route


route_dashboard_alerts = _dashboard_route("alerts")
route_dashboard_events = _dashboard_route("events")
route_dashboard_ai_triage = _dashboard_route("ai-triage")


def route_get_report(self, alert_id: str):
    """GET /alerts/{id}/report -- existing draft report, if any."""
    if not alert_id:
        raise _BadRequest("alert_id required")
    session = self._require_role("read_only")
    if session is None:
        return
    # both lookups before the first answer: a failing or slow one then looks the same with and without a report
    report = self.deps.store.find_report(alert_id)
    found_alert = self.deps.store.find_alert(alert_id)
    if report is None:
        return self._send(404, {"error": "report not found"})
    if found_alert is not None:
        # the same words as for a missing report: the answer must not say that one exists
        if not self._tenant_gate(session, found_alert[1], "report not found"):
            return
    elif session is not True and session.role != "admin":
        # The backing alert doc is gone (aged out under independent retention,
        # or deleted) -- report docs carry no tenant_id of their own, so there
        # is no way to verify which tenant this report belongs to. A non-admin
        # caller must be denied (fail-closed), not silently let through just
        # because the alert lookup came back empty.
        return self._send(404, {"error": "report not found"})
    return self._send(200, report)


def route_get_triage(self, alert_id: str):
    """GET /alerts/{id}/triage -- current triage state (default "new")."""
    if not alert_id:
        raise _BadRequest("alert_id required")
    session = self._require_role("read_only")
    if session is None:
        return
    found = self.deps.store.find_alert(alert_id)
    if found is None:
        return self._send(404, {"error": "alert not found"})
    _, doc = found
    if not self._tenant_gate(session, doc):
        return
    return self._send(200, doc.get("triage") or _default_triage())


def route_get_entity(self, entity_id: str):
    """GET /entities/{id} -- a WS-9-resolved entity's current canonical
    state (Phase 5, 2026-09-04: the entity.updates topic existed since
    Phase 2 with no consumer or read route until this)."""
    if not entity_id:
        raise _BadRequest("entity_id required")
    session = self._require_role("read_only")
    if session is None:
        return
    found = self.deps.store.find_entity(entity_id)
    if found is None:
        return self._send(404, {"error": "entity not found"})
    _, doc = found
    if not self._tenant_gate(session, doc, "entity not found"):
        return
    return self._send(200, doc)


def route_get_incident_graph(self, incident_id: str):
    """GET /incidents/{id}/graph -- the typed entity graph (ADR-010/011) WS-8
    emitted for this incident, with its ADR-012 key links (Phase 5,
    2026-09-04; link keys added on read, ADR-012 WP 9)."""
    if not incident_id:
        raise _BadRequest("incident_id required")
    session = self._require_role("read_only")
    if session is None:
        return
    found = self.deps.store.find_incident_graph(incident_id)
    if found is None:
        return self._send(404, {"error": "incident graph not found"})
    _, doc = found
    if not self._tenant_gate(session, doc, "incident graph not found"):
        return
    # ADR-012 WP 9 (additive, read side only): name the hashed keys behind
    # each link from the member alerts' own causal_keys. The stored doc and
    # the bus payload are untouched; a graph without links is served as is.
    # A store error here (alerts index briefly unavailable) must not turn a
    # readable graph into a 500: log it and serve the doc unannotated (the
    # console then says the keys are not resolvable here).
    if doc.get("links"):
        try:
            inc = self.deps.store.find_incident(incident_id)
            same_tenant = inc is not None and inc[1].get("tenant_id") == doc.get("tenant_id")
            member_ids = set(inc[1].get("member_alert_ids") or []) if same_tenant else set()
            alerts = [a for a in (self.deps.store.find_alerts(member_ids) if member_ids else [])
                      if a.get("tenant_id") == doc.get("tenant_id")]
            doc = graph_links.annotate_links(doc, alerts)
        except Exception as exc:  # noqa: BLE001 - fail open to the stored doc, never 500 a readable graph
            _LOG.warn("incident graph link annotation skipped",
                      incident_id=incident_id, error=f"{type(exc).__name__}: {exc}")
    return self._send(200, doc)


def _build_incident_evidence(self, incident):
    """Shared by route_get_incident_evidence and route_post_incident_report
    (Phase 5, 2026-09-04) -- gather the incident's member alerts/events/
    graph from the store and build+verify a fresh evidence package.
    Callers already hold `incident` (fetched + tenant-gated); this never
    re-fetches or re-gates it. Returns (pkg, failures) -- failures is
    non-empty on a verification problem, pkg is always the built package
    either way (a caller inspects failures itself rather than this
    function deciding what a failure means for its own response code)."""
    incident_id = incident.get("incident_id")
    member_ids = set(incident.get("member_alert_ids") or [])
    # Review-fix (2026-09-04): bulk lookup instead of one find_alert() call
    # per member id -- was an N+1 (one full cross-index search per alert)
    # on every hit to this shared helper. See StorageAdapter.find_alerts.
    alerts = self.deps.store.find_alerts(member_ids) if member_ids else []
    # Review finding F7: only the incident's own tenant's documents become blocks; a
    # referenced event of another tenant is left out and listed in missing_events.
    tenant = incident.get("tenant_id") or DEFAULT_TENANT
    alerts = [a for a in alerts if _doc_tenant(a) == tenant]
    event_ids: set[str] = set()
    for alert in alerts:
        event_ids.update(str(e) for e in (alert.get("event_ids") or []))
    events = [e for e in (self.deps.store.find_events(event_ids) if event_ids else []) if _doc_tenant(e) == tenant]
    graph_found = self.deps.store.find_incident_graph(incident_id)
    graph = graph_found[1] if graph_found is not None else None

    # ADR-013 WP-4 and Amendment 1: package v3 (v2 before WS-10's first v2
    # checkpoint). Each alert and event block cites its version in WS-10's log,
    # read from WS-10's store mounted read-only at WS3_SEAL_TILES_DIR (its
    # checkpoint, per-document map, inputs and tiles). plan() runs the offline
    # verifier's own check before a block reads `sealed` (WS3_SEAL_TRUSTED_KEYS);
    # `invalid` and `unverified` carry a reason and still answer 200. A block whose
    # stored content WS-10 has no record of fails verify_evidence_package below: 409.
    plan = evidence_seal.plan(self.deps.store, tenant,
                              [("alert", a) for a in alerts] + [("event", e) for e in events])
    pkg = evidence_package.build_evidence_package_v2(
        incident, alerts, events, graph,
        now_ms=int(time.time() * 1000), package_id_prefix="ws3-live",
        seal_of=plan.seal_of, checkpoint=plan.checkpoint)
    failures = evidence_package.verify_evidence_package(pkg)
    return pkg, failures


# ADR-013 Amendment 1: a version WS-10 received but has not checkpointed yet
# reads `pending` (200), so a 409 now means WS-10 has no record of the stored
# version. WP-4's "or seal receipt pending; retry later" is gone.
EVIDENCE_409_DETAIL = "changed after sealing (WS-10 has no record of this version)"


def _doc_tenant(doc) -> str | None:
    try:
        return route_with_tenant(doc)[2]
    except ValueError:
        return None


def route_get_incident_evidence(self, incident_id: str):
    """GET /incidents/{id}/evidence -- build, hash-verify, and serve this
    incident's evidence package on demand (Phase 5, 2026-09-04).

    Built fresh from the store's own current data on every call, not
    persisted -- evidence_package.py was delivered standalone (WP-3-B) with
    no route ever calling it; this is that first consumer. NEVER serves an
    unverified/tampered chain: verify_evidence_package() runs before the
    response is sent, not after -- a verification failure here means the
    STORED source docs disagree with what a freshly-built package's own
    hash chain expects (a data-integrity problem, not normally reachable --
    test_evidence_package.py already proves a fresh build always verifies),
    and gets a 409, never a 200 with the failures silently dropped.
    """
    if not incident_id:
        raise _BadRequest("incident_id required")
    session = self._require_role("read_only")
    if session is None:
        return
    found = self.deps.store.find_incident(incident_id)
    if found is None:
        return self._send(404, {"error": "incident not found"})
    _, incident = found
    if not self._tenant_gate(session, incident, "incident not found"):
        return

    pkg, failures = _build_incident_evidence(self, incident)
    if failures:
        _LOG.error("evidence package failed verification on build",
                   incident_id=incident_id, failures=failures)
        return self._send(409, {"error": "evidence package failed verification",
                                "detail": EVIDENCE_409_DETAIL, "failures": failures})
    return self._send(200, pkg)


def route_post_incident_report(self, incident_id: str):
    """POST /incidents/{id}/report -- an event-time-ordered NIS2-style draft for
    a whole incident (Phase 5, 2026-09-04). A genuinely SEPARATE surface
    from POST /alerts/{id}/report: own report_id format
    ("{incident_id}:incident-report", never "{alert_id}:report"), own
    response shape -- contracts/reporting.md's frozen alert-scoped schema
    is untouched (see nis2_template.build_incident_report's own docstring
    for why to_reporting_payload()/the existing seam aren't reused here).

    Same verify-before-serve discipline as route_get_incident_evidence:
    a failed verification is a 409, the report is never rendered from an
    unverified package.

    Drains any request body the client may send (this endpoint takes none,
    same as route_post_report) so the connection doesn't get reset with
    unread bytes still buffered.
    """
    try:
        length = int(self.headers.get("Content-Length", 0))
    except (TypeError, ValueError):
        raise _BadRequest("invalid Content-Length")
    if length < 0:
        raise _BadRequest("invalid Content-Length")
    if length > _MAX_BODY_BYTES:
        self.close_connection = True
        raise _BadRequest("request body too large")
    elif length > 0:
        self.rfile.read(length)
    if not incident_id:
        raise _BadRequest("incident_id required")
    session = self._check_write("analyst")  # report generation is a write action, mirrors route_post_report
    if session is None:
        return
    found = self.deps.store.find_incident(incident_id)
    if found is None:
        return self._send(404, {"error": "incident not found"})
    _, incident = found
    if not self._tenant_gate(session, incident, "incident not found"):
        return

    q = parse_qs(self._query())
    lang = (q.get("lang", ["de"])[0] or "de").lower()

    pkg, failures = _build_incident_evidence(self, incident)
    if failures:
        _LOG.error("evidence package failed verification on incident-report build",
                   incident_id=incident_id, failures=failures)
        return self._send(409, {"error": "evidence package failed verification",
                                "detail": EVIDENCE_409_DETAIL, "failures": failures})

    report = nis2_template.build_incident_report(pkg, chain_intact=True, lang=lang)
    session = self._check_write("analyst")  # building the package takes a while
    if session is None or not self._tenant_gate(session, incident, "incident not found"):
        return
    report_index = reporting._report_index()
    self.deps.store.index(report_index, report["report_id"], report)
    self._audit("incident_report_generated",
                actor=self._audit_actor(session),
                tenant_id=incident.get("tenant_id"),
                detail={"incident_id": incident_id, "report_id": report.get("report_id"),
                        "evidence_package_id": pkg.get("package_id")})
    return self._send(200, report)


def route_list_alerts(self):
    session = self._require_role("read_only")
    if session is None:
        return
    q = parse_qs(self._query())
    requested_tenant = q.get("tenant_id", [None])[0]
    status = q.get("status", [None])[0]
    if status is not None and status not in _STATUSES:
        raise _BadRequest(f"status must be one of {sorted(_STATUSES)}")
    limit = _parse_limit(q.get("limit"))
    tenant_id = self._list_tenant_filter(session, requested_tenant)
    extra = {}
    actor = q.get("actor", [None])[0]
    if actor is not None:
        extra["actor"] = actor
    src_ip = q.get("src_ip", [None])[0]
    if src_ip is not None:
        extra["src_ip"] = src_ip
    alerts = self.deps.store.list_alerts(tenant_id=tenant_id, status=status,
                                         limit=limit, **extra)
    return self._send(200, {"alerts": alerts, "count": len(alerts)})


def route_list_incidents(self):
    session = self._require_role("read_only")
    if session is None:
        return
    q = parse_qs(self._query())
    requested_tenant = q.get("tenant_id", [None])[0]
    entity_type = q.get("entity_type", [None])[0]
    if entity_type is not None and entity_type not in ("actor", "ip", "device"):
        raise _BadRequest("entity_type must be one of ['actor', 'ip', 'device']")
    entity_value = q.get("entity_value", [None])[0]
    if entity_type == "ip" and entity_value is not None:
        # WS-8 stores `ip:` incidents' entity_value in canonical (lowercased,
        # de-compressed) IPv6 form (correlator.py's `_canonical_ip`); the
        # storage layer does an exact-match term/`==` lookup, so a query in
        # any other casing/compression used to silently return zero results
        # for a real matching incident (2026-09-02 review). Canonicalize the
        # query param the same way before filtering; non-IP-parseable input
        # passes through unchanged so a garbage filter still just matches
        # nothing, same as before.
        entity_value = valid_ip(entity_value) or entity_value
    limit = _parse_limit(q.get("limit"))
    tenant_id = self._list_tenant_filter(session, requested_tenant)
    incidents = self.deps.store.list_incidents(tenant_id=tenant_id,
                                               entity_type=entity_type,
                                               entity_value=entity_value, limit=limit)
    return self._send(200, {"incidents": incidents, "count": len(incidents)})


def route_list_events(self):
    session = self._require_role("read_only")
    if session is None:
        return
    q = parse_qs(self._query())
    family = q.get("family", [None])[0]
    if family is not None and family not in _FAMILIES:
        raise _BadRequest(f"family must be one of {sorted(_FAMILIES)}")
    requested_tenant = q.get("tenant_id", [None])[0]
    limit = _parse_limit(q.get("limit"))
    tenant_id = self._list_tenant_filter(session, requested_tenant)
    events = self.deps.store.list_events(family=family, tenant_id=tenant_id, limit=limit)
    return self._send(200, {"events": events, "count": len(events)})


def route_list_rules(self):
    session = self._require_role("read_only")
    if session is None:
        return
    q = parse_qs(self._query())
    requested_tenant = q.get("tenant_id", [None])[0]
    tenant_id = self._list_tenant_filter(session, requested_tenant)
    rules = rules_view.list_rule_summaries(tenant_id)
    return self._send(200, {"rules": rules, "count": len(rules)})


def route_audit(self):
    """GET /audit -- admin-only view of the recent audit trail."""
    session = self._require_role("admin")
    if session is None:
        return
    q = parse_qs(self._query())
    limit = _parse_limit(q.get("limit"))
    entries = self.deps.audit.recent(limit)
    return self._send(200, {"entries": entries, "count": len(entries)})


def route_auth_login(self):
    body = self._read_json_body(_MAX_BODY_BYTES)
    username = body.get("username")
    password = body.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username:
        raise _BadRequest("username and password (strings) are required")

    login_key = _login_key(username)
    if self.deps.rate_limiter.is_locked_out(login_key):
        self._audit("login_failure", actor=username,
                    detail={"reason": "locked_out", "username": username})
        return self._send(401, {"error": "invalid credentials"})

    row = self.deps.users_db.verify_login(username, password)
    if row is None:
        self.deps.rate_limiter.record_failure(login_key)
        self._audit("login_failure", actor=username,
                    detail={"reason": "bad_credentials", "username": username})
        return self._send(401, {"error": "invalid credentials"})

    # FENGARDE E3 MFA -- OPT-IN per user. See original in-repo comment.
    second_factor = False
    if self.deps.users_db.is_totp_enabled(username):
        totp_code = body.get("totp_code")
        if not isinstance(totp_code, str) or not self.deps.users_db.verify_totp(username, totp_code):
            self.deps.rate_limiter.record_failure(login_key)
            self._audit("login_failure", actor=username,
                        detail={"reason": "bad_totp", "username": username})
            return self._send(401, {"error": "invalid credentials"})
        second_factor = True
    # Clear the per-user failure count only once the whole login passed (password AND, when active, TOTP).
    self.deps.rate_limiter.record_success(login_key)

    # S3b (c): the session records whether THIS login presented a second factor.
    token = self.deps.sessions.create(row["username"], row["role"], row["tenant_id"], mfa=second_factor)
    new_session = self.deps.sessions.resolve(token)
    # The account may have changed while the password was checked. That change ended the sessions it found, so read the
    # account once more: a change from now on finds this session, an earlier one is seen here.
    now = self.deps.users_db.get_user(row["username"])
    if new_session is None or now is None or any(now[k] != row[k] for k in _SESSION_BASIS):
        self.deps.sessions.invalidate(token)
        self._audit("login_failure", actor=username,
                    detail={"reason": "account_changed", "username": username})
        return self._send(401, {"error": "invalid credentials"})
    csrf_token = new_session.csrf_token
    # An admin without a second factor gets an enrolment-only session (see the module docstring).
    mfa_setup_required = mfa_setup_pending(self.deps, new_session)
    cookie = SimpleCookie()
    cookie[_SESSION_COOKIE] = token
    cookie[_SESSION_COOKIE]["httponly"] = True
    cookie[_SESSION_COOKIE]["path"] = "/"
    cookie[_SESSION_COOKIE]["samesite"] = "Strict"
    # Opt-in Secure flag for deployments that terminate TLS in front of nginx
    # (this repo ships no TLS profile; nginx listens on plain HTTP :80).
    if os.getenv("FENGARDE_COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes"):
        cookie[_SESSION_COOKIE]["secure"] = True
    set_cookie = cookie[_SESSION_COOKIE].OutputString()
    self._audit("login_success", actor=row["username"],
                tenant_id=row["tenant_id"],
                detail={"username": row["username"], "role": row["role"],
                        **({"mfa_setup_required": True} if mfa_setup_required else {})})
    return self._send(200, {"username": row["username"], "role": row["role"],
                             "tenant_id": row["tenant_id"], "csrf_token": csrf_token,
                             "mfa_setup_required": mfa_setup_required},
                       extra_headers={"Set-Cookie": set_cookie})


def route_auth_logout(self):
    token = self._session_token()
    if token:
        self.deps.sessions.invalidate(token)
    session = self._current_session()
    if session is not None:
        self._audit("logout", actor=session.username,
                    tenant_id=session.tenant_id, detail={"username": session.username})
    cookie = SimpleCookie()
    cookie[_SESSION_COOKIE] = ""
    cookie[_SESSION_COOKIE]["path"] = "/"
    cookie[_SESSION_COOKIE]["max-age"] = 0
    return self._send(200, {"ok": True},
                       extra_headers={"Set-Cookie": cookie[_SESSION_COOKIE].OutputString()})


def mfa_target(self, session, body):
    """The username an MFA action applies to: the acting user by default, OR
    another user when an admin supplies `username` in the body."""
    target = body.get("username")
    if target is None or target == session.username:
        return session.username
    if mfa_setup_pending(self.deps, session):
        # An admin still enrolling may set up only their own TOTP.
        self._send(403, _MFA_SETUP_BODY)
        return None
    if session.role != "admin":
        self._send(404, {"error": "no such path"})
        return None
    if not isinstance(target, str) or not self.deps.users_db.get_user(target):
        self._send(404, {"error": "no such user"})
        return None
    return target


# Limiter keys: login and MFA re-auth count in separate namespaces, so a failed login for the username
# "mfa:alice" cannot touch alice's MFA bucket (and the reverse).
def _login_key(username: str) -> str:
    return f"login:{username}"


def _mfa_key(session) -> str:
    return f"mfa:{session.username}"


def mfa_reauth(self, session, body) -> bool:
    """Re-auth gate for MFA-config-changing routes (enable/verify). Requires
    the ACTING session's own current `password` in the body. See original
    in-repo comment (FENGARDE E3, 2026-08-06).

    Wrong passwords count here, per acting user (mfa:<actor>). Wrong TOTP codes
    at enable/verify do not: they count per target in their own bucket
    (mfa-code:<target>, see _mfa_code_locked). A right password clears neither;
    a valid code at /auth/mfa/verify clears both, so enable/verify rounds with
    the right password cannot reset a count between bad codes."""
    assert self.deps.rate_limiter is not None
    key = _mfa_key(session)
    if self.deps.rate_limiter.is_locked_out(key):
        self._audit("mfa_reauth_failure", actor=session.username,
                    tenant_id=session.tenant_id, detail={"reason": "locked_out"})
        self._send(401, {"error": "reauthentication required"})
        return False
    password = body.get("password")
    if (not isinstance(password, str)
            or self.deps.users_db.verify_login(session.username, password) is None):
        self.deps.rate_limiter.record_failure(key)
        self._audit("mfa_reauth_failure", actor=session.username,
                    tenant_id=session.tenant_id, detail={"reason": "bad_password"})
        self._send(401, {"error": "reauthentication required"})
        return False
    return True


def _mfa_code_locked(self, session, target: str) -> bool:
    """S3b (c): wrong TOTP codes at enable/verify count per target in their own namespace
    (a correct password does not clear it). True means refused (429 sent)."""
    if self.deps.rate_limiter.is_locked_out(f"mfa-code:{target}"):
        self._audit("mfa_code_locked", actor=session.username,
                    tenant_id=session.tenant_id, detail={"target": target})
        self._send(429, {"error": "too many wrong codes; wait and try again"})
        return True
    return False


def route_mfa_enable(self):
    """POST /auth/mfa/enable -- opt-in MFA step one: generate a secret, store
    it (pending), and hand back the otpauth:// URI for a QR code.

    S3b (c): provisioning deactivates the account's current TOTP until the new code verifies, so
    while TOTP is ACTIVE it is refused (409) unless the caller replaces their OWN authenticator
    with a current code (`totp_code`), or a full admin resets ANOTHER user's TOTP explicitly
    (`"reset": true`, for a lost device). Either way every other session of the target ends."""
    session = self._current_session()
    if session is None:
        return self._send(401, {"error": "not logged in"})
    body = self._read_json_body(_MAX_BODY_BYTES)
    session = _check_mfa_write(self)
    if session is None or not mfa_reauth(self, session, body):
        return
    with self.deps.users_db.locked():
        return _enable_totp(self, body)


def _check_mfa_write(self):
    """_check_write for the two MFA routes: any role, also a session that may only enrol."""
    if not self._check_csrf():
        return None
    session = self._current_session()
    if session is None:
        self._send(401, {"error": "not logged in"})
    return session


def _enable_totp(self, body):
    session = _check_mfa_write(self)    # the password check took a while
    if session is None:
        return
    target = mfa_target(self, session, body)
    if target is None:
        return
    reset = False
    state = _totp_state(self.deps, target)
    if state is None:
        # Re-review of #258 (SF-A): a store error must not read as "no TOTP", or provisioning below
        # would switch an active TOTP off and end the account's sessions. Fail closed.
        self._audit("mfa_enable_refused", actor=session.username, tenant_id=session.tenant_id,
                    detail={"target": target, "reason": "user_store_error"})
        return self._send(503, {"error": "user store unavailable; try again"})
    if state:
        if target == session.username:
            if _mfa_code_locked(self, session, target):
                return
            code = body.get("totp_code")
            if not isinstance(code, str) or not self.deps.users_db.verify_totp(target, code):
                self.deps.rate_limiter.record_failure(f"mfa-code:{target}")
                self._audit("mfa_enable_refused", actor=session.username, tenant_id=session.tenant_id,
                            detail={"target": target, "reason": "totp_active_bad_code"})
                return self._send(409, {"error": "two-factor authentication is active; replacing the "
                                                 "authenticator needs a current code (totp_code)"})
            self.deps.rate_limiter.record_success(f"mfa-code:{target}")
        elif body.get("reset") is not True:
            return self._send(409, {"error": f"two-factor authentication is active for {target}; "
                                             "send \"reset\": true to reset it (lost device)"})
        else:
            reset = True
    try:
        uri = self.deps.users_db.provision_totp(target)
    except Exception:  # noqa: BLE001 - mfa module missing/broken
        return self._send(503, {"error": "MFA provisioning unavailable"})
    keep = self._session_token() if target == session.username else ""
    revoked = _end_sessions(self, target, keep)
    self._audit("mfa_reset" if reset else "mfa_enable", actor=session.username,
                tenant_id=session.tenant_id, detail={"target": target, "sessions_ended": revoked})
    if revoked == -1:
        return self._send(503, {"error": "a new secret is stored, but the open sessions could not be ended "
                                         "(session store unavailable): send the same request again"})
    return self._send(200, {"username": target, "otpauth_uri": uri,
                             "status": "pending-secret-verification"})


def _end_sessions(self, username: str, keep: str = "") -> int:
    """End every session of `username` except `keep`. A store without the method, or an error,
    gives -1, which the caller must put into the audit entry and into its answer."""
    try:
        return int(self.deps.sessions.invalidate_user(username, keep=keep))
    except Exception as e:  # noqa: BLE001 - reported by the caller
        _LOG.error("sessions of a changed account could not be ended", username=username, error=type(e).__name__)
        return -1


def route_mfa_verify(self):
    """POST /auth/mfa/verify -- opt-in MFA step two: activate a provisioned
    TOTP with a valid `totp_code`. Uses verify_totp (consumes the enrollment
    code = replay protection), not confirm_totp -- see in-repo comment."""
    session = self._current_session()
    if session is None:
        return self._send(401, {"error": "not logged in"})
    body = self._read_json_body(_MAX_BODY_BYTES)
    session = _check_mfa_write(self)
    if session is None or not mfa_reauth(self, session, body):
        return
    with self.deps.users_db.locked():
        return _verify_totp(self, body)


def _verify_totp(self, body):
    session = _check_mfa_write(self)    # the password check took a while
    if session is None:
        return
    target = mfa_target(self, session, body)
    if target is None:
        return
    code = body.get("totp_code")
    if not isinstance(code, str):
        return self._send(400, {"error": "totp_code (string) is required"})
    if _mfa_code_locked(self, session, target):
        return
    # gap-hunt R2-2 (decided 2026-10-20: KEEP): verify_totp also burns the step when confirming ENROLMENT, so the
    # first login inside the same +/-1 step window is rejected. That is deliberate: test_fix_mfa pins that the
    # enrolment code cannot be replayed at /auth/login. Cost: wait for the next 30 s code after enrolling.
    if not self.deps.users_db.verify_totp(target, code):
        self.deps.rate_limiter.record_failure(f"mfa-code:{target}")
        self._audit("mfa_verify_failure", actor=session.username,
                    tenant_id=session.tenant_id, detail={"target": target})
        return self._send(401, {"error": "invalid totp code"})
    self.deps.rate_limiter.record_success(f"mfa-code:{target}")
    # #261: a valid code is the only thing that clears the acting user's re-auth failure count
    # (mfa_reauth never clears it on a right password).
    self.deps.rate_limiter.record_success(_mfa_key(session))
    # S3b (c): only THIS session presented the code. Mark it, and end every other session of the
    # account, so no password-only session (an attacker's included) carries on after enrolment.
    keep = ""
    if target == session.username:
        keep = self._session_token()
        try:
            self.deps.sessions.mark_mfa(keep)
        except Exception:  # noqa: BLE001 - not marked: the session stays enrolment-only (fail closed)
            pass
    revoked = _end_sessions(self, target, keep)
    self._audit("mfa_verify_success", actor=session.username,
                tenant_id=session.tenant_id, detail={"target": target, "sessions_ended": revoked})
    answer: dict = {"username": target, "mfa_active": True}
    if revoked == -1:       # the code is used up, so this cannot be sent again
        answer["warning"] = ("the second factor is active, but other open sessions of this account could not be ended "
                             "(session store unavailable); a new password set by an admin ends them")
    return self._send(200, answer)


def route_post_report(self, report_alert_id: str):
    """POST /alerts/{id}/report -- generate + store a draft report.

    Drains any request body the client may send (this endpoint takes none) so
    the connection doesn't get reset with unread bytes still buffered; an
    unparseable/oversized Content-Length is a 400 (same as the triage route).
    """
    try:
        length = int(self.headers.get("Content-Length", 0))
    except (TypeError, ValueError):
        raise _BadRequest("invalid Content-Length")
    if length < 0:
        raise _BadRequest("invalid Content-Length")
    if length > _MAX_BODY_BYTES:
        self.close_connection = True
        raise _BadRequest("request body too large")
    elif length > 0:
        self.rfile.read(length)
    if not report_alert_id:
        raise _BadRequest("alert_id required")
    session = self._check_write("analyst")  # report generation is a write action
    if session is None:
        return
    found = self.deps.store.find_alert(report_alert_id)
    if found is None:
        return self._send(404, {"error": "alert not found"})
    _, alert_doc = found
    if not self._tenant_gate(session, alert_doc):
        return
    triage = alert_doc.get("triage") or _default_triage()
    q = parse_qs(self._query())
    template = (q.get("template", ["generic"])[0] or "generic").lower()
    if template == "nis2":
        stage = q.get("stage", ["notification"])[0]
        lang = q.get("lang", ["de"])[0]
        # gap-hunt R3-43: an unknown stage/lang used to be coerced silently to the default text.
        if stage not in nis2_template.STAGES or lang not in nis2_template.LANGUAGES:
            return self._send(400, {"error": "invalid stage or lang",
                                    "stages": list(nis2_template.STAGES),
                                    "langs": list(nis2_template.LANGUAGES)})
        report = nis2_template.build_report(alert_doc, triage, stage=stage, lang=lang)
    else:
        report = reporting.generate_report(
            reporting.attach_ai(self.deps.store, alert_doc), triage)
    session = self._check_write("analyst")
    if session is None or not self._tenant_gate(session, alert_doc):
        return
    report_index = reporting._report_index()
    self.deps.store.index(report_index, report["report_id"], report)
    self._audit("report_generated",
                actor=self._audit_actor(session),
                tenant_id=alert_doc.get("tenant_id"),
                detail={"alert_id": report_alert_id,
                        "report_id": report.get("report_id"),
                        "template": template})
    return self._send(200, report)


def route_post_triage(self, alert_id: str):
    """POST /alerts/{id}/triage -- partial {status?, note?} update.

    CAS-retry bounded at _CAS_MAX_RETRIES (optimistic concurrency across
    replicas; no process-wide lock -- see in-repo P2-5 comment). Preserves the
    existing note unless "note" is explicitly present (even as "").
    """
    if not alert_id:
        raise _BadRequest("alert_id required")

    if self._require_role("analyst") is None:  # triage status/note is a write action
        return

    try:
        length = int(self.headers.get("Content-Length", 0))
    except (TypeError, ValueError):
        raise _BadRequest("invalid Content-Length")
    if length < 0:
        raise _BadRequest("invalid Content-Length")
    if length > _MAX_BODY_BYTES:
        self.close_connection = True
        raise _BadRequest("request body too large")
    try:
        body = json.loads(self.rfile.read(length) or b"{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise _BadRequest("body must be valid JSON")
    if not isinstance(body, dict):
        raise _BadRequest("body must be a JSON object")

    status = body.get("status")
    if status is not None and status not in _STATUSES:
        raise _BadRequest(f"status must be one of {sorted(_STATUSES)}")
    note_present = "note" in body
    note = body.get("note")
    if note_present:
        if not isinstance(note, str):
            raise _BadRequest("note must be a string")
        note = note[:_MAX_NOTE_CHARS]

    for _attempt in range(_CAS_MAX_RETRIES):
        session = self._check_write("analyst")
        if session is None:
            return
        found = self.deps.store.find_alert_versioned(alert_id)
        if found is None:
            return self._send(404, {"error": "alert not found"})
        index, doc, version = found
        if not self._tenant_gate(session, doc):
            return

        triage = dict(doc.get("triage") or _default_triage())
        if status is not None:
            triage["status"] = status
        if note_present:
            triage["note"] = note
        triage["updated_at"] = int(time.time() * 1000)

        doc = dict(doc)
        doc["triage"] = triage
        session = self._check_write("analyst")      # the store was read in between
        if session is None or not self._tenant_gate(session, doc):
            return
        if self.deps.store.index_cas(index, alert_id, doc, version):
            self._audit("triage_update",
                        actor=self._audit_actor(session),
                        tenant_id=doc.get("tenant_id"),
                        detail={"alert_id": alert_id,
                                "status": triage.get("status"),
                                "updated_at": triage.get("updated_at")})
            return self._send(200, triage)
    return self._send(409, {"error": "conflicting concurrent updates, retry"})


class _DepsAccess:
    """Descriptor giving `deps` on BOTH the instance (routes: self.deps.store)
    and the make_handler-rendered subclass (test: Handler_Class.deps.store).

    A bare @property is only invoked on INSTANCE access; `SomeClass.deps`
    returns the property object itself, breaking the route-decomposition test
    that inspects the returned handler class's `.deps.store`. This descriptor
    delegates to the class attribute `_deps` for both access modes.
    """
    __slots__ = ("_name",)

    def __set_name__(self, owner, name):
        self._name = name

    def __get__(self, obj, objtype=None):
        # Instance access (obj is the Handler instance): find `_deps` on the
        # instance OR its class/MRO (make_handler sets it as a class attribute
        # on the returned subclass). Class access (`Handler_Class.deps`, obj is
        # None -> objtype is the class) resolves the same way.
        deps = None
        if obj is not None and "_deps" in obj.__dict__:
            deps = obj.__dict__["_deps"]
        if deps is None:
            for base in objtype.__mro__:
                if "_deps" in base.__dict__:
                    deps = base.__dict__["_deps"]
                    break
        if deps is None:
            raise RuntimeError("Handler.deps accessed before make_handler bound it")
        return deps

    def __set__(self, obj, value):
        obj._deps = value


class Handler(BaseHTTPRequestHandler):
    """Thin assembled HTTP handler. Shared request helpers live here; the
    per-route logic lives in the module-level `route_*`/`mfa_*` functions.
    `.deps` (the per-server dependency bundle) is bound by make_handler, which
    returns a one-line subclass carrying this server's own `_Deps`."""

    timeout = 15

    # Set on the per-server subclass by make_handler. Declared as Optional but
    # ALWAYS present on a server built by make_handler; `deps` (the custom
    # descriptor below) narrows the type + fails loud if accessed bare.
    _deps: "_Deps | None" = None
    deps = _DepsAccess()

    # -- shared helpers (request-scoped) ------------------------------------

    def _send(self, code: int, payload, extra_headers: dict | None = None):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):  # quiet
        pass

    def _query(self) -> str:
        """Raw query string of the current request path (added in the WP-2-I
        decomposition so route functions share one way to read the query;
        replaces the old per-route `urlparse(self.path).query`)."""
        return urlparse(self.path).query

    def _alert_id_from_path(self, path: str, resource: str = "triage") -> str | None:
        """The id in /alerts/{alert_id}/{resource} (resource: "triage" | "report")."""
        return self._id_from_path(path, "alerts", resource)

    def _id_from_path(self, path: str, prefix: str, resource: str | None = None) -> str | None:
        """The id in /{prefix}/{id} when resource is None, in /{prefix}/{id}/{resource} otherwise.

        An id holds what a log's author wrote (an ARN, a user name typed at a login prompt), so it can hold
        any character. The path is split as it was sent and only then decoded, once: a decoded slash is part
        of the id and never of the route. No other code decodes an id."""
        parts = path.strip("/").split("/")
        if len(parts) < 2 or parts[0] != prefix or parts[2:] != ([] if resource is None else [resource]):
            return None
        return self._decoded_id(parts[1])

    def _decoded_id(self, segment: str) -> str:
        """`segment` decoded; for the segment `-` with an `id` query parameter, that parameter. A query is the
        only place that keeps an id with a dot segment (`x/../y`): browsers and proxies resolve it in a path,
        encoded or not."""
        try:  # http.server reads the request line as latin-1
            if segment == "-":
                query = self._query().encode("latin-1").decode("utf-8")
                given = parse_qs(query, keep_blank_values=True, errors="strict").get("id", [])
                if len(given) > 1:
                    raise _BadRequest("more than one id")
                if given:
                    return given[0]
            return unquote(segment.encode("latin-1").decode("utf-8"), errors="strict")
        except UnicodeError:
            raise _BadRequest("the id is not valid UTF-8")

    # -- M4.2 session helpers (no-ops when RBAC is off) ----------------------

    def _session_token(self) -> str:
        raw = self.headers.get("Cookie")
        if not raw:
            return ""
        jar = SimpleCookie()
        jar.load(raw)
        morsel = jar.get(_SESSION_COOKIE)
        return morsel.value if morsel else ""

    # True when the last _current_session() could not ask the session store.
    session_store_away = False

    def _current_session(self):
        self.session_store_away = False
        if not self.deps.rbac_enabled:
            return None
        token = self._session_token()
        if not token:
            return None
        try:
            session = self.deps.sessions.resolve(token)
        except Exception:  # noqa: BLE001 - a session-store outage must never 500
            self.session_store_away = True
            return None
        if session is None:
            return None
        # Admin user management (2026-10-15): a session carries the role and the
        # tenant it was minted with. Re-check the account on every request so a
        # change takes effect immediately on both session backends, also one made
        # past PATCH /users (which ends the sessions itself), instead of at
        # session expiry. One primary-key SQLite read.
        try:
            row = self.deps.users_db.get_user(session.username)
        except Exception:  # noqa: BLE001 - fail closed on a broken user store
            row = None
        if (row is None or row["disabled"] or row["role"] != session.role
                or row["tenant_id"] != session.tenant_id):
            try:
                self.deps.sessions.invalidate(token)
            except Exception:  # noqa: BLE001 - best effort; still refused below
                pass
            return None
        return session

    def _check_mfa_setup(self) -> bool:
        """Pre-dispatch gate for every route except /auth/me, /auth/login,
        /auth/logout and /auth/mfa/{enable,verify}: an enrolment-only admin
        session gets 403 mfa_setup_required. True means go on."""
        if not self.deps.rbac_enabled or not _admin_mfa_required():
            return True
        session = self._current_session()
        if not mfa_setup_pending(self.deps, session):
            return True
        # Not audited per request: the console polls, so that would flood the trail. The
        # login_success entry already carries mfa_setup_required.
        self._send(403, _MFA_SETUP_BODY)
        return False

    def _require_role(self, minimum_role: str):
        """Return the active session if it satisfies `minimum_role`, or send an
        error response and return None. When RBAC is off this ALWAYS returns a
        truthy sentinel (auth already happened via check_api_key at the call site)."""
        if not self.deps.rbac_enabled:
            return True
        session = self._current_session()
        if session is None:
            self._send(401, {"error": "not logged in"})
            return None
        if not role_at_least(session.role, minimum_role):
            self._send(404, {"error": "no such path"})
            return None
        return session

    def _check_write(self, minimum_role: str):
        """The whole access check once more, for a route that changes something: CSRF, second factor, session or key,
        role; and the customer, for a session of another customer has ended. Ask when the body has arrived, because its
        sender decides how long that takes, and again right before the write if something slow came in between. Only
        this answer counts. Returns like _require_role."""
        if not self._check_csrf() or not self._check_mfa_setup() or not self._check_auth():
            return None
        return self._require_role(minimum_role)

    def _tenant_gate(self, session, doc: dict, not_found_msg: str = "alert not found") -> bool:
        """True if `session` (real Session, or True when RBAC is off) may access
        `doc`'s tenant. Sends 404 and returns False otherwise.

        Review-fix (2026-09-04): `not_found_msg` defaults to "alert not
        found" (every pre-Phase-5 caller is alert-scoped, unchanged), but a
        non-alert resource (entity/incident-graph/incident) must pass its
        own message -- a cross-tenant denial on GET /entities/{id} used to
        claim "alert not found", which is simply wrong for that resource
        and misleading to anyone debugging the response."""
        if session is True:  # RBAC off
            return True
        if can_access_tenant(session.role, session.tenant_id, doc.get("tenant_id")):
            return True
        self._send(404, {"error": not_found_msg})
        return False

    def _check_auth(self) -> bool:
        """Coarse pre-dispatch gate. `_require_role()` (session role) and
        `_tenant_gate()` (session tenant scope) do the fine-grained work
        per route; this only decides whether the caller presented SOME
        valid credential at all.

        Gap-hunt fix (2026-09-04): a valid RBAC session used to still need
        the API key header too when both FENGARDE_RBAC_DB and
        FENGARDE_API_KEY were set -- contradicting this module's own
        documented contract ("triage/report endpoints require a logged-in
        SESSION (not the API key)") and `_require_role`'s own comment
        ("when RBAC is off... auth already happened via check_api_key"),
        which only makes sense if a session is the alternative auth path
        when RBAC is ON. Untested combination (test_rbac_api never sends
        X-Api-Key) is exactly how this went unnoticed. A session with an
        insufficient role, or no session/key at all, is still rejected --
        by `_require_role`/`_tenant_gate` for the former, here for the
        latter.
        """
        if check_api_key(self.headers):
            return True
        if self.deps.rbac_enabled and self._current_session() is not None:
            return True
        self._send(401, {"error": "unauthorized"})
        return False

    def _audit_actor(self, session) -> str:
        """The actor name for an audit entry. RBAC-off (session is the True
        sentinel) means the shared API key is authenticating -- name it as a
        non-person actor; a real session uses its username."""
        if session is not True and session is not None:
            return str(session.username)
        return "api_key"

    def _audit(self, event: str, actor: str | None = None,
               tenant_id: str | None = None, detail: dict | None = None) -> None:
        """E1: fail-open audit write. Any failure inside the audit log is
        swallowed here so an audit outage can never raise into (and break) the
        login/triage/report request path."""
        try:
            self.deps.audit.record(event=event, actor=actor or "unknown",
                                   tenant_id=tenant_id, detail=detail)
        except Exception:  # noqa: BLE001 - fail-open, see audit.py docstring
            pass

    def _check_csrf(self) -> bool:
        """CSRF defense-in-depth for state-changing (POST) requests riding on
        an active browser session. A no-op when there is no active session
        (RBAC off, or the request carries no/invalid session cookie)."""
        session = self._current_session()
        if session is None:
            return True
        token = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(token, session.csrf_token):
            self._send(403, {"error": "missing or invalid CSRF token"})
            return False
        return True

    def _normalized_path(self) -> str:
        """Request path with an optional leading `/api/v1` stripped."""
        return _strip_api_v1(urlparse(self.path).path)

    def _rate_limit_ip(self) -> str:
        """Client identity for rate limiting: TCP peer, or X-Forwarded-For when
        RATE_LIMIT_TRUST_PROXY_HEADER=1 (nginx reverse-proxy topology)."""
        if os.getenv("RATE_LIMIT_TRUST_PROXY_HEADER", "").strip().lower() in ("1", "true", "yes"):
            xff = self.headers.get("X-Forwarded-For")
            if xff:
                return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else ""

    def _check_rate_limit(self) -> bool:
        """FIX L4: per-IP token-bucket guard. Sends 429 (Retry-After) and
        returns False when the caller's IP has exhausted its bucket; a no-op
        (always True) when rate limiting is disabled."""
        ip = self._rate_limit_ip()
        if _rate_limit_allowed(ip):
            return True
        body = json.dumps({"error": "rate limit exceeded"}).encode()
        self.send_response(429)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Retry-After", "60")
        self.end_headers()
        self.wfile.write(body)
        return False

    def _list_tenant_filter(self, session, requested: str | None) -> str | None:
        """The tenant_id to actually filter a list endpoint by. RBAC off
        (session is True) or role=admin: use whatever the caller asked for
        (None = every tenant). Any other role: ALWAYS the caller's own tenant,
        silently overriding a different requested value."""
        if session is True or session.role == "admin":
            return requested
        return session.tenant_id

    def _read_json_body(self, max_bytes: int) -> dict:
        try:
            length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            raise _BadRequest("invalid Content-Length")
        if length < 0:
            raise _BadRequest("invalid Content-Length")
        if length > max_bytes:
            raise _BadRequest("request body too large")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise _BadRequest("body must be valid JSON")
        if not isinstance(body, dict):
            raise _BadRequest("body must be a JSON object")
        return body

    # -- dispatchers (thin: decode path, forward to a per-route function) ---

    def do_GET(self):
        try:
            if not self._check_rate_limit():  # FIX L4 (no-op when off)
                return
            path = self._normalized_path()
            if self.deps.rbac_enabled and path == "/auth/me":
                return route_auth_me(self)
            if not self._check_mfa_setup():
                return
            if not self._check_auth():
                return
            self._route_get(path)
        except _BadRequest as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 - never let a handler crash the thread
            _LOG.error("GET handler raised", path=self.path, error=repr(e),
                       traceback=traceback.format_exc())
            self._send(500, {"error": "internal error"})

    def _route_get(self, path: str):
        if path == "/auth/check":
            return route_auth_check(self)
        if path == "/auth/check-admin":
            return route_auth_check_admin(self)
        if path == "/dashboard/alerts":
            return route_dashboard_alerts(self)
        if path == "/dashboard/events":
            return route_dashboard_events(self)
        if path == "/dashboard/ai-triage":
            return route_dashboard_ai_triage(self)
        if path == "/alerts":
            return route_list_alerts(self)
        if path == "/incidents":
            return route_list_incidents(self)
        if path == "/events":
            return route_list_events(self)
        if path == "/rules":
            return route_list_rules(self)
        if path == "/audit":
            return route_audit(self)
        if self.deps.rbac_enabled and path == "/users":
            return admin_api.route_list_users(self)
        if self.deps.rbac_enabled and path == "/webhooks":
            return admin_api.route_list_webhooks(self)

        report_alert_id = self._alert_id_from_path(path, "report")
        if report_alert_id is not None:
            return route_get_report(self, report_alert_id)

        # Phase 5 (2026-09-04): entity/causal-graph/evidence read path.
        graph_incident_id = self._id_from_path(path, "incidents", "graph")
        if graph_incident_id is not None:
            return route_get_incident_graph(self, graph_incident_id)
        evidence_incident_id = self._id_from_path(path, "incidents", "evidence")
        if evidence_incident_id is not None:
            return route_get_incident_evidence(self, evidence_incident_id)
        entity_id = self._id_from_path(path, "entities")
        if entity_id is not None:
            return route_get_entity(self, entity_id)

        alert_id = self._alert_id_from_path(path)
        if alert_id is None:
            return self._send(404, {"error": "no such path"})
        return route_get_triage(self, alert_id)

    def do_POST(self):
        try:
            if not self._check_rate_limit():  # FIX L4 (no-op when off)
                return
            path = self._normalized_path()
            if self.deps.rbac_enabled and path == "/auth/login":
                return route_auth_login(self)
            if self.deps.rbac_enabled and not self._check_csrf():
                return
            if self.deps.rbac_enabled and path == "/auth/logout":
                return route_auth_logout(self)
            if self.deps.rbac_enabled and path == "/auth/mfa/enable":
                return route_mfa_enable(self)
            if self.deps.rbac_enabled and path == "/auth/mfa/verify":
                return route_mfa_verify(self)
            if not self._check_mfa_setup():
                return
            # Admin manual device add: session-RBAC only (inventory_write.py docstring).
            if self.deps.rbac_enabled and path == "/inventory/assets":
                return inventory_write.route_post_inventory_asset(self)
            if self.deps.rbac_enabled and path == "/users":
                return admin_api.route_create_user(self)
            if not self._check_auth():
                return
            self._route_post(path)
        except _BadRequest as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 - never let a handler crash the thread
            _LOG.error("POST handler raised", path=self.path, error=repr(e),
                       traceback=traceback.format_exc())
            self._send(500, {"error": "internal error"})

    def _route_post(self, path: str):
        # Thin dispatcher: route to a dedicated per-route handler. Each id is
        # parsed once here and passed down -- not re-parsed inside the handler.
        report_alert_id = self._alert_id_from_path(path, "report")
        if report_alert_id is not None:
            return route_post_report(self, report_alert_id)
        # Phase 5 (2026-09-04): checked before the bare alert_id fallback
        # below, same ordering discipline _route_get already uses for its
        # own incidents sub-paths.
        report_incident_id = self._id_from_path(path, "incidents", "report")
        if report_incident_id is not None:
            return route_post_incident_report(self, report_incident_id)
        alert_id = self._alert_id_from_path(path)
        if alert_id is not None:
            return route_post_triage(self, alert_id)
        return self._send(404, {"error": "no such path"})

    def do_PUT(self):
        self._do_admin_write("PUT")

    def do_PATCH(self):
        self._do_admin_write("PATCH")

    def _do_admin_write(self, method: str):
        """PUT/PATCH dispatcher: same rate-limit -> CSRF -> auth -> error
        handling order as do_POST. Every PUT/PATCH route is session-RBAC only
        (admin_api.py), so with RBAC off nothing is routable."""
        try:
            if not self._check_rate_limit():  # FIX L4 (no-op when off)
                return
            path = self._normalized_path()
            if not self.deps.rbac_enabled:
                return self._send(404, {"error": "no such path"})
            if not self._check_csrf():
                return
            if not self._check_mfa_setup():
                return
            if not self._check_auth():
                return
            if method == "PATCH":
                name = self._id_from_path(path, "users")
                if name:
                    return admin_api.route_update_user(self, name)
            else:
                rule_id = self._id_from_path(path, "rules", "enabled")
                if rule_id:
                    return admin_api.route_set_rule_enabled(self, rule_id)
            return self._send(404, {"error": "no such path"})
        except _BadRequest as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 - never let a handler crash the thread
            _LOG.error(f"{method} handler raised", path=self.path, error=repr(e),
                       traceback=traceback.format_exc())
            self._send(500, {"error": "internal error"})


def make_handler(store, users_db=None, sessions: SessionStore | None = None,
                  rate_limiter: LoginRateLimiter | None = None,
                  audit_log: "audit.AuditLog | None" = None):
    """Returns a Handler class bound to the given store.

    WP-2-I: this is now a thin assembler -- it builds the `_Deps` bundle the
    per-route functions read through `self.deps` and returns a one-line
    per-server subclass of the module-level `Handler` carrying that bundle
    (mirroring the original per-call closure class, so two servers built with
    DIFFERENT stores stay fully isolated -- each request instance reads its
    own class's `.deps`). Callers see no change: the returned
    `BaseHTTPRequestHandler` subclass has exactly the same routes, methods,
    auth, status codes, response shapes and logging as before the refactor.

    ``users_db`` is None by default -> RBAC (M4.2) is OFF; pass a real
    ``shared.users.UserStore`` to turn on session login + role/tenant
    enforcement. ``sessions``/``rate_limiter`` default to fresh in-process
    instances when RBAC is on. ``audit_log`` defaults to the process-wide
    ``audit.default_audit()``.
    """
    rbac_enabled = users_db is not None
    if rbac_enabled:
        sessions = sessions or make_session_store()
        rate_limiter = rate_limiter or LoginRateLimiter()
    _audit = audit_log if audit_log is not None else audit.default_audit()

    class _BoundHandler(Handler):
        _deps = _Deps(store=store, users_db=users_db, sessions=sessions,
                     rate_limiter=rate_limiter, audit_log=_audit,
                     rbac_enabled=rbac_enabled)

    _BoundHandler.__name__ = "Handler"
    _BoundHandler.__qualname__ = "Handler"
    return _BoundHandler


def _ensure_report_index(store) -> None:
    """Pre-create today's reports-* index at startup. On a fresh stack the
    first POST .../report otherwise pays OpenSearch's lazy index creation
    (>5s) inside nginx's 5s proxy_read_timeout -> 504. Best-effort: a backend
    that is down at boot is logged and the write path still creates lazily.
    shortcut: only today's daily index is warmed; the first report after UTC
    midnight still creates the next one lazily (cheap on a warm cluster) --
    schedule a daily pre-create if that ever 504s."""
    index = reporting._report_index()
    try:
        store.ensure_index(index)
    except Exception as exc:  # noqa: BLE001 - startup must never die on this
        get_logger("ws3-indexer-triage").warn(
            "report index pre-create failed; first report write will create it lazily",
            index=index, error=str(exc))


def bootstrap_first_admin(users_db) -> None:
    """First-boot admin provisioning for the RBAC user store (WP-3.2).

    Order matters: (1) operator-chosen FENGARDE_ADMIN_PASSWORD; (2) in prod
    with FENGARDE_FIRST_BOOT_FILE and a NON-EMPTY store: log an error and
    generate nothing (a first-boot file must never rotate the live admin
    password); (3) empty store + prod + file: generate. Generation is atomic
    across processes: the O_EXCL file is the lock (the loser gets
    FileExistsError and creates nothing), and the file is rolled back if the
    admin could not be created, so the file's password is always the admin's.
    Only constant text and the file PATH are ever logged, never the password.

    Under FENGARDE_PROFILE=prod a first-boot file that cannot be provisioned
    (stale file, unwritable directory, unsupported platform) is FATAL
    (SystemExit(1)): a prod service with no admin is unusable, so it must not
    keep serving as if healthy. Call this on the MAIN thread (``init_rbac``
    from ``main()``), where SystemExit ends the process.
    """
    import os as _os
    from shared.prodcheck import (  # noqa: E402
        discard_first_boot_file, generate_first_boot_password, prod_active)
    from shared.users import ensure_first_boot_admin  # noqa: E402
    log = get_logger("ws3-indexer-triage")
    first_boot_file = _os.getenv("FENGARDE_FIRST_BOOT_FILE")

    def fatal(msg: str) -> NoReturn:
        log.error(msg, password_file=first_boot_file)
        print("FENGARDE_PROFILE=prod: " + msg, file=sys.stderr)
        sys.exit(1)

    # First-boot bootstrap: the admin password comes from the operator via
    # FENGARDE_ADMIN_PASSWORD -- the service never generates, logs, or
    # stores a plaintext credential (only the scrypt hash reaches disk).
    created = ensure_first_boot_admin(users_db)
    if created:
        log.info(
            "first-boot admin account created from "
            "FENGARDE_ADMIN_PASSWORD (unset it now -- it is no "
            "longer needed and env vars leak via inspect/exec)",
            username=created,
        )
    elif prod_active() and first_boot_file and users_db.count() > 0:
        log.error(
            "FENGARDE_PROFILE=prod with FENGARDE_FIRST_BOOT_FILE "
            "but the user store is NOT empty -- refusing to "
            "generate (a first-boot file must never rotate the "
            "live admin password)",
        )
    elif users_db.count() == 0:
        if prod_active() and first_boot_file:
            try:
                generated = generate_first_boot_password()
            except (OSError, RuntimeError) as exc:
                if isinstance(exc, FileExistsError) and _os.path.lexists(first_boot_file):
                    fatal(
                        "FENGARDE_FIRST_BOOT_FILE already exists but the user store "
                        "is empty -- refusing to overwrite it (another process is "
                        "bootstrapping, or a stale file is left over: delete it and "
                        "restart)")
                fatal(
                    "cannot create FENGARDE_FIRST_BOOT_FILE (symlink, "
                    "permissions, missing directory or unsupported platform) "
                    "-- no admin account created; the directory must exist and "
                    "be writable by the service user (uid 10001 in the image)")
            try:
                created = ensure_first_boot_admin(users_db, password=generated)
            except Exception:  # noqa: BLE001 - roll back, then surface
                discard_first_boot_file()
                raise
            if created:
                log.info(
                    "prod first-boot admin account created; password "
                    "written to the FIRST_BOOT file -- rotate it via the "
                    "admin API after first login, then delete the file",
                    username=created,
                    password_file=first_boot_file,
                )
            else:
                discard_first_boot_file()
                log.error(
                    "first-boot admin was not created (the store filled in "
                    "the meantime) -- generated file removed",
                )
        else:
            log.warn(
                "RBAC enabled but the user store is empty and "
                "FENGARDE_ADMIN_PASSWORD is unset -- no one can log "
                "in. Set FENGARDE_ADMIN_PASSWORD (or, in prod, "
                "FENGARDE_FIRST_BOOT_FILE) and restart to "
                "create the first admin account."
            )


def init_rbac():
    """Open the RBAC user store (opt-in) and bootstrap the first admin.

    M4.2 RBAC: opt-in via FENGARDE_RBAC_DB (a SQLite file path), same
    unset-is-off convention as FENGARDE_API_KEY/dashboard basic-auth/Redis
    AUTH. Unset -> None -> make_handler(store) with no users_db -> byte-for-byte
    pre-M4.2 behavior. The ws3 daemon calls this on the MAIN thread (before
    starting the triage thread) so a prod bootstrap failure is fatal to the
    process instead of silently killing only the API thread.
    """
    import os as _os
    rbac_db_path = _os.getenv("FENGARDE_RBAC_DB")
    if not rbac_db_path:
        return None
    from shared.users import UserStore  # noqa: E402
    users_db = UserStore(rbac_db_path)
    bootstrap_first_admin(users_db)
    return users_db


_UNSET = object()


def serve(store, host="0.0.0.0", port=8013, users_db=_UNSET):
    warn_if_disabled("ws3-indexer-triage")
    # WP-3.2: FENGARDE_PROFILE=prod refuses to serve triage/RBAC with an
    # incomplete or default-secured auth surface (one numbered list).
    from shared.prodcheck import prod_or_die  # noqa: E402
    prod_or_die("ws3-indexer-triage")
    _ensure_report_index(store)

    if users_db is _UNSET:  # standalone callers; the daemon passes init_rbac()'s result
        users_db = init_rbac()

    handler_cls = make_handler(store, users_db=users_db)
    srv = ThreadingHTTPServer((host, port), handler_cls)
    get_logger("ws3-indexer-triage").info(
        "listening", url=f"http://{host}:{port}",
        rbac="enabled" if users_db else "disabled",
    )
    srv.serve_forever()
