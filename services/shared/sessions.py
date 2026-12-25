"""M4.2 RBAC: session tokens -- in-memory (default) or Redis-backed (opt-in).

A session is an opaque, cryptographically-random token (`secrets.token_urlsafe`,
not a guessable/incrementing id) mapped to (username, role, tenant_id,
expires_at). Issued by the login endpoint as an HttpOnly cookie so the
browser's JS never holds it (same discipline the dashboard already applies
to X-Api-Key -- nginx injects it server-side, the browser never sees it).

Two backends, selected by ``make_session_store()`` via
``FENGARDE_SESSION_BACKEND``:

- ``memory`` (default, byte-for-byte the pre-2026-07-21 behavior):
  in-process dict; a service restart logs everyone out; correct for a
  single replica.
- ``redis``: one Redis hash per token with a native ``EXPIRE`` TTL, so
  every WS-3 replica sees the same sessions and logout/expiry is global.
  WS-6 (the inventory API) reads the same store, so one login counts for
  both services. Uses the stack's existing ``REDIS_URL``; with
  ``BUS_BACKEND=redis-sentinel`` (the HA profile) the current master is
  asked from the Sentinels, as the bus does.

**Fail-loud, deliberately.** If ``redis`` is requested and unreachable,
``make_session_store()`` raises at startup instead of falling back to
memory. Sessions are a security boundary: a silent fallback would quietly
turn "logout everywhere" into "logout on one replica" -- the exact bug the
Redis backend exists to prevent. (Contrast the bus, which does fall back:
a degraded transport is visible in /health; a degraded session store is
invisible.)

**Redis session rows are HMAC-signed and the signature is MANDATORY (FIX 5,
follow-up 2026-08-06).** Any process that can write to Redis can otherwise
forge an admin session with a raw HSET. ``RedisSessionStore.__init__``
refuses to start unless ``FENGARDE_SESSION_SECRET`` is set (fail loud, same
posture as the unreachable-Redis case above -- a silent per-process random
fallback would sign sessions with a key no OTHER replica shares, so every
replica but the one that minted a session would reject it as unsigned,
which is just as broken as no signing at all). ``resolve()`` then requires
every row to carry a valid ``sig``; a row with no ``sig`` (legacy data, or a
forged row that omits it) is rejected outright -- there is no backward-
compatible unsigned path, because leaving one open is exactly the gap FIX 5
closes. The signature also covers the row's key, so a row counts only for the
session it was written for.

**Redis never gets the token.** The row's key holds the token's SHA-256, so a
reader of Redis (a dump, a replica, a client error text) has nothing to sign in
with. Rows from before this change no longer resolve: those users sign in again.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Optional

DEFAULT_SESSION_TTL_S = 8 * 3600  # 8-hour session, a work-day

_REDIS_KEY_PREFIX = "fengarde:session:"
# mark_mfa's compare-and-set: KEYS[1] the row, ARGV[1] the signature read, ARGV[2] the new one.
_MARK_MFA_LUA = (
    "if redis.call('HGET', KEYS[1], 'sig') ~= ARGV[1] then return 0 end "
    "redis.call('HSET', KEYS[1], 'mfa', '1', 'sig', ARGV[2]) return 1"
)


# -- FIX 5: server-side HMAC signing of the Redis-held session hash --------
# Without a signature, any process that can write to Redis can forge an
# admin session (raw HGETALL with no integrity check). We HMAC-SHA256-sign
# the stored data with a server key so only a process holding the same key
# can mint sessions that `resolve()` will accept. MANDATORY, not opt-in:
# RedisSessionStore.__init__ refuses to construct without
# FENGARDE_SESSION_SECRET set (see its docstring) -- a prior version fell
# back to a random per-process secret with a warning, which silently
# defeated cross-replica signing (each replica would sign with its own
# unshared key, so every replica's sessions would look "forged" -- i.e.
# unsigned -- to every other replica) instead of refusing to start.


def _session_secret() -> bytes:
    """The mandatory HMAC key, from FENGARDE_SESSION_SECRET.

    Only ever called after RedisSessionStore.__init__ has already verified
    the env var is set (see there) -- this raises instead of silently
    degrading if that invariant is somehow violated (e.g. a future call
    site added before construction).
    """
    s = os.getenv("FENGARDE_SESSION_SECRET", "")
    if not s:
        raise RuntimeError(
            "FENGARDE_SESSION_SECRET is not set; session signing has no key. "
            "RedisSessionStore.__init__ should have refused to start before "
            "this was ever called.")
    return s.encode("utf-8")


def _redis_key(token: str) -> str:
    """The Redis key of a session."""
    # SHA-256 without salt or stretching is enough: the token is 32 random bytes, so it cannot be guessed from its hash.
    return _REDIS_KEY_PREFIX + hashlib.sha256(token.encode()).hexdigest()


def _sign(data: dict, key: str) -> str:
    """Deterministic HMAC-SHA256 hexdigest over the sorted-keys JSON of the
    row's key and session data (sort_keys=True so create()/resolve() agree)."""
    payload = json.dumps({"key": key, "data": data}, sort_keys=True)
    return hmac.new(_session_secret(), payload.encode(), hashlib.sha256).hexdigest()


@dataclass
class Session:
    username: str
    role: str
    tenant_id: str
    expires_at: float
    csrf_token: str
    # S3b (c): True only for a session that presented a second factor: a login with a valid TOTP
    # code, or the session that verified its own enrolment (mark_mfa). Never derived from the
    # account's state, so a password-only session is not upgraded when the account enrols.
    mfa: bool = False


class SessionStore:
    def __init__(self, ttl_s: int = DEFAULT_SESSION_TTL_S):
        self.ttl_s = ttl_s
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, username: str, role: str, tenant_id: str, mfa: bool = False) -> str:
        """Returns the session token (unchanged signature/behavior for
        existing callers; `mfa` defaults to False). A second, independent random value --
        `csrf_token`, readable via resolve(token).csrf_token -- is minted
        alongside it; the HTTP layer hands that to the browser in a
        response BODY (never the cookie itself) and requires it echoed
        back on state-changing requests. See triage_api.py's `_check_csrf`
        docstring for why this is a second, independent layer on top of
        the cookie's own SameSite=Strict."""
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        # 0/non-positive TTL = immediate expiry, never stored. Deliberately
        # deterministic (not `expires_at = now + 0`): a coarse clock can make
        # that resolve() as NOT-yet-expired, and the Redis store already
        # special-cases ttl_s <= 0 -- parity here keeps both backends honoring
        # the same contract that test_sessions.py `_body_expiry` asserts.
        if self.ttl_s <= 0:
            return token  # already expired; matches redis-store resolve() -> None
        with self._lock:
            self._sessions[token] = Session(
                username=username, role=role, tenant_id=tenant_id,
                expires_at=time.time() + self.ttl_s, csrf_token=csrf_token, mfa=bool(mfa),
            )
        return token

    def resolve(self, token: str) -> Optional[Session]:
        """Return the Session if `token` is valid and not expired, else
        None. An expired session is evicted on lookup (lazy cleanup -- no
        background sweep thread needed for a bounded, low-cardinality
        session set)."""
        if not token:
            return None
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if session.expires_at < time.time():
                del self._sessions[token]
                return None
            return session

    def invalidate(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)

    def mark_mfa(self, token: str) -> bool:
        """S3b (c): record that this session presented a second factor. False if it is gone."""
        with self._lock:
            session = self._sessions.get(token)
            if session is None or session.expires_at < time.time():
                return False
            session.mfa = True
            return True

    def invalidate_user(self, username: str, keep: str = "") -> int:
        """End every session of `username` except the token `keep`; returns how many ended."""
        with self._lock:
            gone = [tok for tok, s in self._sessions.items() if s.username == username and tok != keep]
            for tok in gone:
                del self._sessions[tok]
            return len(gone)

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)


class RedisSessionStore:
    """Same API as SessionStore, state in Redis.

    One hash per token under ``fengarde:session:<SHA-256 of the token>`` with a native
    ``EXPIRE`` TTL -- no lazy-eviction code needed, Redis ages sessions out
    itself, and every replica sharing the URL sees the same session set.
    ``ttl_s <= 0`` mirrors the memory store's immediate-expiry semantics
    (used by tests): the session is never stored.
    """

    def __init__(self, url: Optional[str] = None, ttl_s: int = DEFAULT_SESSION_TTL_S):
        import redis  # lazy, same idiom as shared/bus.py
        # FIX 5 follow-up (2026-08-06): fail loud, at construction, if no
        # signing secret is configured -- checked BEFORE the Redis connection
        # so a missing-secret misconfiguration surfaces as its own clear error
        # rather than being masked by (or confused with) a connectivity
        # failure. See the module docstring's "Redis session rows are
        # HMAC-signed" section for why this can't silently fall back.
        if not os.getenv("FENGARDE_SESSION_SECRET"):
            raise RuntimeError(
                "FENGARDE_SESSION_SECRET must be set to use "
                "FENGARDE_SESSION_BACKEND=redis. It HMAC-signs every session "
                "row so a process that can write to Redis directly (but "
                "doesn't hold this secret) cannot forge an authenticated "
                "session. Refusing to start without it.")
        self.ttl_s = ttl_s
        # socket_timeout: a Redis that hangs must end in "no access", not in a request that never returns.
        timeouts = {"socket_connect_timeout": 2, "socket_timeout": 5}
        if url is None and os.getenv("BUS_BACKEND", "").strip().lower() == "redis-sentinel":
            # The HA profile has no host behind REDIS_URL. master_for asks the Sentinels again on every new
            # connection, so a failover needs no restart.
            from redis.sentinel import Sentinel
            from shared.bus import sentinel_hosts
            hosts = sentinel_hosts()
            if not hosts:
                raise RuntimeError("BUS_BACKEND=redis-sentinel with FENGARDE_SESSION_BACKEND=redis needs "
                                   "REDIS_SENTINEL_HOSTS (host:port[,host:port...])")
            password = os.getenv("REDIS_PASSWORD") or None
            self.r = Sentinel(hosts, password=password, **timeouts).master_for(
                os.getenv("REDIS_SENTINEL_MASTER", "mymaster"), decode_responses=True)
        else:
            self.r = redis.Redis.from_url(
                url or os.getenv("REDIS_URL") or "redis://localhost:6379/0",
                decode_responses=True, **timeouts)
        self.r.ping()  # fail-loud at construction, not on first request

    def create(self, username: str, role: str, tenant_id: str, mfa: bool = False) -> str:
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        if self.ttl_s <= 0:
            return token  # already expired; matches memory-store resolve() -> None
        key = _redis_key(token)
        data = {
            "username": username, "role": role, "tenant_id": tenant_id,
            "expires_at": str(time.time() + self.ttl_s), "csrf_token": csrf_token,
            "mfa": "1" if mfa else "0",
        }
        pipe = self.r.pipeline()
        mapping = dict(data)
        mapping["sig"] = _sign(data, key)
        pipe.hset(key, mapping=mapping)  # type: ignore[arg-type]  # redis-py stubs union-broaden str->bytes; str-only is safe at runtime
        pipe.expire(key, self.ttl_s)
        pipe.execute()
        return token

    def resolve(self, token: str) -> Optional[Session]:
        if not token:
            return None
        key = _redis_key(token)
        data = self.r.hgetall(key)
        if not data:
            return None
        # FIX 5 follow-up: signing is MANDATORY for this backend (enforced at
        # __init__ -- a live RedisSessionStore always has a configured
        # secret), so a row with NO `sig`, or one whose `sig` doesn't verify,
        # is rejected outright. No backward-compat unsigned path: leaving one
        # open would let an attacker who can write to Redis directly (the
        # exact threat FIX 5 exists for) just omit `sig` and resolve
        # unchecked, same as before FIX 5 shipped.
        sig = data.pop("sig", None)
        if not sig or not hmac.compare_digest(str(sig), _sign(data, key)):
            return None
        # Gap-hunt (2026-08-26) R3-60: expiry rested entirely on the Redis key
        # TTL; resolve() never compared expires_at against now. A TTL that was
        # missed/failed to set (or a Redis-backed row living past its bound for
        # any reason) resolved as a live session indefinitely. Enforce the
        # stored expiry explicitly, mirroring the MemoryStore contract.
        expires_at = float(data["expires_at"])
        # Review finding (2026-08-27): `if expires_at and ...` treated
        # expires_at == 0.0 (unambiguously expired: epoch 1970) as falsy and
        # SKIPPED the check entirely -- a row somehow written or tampered
        # with expires_at=0.0 would resolve as valid forever, the exact
        # failure this fix exists to close. expires_at is always a real
        # float on every row this store writes (create() always sets it),
        # so there's no "missing" case to guard against here.
        if time.time() > expires_at:
            # best-effort tombstone so a repeated stale resolve doesn't re-read
            # the same dead row
            try:
                self.r.delete(key)
            except Exception:
                pass
            return None
        return Session(
            username=str(data["username"]), role=str(data["role"]),
            tenant_id=str(data["tenant_id"]),
            expires_at=expires_at,
            csrf_token=str(data["csrf_token"]),
            # rows written before S3b (c) have no "mfa" field: they count as password-only
            mfa=data.get("mfa") == "1",
        )

    def invalidate(self, token: str) -> None:
        if token:
            self.r.delete(_redis_key(token))

    def mark_mfa(self, token: str) -> bool:
        """S3b (c): set the signed `mfa` field of a live, correctly signed row (TTL kept)."""
        if not token:
            return False
        key = _redis_key(token)
        data = self.r.hgetall(key)
        if not data:
            return False
        sig = data.pop("sig", None)
        if not sig or not hmac.compare_digest(str(sig), _sign(data, key)) or time.time() > float(data["expires_at"]):
            return False
        data["mfa"] = "1"
        # Compare-and-set in one Redis step (re-review of #258, N1): write only while the row still
        # carries the signature read above. A row deleted in between (logout, invalidate_user) is
        # not brought back, and HSET keeps the key's TTL.
        return bool(self.r.eval(_MARK_MFA_LUA, 1, key, str(sig), _sign(data, key)))

    def invalidate_user(self, username: str, keep: str = "") -> int:
        """End every session of `username` except the token `keep` (a scan, like count())."""
        keep_key = _redis_key(keep) if keep else ""
        n = 0
        for key in self.r.scan_iter(match=_REDIS_KEY_PREFIX + "*", count=100):
            if key != keep_key and self.r.hget(key, "username") == username:
                self.r.delete(key)
                n += 1
        return n

    def count(self) -> int:
        n = 0
        for _ in self.r.scan_iter(match=_REDIS_KEY_PREFIX + "*", count=100):
            n += 1
        return n


def session_backend() -> str:
    """The configured backend name. Empty counts as unset: Compose passes an unset variable as ""."""
    return os.getenv("FENGARDE_SESSION_BACKEND", "").strip().lower() or "memory"


def make_session_store(ttl_s: int = DEFAULT_SESSION_TTL_S):
    """Backend factory: FENGARDE_SESSION_BACKEND = memory (default) | redis.

    Unknown values and an unreachable Redis both raise -- see the module
    docstring for why there is no silent fallback here.
    """
    backend = session_backend()
    if backend == "memory":
        return SessionStore(ttl_s=ttl_s)
    if backend == "redis":
        return RedisSessionStore(ttl_s=ttl_s)
    raise ValueError(
        f"FENGARDE_SESSION_BACKEND={backend!r} is not a session backend "
        "(expected 'memory' or 'redis')")


# Load the client library NOW, on the thread that imports this module (the main one, before a service starts any
# other). WS-3 and WS-6 build the bus and the session store on two threads: importing `redis` and `redis.sentinel`
# at the same moment there ended in "partially initialized module 'redis.client'" and a service that did not start
# (seen live, 2026-12-25). A missing package is reported when the store is built.
if session_backend() == "redis":
    try:
        import redis.sentinel  # noqa: F401
    except ImportError:
        pass
