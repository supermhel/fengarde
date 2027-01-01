"""Session-store lifecycle tests, parametrized over memory (always) + redis
(when reachable) -- same pattern as services/shared/test_runner.py's
_BACKENDS. Proves SessionStore and RedisSessionStore agree on behavior:
create/resolve round-trip, csrf_token presence, expiry, invalidate, count.

The memory half runs in the default zero-infra gate. The redis half is
opt-in (SESSION_TEST_REDIS=1 + a reachable broker) and joins `make test-live`.

Run: python services/shared/test_sessions.py
     SESSION_TEST_REDIS=1 python services/shared/test_sessions.py
"""
from __future__ import annotations

import hmac
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shared.sessions import SessionStore, RedisSessionStore, make_session_store  # noqa: E402
from shared import sessions as _sessions_mod  # noqa: E402
from shared.testkit_redis import FakeSessionRedis  # noqa: E402

FAILS: list[str] = []

# The Redis half runs in its own key namespace (review of #328, finding 5). RedisSessionStore.count() and
# invalidate_user() scan every key under the module prefix, so on a shared Redis (two gate runs, or a run beside
# the live stack) another process's sessions moved the count between test_count's reads and it failed at random.
# Each write is synchronous (pipeline.execute()), so waiting would not help: the extra keys are real. The store
# reads the module-level prefix on every call, so pointing it at a run-unique namespace isolates this run.
_RUN_PREFIX = f"fengarde:test-session:{uuid.uuid4().hex}:"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _redis_reachable():
    if os.getenv("SESSION_TEST_REDIS", "0") != "1":
        return False
    try:
        import redis  # type: ignore
        r = redis.Redis.from_url(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True, socket_connect_timeout=1)
        r.ping()
        return True
    except Exception:
        return False


_BACKENDS: list[tuple[str, Callable[..., Any] | None]] = [
    ("memory", lambda ttl_s=None: SessionStore(**({"ttl_s": ttl_s} if ttl_s is not None else {}))),
]
if _redis_reachable():
    _sessions_mod._REDIS_KEY_PREFIX = _RUN_PREFIX
    _BACKENDS.append(("redis", lambda ttl_s=None: RedisSessionStore(**({"ttl_s": ttl_s} if ttl_s is not None else {}))))
else:
    _BACKENDS.append(("redis", None))


def _drop_run_keys():
    """Best effort: remove this run's keys (8 h TTL otherwise) from the shared Redis."""
    if _sessions_mod._REDIS_KEY_PREFIX != _RUN_PREFIX:
        return
    try:
        import redis  # type: ignore
        r = redis.Redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)
        for key in r.scan_iter(match=_RUN_PREFIX + "*", count=100):
            r.delete(key)
    except Exception:
        pass


def _test_redis_count_ignores_other_namespaces():
    """The fix above, pinned: a session another process writes under the production prefix while this run counts
    is not this run's, and must not move this run's count()."""
    if _sessions_mod._REDIS_KEY_PREFIX != _RUN_PREFIX:
        print("  [SKIP] test_redis_count_ignores_other_namespaces (SESSION_TEST_REDIS!=1 or no reachable Redis)")
        return
    store = RedisSessionStore()
    before = store.count()
    foreign = "fengarde:session:" + uuid.uuid4().hex   # what a concurrent gate run or the live stack writes
    store.r.hset(foreign, mapping={"username": "other-run"})
    store.r.expire(foreign, 60)
    try:
        store.create("f1", "viewer", "acme")
        check(store.count() == before + 1,
              f"count() must see only this run's namespace, got {store.count()} (before {before})")
    finally:
        store.r.delete(foreign)
    print("  . test_redis_count_ignores_other_namespaces")


def _body_create_resolve_roundtrip(make_store):
    store = make_store()
    token = store.create("alice", "admin", "acme")
    session = store.resolve(token)
    check(session is not None, "resolve() must find a just-created session")
    check(session.username == "alice" and session.role == "admin"
          and session.tenant_id == "acme", f"session fields wrong: {session}")
    check(bool(session.csrf_token), "csrf_token must be present and non-empty")


def _body_unknown_token_resolves_none(make_store):
    store = make_store()
    check(store.resolve("not-a-real-token") is None, "unknown token must resolve to None")
    check(store.resolve("") is None, "empty token must resolve to None")


def _body_expiry(make_store):
    store = make_store(0)  # immediate expiry
    token = store.create("bob", "viewer", "acme")
    check(store.resolve(token) is None, "a 0-ttl session must already be expired")


def _test_redis_resolve_enforces_stored_expiry():
    """R3-60 regression (2026-08-26/27): resolve() must reject a row whose
    stored `expires_at` is in the past even when the Redis key's own TTL
    has NOT yet evicted it (e.g. a TTL that was set wrong, or a replica
    lag/clock-skew scenario where the key outlives its logical deadline).

    The existing `_body_expiry` test (ttl_s=0) does NOT exercise this: on
    RedisSessionStore, ttl_s<=0 makes create() return a token WITHOUT ever
    writing a row (`if self.ttl_s <= 0: return token`), so resolve()==None
    there proves "no such key", not "stored expires_at enforced". This test
    creates a REAL row with a long TTL, then rewrites its `expires_at`
    field directly (re-signed, matching a real tampered/stale row) to be
    in the past while leaving the Redis TTL alone, and asserts resolve()
    still rejects it -- proving the explicit expires_at comparison this
    finding added, not the TTL, is what closes the request.
    """
    if not _redis_reachable():
        print("  [SKIP] test_redis_resolve_enforces_stored_expiry (SESSION_TEST_REDIS!=1 or no reachable Redis)")
        return
    store = RedisSessionStore(ttl_s=3600)  # long TTL: the key itself must NOT have expired
    token = store.create("eve", "viewer", "acme")
    check(store.resolve(token) is not None, "sanity: freshly-created session must resolve")

    key = _sessions_mod._redis_key(token)
    data = store.r.hgetall(key)
    data.pop("sig", None)
    data["expires_at"] = str(0.0)  # 1970 -- unambiguously in the past
    data["sig"] = _sessions_mod._sign(data, key)
    store.r.hset(key, mapping=data)

    ttl_before = store.r.ttl(key)
    check(ttl_before > 0, f"sanity: the Redis key TTL must still be live (got {ttl_before}) -- "
          "otherwise this test proves nothing about the expires_at check specifically")
    check(store.resolve(token) is None,
          "resolve() must reject a row with a past expires_at even though the "
          "Redis key's own TTL has not evicted it yet")
    check(store.r.exists(key) == 0,
          "resolve() must best-effort tombstone (delete) a row it rejected for "
          "expiry, so a repeated stale resolve doesn't re-read the same dead row")


def _body_invalidate(make_store):
    store = make_store()
    token = store.create("carol", "admin", "acme")
    check(store.resolve(token) is not None, "sanity: session exists before invalidate")
    store.invalidate(token)
    check(store.resolve(token) is None, "invalidate() must make the token unresolvable")


def _body_count(make_store):
    store = make_store()
    before = store.count()
    t1 = store.create("d1", "viewer", "acme")
    store.create("d2", "viewer", "acme")
    check(store.count() == before + 2, f"count() must reflect both created sessions, got {store.count()}")
    store.invalidate(t1)
    check(store.count() == before + 1, f"count() must drop after invalidate, got {store.count()}")


def _test_redis_content_is_not_a_credential():
    """What Redis holds, or is sent, does not let its reader use a session; every method works on the hashed keys.
    In memory (FakeSessionRedis), so it runs without a broker."""
    saved = os.environ.get("FENGARDE_SESSION_SECRET")
    os.environ["FENGARDE_SESSION_SECRET"] = "test-only-session-secret"
    key_of = _sessions_mod._redis_key
    try:
        st = object.__new__(RedisSessionStore)
        fake = FakeSessionRedis()
        st.ttl_s, st.r = 3600, fake
        root, other, alice = tokens = [st.create("root", "admin", "default"), st.create("root", "admin", "default"),
                                       st.create("alice", "analyst", "acme")]
        session = st.resolve(root)
        check(session is not None and session.username == "root" and st.count() == 3, "create, resolve, count")
        check(st.mark_mfa(root) and st.resolve(root).mfa and not st.resolve(other).mfa, "mark_mfa marks one session")
        for key in list(fake.h):
            check(st.resolve(key.rsplit(":", 1)[1]) is None, "the text of a Redis key must not work as a token")

        # the signature covers the key: a signed row copied under another session's key is refused
        own_row = fake.h[key_of(alice)]
        fake.h[key_of(alice)] = dict(fake.h[key_of(root)])
        check(st.resolve(alice) is None and not st.mark_mfa(alice), "a copied row must not resolve")
        fake.h[key_of(alice)] = own_row

        # a session from before the update (token in the key, signature without the key) has ended
        old = {k: v for k, v in own_row.items() if k != "sig"}
        old_sig = hmac.new(b"test-only-session-secret", json.dumps(old, sort_keys=True).encode(), "sha256").hexdigest()
        for old_key in (_sessions_mod._REDIS_KEY_PREFIX + "old-token", key_of("old-token")):
            fake.h[old_key] = {**old, "sig": old_sig}
        check(st.resolve("old-token") is None, "a session from before the update must have ended")

        check(st.invalidate_user("root", keep=root) == 1 and st.resolve(other) is None
              and st.resolve(root) is not None, "invalidate_user must end the other sessions and keep the named one")
        st.invalidate(alice)
        check(st.resolve(alice) is None and key_of(alice) not in fake.h, "invalidate must delete the row")

        # an expired row is refused and removed, under its hashed key
        past = {**{k: v for k, v in fake.h[key_of(root)].items() if k != "sig"}, "expires_at": "0.0"}
        fake.h[key_of(root)] = {**past, "sig": _sessions_mod._sign(past, key_of(root))}
        check(st.resolve(root) is None and key_of(root) not in fake.h, "an expired row must be refused and removed")

        check(len(fake.sent) > 20 and not any(t in cmd for t in tokens for cmd in fake.sent),
              "no command sent to Redis may contain a session token")
    except Exception as e:
        FAILS.append(f"test_redis_content_is_not_a_credential raised: {e!r}")
    finally:
        if saved is None:
            os.environ.pop("FENGARDE_SESSION_SECRET", None)
        else:
            os.environ["FENGARDE_SESSION_SECRET"] = saved
    print("  . test_redis_content_is_not_a_credential")


class _ScanRepeats(FakeSessionRedis):
    """SCAN may return a key more than once."""

    def scan_iter(self, match="*", count=100):
        keys = super().scan_iter(match, count)
        return [*keys, *keys[:50]]


def _test_ending_sessions_takes_few_round_trips():
    """invalidate_user runs while the account lock is held: its time must not grow by a round trip per session."""
    saved = os.environ.get("FENGARDE_SESSION_SECRET")
    os.environ["FENGARDE_SESSION_SECRET"] = "test-only-session-secret"
    try:
        st = object.__new__(RedisSessionStore)
        fake = _ScanRepeats()
        st.ttl_s, st.r = 3600, fake
        tokens = [st.create("root" if i % 5 else "alice", "admin", "default") for i in range(2500)]
        before = fake.trips
        ended = st.invalidate_user("root", keep=tokens[1])
        trips = fake.trips - before
        check(ended == 1999, f"2000 sessions of root, one kept: must count 1999, got {ended}")
        check(st.resolve(tokens[1]) is not None and len(fake.h) == 501, f"only root's others end: {len(fake.h)} left")
        check(trips <= 10, f"2500 sessions: {trips} round trips")
        check(st.invalidate_user("nobody") == 0 and len(fake.h) == 501, "an unknown user ends nothing")
    except Exception as e:
        FAILS.append(f"test_ending_sessions_takes_few_round_trips raised: {e!r}")
    finally:
        if saved is None:
            os.environ.pop("FENGARDE_SESSION_SECRET", None)
        else:
            os.environ["FENGARDE_SESSION_SECRET"] = saved
    print("  . test_ending_sessions_takes_few_round_trips")


def _run_parametrized(name, body):
    for backend_label, make_store in _BACKENDS:
        qualified = f"{name}[{backend_label}]"
        if make_store is None:
            print(f"  [SKIP] {qualified} (SESSION_TEST_REDIS!=1 or no reachable Redis)")
            continue
        try:
            body(make_store)
            print(f"  . {qualified}")
        except Exception as e:
            FAILS.append(f"{qualified} raised: {e!r}")
            print(f"  X {qualified}: {e!r}")


def _test_make_session_store_factory():
    os.environ.pop("FENGARDE_SESSION_BACKEND", None)
    check(isinstance(make_session_store(), SessionStore),
          "default backend (unset env) must be SessionStore")
    os.environ["FENGARDE_SESSION_BACKEND"] = "memory"
    check(isinstance(make_session_store(), SessionStore),
          "explicit 'memory' must be SessionStore")
    os.environ["FENGARDE_SESSION_BACKEND"] = "bogus"
    try:
        make_session_store()
        check(False, "an unknown backend name must raise, not silently fall back")
    except ValueError:
        pass
    finally:
        os.environ.pop("FENGARDE_SESSION_BACKEND", None)


def test_sentinel_login() -> None:
    """In the HA profile the store asks the Sentinels for the master with the service's own user, and logs in to the
    master as that user too. A Sentinel answers nobody else."""
    try:
        import redis.sentinel
    except ImportError:
        print("[SKIP] session store behind Sentinels: no redis package")
        return
    seen: dict[str, Any] = {}

    class Pings:
        def ping(self):
            return True

    class FakeSentinel:
        def __init__(self, hosts, **kw):
            seen["hosts"], seen["sentinel"] = hosts, kw

        def master_for(self, name, **kw):
            seen["name"], seen["master"] = name, kw
            return Pings()

    env = {"BUS_BACKEND": "redis-sentinel", "REDIS_SENTINEL_HOSTS": "s1:26379,s2", "REDIS_USERNAME": "ws3-indexer",
           "REDIS_PASSWORD": "test-only", "FENGARDE_SESSION_SECRET": "test-only-secret", "FENGARDE_SESSION_BACKEND": "redis"}
    before, real = {k: os.environ.get(k) for k in env}, redis.sentinel.Sentinel
    os.environ.update(env)
    redis.sentinel.Sentinel = FakeSentinel      # type: ignore[assignment,misc]
    try:
        make_session_store()
    finally:
        redis.sentinel.Sentinel = real          # type: ignore[misc]
        for key, value in before.items():
            os.environ.pop(key, None) if value is None else os.environ.update({key: value})
    login = {"username": "ws3-indexer", "password": "test-only"}
    check(seen.get("hosts") == [("s1", 26379), ("s2", 26379)] and seen.get("name") == "mymaster", f"asked {seen}")
    check(login.items() <= seen["sentinel"].get("sentinel_kwargs", {}).items(), "the Sentinels are asked without a login")
    check(login.items() <= seen["master"].items(), "the master is opened without the service's user")


def main():
    _test_make_session_store_factory()
    test_sentinel_login()
    for name, body in [
        ("test_create_resolve_roundtrip", _body_create_resolve_roundtrip),
        ("test_unknown_token_resolves_none", _body_unknown_token_resolves_none),
        ("test_expiry", _body_expiry),
        ("test_invalidate", _body_invalidate),
        ("test_count", _body_count),
    ]:
        _run_parametrized(name, body)
    _test_redis_content_is_not_a_credential()
    _test_ending_sessions_takes_few_round_trips()
    _test_redis_resolve_enforces_stored_expiry()
    _test_redis_count_ignores_other_namespaces()
    _drop_run_keys()

    if FAILS:
        print(f"\n[FAIL] sessions: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("\n[OK] session store lifecycle PASS (memory" +
          (" + redis" if _redis_reachable() else ", redis skipped") + ")")


if __name__ == "__main__":
    main()
