"""Test kit: the Redis calls RedisSessionStore makes, kept in a dict (no server, no fakeredis dependency)."""
from __future__ import annotations

from shared.sessions import _MARK_MFA_LUA


class _Pipeline:
    """Keeps the calls and makes them in execute(), like redis-py: no answer before that."""

    def __init__(self, r: FakeSessionRedis) -> None:
        self.r = r
        self.calls: list[tuple[str, tuple, dict]] = []

    def __getattr__(self, name):
        def call(*a, **kw):
            self.calls.append((name, a, kw))
            return self
        return call

    def execute(self):
        calls, self.calls = self.calls, []
        return self.r.execute(calls)


class FakeSessionRedis:
    def __init__(self) -> None:
        self.h: dict[str, dict[str, str]] = {}
        self.sent: list[str] = []       # every command, as redis-py would write it into an error text
        self.trips = 0                  # round trips to the server; a pipeline is one

    def hset(self, key, mapping):
        self.trips += 1
        self.sent.append(" ".join(["HSET", key, *(f"{k} {v}" for k, v in mapping.items())]))
        self.h.setdefault(key, {}).update({k: str(v) for k, v in mapping.items()})

    def hgetall(self, key):
        self.trips += 1
        self.sent.append(f"HGETALL {key}")
        return dict(self.h.get(key, {}))

    def hget(self, key, field):
        self.trips += 1
        self.sent.append(f"HGET {key} {field}")
        return self.h.get(key, {}).get(field)

    def delete(self, key):
        self.trips += 1
        self.sent.append(f"DEL {key}")
        return int(self.h.pop(key, None) is not None)

    def expire(self, key, ttl):
        self.trips += 1
        self.sent.append(f"EXPIRE {key} {ttl}")
        return True

    def scan_iter(self, match="*", count=100):
        self.trips += 1
        self.sent.append(f"SCAN 0 MATCH {match} COUNT {count}")
        prefix = match.rstrip("*")
        self.trips += len(self.h) // count
        return [k for k in list(self.h) if k.startswith(prefix)]

    def pipeline(self, transaction=True):
        return _Pipeline(self)

    def execute(self, calls):
        """What the server does with a pipeline."""
        trips = self.trips
        answers = [getattr(self, name)(*a, **kw) for name, a, kw in calls]
        self.trips = trips + 1
        return answers

    def eval(self, script, numkeys, key, old_sig, new_sig):
        """Only mark_mfa's compare-and-set (sessions._MARK_MFA_LUA), run as one step like Redis does."""
        assert script == _MARK_MFA_LUA and numkeys == 1
        self.trips += 1
        self.sent.append(f"EVAL {script} 1 {key} {old_sig} {new_sig}")
        row = self.h.get(key)
        if row is None or row.get("sig") != old_sig:
            return 0
        row.update({"mfa": "1", "sig": new_sig})
        return 1
