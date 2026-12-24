"""Test kit: the Redis calls RedisSessionStore makes, kept in a dict (no server, no fakeredis dependency)."""
from __future__ import annotations

from shared.sessions import _MARK_MFA_LUA


class FakeSessionRedis:
    def __init__(self) -> None:
        self.h: dict[str, dict[str, str]] = {}
        self.sent: list[str] = []       # every command, as redis-py would write it into an error text

    def hset(self, key, mapping):
        self.sent.append(" ".join(["HSET", key, *(f"{k} {v}" for k, v in mapping.items())]))
        self.h.setdefault(key, {}).update({k: str(v) for k, v in mapping.items()})

    def hgetall(self, key):
        self.sent.append(f"HGETALL {key}")
        return dict(self.h.get(key, {}))

    def hget(self, key, field):
        self.sent.append(f"HGET {key} {field}")
        return self.h.get(key, {}).get(field)

    def delete(self, key):
        self.sent.append(f"DEL {key}")
        self.h.pop(key, None)

    def expire(self, key, ttl):
        self.sent.append(f"EXPIRE {key} {ttl}")
        return True

    def scan_iter(self, match="*", count=100):
        self.sent.append(f"SCAN 0 MATCH {match} COUNT {count}")
        prefix = match.rstrip("*")
        return [k for k in list(self.h) if k.startswith(prefix)]

    def pipeline(self):
        return self

    def execute(self):
        return []

    def eval(self, script, numkeys, key, old_sig, new_sig):
        """Only mark_mfa's compare-and-set (sessions._MARK_MFA_LUA), run as one step like Redis does."""
        assert script == _MARK_MFA_LUA and numkeys == 1
        self.sent.append(f"EVAL {script} 1 {key} {old_sig} {new_sig}")
        row = self.h.get(key)
        if row is None or row.get("sig") != old_sig:
            return 0
        row.update({"mfa": "1", "sig": new_sig})
        return 1
