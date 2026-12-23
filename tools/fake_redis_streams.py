"""An in-process stand-in for the part of Redis Streams this repo uses, for tests.

``shared.bus._RedisBus`` runs on it unchanged (:func:`redis_bus`), so a test can
drive the real consumer-group code (delivery counters, idle times, claims)
without a server. What it copies, from the Redis command documentation:

* XREADGROUP ``>``: new entries go to the group's pending list with a delivery
  count of 1.
* XAUTOCLAIM: takes over entries idle for at least the given time, sets their
  idle time to 0 and raises the count by 1.
* XCLAIM: only entries that are pending; ``IDLE`` sets the idle time,
  ``RETRYCOUNT`` sets the count, ``JUSTID`` does not raise it.
* a full server (``oom = True``, ``maxmemory`` with ``noeviction``): XADD is
  refused, reading, claiming and acknowledging still work.

It is not a proof about a real server: a test that passes here says that the
code sends the right commands, not that Redis answers as described.

Time is the fake's own (``now_ms``); :meth:`FakeRedis.advance` moves it.
"""
from __future__ import annotations

import fnmatch
import sys
from pathlib import Path
from typing import Any

import redis

SERVICES = Path(__file__).resolve().parents[1] / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))


def _parts(entry_id: Any) -> tuple[int, int]:
    ms, _, seq = str(entry_id).partition("-")
    return int(ms), int(seq or 0)


class _Group:
    def __init__(self, last: str) -> None:
        self.last = last
        self.pending: dict[str, dict] = {}      # id -> {consumer, since_ms, count}


class _Pipeline:
    def __init__(self, server: "FakeRedis") -> None:
        self._server, self._calls = server, []  # type: ignore[var-annotated]

    def __getattr__(self, name: str):
        def queue(*args, **kwargs):
            self._calls.append((name, args, kwargs))
            return self
        return queue

    def execute(self) -> list:
        calls, self._calls = self._calls, []
        return [getattr(self._server, name)(*args, **kwargs) for name, args, kwargs in calls]


class FakeRedis:
    def __init__(self) -> None:
        self.now_ms = 1_700_000_000_000
        self.streams: dict[str, list[tuple[str, dict]]] = {}
        self.groups: dict[str, dict[str, _Group]] = {}
        self.oom = False
        self.down = False
        self.calls: list[tuple[str, tuple]] = []
        self._seq = 0

    # -- test controls ---------------------------------------------------
    def advance(self, ms: float) -> None:
        self.now_ms += int(ms)

    def counts(self, stream: str, group: str) -> dict[str, int]:
        """Delivery count per pending entry."""
        return {i: p["count"] for i, p in self.groups[stream][group].pending.items()}

    def _called(self, name: str, *args: Any) -> None:
        if self.down:
            raise redis.exceptions.ConnectionError("fake: connection refused")
        self.calls.append((name, args))

    def _group(self, stream: str, group: str) -> _Group:
        try:
            return self.groups[stream][group]
        except KeyError:
            raise redis.exceptions.ResponseError("NOGROUP No such key or consumer group") from None

    # -- streams -----------------------------------------------------------
    def xadd(self, name: str, fields: dict) -> str:
        self._called("xadd", name)
        if self.oom:
            raise redis.exceptions.OutOfMemoryError(
                "command not allowed when used memory > 'maxmemory'.")
        self._seq += 1
        entry_id = f"{self.now_ms}-{self._seq}"
        self.streams.setdefault(name, []).append((entry_id, {k: str(v) for k, v in fields.items()}))
        return entry_id

    def xlen(self, name: str) -> int:
        self._called("xlen", name)
        return len(self.streams.get(name, []))

    def xrange(self, name: str, min: str = "-", max: str = "+", count: int | None = None) -> list:
        self._called("xrange", name, min, max, count)
        out = []
        for entry_id, fields in self.streams.get(name, []):
            low = str(min)
            if low != "-" and not (_parts(entry_id) > _parts(low[1:]) if low.startswith("(")
                                   else _parts(entry_id) >= _parts(low)):
                continue
            if max != "+" and _parts(entry_id) > _parts(max):
                continue
            out.append((entry_id, dict(fields)))
        return out if count is None else out[:count]

    def xrevrange(self, name: str, max: str = "+", min: str = "-", count: int | None = None) -> list:
        out = self.xrange(name, min, max)[::-1]
        return out if count is None else out[:count]

    def xdel(self, name: str, *ids: str) -> int:
        self._called("xdel", name, ids)
        before = self.streams.get(name, [])
        self.streams[name] = [e for e in before if e[0] not in ids]
        return len(before) - len(self.streams[name])

    def type(self, name: str) -> str:
        return "stream" if name in self.streams else "none"

    def scan_iter(self, match: str = "*", count: int | None = None):
        return iter([n for n in self.streams if fnmatch.fnmatch(n, match)])

    def xtrim(self, name: str, minid: str, approximate: bool = False) -> int:
        self._called("xtrim", name, minid)
        before = self.streams.get(name, [])
        self.streams[name] = [e for e in before if _parts(e[0]) >= _parts(minid)]
        return len(before) - len(self.streams[name])

    # -- consumer groups ---------------------------------------------------
    def xgroup_create(self, name: str, groupname: str, id: str = "$", mkstream: bool = False) -> bool:
        self._called("xgroup_create", name, groupname)
        if name not in self.streams:
            if not mkstream:
                raise redis.exceptions.ResponseError("The XGROUP subcommand requires the key to exist")
            self.streams[name] = []
        groups = self.groups.setdefault(name, {})
        if groupname in groups:
            raise redis.exceptions.ResponseError("BUSYGROUP Consumer Group name already exists")
        entries = self.streams[name]
        groups[groupname] = _Group((entries[-1][0] if entries else "0-0") if id == "$" else "0-0")
        return True

    def xinfo_groups(self, name: str) -> list[dict]:
        self._called("xinfo_groups", name)
        if name not in self.streams:
            raise redis.exceptions.ResponseError("no such key")
        return [{"name": n, "pending": len(g.pending), "last-delivered-id": g.last,
                 "lag": sum(1 for i, _ in self.streams[name] if _parts(i) > _parts(g.last))}
                for n, g in self.groups.get(name, {}).items()]

    def xreadgroup(self, groupname: str, consumername: str, streams: dict,
                   count: int | None = None, block: int | None = None) -> list:
        (name, start), = streams.items()
        self._called("xreadgroup", name, groupname)
        assert start == ">"
        group = self._group(name, groupname)
        new = [e for e in self.streams[name] if _parts(e[0]) > _parts(group.last)][:count]
        for entry_id, _fields in new:
            group.last = entry_id
            group.pending[entry_id] = {"consumer": consumername, "since_ms": self.now_ms, "count": 1}
        return [[name, [(i, dict(f)) for i, f in new]]] if new else []

    def xack(self, name: str, groupname: str, *ids: str) -> int:
        self._called("xack", name, groupname, ids)
        pending = self._group(name, groupname).pending
        return sum(1 for i in ids if pending.pop(i, None) is not None)

    def xautoclaim(self, name: str, groupname: str, consumername: str, min_idle_time: int,
                   start_id: str = "0-0", count: int | None = None, justid: bool = False) -> list:
        self._called("xautoclaim", name, groupname, start_id)
        group = self._group(name, groupname)
        stored = dict(self.streams[name])
        ids = sorted((i for i in group.pending if _parts(i) >= _parts(start_id)), key=_parts)
        out: list = []
        cursor = "0-0"
        for entry_id in ids:
            entry = group.pending[entry_id]
            if self.now_ms - entry["since_ms"] < min_idle_time:
                continue
            if len(out) >= (count or 100):
                cursor = entry_id
                break
            entry.update(consumer=consumername, since_ms=self.now_ms, count=entry["count"] + (not justid))
            out.append((entry_id, dict(stored.get(entry_id, {}))))
        return [cursor, out, []]

    def xclaim(self, name: str, groupname: str, consumername: str, min_idle_time: int, message_ids: list,
               idle: int | None = None, time: int | None = None, retrycount: int | None = None,
               force: bool = False, justid: bool = False) -> list:
        self._called("xclaim", name, groupname, tuple(message_ids), idle, retrycount)
        group = self._group(name, groupname)
        out = []
        for entry_id in message_ids:
            entry = group.pending.get(entry_id)
            if entry is None or self.now_ms - entry["since_ms"] < min_idle_time:
                continue
            entry.update(consumer=consumername, since_ms=self.now_ms - (idle or 0))
            if retrycount is not None:
                entry["count"] = retrycount
            elif not justid:
                entry["count"] += 1
            out.append(entry_id)
        return out

    def xpending(self, name: str, groupname: str) -> dict:
        self._called("xpending", name, groupname)
        ids = sorted(self._group(name, groupname).pending, key=_parts)
        return {"pending": len(ids), "min": ids[0] if ids else None, "max": ids[-1] if ids else None,
                "consumers": []}

    def xpending_range(self, name: str, groupname: str, min: str, max: str, count: int,
                       consumername: str | None = None, idle: int | None = None) -> list[dict]:
        self._called("xpending_range", name, groupname, min, max)
        rows = []
        for entry_id, entry in sorted(self._group(name, groupname).pending.items(), key=lambda kv: _parts(kv[0])):
            if ((min == "-" or _parts(entry_id) >= _parts(min)) and (max == "+" or _parts(entry_id) <= _parts(max))
                    and (consumername is None or entry["consumer"] == consumername)):
                rows.append({"message_id": entry_id, "consumer": entry["consumer"],
                             "time_since_delivered": self.now_ms - entry["since_ms"],
                             "times_delivered": entry["count"]})
        return rows[:count]

    def pipeline(self, transaction: bool = True) -> _Pipeline:
        return _Pipeline(self)


def redis_bus(server: FakeRedis, read_count: int = 100):
    """The real ``_RedisBus`` talking to ``server``."""
    from shared.bus import _RedisBus
    bus = object.__new__(_RedisBus)
    bus.r = server
    bus._read_count = read_count
    return bus
