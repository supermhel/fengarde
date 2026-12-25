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
  refused, reading, claiming and acknowledging still work. ``maxmemory`` makes it
  full by itself: every entry counts as the size of its fields plus 100 bytes.

It is not a proof about a real server: a test that passes here says that the
code sends the right commands, not that Redis answers as described.

Time is the fake's own (``now_ms``); :meth:`FakeRedis.advance` moves it.
:class:`Sim` runs the runner's real topic worker in virtual time, so an outage
of hours takes a moment.
"""
from __future__ import annotations

import bisect
import contextlib
import fnmatch
import functools
import sys
import time
from pathlib import Path
from typing import Any, Callable

try:
    import redis
except ImportError:     # Sim still works, for the memory bus
    redis = None        # type: ignore[assignment]

SERVICES = Path(__file__).resolve().parents[1] / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))


@functools.lru_cache(maxsize=100_000)
def _parts(entry_id: Any) -> tuple[int, int]:
    ms, _, seq = str(entry_id).partition("-")
    return int(ms), int(seq or 0)


class _Group:
    def __init__(self, last: str) -> None:
        self.last = last
        self.pending: dict[str, dict] = {}      # id -> {consumer, since_ms, count, fields}, in id order
        self.seen: dict[str, int] = {}          # consumer -> time of its last XREADGROUP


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
        self.maxmemory = 0
        self.used = 0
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
        if self.oom or (self.maxmemory and self.used > self.maxmemory):
            raise redis.exceptions.OutOfMemoryError(
                "command not allowed when used memory > 'maxmemory'.")
        self._seq += 1
        entry_id = f"{self.now_ms}-{self._seq}"
        entry = (entry_id, {k: str(v) for k, v in fields.items()})
        self.streams.setdefault(name, []).append(entry)
        self.used += self._size(entry)
        return entry_id

    @staticmethod
    def _size(entry: tuple[str, dict]) -> int:
        return 100 + sum(len(v) for v in entry[1].values())

    def _keep(self, name: str, keep: Callable[[str], bool]) -> int:
        before = self.streams.get(name, [])
        self.streams[name] = [e for e in before if keep(e[0])]
        self.used -= sum(self._size(e) for e in before if not keep(e[0]))
        return len(before) - len(self.streams[name])

    def info(self, section: str) -> dict:
        self._called("info", section)
        return {"used_memory": self.used, "maxmemory": self.maxmemory}

    def xlen(self, name: str) -> int:
        self._called("xlen", name)
        return len(self.streams.get(name, []))

    def xrange(self, name: str, min: str = "-", max: str = "+", count: int | None = None) -> list:
        self._called("xrange", name, min, max, count)
        out = []
        entries, low = self.streams.get(name, []), str(min)
        start = 0 if low == "-" else bisect.bisect_left(entries, _parts(low.lstrip("(")), key=lambda e: _parts(e[0]))
        for entry_id, fields in entries[start:start + count + 1] if count and max == "+" else entries[start:]:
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
        return self._keep(name, lambda i: i not in ids)

    def type(self, name: str) -> str:
        return "stream" if name in self.streams else "none"

    def scan_iter(self, match: str = "*", count: int | None = None):
        return iter([n for n in self.streams if fnmatch.fnmatch(n, match)])

    def xtrim(self, name: str, minid: str, approximate: bool = False) -> int:
        self._called("xtrim", name, minid)
        return self._keep(name, lambda i: _parts(i) >= _parts(minid))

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

    def xinfo_consumers(self, name: str, groupname: str) -> list[dict]:
        self._called("xinfo_consumers", name, groupname)
        group = self._group(name, groupname)
        return [{"name": c, "pending": sum(p["consumer"] == c for p in group.pending.values()),
                 "idle": self.now_ms - seen} for c, seen in group.seen.items()]

    def xreadgroup(self, groupname: str, consumername: str, streams: dict,
                   count: int | None = None, block: int | None = None) -> list:
        (name, start), = streams.items()
        self._called("xreadgroup", name, groupname)
        assert start == ">"
        group = self._group(name, groupname)
        group.seen[consumername] = self.now_ms
        entries, start_at = self.streams[name], 0
        if entries and _parts(entries[-1][0]) <= _parts(group.last):
            return []
        while start_at < len(entries) and _parts(entries[start_at][0]) <= _parts(group.last):
            start_at += 1
        new = entries[start_at:start_at + (count or len(entries))]
        for entry_id, fields in new:
            group.last = entry_id
            group.pending[entry_id] = {"consumer": consumername, "since_ms": self.now_ms, "count": 1,
                                       "fields": fields}
        return [[name, [(i, dict(f)) for i, f in new]]] if new else []

    def xack(self, name: str, groupname: str, *ids: str) -> int:
        self._called("xack", name, groupname, ids)
        pending = self._group(name, groupname).pending
        return sum(1 for i in ids if pending.pop(i, None) is not None)

    def xautoclaim(self, name: str, groupname: str, consumername: str, min_idle_time: int,
                   start_id: str = "0-0", count: int | None = None, justid: bool = False) -> list:
        self._called("xautoclaim", name, groupname, start_id)
        group = self._group(name, groupname)
        out: list = []
        cursor = "0-0"
        first = _parts(start_id)
        for entry_id, entry in group.pending.items():
            if self.now_ms - entry["since_ms"] < min_idle_time or _parts(entry_id) < first:
                continue
            if len(out) >= (count or 100):
                cursor = entry_id
                break
            entry.update(consumer=consumername, since_ms=self.now_ms, count=entry["count"] + (not justid))
            out.append((entry_id, dict(entry["fields"])))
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
        ids = list(self._group(name, groupname).pending)
        return {"pending": len(ids), "min": ids[0] if ids else None, "max": ids[-1] if ids else None,
                "consumers": []}

    def xpending_range(self, name: str, groupname: str, min: str, max: str, count: int,
                       consumername: str | None = None, idle: int | None = None) -> list[dict]:
        self._called("xpending_range", name, groupname, min, max)
        rows = []
        pending = self._group(name, groupname).pending
        for entry_id, entry in ([(min, pending[min])] if min == max and min in pending else pending.items()):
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


class Sim:
    """Virtual time for ``shared.runner._topic_worker``, and its shutdown event.

    ``time.monotonic`` and ``time.sleep`` are the simulated ones while
    :meth:`run` runs; every wait of the worker moves the clock. ``at`` schedules
    a change (an outage begins, a message arrives)."""

    def __init__(self, server: FakeRedis | None = None) -> None:
        self.now = 1000.0
        self.server = server
        self._epoch = (server.now_ms if server is not None else 0) - 1_000_000
        self._end = self.now
        self._events: list[tuple[float, Callable[[], None]]] = []

    def at(self, seconds: float, change: Callable[[], None]) -> None:
        """Run ``change`` that many seconds from now."""
        self._events.append((self.now + seconds, change))
        self._events.sort(key=lambda e: e[0])

    def sleep(self, seconds: float) -> None:
        target = self.now + max(0.0, seconds)
        while self._events and self._events[0][0] <= target:
            when, change = self._events.pop(0)
            self._set(max(self.now, when))
            change()
        self._set(target)

    def _set(self, now: float) -> None:
        self.now = now
        if self.server is not None:
            self.server.now_ms = self._epoch + int(now * 1000)

    # the threading.Event calls the worker makes
    def is_set(self) -> bool:
        self.sleep(0.001)           # so that a worker that never waits still ends
        return self.now >= self._end

    def wait(self, seconds: float) -> bool:
        self.sleep(seconds)
        return self.now >= self._end

    def run(self, bus, topic: str, group: str, handler, seconds: float, *,
            claim_idle_ms: int = 60_000, max_redeliveries: int = 5, **kwargs: Any) -> None:
        from shared import runner
        self._end = self.now + seconds
        with self.clock():
            runner._topic_worker(lambda: bus, topic, group, handler, max_redeliveries=max_redeliveries,
                                 shutdown=self, claim_idle_ms=claim_idle_ms, idle_sleep_s=5,
                                 consume_block_ms=0, service_name="sim", **kwargs)

    @contextlib.contextmanager
    def clock(self):
        """The simulated clock for code outside :meth:`run`."""
        real = time.monotonic, time.sleep
        time.monotonic, time.sleep = (lambda: self.now), self.sleep     # type: ignore[assignment]
        try:
            yield self
        finally:
            time.monotonic, time.sleep = real
