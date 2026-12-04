"""Tests for the T6 sliding-window counters.

Proves the windowing algorithm for BOTH backends with zero infrastructure:
  - DequeWindowCounter (in-process)
  - RedisWindowCounter driven by a minimal in-memory fake sorted set, so the
    ZADD/ZREMRANGEBYSCORE/ZCARD math is exercised without a live Redis.

Both must agree, and both must (a) fire at the threshold inside the window and
(b) drop stale events that age out of the window.

Run: C:/Python313/python.exe services/ws4-detection/test_window.py
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))

from shared.window import (  # noqa: E402
    _KEYED_READ_LUA,
    _RECORD_KEYED_LUA,
    DequeWindowCounter,
    RedisWindowCounter,
)

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


# --- minimal in-memory fake of the redis-py pipeline subset we use ----------
class _FakePipe:
    def __init__(self, store):
        self.store = store
        self.ops = []

    def zadd(self, key, mapping, gt=False):
        # `gt` mirrors redis-py/ZADD GT (Redis >= 6.2): only UPDATE an existing
        # member when the new score is greater; new members are always added.
        self.ops.append(("zadd", key, mapping, gt)); return self

    def zremrangebyscore(self, key, lo, hi):
        self.ops.append(("zrem", key, lo, hi)); return self

    def zcard(self, key):
        self.ops.append(("zcard", key)); return self

    def expire(self, key, secs):
        self.ops.append(("expire", key, secs)); return self

    def execute(self):
        res = []
        for op in self.ops:
            if op[0] == "zadd":
                _, k, mapping, gt = op
                d = self.store.setdefault(k, {})
                added = sum(1 for m in mapping if m not in d)
                for m, sc in mapping.items():
                    if gt and m in d and sc <= d[m]:
                        continue
                    d[m] = sc
                res.append(added)
            elif op[0] == "zrem":
                _, k, lo, hi = op
                d = self.store.get(k, {})
                dead = [m for m, sc in d.items() if lo <= sc <= hi]
                for m in dead:
                    del d[m]
                res.append(len(dead))
            elif op[0] == "zcard":
                _, k = op
                res.append(len(self.store.get(k, {})))
            elif op[0] == "expire":
                res.append(1)
        self.ops = []
        return res


class _FakeRedis:
    def __init__(self, version: str = "7.2.0"):
        self.store: dict = {}
        self.hashes: dict = {}
        self.version = version
        self.evals = 0          # the Redis < 6.2 distinct script only
        self.keyed_evals = 0    # S11 keyed evidence scripts

    def pipeline(self):
        return _FakePipe(self.store)

    def info(self, section=None):
        return {"redis_version": self.version}

    def eval(self, script, numkeys, *args):
        if script == _RECORD_KEYED_LUA:
            return self._record_keyed(*args)
        if script == _KEYED_READ_LUA:
            return self._keyed_read(*args)
        return self._distinct(*args)

    def zrange(self, key, lo, hi):
        items = [m for m, _ in sorted(self.store.get(key, {}).items(), key=lambda kv: (kv[1], kv[0]))]
        return items[lo:] if hi == -1 else items[lo:hi + 1]

    def hmget(self, key, fields):
        h = self.hashes.get(key, {})
        return [h.get(f) for f in fields]

    def _record_keyed(self, zkey, hkey, tag, score, trim_hi, ttl, member):
        """shared.window._RECORD_KEYED_LUA in Python (the live test runs the real script)."""
        self.keyed_evals += 1
        z, h = self.store.setdefault(zkey, {}), self.hashes.setdefault(hkey, {})
        if tag not in z or int(score) >= z[tag]:
            z[tag] = int(score)
            h[tag] = member
        for t in [t for t, sc in z.items() if 0 <= sc <= int(trim_hi)]:
            del z[t]
            h.pop(t, None)
        return len(z)

    def _keyed_read(self, zkey, hkey, cap):
        """shared.window._KEYED_READ_LUA in Python: {ZCARD, members of the oldest `cap` tags}."""
        self.keyed_evals += 1
        z, h = self.store.get(zkey, {}), self.hashes.get(hkey, {})
        tags = [t for t, _ in sorted(z.items(), key=lambda kv: (kv[1], kv[0]))][: int(cap)]
        return [len(z)] + [h[t] for t in tags if t in h]

    def _distinct(self, key, member, score, trim_hi, ttl):
        """The Redis < 6.2 path (shared.window._DISTINCT_LUA), same semantics in Python."""
        self.evals += 1
        d = self.store.setdefault(key, {})
        if member not in d or int(score) > d[member]:
            d[member] = int(score)
        for m in [m for m, sc in d.items() if 0 <= sc <= int(trim_hi)]:
            del d[m]
        return len(d)


def _drive(counter, key="bf:1.2.3.4", window_ms=60_000):
    """10 events 1s apart all inside the window -> counts 1..10."""
    base = 1_750_000_000_000
    counts = [counter.hit(key, base + i * 1000, window_ms, member=f"e{i}")
              for i in range(10)]
    return base, counts


def run():
    # --- both backends: count climbs 1..10 within the window ---
    for name, c in [("deque", DequeWindowCounter()),
                    ("redis-fake", RedisWindowCounter(_FakeRedis()))]:
        base, counts = _drive(c)
        check(counts == list(range(1, 11)), f"{name}: counts should be 1..10, got {counts}")
        check(counts[-1] == 10, f"{name}: 10th event in window -> count 10 (fires at threshold)")

        # an event far in the future ages out all 10 prior -> count resets to 1
        far = c.hit("bf:1.2.3.4", base + 10_000_000, 60_000, member="late")
        check(far == 1, f"{name}: stale events trimmed; lone late event -> count 1, got {far}")

    # --- unique-member requirement: same member must not double-count (redis) ---
    rc = RedisWindowCounter(_FakeRedis())
    base = 1_750_000_000_000
    rc.hit("k", base, 60_000, member="dup")
    again = rc.hit("k", base + 1000, 60_000, member="dup")
    check(again == 1, f"redis: same member id must not double-count, got {again}")

    # --- P0.2: the DEQUE backend must dedup by member too (redelivery parity) ---
    # Previously the deque ignored `member` and appended blindly, so a redelivered
    # event double-counted on memory but not on Redis; thresholds tripped early.
    dc = DequeWindowCounter()
    dc.hit("k", base, 60_000, member="dup")
    dagain = dc.hit("k", base + 1000, 60_000, member="dup")
    check(dagain == 1, f"deque: same member id must not double-count, got {dagain}")
    # distinct members still climb
    dc.hit("k", base + 2000, 60_000, member="x")
    d3 = dc.hit("k", base + 3000, 60_000, member="y")
    check(d3 == 3, f"deque: distinct members still counted (dup,x,y -> 3), got {d3}")

    # --- P0.3: idle group keys must be evicted (no unbounded growth / OOM) ---
    ev = DequeWindowCounter()
    # spray many one-shot groups, each far apart so every prior group is idle
    for i in range(1000):
        ev.hit(f"g{i}", base + i * 10_000_000, 60_000, member=f"m{i}")
    # after the sweep, only recently-touched keys survive -- not one-per-group-ever
    live_keys = len(ev._w) + len(ev._dw)
    check(live_keys < 300,
          f"deque: idle group keys should be swept, {live_keys} still resident (>=300 = leak)")

    # --- the two backends agree on a mixed sequence ---
    d, r = DequeWindowCounter(), RedisWindowCounter(_FakeRedis())
    seq = [(0, "a"), (1000, "b"), (2000, "c"), (70_000, "d")]  # 'd' ages a,b,c out
    base = 1_750_000_000_000
    dd = [d.hit("g", base + t, 60_000, member=m) for t, m in seq]
    rr = [r.hit("g", base + t, 60_000, member=m) for t, m in seq]
    check(dd == rr, f"backends disagree: deque={dd} redis={rr}")
    check(dd[-1] == 1, f"after gap, only the latest event is in-window, got {dd[-1]}")

    # --- C1 (2026-07-29 audit): out-of-order events must not get stuck in-window forever ---
    # Front-only eviction assumed `now_ms` is non-decreasing per key; a
    # late-arriving event wedged behind a not-yet-expired later one used to
    # stay counted forever, inflating the window past what's actually live.
    base = 1_750_000_000_000
    for name, c in [("deque", DequeWindowCounter()),
                    ("redis-fake", RedisWindowCounter(_FakeRedis()))]:
        seq = [(0, "e0"), (299_000, "e1"), (5_000, "e2"),  # e2 arrives late
               (302_000, "e3"), (310_000, "e4")]
        counts = [c.hit("ooo", base + t, 300_000, member=m) for t, m in seq]
        check(counts == [1, 2, 3, 3, 3],
              f"{name}: out-of-order hit() sequence wrong, got {counts} (expected [1, 2, 3, 3, 3])")


def run_keyed_parity():
    """S11 review F1/F4: the keyed evidence window (one member per tag, newest event wins,
    equal time -> later write, trimmed by time, capped read oldest-tag first) behaves the
    same on the deque and on Redis (fake here; test_window_redis_live.py runs the real Lua)."""
    import random
    rng = random.Random(251)
    base = 1_750_000_000_000
    d, fake = DequeWindowCounter(), _FakeRedis()
    r = RedisWindowCounter(fake)
    for i in range(3000):
        t = base + i * 50 + rng.randint(-4000, 0)          # shuffled arrival
        tag = rng.choice([443, 80, 22] + list(range(1000, 1040)))
        cd = d.record_keyed("ev", t, 60_000, tag, f"e{i}")
        cr = r.record_keyed("ev", t, 60_000, tag, f"e{i}")
        if cd != cr:
            check(False, f"keyed count differs at op {i}: deque={cd} redis={cr}")
            break
        if i % 97 == 0:
            dm, rm = d.keyed_members_capped("ev", 50), r.keyed_members_capped("ev", 50)
            if set(dm[0]) != set(rm[0]) or dm[1] != rm[1]:
                check(False, f"capped keyed read differs at op {i}: deque={dm} redis={rm}")
                break
    check(set(d.keyed_members("ev")) == set(r.keyed_members("ev")),
          "full keyed members differ between deque and redis")
    h = fake.hashes.get("ws4:win:kh:ev", {})
    z = fake.store.get("ws4:win:k:ev", {})
    check(set(h) == set(z), f"redis hash and zset must trim together: {len(h)} vs {len(z)}")
    check(len(z) <= 43, f"redis keyed window bounded by the tag count (43), got {len(z)}")
    check(fake.evals == 0 and fake.keyed_evals > 0, "keyed ops use their own script, never the distinct one")


def main():
    run()
    run_keyed_parity()
    if FAILS:
        print(f"[FAIL] window counters: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] window counters (deque + redis-fake) PASS")


if __name__ == "__main__":
    main()
