"""Q11 (2026-10-14) on a REAL Redis: the Lua fallback of hit_distinct (for servers
older than 6.2, which lack ZADD GT) gives the same counts as the GT pipeline.

The zero-infra gate proves the same property against a Python fake of the Lua
script (test_window_distinct.py); only a real server proves the script itself.
Runs in the CI redis-integration job (REDIS_URL set); without REDIS_URL it says
so and exits 0 -- a documented live-only test (tools/check_test_wiring.py).

Run: REDIS_URL=redis://localhost:6379/0 python services/ws4-detection/test_window_redis_live.py
"""
from __future__ import annotations

import os
import random
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shared.window import DequeWindowCounter, RedisWindowCounter  # noqa: E402


def _keyed_parity(client, ns: str, base: int) -> list:
    """S11 review F1/F4: the real _RECORD_KEYED_LUA / _KEYED_READ_LUA against the deque, on the
    registered-script path, the plain EVAL path (use_lua=False) and the hit_many "keyed" op."""
    fails: list = []
    rng = random.Random(251)
    deque = DequeWindowCounter()
    script = RedisWindowCounter(client, namespace=ns + ":ks")
    plain = RedisWindowCounter(client, namespace=ns + ":ke", use_lua=False)
    batched = RedisWindowCounter(client, namespace=ns + ":kb")
    for i in range(600):
        t = base + i * 50 + rng.randint(-4000, 0)          # shuffled arrival
        tag = rng.choice([443, 80, 22] + list(range(1000, 1040)))
        d = deque.record_keyed("ev", t, 60_000, tag, f"e{i}")
        a = script.record_keyed("ev", t, 60_000, tag, f"e{i}")
        b = plain.record_keyed("ev", t, 60_000, tag, f"e{i}")
        c = batched.hit_many([("keyed", "ev", t, 60_000, (tag, f"e{i}"))])[0]
        if not d == a == b == c:
            fails.append(f"keyed op {i}: deque={d} script={a} eval={b} hit_many={c}")
            break
    want = set(deque.keyed_members("ev"))
    for name, w in (("script", script), ("eval", plain), ("hit_many", batched)):
        got = set(w.keyed_members("ev"))
        if got != want:
            fails.append(f"keyed members {name}: {sorted(got)[:5]} != deque {sorted(want)[:5]}")
        page, omitted = w.keyed_members_capped("ev", 10)
        if len(page) != 10 or not set(page) <= want or omitted != len(want) - 10:
            fails.append(f"keyed capped read {name}: page={page} omitted={omitted} live={len(want)}")
        zkey, hkey = w._keyed_keys("ev")
        if set(client.zrange(zkey, 0, -1)) != set(client.hkeys(hkey)):
            fails.append(f"keyed {name}: hash and zset did not trim together")
    return fails


def _member_check_parity(client, ns: str, base: int) -> list:
    """absent_members / drop_members (WS-8's per-track list) against the deque. On Redis >= 6.2 this is
    ZMSCORE, on an older server (CI redis-legacy) one ZSCORE per id in a pipeline."""
    rng = random.Random(8)
    deque, real = DequeWindowCounter(), RedisWindowCounter(client, namespace=ns + ":members")
    ids = [f"m{i}" for i in range(30)]
    for i in range(300):
        t, m, gone = base + rng.randrange(120_000), rng.choice(ids), rng.sample(ids, 3)
        for c in (deque, real):
            c.hit("k", t, 60_000, member=m)
            if i % 3 == 0:
                c.drop_members("k", gone)
        want, got = deque.absent_members("k", ids), real.absent_members("k", ids)
        if want != got:
            return [f"member check op {i}: deque={want} redis={got}"]
    return []


def main() -> int:
    url = os.environ.get("REDIS_URL")
    if not url:
        print("[SKIP] REDIS_URL unset: live Redis Lua-fallback parity not run (CI redis-integration runs it)")
        return 1 if os.environ.get("FENGARDE_E2E_STRICT") == "1" else 0   # R4-122
    import redis  # noqa: PLC0415 -- only the live path needs the client

    client = redis.Redis.from_url(url)
    ns = f"q11test:{uuid.uuid4().hex}"
    lua = RedisWindowCounter(client, namespace=ns + ":lua", zadd_gt=False)
    auto = RedisWindowCounter(client, namespace=ns + ":auto")
    deque = DequeWindowCounter()
    rng = random.Random(62)
    base = 1_750_000_000_000
    fails = []
    if os.environ.get("REDIS_EXPECT_LEGACY") == "1":
        ver = str(client.info("server").get("redis_version", ""))
        major, minor = (int(x) for x in ver.split(".")[:2])
        if (major, minor) >= (6, 2):
            print(f"[FAIL] REDIS_EXPECT_LEGACY=1 but the server is {ver} (>= 6.2): this run proves nothing about legacy Redis")
            return 1
        if auto._gt_supported():
            print(f"[FAIL] server {ver} lacks ZADD GT but RedisWindowCounter auto-detect chose the GT path")
            return 1
    try:
        for i in range(400):
            t = base + rng.randrange(0, 200_000)       # arbitrary order, stale repeats included
            v = rng.randrange(12)
            a, b, c = (x.hit_distinct("g", t, 60_000, value=v) for x in (lua, auto, deque))
            if not a == b == c:
                fails.append(f"op {i} t={t - base} v={v}: lua={a} auto={b} deque={c}")
                break
        # the stale-repeat guarantee itself, on the Lua path
        for i in range(14):
            lua.hit_distinct("forge", base + i * 1000, 60_000, value=1000 + i)
        lua.hit_distinct("forge", base - 3_600_000, 60_000, value=1000)
        n = lua.hit_distinct("forge", base + 14_000, 60_000, value=1014)
        if n != 15:
            fails.append(f"Lua path: a stale repeat aged a live value out ({n} != 15)")
        fails.extend(_keyed_parity(client, ns, base))
        fails.extend(_member_check_parity(client, ns, base))
    finally:
        for key in client.scan_iter(match=f"{ns}*"):
            client.delete(key)
    if fails:
        print("[FAIL] live Redis Lua fallback:", *fails, sep="\n   - ")
        return 1
    print(f"[OK] live Redis {client.info('server').get('redis_version')}: Lua fallback == ZADD GT == deque "
          "on 400 mixed-order ops; stale repeats never age a live value out; S11 keyed evidence window "
          "(registered script, EVAL and hit_many) == deque, hash and zset trim together; "
          "absent_members / drop_members == deque")
    return 0


if __name__ == "__main__":
    sys.exit(main())
