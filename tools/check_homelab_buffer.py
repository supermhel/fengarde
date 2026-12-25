"""Row homelab-outage-buffer: fill a real Redis, capped as the homelab override caps it, and compare with the page.

    python tools/check_homelab_buffer.py                       # starts redis:7-alpine with docker
    python tools/check_homelab_buffer.py --redis-port 6390     # an empty, throwaway server you started yourself

Each event is written twice (normalized.events and scored.events), the two payloads together as big on average as the
column says (each event between half and one and a half times that, fixed seed), until Redis refuses writes. events
held / rate = the time the buffer lasts. Equal sizes would understate it: Redis then wastes memory in every stream
node (8 to 12 % fewer events, seen 2026-12-25).

The row's exit is "the recorded time is at least the one in the table". A cell counts as short when the measured time
is more than TOLERANCE below the page. Cells in KNOWN_SHORT are: the page's figures are the cap divided by rate x
size, and Redis needs more than the payload. The list is exact in both directions, so a changed table, cap or Redis
version turns this red.

NOT PROVEN: a running stack. No service runs here, raw lines and other streams also take memory, and real events may
be spread differently around the column's size. The server is FLUSHED; never point it at data.
"""
from __future__ import annotations

import argparse
import contextlib
import random
import subprocess
import time

import redis

from test_claim_records import OVERRIDE, ROOT, outage_table

#: (events per second, bytes per event) whose measured time is below the page's figure (first measured 2026-12-25)
KNOWN_SHORT = {(rate, size) for rate in (1.0, 5.0, 50.0) for size in (1740, 4096)} - {(1.0, 4096)}
#: share a measured time may lie under the page's figure; a run on a whole stack and this one differ by up to 2 %
TOLERANCE = 0.03
IMAGE, NAME = "redis:7-alpine", "fengarde-claim-redis"


@contextlib.contextmanager
def server(cap: int, port: int | None):
    if port:
        r = redis.Redis(port=port)
        assert r.dbsize() == 0, "the server holds keys: give an empty, throwaway one"
        r.config_set("maxmemory", cap)
        r.config_set("maxmemory-policy", "noeviction")
        yield r
        r.flushall()
        return
    assert f"image: {IMAGE}" in (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8"), "Redis image moved"
    subprocess.run(["docker", "run", "-d", "--rm", "--name", NAME, "-p", "127.0.0.1::6379", IMAGE, "redis-server",
                    "--appendonly", "yes", "--maxmemory", str(cap), "--maxmemory-policy", "noeviction"],
                   check=True, capture_output=True)
    try:
        out = subprocess.run(["docker", "port", NAME, "6379"], check=True, capture_output=True, text=True).stdout
        r = redis.Redis(port=int(out.split(":")[-1]))
        for _ in range(100):
            with contextlib.suppress(redis.ConnectionError):
                r.ping()
                break
            time.sleep(0.1)
        yield r
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)


def events_held(r: redis.Redis, size: int) -> int:
    r.flushall()
    base, held, batch, rng = size // 2 - 36, 0, 500, random.Random(1)
    while True:
        pipe = r.pipeline(transaction=False)
        for i in range(batch):
            pad = "x" * int(base * rng.uniform(0.5, 1.5))
            for topic in ("normalized.events", "scored.events"):
                pipe.xadd(topic, {"key": "10.20.0.50", "payload": f"{pad}{held + i:036d}"})
        res = pipe.execute(raise_on_error=False)
        refused = [x for x in res if isinstance(x, Exception)]
        assert all(isinstance(x, redis.exceptions.OutOfMemoryError) for x in refused), refused[:1]
        held += sum(not isinstance(a, Exception) and not isinstance(b, Exception) for a, b in zip(res[::2], res[1::2]))
        if refused:
            return held


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--redis-port", type=int)
    args = ap.parse_args(argv)
    cap, cells = outage_table(ROOT)
    short = set()
    with server(cap, args.redis_port) as r:
        print(f"redis {r.info('server')['redis_version']}, cap {cap // 1024 ** 2} MiB from {OVERRIDE}")
        held = {size: events_held(r, size) for size in sorted({s for _, s, _ in cells})}
    for rate, size, hours in cells:
        got = held[size] / rate / 3600
        if got < hours * (1 - TOLERANCE):
            short.add((rate, size))
        print(f"  {rate:>4.0f}/s {size} B: measured {got:8.2f} h, page {hours:g} h{'  SHORT' if (rate, size) in short else ''}")
    if short != KNOWN_SHORT:
        print(f"[FAIL] homelab buffer: cells below the page are {sorted(short)}, recorded {sorted(KNOWN_SHORT)}")
        return 1
    print(f"[OK] homelab buffer: as recorded -- {len(short)} of {len(cells)} cells promise more time than this Redis held")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
