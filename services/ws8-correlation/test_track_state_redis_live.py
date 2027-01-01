"""WS-8 track state and member records on a REAL Redis: the Lua step that marks a new track as
recorded, and one capped track whose live list plus records must be every alert.

Skips without REDIS_URL (fails instead under FENGARDE_E2E_STRICT=1). CI runs it in the
redis-integration and redis-legacy jobs; the stand-in in test_shared_state.py must behave the same.

Run: REDIS_URL=redis://localhost:6379/0 python services/ws8-correlation/test_track_state_redis_live.py
"""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.allowlist import Allowlist  # noqa: E402
from shared.window import RedisWindowCounter  # noqa: E402
from correlator import Correlator  # noqa: E402
from test_shared_state import NOW, FakeRedis  # noqa: E402
from test_track_bounds import CAP, KEY, _actor, _stream  # noqa: E402
from track_state import RedisTrackState  # noqa: E402


def scenario(client, ns: str) -> tuple:
    def replica(sink):
        c = Correlator(RedisWindowCounter(client, namespace=ns + ":corr"), allowlist=Allowlist([]),
                       now_fn=lambda: NOW[0] / 1000, member_cap=CAP,
                       track_state=RedisTrackState(client, ttl_s=600, namespace=ns + ":state"))
        c.on_leave = sink.append
        return c

    records: list = []
    alerts = _stream(3 * CAP)
    for i, al in enumerate(alerts):                       # two replicas take turns
        inc = _actor(replica(records).ingest_alert(al)) or None
        if i == CAP // 2:
            early = inc
    meta = f"{ns}:state:meta:{KEY}"
    client.hdel(meta, "recorded")                         # a track an older ws8 began
    old = _actor(replica(records).ingest_alert(alerts[-1]))
    client.delete(meta) if hasattr(client, "delete") else client.d.pop(meta)
    lost = _actor(replica(records).ingest_alert(dict(alerts[-1], mitre={"tactic": "TA0043"})))
    side = f"{ns}:state:side:{KEY}"
    client.delete(meta) if hasattr(client, "delete") else client.d.pop(meta)
    client.delete(side) if hasattr(client, "delete") else client.d.pop(side)
    _actor(replica(records).ingest_alert(alerts[-1]))     # a new track, then its member table is lost
    client.delete(side) if hasattr(client, "delete") else client.d.pop(side)
    alone = _actor(replica(records).ingest_alert(dict(alerts[-1], mitre={"tactic": "TA0043"})))
    state = RedisTrackState(client, ttl_s=600, namespace=ns + ":state").snapshot(KEY)[1]
    return early, inc, old, lost, alone, state, records


def expired_id(client, ns: str) -> tuple:
    """The id of an expired track lives a moment longer than the track: the step that begins a new one deletes it,
    and the next step of the same track must not."""
    state = RedisTrackState(client, ttl_s=600, namespace=ns + ":gap")
    state.bind_incident_id("t", "old")
    entry = {"time": 1, "tactic": "TA0043"}
    state.record("t", "a", entry, NOW[0])
    new = state.bind_incident_id("t", "new")
    state.record("t", "b", entry, NOW[0])
    return new, state.bind_incident_id("t", "third")


def main() -> int:
    url = os.environ.get("REDIS_URL")
    if not url:
        print("[SKIP] REDIS_URL unset: ws8 track state not run on a live Redis (CI redis-integration runs it)")
        return 1 if os.environ.get("FENGARDE_E2E_STRICT") == "1" else 0
    import redis  # noqa: PLC0415 -- only the live path needs the client

    client = redis.Redis.from_url(url, decode_responses=True)
    ns = f"ws8live:{uuid.uuid4().hex}"
    try:
        got = scenario(client, ns)
        ids = expired_id(client, ns)
    finally:
        for key in client.scan_iter(match=f"{ns}*"):
            client.delete(key)
    want = scenario(FakeRedis(), ns)
    early, inc, old, lost, alone, _state, records = got
    fails = [f"{what}: live {g} != stand-in {w}" for what, g, w in
             zip(("early", "capped", "old track", "lost meta", "lost members", "state", "records"), got, want) if g != w]
    if ids != ("new", "new") or expired_id(FakeRedis(), ns) != ids:
        fails.append(f"a new track must lose the id of the expired one and keep its own: {ids}")
    if not (early["members_recorded"] and not early["members_left"] and inc["members_recorded"] and inc["members_left"]):
        fails.append(f"a new track must be marked as recorded: {early} {inc}")
    if old["members_recorded"] or lost["members_recorded"] or alone["members_recorded"]:
        fails.append(f"a track without the mark, or without its history, claims to be recorded: {old} {lost} {alone}")
    if set(inc["member_alert_ids"]) | {r["alert_id"] for r in records} != {a["alert_id"] for a in _stream(3 * CAP)}:
        fails.append("live list and records are not all alerts")
    if fails:
        print("[FAIL] ws8 track state on live Redis:", *fails, sep="\n   - ")
        return 1
    print(f"[OK] ws8 track state on live Redis {client.info('server').get('redis_version')}: recorded mark, "
          f"{len(records)} member records, same as the stand-in")
    return 0


if __name__ == "__main__":
    sys.exit(main())
