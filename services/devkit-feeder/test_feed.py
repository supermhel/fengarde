"""The demo feeder's burst is current and gives exactly one brute-force alert (claims row try-make-demo).

Until 2026-12-24 the feeder dated its events 2025-06-15. The console shows at most the last 30 days,
so the demo's alert was in OpenSearch and never on the page. Zero infrastructure: the burst goes
through the real WS-2 parser and the real WS-4 rules on the memory bus.

Run: python services/devkit-feeder/test_feed.py
"""
from __future__ import annotations

import importlib
import os
import sys
import time
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
os.environ["BUS_BACKEND"] = "memory"
for _name in ("FEEDER_BASE_S", "FEEDER_COUNT", "FEEDER_ATTACKER_IP"):
    os.environ.pop(_name, None)
sys.path[:0] = [str(HERE), str(SERVICES)]
try:
    import redis  # noqa: F401
except ImportError:         # only main() talks to a server; the burst itself needs none
    sys.modules["redis"] = types.ModuleType("redis")

import feed  # noqa: E402
from shared.bus import Bus  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _service(name):
    for mod in ("main", "parsers", "engine", "scoring"):
        sys.modules.pop(mod, None)
    sys.path.insert(0, str(SERVICES / name))
    return importlib.import_module("main")


def alerts_for(events):
    bus = Bus()
    for ev in events:
        bus.produce("raw.events", key=feed.ATTACKER_IP, payload=ev)
    _service("ws2-normalization").run(bus)
    ws4 = _service("ws4-detection")
    ws4.run(bus, ws4.Detector())
    return [m.payload for m in bus.consume("alerts", group="cg-test")]


def test_burst_is_current_and_inside_one_minute():
    """At any second of the minute, with the default and the largest count."""
    for now in (1_800_000_000, 1_800_000_000 + 1, 1_800_000_000 + 59.9):
        for count in (feed.COUNT, 59):
            times = [ev["meta"]["received_at"] for ev in feed.burst(now=now, count=count)]
            check(len(times) == count and max(times) < now, f"no event may lie in the future (now={now}): {max(times) - now}")
            check(now - min(times) <= 120, f"the burst must be at most two minutes old, is {now - min(times)} s")
            check(len({t // 60 for t in times}) == 1, "the burst must stay inside one minute: a second one gives a second alert")


def test_one_alert_with_a_current_time():
    now = time.time()
    alerts = [a for a in alerts_for(feed.burst(now=now)) if "brute-force" in str(a.get("rule_title", "")).lower()]
    ids = {a["alert_id"] for a in alerts}
    check(len(ids) == 1, f"one burst, one brute-force alert; got {sorted(ids)}")
    for a in alerts:
        age = now - a["time"] / 1000
        check(0 <= age <= 120, f"the alert must carry the burst's time (age {age:.0f} s), so that every console range shows it")


def test_fixed_date_replay():
    """FEEDER_BASE_S: the same date gives the same events, byte for byte; another start gives other ids."""
    os.environ["FEEDER_BASE_S"] = "1750000000"
    try:
        first, second = feed.burst(now=1_800_000_000), feed.burst(now=1_900_000_000)
        check(first == second, "a fixed date must not depend on the clock")
        check(first[0]["meta"]["received_at"] == 1750000000, "the fixed date is used as given")
        os.environ["FEEDER_BASE_S"] = ""
        check(feed.burst(now=1_800_000_030)[0]["meta"]["received_at"] == 1_799_999_940, "an empty setting means now")
    finally:
        os.environ.pop("FEEDER_BASE_S", None)
    ids = [{ev["meta"]["ingest_id"] for ev in feed.burst(now=n)} for n in (1_800_000_000, 1_800_000_060)]
    check(not ids[0] & ids[1], "a later start is a new burst: its event ids must not overwrite the first one's")


def test_log_line_carries_the_same_time():
    ev = feed.burst(now=1_800_000_000)[0]       # 2027-01-15 08:00:00 UTC
    check(ev["raw"].startswith("Jan 15 07:59:00 db01 sshd["), f"the text of the line and its time differ: {ev['raw'][:30]}")


if __name__ == "__main__":
    for test in (test_burst_is_current_and_inside_one_minute, test_one_alert_with_a_current_time,
                 test_fixed_date_replay, test_log_line_carries_the_same_time):
        try:
            test()
        except Exception as exc:  # noqa: BLE001 -- one broken case must not hide the others
            FAILS.append(f"{test.__name__}: {type(exc).__name__}: {exc}")
    if FAILS:
        print(f"[FAIL] demo feeder: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] demo feeder: a current burst, one alert, fixed dates on request")
