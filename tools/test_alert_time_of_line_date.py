"""One burst whose lines carry different dates gives one alert document, dated when it arrived.

sshd, CEF, dnsmasq and Siemens events are dated by their line, and senders disagree: one writes UTC, one local time, one
has a wrong clock. The alert must not follow the line that happened to trip the rule: WS-3 picks the day index by the
alert's time, so one alert_id would stand in two indices, and WS-8 starts the incident there. Real parsers, rules and
WS-3 routing (WS-2 -> WS-4 / WS-5 -> WS-3, WS-8), no infrastructure.

Run: python tools/test_alert_time_of_line_date.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
for folder in ("ws8-correlation", "ws4-detection", "ws2-normalization", "."):
    sys.path.insert(0, str(SERVICES / folder))


def load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, SERVICES / path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ws2 = load("ws2_main", "ws2-normalization/main.py")
ws4 = load("ws4_main", "ws4-detection/main.py")
ws5 = load("ws5_main", "ws5-ai/main.py")
sys.path.insert(0, str(SERVICES / "ws3-indexer"))
router = load("router", "ws3-indexer/router.py")
ws3 = load("ws3_main", "ws3-indexer/main.py")
from correlator import Correlator  # noqa: E402

BRUTE = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"  # 10 failed logons in 60 s, by source address
ARRIVED = datetime(2026, 12, 9, 23, 30, 5, tzinfo=timezone.utc)  # shortly before midnight; in the past, or the window waits for it
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


@contextlib.contextmanager
def time_source(value):
    old = os.environ.pop("FENGARDE_WINDOW_TIME_SOURCE", None)
    if value is not None:
        os.environ["FENGARDE_WINDOW_TIME_SOURCE"] = value
    try:
        yield
    finally:
        os.environ.pop("FENGARDE_WINDOW_TIME_SOURCE", None)
        if old is not None:
            os.environ["FENGARDE_WINDOW_TIME_SOURCE"] = old


def place_on_arrival(alert):
    """Where WS-3 puts an alert it gets when the burst arrives: it measures an alert's date against its own clock."""
    with mock.patch.object(router, "_now_ms", lambda: int(ARRIVED.timestamp() * 1000)):
        return router.route(alert)[:2]


def ssh(host, date, i):
    return "linux_ssh", f"<38>{date:%b %e %H:%M:%S} {host} sshd[7]: Failed password for root from 203.0.113.5 port {51000 + i} ssh2"


def cef(host, date, i):
    return "cef", (f"CEF:0|Acme|Firewall|1.0|100|Auth failure|5|rt={int(date.timestamp() * 1000)} suser=root "
                   f"src=203.0.113.5 spt={51000 + i} outcome=failure")


def burst(line, offsets, n=24):
    """(events, alerts) of ``n`` lines in 2.4 s; the i-th sender's clock is off by ``offsets[i % len(offsets)]``."""
    detector = ws4.Detector()
    events, alerts = [], []
    for i in range(n):
        at = ARRIVED + timedelta(milliseconds=100 * i)
        source, raw = line(f"host-{i % len(offsets)}", at + offsets[i % len(offsets)], i)
        event, errors = ws2.normalize_one({"source_type": source, "raw": raw, "meta": {
            "received_at": int(at.timestamp() * 1000), "ingest_id": f"i-{i}", "trace_id": "t"}})
        assert event is not None, errors
        event, matched, _ = detector.process(event)
        events.append(event)
        alerts += [ws4.make_alert(event, rule, event["siem"]["score"]) for rule in matched if rule.id == BRUTE]
    return events, alerts


H, D = timedelta(hours=1), timedelta(days=1)
MIXES = {"UTC and local time, shortly before midnight": [0 * H, 2 * H], "a clock 6 days behind": [-6 * D],
         "one good clock, one 6 days behind": [0 * H, -6 * D],
         "three days": [-1 * D, 0 * H, 20 * H]}


def test_one_burst_one_alert_document():
    for source in (None, "clamp", "ingest"):
        for line in (ssh, cef):
            for label, offsets in MIXES.items():
                with time_source(source):
                    events, alerts = burst(line, offsets)
                where = f"{line.__name__}, {source}, {label}"
                check(len({e["time"] // 86_400_000 for e in events}) == len(offsets), f"{where}: setup, the events keep their dates")
                places = {place_on_arrival(a) for a in alerts}
                check(places == {("alerts-2026.12.09", alerts[0]["alert_id"])} if alerts else False,
                      f"{where}: one document of the day of arrival, got {places}")
                # the same burst with a second tactic: enough for WS-8 to open an incident
                correlator = Correlator(now_fn=ARRIVED.timestamp)
                other = [{**a, "alert_id": "x-" + a["alert_id"], "rule_id": "x", "mitre": {"tactic": "TA0008"}} for a in alerts]
                seen = [i["first_seen"] for a in alerts + other for i in correlator.ingest_alert(a)]
                check(seen and {t // 86_400_000 for t in seen} == {int(ARRIVED.timestamp()) // 86_400},
                      f"{where}: incident start {sorted(set(seen))}")


def test_replay_uses_the_date_of_the_line():
    with time_source("event"):
        events, alerts = burst(ssh, [-6 * D])
    check(bool(alerts) and {place_on_arrival(a)[0] for a in alerts} == {"alerts-2026.12.03"}, "a replayed burst is dated by its lines")


def test_a_resent_line_is_stored_once_while_its_date_holds():
    """What docs/guides/ingest-http.md says about a batch that is sent again with its key (the same ingest_id)."""
    from storage.memory import MemoryStore
    first = datetime(2026, 12, 9, 23, 59, 50, tzinfo=timezone.utc)
    tail = "h sshd[7]: Failed password for root from 203.0.113.5 port 51000 ssh2"
    dated, late, bare = f"<38>Dec  9 23:59:40 {tail}", timedelta(minutes=1), tail[2:]
    asa = '<166>Dec  9 23:59:40 fw %ASA-4-106023: Deny tcp src outside:203.0.113.5/5100 dst inside:10.0.0.5/22 by access-group "x"'
    for label, source, raw, wait, want in (
            ("dated, over midnight", "linux_ssh", dated, late, 1), ("dated, 6 days later", "linux_ssh", dated, 6 * D, 1),
            ("dated, 8 days later", "linux_ssh", dated, 8 * D, 2), ("no date, over midnight", "linux_ssh", bare, late, 2),
            ("no date, the same day", "linux_ssh", bare, timedelta(seconds=5), 1),
            # within 6 h of the limit WS-3 looks the id up first and finds the copy of the first try
            ("a date 36 h ahead, 13 h later", "linux_ssh", f"<38>Dec 11 11:59:50 {tail}", 13 * H, 1),
            ("a date 36 h ahead, 20 h later", "linux_ssh", f"<38>Dec 11 11:59:50 {tail}", 20 * H, 2),
            ("zone in letters", "linux_ssh", f"<38>Dec  9 2026 23:59:40 CEST {tail}", late, 2),
            ("cisco_asa, dated by its arrival", "cisco_asa", asa, late, 2)):
        store = MemoryStore()
        handler = ws3.BatchIndexHandler(store, create_only=True)  # as WS-3 reads normalized.events
        for at in (first, first + wait):
            event, errors = ws2.normalize_one({"source_type": source, "raw": raw, "meta": {
                "received_at": int(at.timestamp()), "ingest_id": "same", "trace_id": "t"}})
            assert event is not None, errors
            handler(event)
        stored = sum(len(docs) for name, docs in store._indices.items() if name.startswith("events-"))
        check(stored == want, f"resend, {label}: stored {stored} times, not {want}")


def test_ai_alert():
    result = {"event_id": "i-0", "level": "high", "classification": "x", "tier": "classifier"}
    for source, day in ((None, "alerts-2026.12.09"), ("event", "alerts-2026.12.03")):
        with time_source(source):
            events, _ = burst(ssh, [-6 * D], n=1)
            index = place_on_arrival(ws5._alert_payload(result, events[0]))[0]
        check(index == day, f"WS-5's alert, {source}: {index}")


def test_other_events_keep_their_own_time():
    event = {"time": 5, "siem": {"received_ms": 9}}
    check(ws4.alert_time(event) == 5, "a record's own time stays")
    check(ws4.alert_time({"time": 5, "siem": {"time_from_line": True}}) == 5, "no time of receipt: the event's time")
    check(ws4.alert_time({"time": 5, "siem": None}) == 5, "siem null")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    for f in FAILS:
        print("FAIL:", f)
    print("test_alert_time_of_line_date:", "FAIL" if FAILS else "OK")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
