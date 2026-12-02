"""Design-A (2026-07-29 audit): make_alert() must record MULTIPLE contributing
event ids for a stateful rule, not just the one event that crossed the
threshold.

Before this fix, `make_alert()` always set `event_ids` to a single-element
list (the triggering event's own ingest_id) even for a stateful rule whose
`rule_title` claims N events occurred (a `common_bruteforce` alert cites "10
failed logins" but referenced only 1 of the 10). Combined with alerts (365d)
outliving common-sector events (30d), that meant an alert older than 30 days
could never be substantiated even for the single id it did keep.

`Rule.contributing_event_ids()` and `window.py`'s `members()`/
`distinct_members()` already existed; this test proves the missing last step
-- `make_alert()` actually calling it -- is wired up and behaves correctly
for both stateful shapes (plain-count and distinct-count) and for
non-stateful rules (single id, unchanged).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
ROOT = SERVICES.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"

import main as ws4  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def failed_auth(ip, t, i):
    return {
        "class_uid": 3002, "category_uid": 3, "activity_id": 4, "type_uid": 300204,
        "severity_id": 4, "time": t, "status": "Failure",
        "src_endpoint": {"ip": ip}, "actor": {"user": {"name": "jdoe"}},
        "siem": {"sector": "common", "source_type": "active_directory", "ingest_id": f"auth-{i}"},
    }


def denied_conn(ip, port, t, i):
    return {
        "class_uid": 4001, "category_uid": 4, "activity_id": 6, "type_uid": 400106,
        "severity_id": 3, "time": t,
        "src_endpoint": {"ip": ip}, "dst_endpoint": {"port": port},
        "siem": {"sector": "common", "source_type": "cisco_asa", "ingest_id": f"scan-{i}"},
    }


def bank_priv_op(t=1750000000000):
    return {
        "class_uid": 6005, "category_uid": 6, "activity_id": 5, "type_uid": 600505,
        "severity_id": 4, "time": t, "status": "Success",
        "actor": {"user": {"name": "dba1"}},
        "dst_endpoint": {"hostname": "ora-core-01"},
        "siem": {"sector": "bank", "source_type": "oracle_db", "ingest_id": "bank-1"},
    }


def run():
    # --- plain-count stateful rule (common_bruteforce): 10 DISTINCT ingest_ids ---
    det = ws4.Detector()
    fired_event = None
    fired_rule = None
    for i in range(10):
        ev, matched, _ = det.process(failed_auth("203.0.113.5", 1750000000000 + i * 1000, i))
        for r in matched:
            if "brute-force" in r.title:
                fired_event, fired_rule = ev, r
    check(fired_rule is not None, "brute-force rule never fired -- can't test its event_ids")
    if fired_rule is not None:
        alert = ws4.make_alert(fired_event, fired_rule, fired_event["siem"]["score"])
        check(len(alert["event_ids"]) == 10,
              f"plain-count stateful alert should reference all 10 contributing "
              f"events, got {len(alert['event_ids'])}: {alert['event_ids']}")
        check(len(set(alert["event_ids"])) == 10,
              f"contributing ids must be distinct, got {alert['event_ids']}")
        check(all(i.startswith("auth-") for i in alert["event_ids"]),
              f"contributing ids must be the real ingest_ids, got {alert['event_ids']}")

    # --- distinct-count stateful rule (common_port_scan): 15 DISTINCT dst ports ---
    det2 = ws4.Detector()
    fired_event2 = None
    fired_rule2 = None
    for i in range(15):
        ev, matched, _ = det2.process(denied_conn("198.51.100.9", 10000 + i, 1750000000000 + i * 1000, i))
        for r in matched:
            if "Port scan" in r.title:
                fired_event2, fired_rule2 = ev, r
    check(fired_rule2 is not None, "port-scan rule never fired -- can't test its event_ids")
    if fired_rule2 is not None:
        alert2 = ws4.make_alert(fired_event2, fired_rule2, fired_event2["siem"]["score"])
        # roadmap S11 (2026-12-02): event_ids are the contributing EVENTS' ingest ids,
        # never the distinct values the window counts (it used to cite the ports
        # "10000".."10014", which no event could be joined to)
        check(alert2["event_ids"] == [f"scan-{i}" for i in range(15)],
              f"distinct-count stateful alert must reference the 15 contributing "
              f"events' ingest ids, oldest first, got {alert2['event_ids']}")
        check(not any(e.isdigit() for e in alert2["event_ids"]),
              f"a distinct value (port) must never be cited as an event id: {alert2['event_ids']}")
        check(alert2["trigger_event_id"] == fired_event2["siem"]["ingest_id"],
              f"alert must carry the triggering ingest id, got {alert2.get('trigger_event_id')!r}")
        check(alert2["trigger_event_id"] in alert2["event_ids"],
              "the triggering event is one of the contributing events")

    # --- same distinct-count rule, a repeated port and an event without an ingest id ---
    det2b = ws4.Detector()
    fired2b = None
    for i in range(16):
        ev = denied_conn("198.51.100.10", 10000 + (i if i < 15 else 3), 1750000000000 + i * 1000, i)
        if i == 7:
            ev["siem"].pop("ingest_id")
        ev, matched, _ = det2b.process(ev)
        for r in matched:
            if "Port scan" in r.title:
                fired2b = (ev, r)
    check(fired2b is not None, "port-scan rule never fired (repeat/no-id case)")
    if fired2b is not None:
        alert2b = ws4.make_alert(fired2b[0], fired2b[1], fired2b[0]["siem"]["score"])
        check("scan-7" not in alert2b["event_ids"] and all(e.startswith("scan-") for e in alert2b["event_ids"]),
              f"an event with no ingest id is not cited and nothing is fabricated: {alert2b['event_ids']}")

    # --- non-stateful rule: single id, unchanged behavior ---
    det3 = ws4.Detector()
    ev3, matched3, _ = det3.process(bank_priv_op())
    bank_rule = next((r for r in matched3 if "Privileged database" in r.title), None)
    check(bank_rule is not None, "bank priv-esc rule never fired")
    if bank_rule is not None:
        alert3 = ws4.make_alert(ev3, bank_rule, ev3["siem"]["score"])
        check(alert3["event_ids"] == ["bank-1"],
              f"non-stateful alert must keep the single triggering id, got {alert3['event_ids']}")


def _run_truncation_cap():
    """Review finding (2026-08-27): _MAX_CONTRIBUTING_IDS capping used to
    embed a `"<truncated: N omitted>"` string INSIDE the `event_ids` list
    itself -- any consumer treating that field as "a list of ids" (a wire
    consumer, a join against raw events) would treat the sentinel as a real
    id. Fixed to report the omitted count as a separate `event_ids_omitted`
    field, `event_ids` staying a clean list of real ids only, capped at
    Rule._MAX_CONTRIBUTING_IDS. This proves both halves: the cap still
    binds, and the count is reported OUT of band, not embedded in-band.
    """
    from engine import Rule as _Rule  # noqa: E402 - local import, matches module layout

    det = ws4.Detector()
    fired_event, fired_rule = None, None
    n = _Rule._MAX_CONTRIBUTING_IDS + 7  # a few more than the cap so it actually bites
    for i in range(n):
        ev, matched, _ = det.process(failed_auth("203.0.113.99", 1750000000000 + i * 1000, i))
        for r in matched:
            if "brute-force" in r.title:
                fired_event, fired_rule = ev, r
    check(fired_rule is not None, "brute-force rule never fired -- can't test truncation")
    if fired_rule is None:
        return
    alert = ws4.make_alert(fired_event, fired_rule, fired_event["siem"]["score"])
    cap = _Rule._MAX_CONTRIBUTING_IDS
    check(len(alert["event_ids"]) == cap,
          f"event_ids must be capped at {cap}, got {len(alert['event_ids'])}")
    check(all(i.startswith("auth-") for i in alert["event_ids"]),
          f"every entry in event_ids must be a real ingest_id, never a "
          f"truncation-marker string, got {alert['event_ids']}")
    check(alert.get("event_ids_omitted") == n - cap,
          f"event_ids_omitted must report the real omitted count "
          f"({n - cap}), got {alert.get('event_ids_omitted')!r}")

    # And the un-truncated case must NOT carry the field at all (omitted when
    # absent, same convention as `mitre`).
    det2 = ws4.Detector()
    fired_event2, fired_rule2 = None, None
    for i in range(3):
        ev, matched, _ = det2.process(failed_auth("203.0.113.100", 1750000000000 + i * 1000, i))
        for r in matched:
            if "brute-force" in r.title:
                fired_event2, fired_rule2 = ev, r
    if fired_rule2 is not None:
        alert2 = ws4.make_alert(fired_event2, fired_rule2, fired_event2["siem"]["score"])
        check("event_ids_omitted" not in alert2,
              "an un-truncated alert must not carry event_ids_omitted at all")


def _run_distinct_one_event_per_value():
    """S11 review F1/F4 (2026-12-02): a distinct-count alert cites ONE real event per distinct
    value, and its evidence window is bounded by the distinct count, not the event count.
    The first S11 version kept every ingest id and cited the oldest 50: after 60 denies to
    port 443 the port-scan alert cited only port-443 events, none showing the 15 ports."""
    det = ws4.Detector()
    t0 = 1750000000000
    ports, last = {}, None
    for i in range(60):
        ev = denied_conn("198.51.100.20", 443, t0 + i * 100, i)
        ports[ev["siem"]["ingest_id"]] = 443
        det.process(ev)
    for j in range(15):
        i = 60 + j
        ev = denied_conn("198.51.100.20", 20000 + j, t0 + 6000 + j * 100, i)
        ports[ev["siem"]["ingest_id"]] = 20000 + j
        ev, matched, _ = det.process(ev)
        for r in matched:
            if "Port scan" in r.title:
                last = (ev, r)
    check(last is not None, "port-scan rule never fired (dominant-port case)")
    if last is not None:
        alert = ws4.make_alert(last[0], last[1], last[0]["siem"]["score"])
        cited = [ports.get(e) for e in alert["event_ids"]]
        check(sorted(cited) == sorted({443, *range(20000, 20015)}),
              f"one cited event per distinct port (443 + the 15 new ones), got ports {cited}")
        check(alert["event_ids"].count("scan-59") == 1 and not any(e in alert["event_ids"] for e in
              (f"scan-{i}" for i in range(59))),
              f"port 443 is cited once, by its newest event (scan-59): {alert['event_ids']}")
        check(alert.get("event_ids_omitted", 0) == 0, f"nothing omitted below the cap: {alert.get('event_ids_omitted')}")
        counter = last[1]._counter
        kw = getattr(counter, "_kw", {})
        sizes = [len(v) for k, v in kw.items() if k.endswith("#ev")]
        check(sizes and max(sizes) <= 2 * 16 + 64,
              f"the evidence window is bounded by the distinct count (16), sizes={sizes}")

    # cap: 60 distinct ports -> 50 cited (one each), 10 distinct values counted as omitted
    det2 = ws4.Detector()
    fired = None
    for i in range(60):
        ev, matched, _ = det2.process(denied_conn("198.51.100.21", 30000 + i, t0 + i * 100, i))
        for r in matched:
            if "Port scan" in r.title:
                fired = (ev, r)
    check(fired is not None, "port-scan rule never fired (cap case)")
    if fired is not None:
        from engine import Rule as _Rule  # noqa: E402,PLC0415 - same local import as _run_truncation_cap
        alert = ws4.make_alert(fired[0], fired[1], fired[0]["siem"]["score"])
        cap = _Rule._MAX_CONTRIBUTING_IDS
        check(len(alert["event_ids"]) == cap and len(set(alert["event_ids"])) == cap,
              f"capped at {cap} distinct events, got {len(alert['event_ids'])}")
        check(alert.get("event_ids_omitted") == 60 - cap,
              f"omitted counts the distinct values past the cap: {alert.get('event_ids_omitted')}")


def main():
    run()
    _run_truncation_cap()
    _run_distinct_one_event_per_value()
    if FAILS:
        print(f"[FAIL] Design-A event_ids wiring: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] Design-A: make_alert() records all contributing event ids for "
          "stateful rules (plain-count and distinct-count), single id for "
          "non-stateful rules")


if __name__ == "__main__":
    main()
