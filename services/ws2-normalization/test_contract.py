"""WS-2 contract test — zero infrastructure.

For each registered parser:
  * parse its raw sample,
  * assert it validates against Contract A (shared.ocsf.validate == []),
  * assert the derived type_uid invariant holds,
  * assert the produced sector/class match expectations.
Also runs the full bus loop and checks normalized.events output.
"""
from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
ROOT = SERVICES.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"

from shared.bus import Bus  # noqa: E402
from shared.ocsf import validate  # noqa: E402
from parsers import get_parser, known_sources  # noqa: E402
import main as ws2  # noqa: E402

FAILS: list[str] = []


def check(c, m):
    if not c:
        FAILS.append(m)


def run():
    samples = json.loads((HERE / "mocks" / "raw_samples.json").read_text())["samples"]
    expected = {
        "cisco_asa": (4001, "common"),
        "active_directory": (3002, "bank"),
        "vmware_vsphere": (6003, "datacenter"),
        "linux_ssh": (3002, "common"),
        "suricata_eve": (4001, "common"),
        "zeek_json": (4002, "common"),
        "siemens_netsyslog": (3002, "common"),
        "ruggedcom_ros": (3002, "common"),
    }

    check(set(known_sources()) >= set(expected), f"registry missing sources: {known_sources()}")

    for s in samples:
        st = s["source_type"]
        parser = get_parser(st)
        check(parser is not None, f"no parser for {st}")
        if parser is None:
            continue
        event = parser.parse(s)
        check(event is not None, f"{st}: parser returned None")
        if event is None:
            continue
        errs = validate(event)
        check(errs == [], f"{st}: invalid OCSF -> {errs}")
        cls, sector = expected[st]
        check(event["class_uid"] == cls, f"{st}: class_uid {event['class_uid']} != {cls}")
        check(event["siem"]["sector"] == sector, f"{st}: sector {event['siem']['sector']} != {sector}")
        check(event["type_uid"] == event["class_uid"] * 100 + event["activity_id"],
              f"{st}: type_uid invariant violated")

    # full loop through the bus
    bus = Bus()
    for s in samples:
        bus.produce("raw.events", key=s["meta"].get("ip", "0.0.0.0"), payload=s)
    stats = ws2.run(bus)
    check(stats["normalized"] == len(samples), f"normalized {stats['normalized']} != {len(samples)}")
    check(stats["dropped"] == 0, f"unexpected drops: {stats['dropped']}")
    out = bus.drain("normalized.events")
    check(len(out) == len(samples), "normalized.events count mismatch")
    for m in out:
        check(m.key, "normalized event missing partition key (src ip)")

    # ---- gap-hunt regression checks (2026-08-26) ---------------------------
    # (1)+(2): the daemon handler (make_handler, what serve() calls) and the
    # batch run() must produce IDENTICAL output on the same input -- the
    # pre-fix divergence (handler dead-lettered with key=None while run() used
    # msg.key; drops only counted in run(), recorded as 'acked' in the
    # daemon's metrics) is structurally impossible now because both funnel
    # through _process. Drive both entry points over the same good+bad mix.
    bad = {"source_type": "active_directory", "raw": {"EventID": 9999},
           "meta": {"ip": "10.9.9.9", "ingest_id": "gap-1"}}
    inputs = [(s["meta"].get("ip", "0.0.0.0"), s) for s in samples] + [("10.9.9.9", bad)]
    bus_r, bus_h = Bus(), Bus()
    for key, p in inputs:
        bus_r.produce("raw.events", key=key, payload=copy.deepcopy(p))
        bus_h.produce("raw.events", key=key, payload=copy.deepcopy(p))
    stats_r = ws2.run(bus_r)
    stats_h = {"normalized": 0, "dropped": 0}
    handler = ws2.make_handler(bus_h, stats=stats_h)
    for m in bus_h.drain("raw.events"):   # same drain a worker consume() loop sees
        handler(m.payload)
    check(stats_r == stats_h, f"handler/run stats diverged: {stats_r} != {stats_h}")

    dlq_r = {m.key: m.payload for m in bus_r.drain("raw.events.deadletter")}
    dlq_h = {m.key: m.payload for m in bus_h.drain("raw.events.deadletter")}
    check(dlq_r.keys() == dlq_h.keys(),
          f"handler/run deadletter keys diverged: {sorted(dlq_r)} != {sorted(dlq_h)}")
    # deadlettered_at is wall-clock metadata (legitimately differs run to run);
    # everything else -- keys, original payload verbatim, errors, deadletter
    # field -- must be byte-identical, or the paths have diverged again.
    def _canonical(payload):
        p = copy.deepcopy(payload)
        if isinstance(p.get("deadletter"), dict):
            p["deadletter"].pop("deadlettered_at", None)
        return p

    check({k: _canonical(v) for k, v in dlq_r.items()}
          == {k: _canonical(v) for k, v in dlq_h.items()},
          "handler/run deadletter payloads diverged")
    check(dlq_r.get("10.9.9.9"), f"deadletter lost the partition key 10.9.9.9: {sorted(dlq_r)}")

    norm_r = bus_r.drain("normalized.events")
    norm_h = bus_h.drain("normalized.events")
    check(len(norm_r) == len(norm_h) == len(samples),
          f"handler/run normalized counts diverged: {len(norm_r)} != {len(norm_h)}")
    # siem.ingest_id/siem.trace_id are FRESH UUIDs minted per parse when the
    # fixture meta doesn't stamp them (base_event: `_ingest_id_str(ingest_id)`, a
    # string id is kept, a numeric one stringified, anything else a fresh uuid;
    # WS-1 stamps them in production via envelope).
    # Everything else -- keys, class, endpoints, enrichment -- must be
    # identical across the two entry points.
    def _canon_norm(m):
        p = copy.deepcopy(m.payload)
        siem = p.get("siem")
        if isinstance(siem, dict):
            siem.pop("ingest_id", None)
            siem.pop("trace_id", None)
        return (m.key, p)

    check([_canon_norm(m) for m in norm_r] == [_canon_norm(m) for m in norm_h],
          "handler/run normalized output diverged")

    # (3): the dead-letter payload must be REQUeue-able. dlq_peek --requeue
    # re-produces a DLQ entry's fields verbatim back to raw.events; the old
    # shape {"raw": msg, "errors": [...]} had no top-level source_type, so the
    # requeued message hit "no parser for source_type" and re-dead-lettered
    # even after the real root cause was fixed. Now the payload carries the
    # ORIGINAL raw.events payload verbatim + metadata, so a requeued message
    # re-enters the SAME parser path and only re-dead-letters on the genuine
    # failure reason.
    dlq_msg = list(dlq_r.values())[0]
    dp = dlq_msg
    check(dp.get("source_type") == "active_directory", f"DLQ payload lost source_type: {list(dp)}")
    check(dp.get("raw") == bad["raw"], "DLQ payload lost original raw")
    check(dp.get("meta") == bad["meta"], "DLQ payload lost original meta")
    check(dp.get("errors") == ["parser returned None"],
          f"DLQ errors {dp.get('errors')} != ['parser returned None']")
    check(dp.get("deadletter", {}).get("stage") == "ws2-normalization",
          "DLQ payload lost deadletter metadata")

    # simulate tools/dlq_peek.py --requeue on the SAME bus: re-produce the DLQ
    # entry's payload+key verbatim to raw.events, then re-run.
    bus_r.produce("raw.events", key=next(iter(dlq_r)), payload=copy.deepcopy(dp))
    stats_req = ws2.run(bus_r)
    check(stats_req == {"normalized": 0, "dropped": 1},
          f"requeued bad payload should dead-letter exactly once: {stats_req}")
    requeued = bus_r.drain("raw.events.deadletter")
    check(len(requeued) == 2, f"requeue produced {len(requeued) - 1} new DLQ entries, want 1")
    # The requeued message must have reached the SAME parser/failure reason
    # (proving it was NOT mis-directed by a missing source_type -- the old bug).
    if requeued:
        check(requeued[-1].payload.get("errors") == ["parser returned None"],
              f"requeued DLQ errors {requeued[-1].payload.get('errors')} != "
              f"['parser returned None'] (old shape mis-dead-lettered here)")


# RUGGEDCOM ROS (parsers/ruggedcom_ros.py). Every line is SYNTHETIC, written by this project from the templates in
# the public "RUGGEDCOM ROS v5.5 Configuration Manual" (C79000-G8976-1472-01, 10/2020, section 1.3 "Logged Security
# Events"): documentation addresses, made-up users and hostnames, no device capture.
_ROS_HDR = "<190>Dec 15 10:00:00 rsg-cell2 "          # local7.info (ROS default remote facility), switch rsg-cell2
_ROS_PFX = "2026-12-15 10:00:00 INFO 37C "            # ROS's own {date} {time} LEVEL {temperature} prefix
# (line, class_uid, activity_id, actor, source ip or None)
_ROS_MAPPED = [
    (_ROS_HDR + _ROS_PFX + "Console user 'tech1' logged in with admin level", 3002, 1, "tech1", None),
    (_ROS_HDR + _ROS_PFX + "SSH user 'tech1' logged in with operator level 198.51.100.7", 3002, 1, "tech1",
     "198.51.100.7"),
    (_ROS_HDR + _ROS_PFX + "SSH user tech1 (pub id 1 fingerprint:5e:1d:0c:aa) logged in with admin access "
     "198.51.100.7", 3002, 1, "tech1", "198.51.100.7"),
    (_ROS_HDR + _ROS_PFX + "Failed Console user 'mallory' login attempt", 3002, 4, "mallory", None),
    (_ROS_HDR + _ROS_PFX + "Failed Telnet user 'mallory' login attempt 203.0.113.66", 3002, 4, "mallory",
     "203.0.113.66"),
    (_ROS_HDR + _ROS_PFX + "Console user 'tech1' , cmd: Logged out", 3002, 2, "tech1", None),
    (_ROS_HDR + _ROS_PFX + "SSH user 'tech1' (198.51.100.7), cmd: Logged out", 3002, 2, "tech1", "198.51.100.7"),
    (_ROS_HDR + _ROS_PFX + "HTTPS user 'tech1' logged out (IP:198.51.100.7).", 3002, 2, "tech1", "198.51.100.7"),
    (_ROS_HDR + _ROS_PFX + "HTTPS user 'tech1' (198.51.100.7) Passwords Operator Password - MODIFIED.", 3003, 3,
     "tech1", "198.51.100.7"),
    (_ROS_HDR + _ROS_PFX + "HTTPS user tech1 198.51.100.7, Passwords Guest Username, old: viewer2, new: - MODIFIED.",
     3003, 4, "tech1", "198.51.100.7"),
    # header-less (no RFC 3164 header, no ROS prefix): the message alone
    ("Failed SSH user 'mallory' login attempt 203.0.113.66", 3002, 4, "mallory", "203.0.113.66"),
]
# Documented but deliberately unmapped (see the module docstring), malformed and partial lines: all None.
_ROS_NONE = [
    _ROS_HDR + _ROS_PFX + "'admin' level password changed",                          # companion line, no actor
    _ROS_HDR + _ROS_PFX + "HTTPS user tech1 198.51.100.7, Passwords Guest Username, old: guest, new: viewer - "
    "MODIFIED.",                                                                       # rename: no activity fits
    _ROS_HDR + _ROS_PFX + "Failed SSH user 'mallory' login attempt",                  # partial: no address ...
    _ROS_HDR + _ROS_PFX + "Failed SSH user 'mallory' login",                          # truncated
    _ROS_HDR + _ROS_PFX + "Failed SSH user 'mallory",                                 # truncated inside the name
    _ROS_HDR + _ROS_PFX + "Failed SSH user '' login attempt 203.0.113.66",            # empty account
    _ROS_HDR + _ROS_PFX + "Failed SSH user 'mallory' login attempt 999.1.1.1",        # not an address
    _ROS_HDR + _ROS_PFX + "SSH user 'tech1' logged in with root level 198.51.100.7",  # not a ROS access level
    _ROS_HDR + _ROS_PFX + "SSH user 'tech1' logged in with admin level 198.51.100.7 extra",  # trailing junk
    _ROS_HDR + _ROS_PFX,                                                               # prefix only
    _ROS_HDR + _ROS_PFX + "Secure port 1 learned addr 00-0A-DC-12-30-00, 1",       # companion of "authorized"
    "",
    "   ",
    "x" * 5000,                                                                        # over the line cap
]
# 802.1X port security: (line, activity_id, event). No account and no address; the client is a MAC.
_ROS_PORT = [
    (_ROS_HDR + _ROS_PFX + "802.1X port 1 authorized addr 00-0A-DC-12-30-00, 1", 1, "port_authorized"),
    (_ROS_HDR + "2026-12-15 10:00:00WARN 43C 802.1X port 1 auth failed, addr 00-0A-DC-12-30-00, 1", 4,
     "port_auth_failed"),
]


# Lockout and configuration change: (source_type, line, class_uid, activity_id)
_SIEMENS_STATE = [
    ("ruggedcom_ros", _ROS_HDR + "WARN 37C Excessive failed SSH access/login attempts, service locked.", 3002, 99),
    ("ruggedcom_ros", _ROS_HDR + _ROS_PFX + "Configuration changed", 5019, 1),
    ("siemens_netsyslog", "<134>Dec  8 10:00:00 sw-cell3 WBM: User svc account is locked for 30 minutes after 5 "
     "unsuccessful login attempts.", 3002, 99),
    ("siemens_netsyslog", "<134>Dec  8 10:00:00 sw-cell3 Console: Device configuration changed.", 5019, 1),
]


def run_ruggedcom_ros():
    parser = get_parser("ruggedcom_ros")
    check(parser is not None, "ruggedcom_ros is not registered")
    if parser is None:
        return
    for line, cls, act, user, ip in _ROS_MAPPED:
        ev = parser.parse({"source_type": "ruggedcom_ros", "raw": line, "meta": {"received_at": 1750000700000}})
        check(ev is not None, f"ruggedcom_ros: documented line not parsed: {line!r}")
        if ev is None:
            continue
        check(validate(ev) == [], f"ruggedcom_ros: invalid OCSF for {line!r}: {validate(ev)}")
        check((ev["class_uid"], ev["activity_id"]) == (cls, act),
              f"ruggedcom_ros: {line!r} -> {ev['class_uid']}/{ev['activity_id']}, want {cls}/{act}")
        check(ev["type_uid"] == cls * 100 + act, f"ruggedcom_ros: type_uid not derived for {line!r}")
        check(ev["actor"]["user"]["name"] == user, f"ruggedcom_ros: actor {ev['actor']} for {line!r}")
        check((ev.get("src_endpoint") or {}).get("ip") == ip, f"ruggedcom_ros: src {ev.get('src_endpoint')} for {line!r}")
        if line.startswith(_ROS_HDR):
            check(ev["unmapped"]["siemens"].get("device") == "rsg-cell2", f"ruggedcom_ros: device lost for {line!r}")
    for line, act, event in _ROS_PORT:
        ev, errs = ws2.normalize_one({"source_type": "generic_syslog", "raw": line, "meta": {"received_at": 1750000700000}})
        check(not errs and ev is not None and validate(ev) == [], f"ruggedcom_ros: {line!r} rejected: {errs}")
        if ev is None:
            continue
        check((ev["siem"]["source_type"], ev["class_uid"], ev["activity_id"], ev["unmapped"]["siemens"]["event"])
              == ("ruggedcom_ros", 3002, act, event), f"ruggedcom_ros: {line!r} -> {ev['unmapped']}")
        check(ev.get("src_endpoint") == {"mac": "00:0A:DC:12:30:00"} and "actor" not in ev,
              f"ruggedcom_ros: MAC only, no account, for {line!r}: {ev.get('src_endpoint')} {ev.get('actor')}")
    for source, line, cls, act in _SIEMENS_STATE:
        ev, errs = ws2.normalize_one({"source_type": "generic_syslog", "raw": line, "meta": {"received_at": 1750000700000}})
        check(not errs and ev is not None and validate(ev) == [], f"{source}: {line!r} rejected: {errs}")
        if ev is not None:
            check((ev["siem"]["source_type"], ev["class_uid"], ev["activity_id"]) == (source, cls, act),
                  f"{source}: {line!r} -> {ev['siem']['source_type']} {ev['type_uid']}")
    for line in _ROS_NONE:
        ev = parser.parse({"source_type": "ruggedcom_ros", "raw": line, "meta": {}})
        check(ev is None, f"ruggedcom_ros: must return None for {line[:90]!r}, got {ev and ev['type_uid']}")
    # Through the real WS-2 path from the label the ws1 syslog listener stamps: a documented ROS line is routed to
    # ruggedcom_ros; a look-alike that does not fully parse stays generic_syslog.
    ev, errs = ws2.normalize_one({"source_type": "generic_syslog", "raw": _ROS_MAPPED[4][0], "meta": {"received_at": 1750000700000}})
    check(not errs and ev is not None and ev["siem"]["source_type"] == "ruggedcom_ros",
          f"ruggedcom_ros: generic_syslog line not routed: {errs} {ev and ev['siem']['source_type']}")
    look_alike = _ROS_HDR + "app[12]: Failed SSH user 'mallory' login attempt from the jump host"
    ev, errs = ws2.normalize_one({"source_type": "generic_syslog", "raw": look_alike, "meta": {"received_at": 1750000700000}})
    check(ev is not None and ev["siem"]["source_type"] == "generic_syslog",
          f"ruggedcom_ros: look-alike claimed: {ev and ev['siem']['source_type']}")


# RFC 5424 headers (parsers/rfc5424.py); the detailed cases are in test_rfc5424.py
_HDR_5424 = "<38>1 2026-12-23T10:00:00.123456Z web01 "
_RFC5424_SAMPLES = [
    ("linux_ssh", 3002, _HDR_5424 + "sshd 2154 - - Failed password for root from 203.0.113.5 port 51000 ssh2"),
    ("generic_syslog", 1002, _HDR_5424 + "sudo - - - alice : USER=root ; COMMAND=/bin/ls"),
    ("cef", 3002, _HDR_5424 + "- - - - CEF:0|Acme|FW|1|100|Login failed|5|src=203.0.113.5 suser=bob outcome=failure"),
]


def run_rfc5424():
    for source_type, cls, line in _RFC5424_SAMPLES:
        ev = get_parser(source_type).parse({"source_type": source_type, "raw": line, "meta": {}})
        check(ev is not None, f"{source_type}: RFC 5424 line not parsed")
        if ev is None:
            continue
        check(validate(ev) == [], f"{source_type}: invalid OCSF from RFC 5424: {validate(ev)}")
        check(ev["class_uid"] == cls, f"{source_type}: RFC 5424 class_uid {ev['class_uid']} != {cls}")
        check(ev["type_uid"] == cls * 100 + ev["activity_id"], f"{source_type}: RFC 5424 type_uid not derived")


def main():
    run()
    run_ruggedcom_ros()
    run_rfc5424()
    if FAILS:
        print(f"[FAIL] WS-2: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] WS-2 contract test PASS")


if __name__ == "__main__":
    main()
