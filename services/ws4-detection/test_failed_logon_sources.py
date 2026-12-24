"""A failed logon must be counted whichever source wrote it.

A parser may write it as OCSF Authentication (3002) activity 4, or as activity 1 (Logon) with status
Failure. CloudTrail, n8n and OPC UA use the second form. Everything here runs the real WS-2 normalizer
and the real WS-4 Detector with the shipped rules.

Run: python services/ws4-detection/test_failed_logon_sources.py
"""
from __future__ import annotations

import importlib.util
import inspect
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "services"))
sys.path.insert(0, str(ROOT / "services" / "ws2-normalization"))


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ws2 = _load("ws2_main", ROOT / "services" / "ws2-normalization" / "main.py")
ws4 = _load("ws4_main", HERE / "main.py")

import parsers  # noqa: E402
from engine import load_rules  # noqa: E402

RULES = {r.id: r for r in load_rules(ROOT / "contracts" / "rules")}
BRUTE = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"
BY_ACCOUNT = "d83b71c3-93eb-439f-86f9-5985ebcc38cb"
SOURCELESS = "8c2f5a91-4d16-4e8b-9c3a-1f6b2e7d5a83"
STUFFING_SLOW = "9cfa2df1-e480-4260-aefb-0e7a1701bb43"
STUFFING = "4f8a2c61-9e3d-4b57-8a1c-6d2e5f7a8b90"
SPRAY = "8c2f6a14-3d97-4e05-b1a8-7f4d9c0e5b26"
NETDEVICE = "a569d240-70e1-492e-9020-e5dd518d7ed7"
COMMON = (BRUTE, BY_ACCOUNT, SOURCELESS, STUFFING_SLOW, STUFFING, SPRAY)
FAILED_LOGON_RULES = set(COMMON) | {NETDEVICE}
T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


# -- one record per source: (when, user, ip, failed) -> (raw, meta) -------------------------------

def cloudtrail(t, user, ip, failed):
    return {"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
            "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "sourceIPAddress": ip,
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::123456789012:user/{user}"},
            "responseElements": {"ConsoleLogin": "Failure" if failed else "Success"}}, {}


def n8n(t, user, ip, failed):
    rec = {"eventType": "user.login", "userEmail": user, "ts": t.isoformat(),
           "status": "failed" if failed else "success"}
    if ip:
        rec["ip"] = ip
    return rec, {}


def opcua(t, user, ip, failed):
    return {"eventType": "AuditActivateSessionEventType", "clientUserId": user, "clientAddress": ip,
            "serverId": "plc-1", "status": not failed, "time": int(t.timestamp() * 1000)}, {}


SOURCES = {"cloudtrail": cloudtrail, "n8n_audit": n8n, "opcua_audit": opcua}


def event(source, make, i, user, ip, failed, meta=None):
    t = T0 + timedelta(seconds=i)
    raw, extra = make(t, user, ip, failed)
    payload = {"source_type": source, "raw": raw, "ingest_id": f"{source}-{i}",
               "meta": {**extra, **(meta or {}), "received_at": int(t.timestamp()),
                        "ingest_id": f"{source}-{i}"}}
    ev, errors = ws2.normalize_one(payload)
    assert ev is not None, f"{source}: {errors}"
    return ev


def fired(events) -> set:
    detector = ws4.Detector()
    out: set = set()
    for ev in events:
        out |= {rule.id for rule in detector.process(ev)[1]}
    return out


def burst(source, n, *, failed=True, users=1, ip="203.0.113.7", meta=None):
    return [event(source, SOURCES[source], i, f"user{i % users}@example.com", ip, failed, meta)
            for i in range(n)]


def test_bursts():
    for source in SOURCES:
        got = fired(burst(source, 10))
        check(BRUTE in got, f"{source}: 10 failed logons from one address raised {got}")
        got = fired(burst(source, 8, users=8))
        check(SPRAY in got, f"{source}: 8 accounts failing from one address raised {got}")
        got = fired(burst(source, 9))
        check(not got, f"{source}: 9 failures are below every threshold, yet raised {got}")
        got = fired(burst(source, 60, failed=False))
        check(not got & FAILED_LOGON_RULES, f"{source}: successful logons raised {got}")


def test_n8n_without_an_address():
    host = {"host": "n8n-prod-1"}
    got = fired(burst("n8n_audit", 5, users=5, ip=None, meta=host))
    check(got == {SOURCELESS}, f"n8n, no address, 5 accounts on one host raised {got}")
    got = fired(burst("n8n_audit", 4, users=4, ip=None, meta=host))
    check(not got, f"n8n, no address, 4 accounts raised {got}")
    got = fired(burst("n8n_audit", 5, users=5, ip=None, meta=host, failed=False))
    check(not got, f"n8n, no address, successful logons raised {got}")
    got = fired(burst("n8n_audit", 10, ip=None))
    check(got == {BY_ACCOUNT}, f"n8n, no address and no host, one account raised {got}")
    ev = burst("n8n_audit", 1, ip=None)[0]
    check("src_endpoint" not in ev, f"no host was reported, yet one was written: {ev.get('src_endpoint')}")


# -- every parser ----------------------------------------------------------------------------------

_SIEMENS_HDR = "<134>Dec  8 10:00:00 sw-cell3 "
_ROS_HDR = "<190>Dec 15 10:00:00 rsg-cell2 2026-12-15 10:00:00 INFO 37C "

#: A failed logon for every registered parser that writes one. A new parser must be added here or to
#: NO_FAILED_LOGON, or test_every_parser fails.
FAILED_SAMPLES = {
    "active_directory": {"EventID": 4625, "TimeCreated": 1750000000000, "TargetUserName": "mallory",
                         "IpAddress": "203.0.113.7", "Computer": "dc1"},
    "cef": "CEF:0|Acme|Firewall|1.0|100|Auth failure|5|suser=mallory src=203.0.113.7 outcome=failure",
    "cloudtrail": cloudtrail(T0, "mallory", "203.0.113.7", True)[0],
    "linux_ssh": "Dec  1 10:00:00 web1 sshd[99]: Failed password for mallory from 203.0.113.7 port 4000 ssh2",
    "m365_audit": {"Operation": "UserLoginFailed", "Workload": "AzureActiveDirectory",
                   "UserId": "mallory@example.com", "ClientIP": "203.0.113.7"},
    "n8n_audit": n8n(T0, "mallory", "203.0.113.7", True)[0],
    "opcua_audit": opcua(T0, "mallory", "203.0.113.7", True)[0],
    "ruggedcom_ros": _ROS_HDR + "Failed HTTPS user 'mallory' login attempt 203.0.113.7",
    "siemens_netsyslog": _SIEMENS_HDR + "WBM: User mallory failed to log in from 203.0.113.7.",
}
#: Parsers with no failed logon. windows_eventlog writes 3002 for 4624/4634/4647 only (4625 is
#: active_directory's).
NO_FAILED_LOGON = {
    "cisco_asa", "db_audit", "dns_query", "generic_syslog", "inventory_diff", "k8s_audit", "mail_gateway",
    "mcp_agent", "modbus_anomaly", "suricata_eve", "sysmon", "vmware_vsphere", "windows_eventlog", "zeek_json",
}
_WRITES_AUTH = re.compile(r"^_\w*(?:AUTH|CLASS|CLS)\w*\s*=\s*3002\b|class_uid[\"']?\s*[=:]\s*3002\b", re.M)


def test_every_parser():
    registered = {name for name, p in parsers._REGISTRY.items() if type(p).__module__.startswith("parsers.")}
    listed = set(FAILED_SAMPLES) | NO_FAILED_LOGON
    check(registered == listed, f"parsers without a failed-logon decision: {registered ^ listed}")
    for name in NO_FAILED_LOGON - {"windows_eventlog"}:
        source = inspect.getsource(sys.modules[type(parsers.get_parser(name)).__module__])
        check(not _WRITES_AUTH.search(source), f"{name} writes Authentication events: give it a sample")
    for name, raw in FAILED_SAMPLES.items():
        ev, errors = ws2.normalize_one({"source_type": name, "raw": raw, "meta": {}})
        if ev is None:
            check(False, f"{name}: sample did not parse: {errors}")
            continue
        check((ev.get("class_uid"), ev.get("status")) == (3002, "Failure"),
              f"{name}: sample is {ev.get('class_uid')}/{ev.get('status')}, not a failed logon")
        wanted = set(COMMON)
        if name in ("ruggedcom_ros", "siemens_netsyslog"):
            wanted.add(NETDEVICE)
        for rule_id in wanted:
            check(RULES[rule_id]._eval_condition(ev), f"{name}: {RULES[rule_id].title!r} cannot see it")


if __name__ == "__main__":
    test_bursts()
    test_n8n_without_an_address()
    test_every_parser()
    for line in FAILS:
        print("FAIL:", line)
    print(f"test_failed_logon_sources: {'FAIL' if FAILS else 'OK'}")
    sys.exit(1 if FAILS else 0)
