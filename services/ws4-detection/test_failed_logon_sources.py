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
SPRAY_BY_SOURCE = SPRAY = "8c2f6a14-3d97-4e05-b1a8-7f4d9c0e5b26"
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
            # AWS's record of a failed sign-in has no arn (a successful one has)
            "userIdentity": {"type": "IAMUser", "accountId": "123456789012", "userName": user,
                             **({} if failed else {"arn": f"arn:aws:iam::123456789012:user/{user}"})},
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


def n8n_event(t, user, ip, failed):
    """n8n's own login events: the result is in the name, no outcome field."""
    return {"eventType": f"user.login.{'failed' if failed else 'success'}", "userEmail": user, "ts": t.isoformat(),
            "ip": ip}, {}


def n8n_stream(t, user, ip, failed):
    """The shape of n8n's log streaming, built after its published event definitions; not a captured record."""
    return {"__type": "$$EventMessageAudit", "id": f"m-{t.timestamp()}", "ts": t.isoformat(),
            "eventName": f"n8n.audit.user.login.{'failed' if failed else 'success'}",
            "message": "", "payload": {"userEmail": user, "ipAddress": ip, "rejectionReason": "wrong credentials"}}, {}


def kerberos(event_id, code):
    """A domain controller's record. Field names from Microsoft's event templates; the values are made up."""
    def make(t, user, ip, failed):
        rec = {"EventID": event_id, "TimeCreated": int(t.timestamp() * 1000), "Computer": "dc1.corp.example",
               "TargetUserName": user, "TargetSid": "S-1-0-0", "ServiceName": "krbtgt/CORP", "IpAddress": f"::ffff:{ip}"}
        rec["Status"] = code if failed else "0x0"
        return rec, {}
    return make


SOURCES = {"cloudtrail": cloudtrail, "n8n_audit": n8n, "opcua_audit": opcua}
#: More forms of the same: (parser, record)
FORMS = {
    "n8n login.failed": ("n8n_audit", n8n_event),
    "n8n log streaming": ("n8n_audit", n8n_stream),
    "4768 unknown account": ("active_directory", kerberos(4768, "0x6")),
    "4768 wrong password": ("active_directory", kerberos(4768, "0x18")),
}


def event(source, make, i, user, ip, failed):
    t = T0 + timedelta(seconds=i)
    raw, _ = make(t, user, ip, failed)
    payload = {"source_type": source, "raw": raw, "ingest_id": f"{source}-{i}",
               "meta": {"received_at": int(t.timestamp()), "ingest_id": f"{source}-{i}"}}
    ev, errors = ws2.normalize_one(payload)
    assert ev is not None, f"{source}: {errors}"
    return ev


def fired(events) -> set:
    detector = ws4.Detector()
    out: set = set()
    for ev in events:
        out |= {rule.id for rule in detector.process(ev)[1]}
    return out


def burst(source, n, *, failed=True, users=1, ip="203.0.113.7"):
    return [event(source, SOURCES[source], i, f"user{i % users}@example.com", ip, failed)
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
        got = fired(burst(source, 9, users=9, failed=False))
        check(not got & FAILED_LOGON_RULES, f"{source}: 9 accounts logging on from one address raised {got}")


def test_other_forms():
    for label, (source, make) in FORMS.items():
        def lines(n, users=1, failed=True):
            return [event(source, make, i, f"user{i % users}@example.com", "203.0.113.7", failed) for i in range(n)]
        check(BRUTE in fired(lines(10)), f"{label}: 10 failures from one address did not raise the brute-force rule")
        check(SPRAY in fired(lines(8, users=8)), f"{label}: 8 accounts from one address did not raise the spray rule")
        check(not fired(lines(9)), f"{label}: 9 failures are below every threshold")
        check(not fired(lines(60, failed=False)) & FAILED_LOGON_RULES, f"{label}: successes were counted")
    raw, _ = n8n_stream(T0, "bob@example.com", "203.0.113.7", True)
    check(parsers.resolve({"raw": raw}).SOURCE_TYPE == "n8n_audit", "a streamed n8n record without a label is not recognised")
    ev = event("n8n_audit", n8n_stream, 0, "bob@example.com", "203.0.113.7", True)
    check((ev["actor"]["user"]["name"], ev["src_endpoint"]["ip"], ev["time"])
          == ("bob@example.com", "203.0.113.7", int(T0.timestamp() * 1000)), f"streamed n8n fields: {ev}")


def test_kerberos_codes():
    """Only an unknown account or a wrong password is a guess. A clock that is off, an expired or locked account and
    the like are failures that no brute-force rule counts, however often they repeat."""
    def burst_of(event_id, code):
        return [event("active_directory", kerberos(event_id, code), i, "svc-backup", "10.0.0.9", True) for i in range(60)]

    for event_id in (4768, 4771):
        for code in ("0x6", "0x18", "24", 24):
            events = burst_of(event_id, code)
            check({(e["activity_id"], e["status"]) for e in events} == {(4, "Failure")}, f"{event_id} {code}: not a failed logon")
            check(BRUTE in fired(events), f"{event_id} {code}: 60 in a minute raised nothing")
        for code in ("0x12", "0x17", "0x25", "0xC", "0xe", "0x10", "0x19", "0x3c"):
            events = burst_of(event_id, code)
            check({(e["activity_id"], e["status"]) for e in events} == {(3 if event_id == 4768 else 99, "Failure")},
                  f"{event_id} {code}: {events[0]['activity_id']} {events[0]['status']}")
            check(not fired(events), f"{event_id} {code}: no wrong password, yet raised {fired(events)}")
    # no code or an unreadable one: as before
    for code in (None, "", "-", "0x0", "%%2313", True, [6]):
        got = {event_id: event("active_directory", kerberos(event_id, code), 0, "bob", "10.0.0.9", True) for event_id in (4768, 4771)}
        check((got[4768]["activity_id"], got[4768]["status"]) == (3, "Success"), f"4768 {code!r}: {got[4768]['message']}")
        check((got[4771]["activity_id"], got[4771]["status"]) == (4, "Failure"), f"4771 {code!r}: {got[4771]['message']}")
    ev = event("active_directory", kerberos(4771, "0x25"), 0, "bob", "10.0.0.9", True)
    check(ev["message"] == "Pre-authentication refused for user bob from 10.0.0.9 (clock difference too large)", ev["message"])


def test_n8n_without_an_address():
    got = fired(burst("n8n_audit", 10, ip=None))
    check(got == {BY_ACCOUNT}, f"n8n, no address, one account raised {got}")
    got = fired(burst("n8n_audit", 9, users=9, ip=None))
    check(not got, f"n8n, no address, 9 accounts raised {got}")
    ev = burst("n8n_audit", 1, ip=None)[0]
    check("src_endpoint" not in ev, f"no address was recorded, yet one was written: {ev.get('src_endpoint')}")


def test_cloudtrail_names():
    """AWS's record of a failed IAM sign-in carries userName and accountId, no arn."""
    got = fired(burst("cloudtrail", 9, users=9))
    check(got == {SPRAY_BY_SOURCE}, f"9 users sprayed from one address raised {got}")
    honest = [event("cloudtrail", cloudtrail, i, f"employee{i}", f"203.0.113.{10 + i}", True) for i in range(8)]
    got = fired(honest)
    check(not got, f"8 employees, one typo each, raised {got}")

    def name(identity):
        raw = cloudtrail(T0, "bob", "203.0.113.7", True)[0]
        ev, errors = ws2.normalize_one({"source_type": "cloudtrail", "raw": {**raw, "userIdentity": identity},
                                        "meta": {}})
        assert ev is not None, errors
        return (ev.get("actor") or {}).get("user", {}).get("name")

    account = "123456789012"
    arn = f"arn:aws:iam::{account}:user/team/bob"
    check(name({"type": "IAMUser", "arn": arn, "accountId": account, "userName": "bob"}) == arn, "arn wins")
    check(name({"type": "IAMUser", "accountId": account, "userName": "bob"})
          == f"arn:aws:iam::{account}:user/bob", "the user's ARN is built")
    check(name({"type": "IAMUser", "accountId": account, "userName": "HIDDEN_DUE_TO_SECURITY_REASONS"}) is None,
          "a hidden user name names nobody")
    check(name({"type": "AWSAccount", "accountId": account}) == account, "no user name: the account id")


def refused_session(i, seconds, ip):
    """The two events a server writes for one CreateSession refused over its certificate (OPC 10000-4, 6.5.6).
    CreateSession knows no user, so the standard fixes the name (OPC 10000-5, 6.4.8)."""
    out = []
    for kind, user in (("AuditCertificateExpiredEventType", "System/CreateSession"),
                       ("AuditCreateSessionEventType", "System/CreateSession")):
        raw = {"eventType": kind, "clientUserId": user, "clientAddress": ip, "serverId": "plc-1", "status": False,
               "time": int((T0 + timedelta(seconds=seconds)).timestamp() * 1000)}
        ev, errors = ws2.normalize_one({"source_type": "opcua_audit", "raw": raw,
                                        "meta": {"ingest_id": f"{kind}-{i}"}})
        assert ev is not None, errors
        out.append(ev)
    return out


def test_opcua_certificate_errors():
    """A certificate the server refuses is no failed logon: nobody tried a password."""
    retry = [ev for i in range(20) for ev in refused_session(i, 6 * i, "203.0.113.7")]
    got = fired(retry)
    check(not got, f"an expired certificate retried every 6 s raised {got}")
    clients = [ev for i in range(8) for ev in refused_session(i, 6 * i, f"203.0.113.{10 + i}")]
    got = fired(clients)
    check(not got, f"8 clients refused once each raised {got}")
    check({(e["activity_id"], e["status"]) for e in retry} == {(99, "Failure")}, "a refused session is a failure, not a logon")
    # the password is checked at ActivateSession: wrong ones still count among refused sessions
    got = fired(retry + burst("opcua_audit", 10))
    check(BRUTE in got, f"10 wrong passwords after refused sessions raised {got}")


def test_netdevice_rule_cases():
    """What the network-device burst rule counts: each kind of line on its own."""
    def lines(source, raws):
        out = []
        for i, raw in enumerate(raws):
            ev, errors = ws2.normalize_one({"source_type": source, "raw": raw, "meta": {
                "received_at": int(T0.timestamp()) + i, "ingest_id": f"{source}-net-{i}"}})
            assert ev is not None, errors
            out.append(ev)
        return out

    for source, raw in (("siemens_netsyslog", _SIEMENS_HDR + "Console: User mallory failed to log in."),
                        ("ruggedcom_ros", _ROS_HDR + "Failed HTTPS user 'mallory' login attempt 203.0.113.7")):
        check(NETDEVICE not in fired(lines(source, [raw] * 4)), f"{source}: 4 failed logons are under the threshold")
        check(NETDEVICE in fired(lines(source, [raw] * 5)), f"{source}: 5 failed logons must fire")
    for source, raw in (
            ("siemens_netsyslog", _SIEMENS_HDR + "WBM: User admin account is locked for 30 minutes after 5 "
                                  "unsuccessful login attempts."),
            ("ruggedcom_ros", _ROS_HDR + "Excessive failed SSH access/login attempts, service locked.")):
        events = lines(source, [raw] * 20)
        check({e["activity_id"] for e in events} == {99}, f"{source}: the lockout sample is not a lockout")
        check(not fired(events), f"{source}: lockouts alone must raise nothing")
    events = lines("ruggedcom_ros", [_ROS_HDR + "802.1X port 1 auth failed, addr 00-0A-DC-12-30-01, 1"] * 20)
    check({e["activity_id"] for e in events} == {4}, "the 802.1X sample is not a failure")
    check(not fired(events), "802.1X port failures alone must raise nothing")
    # a rejected OPC UA certificate: test_opcua_certificate_errors

    # OCSF's own form (activity 1, status Failure). No Siemens parser writes it today, so a real parsed
    # failed logon is rewritten to it: only the rule's second selection can count this.
    raw = _SIEMENS_HDR + "Console: User mallory failed to log in."
    for status, want in (("Failure", True), ("Success", False)):
        events = [{**e, "activity_id": 1, "type_uid": 300201, "status": status}
                  for e in lines("siemens_netsyslog", [raw] * 5)]
        check((NETDEVICE in fired(events)) is want, f"activity 1 with status {status}: burst rule fired is not {want}")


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
        ev, errors = ws2.normalize_one({"source_type": name, "raw": raw, "meta": {"received_at": int(T0.timestamp())}})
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
    test_other_forms()
    test_kerberos_codes()
    test_n8n_without_an_address()
    test_cloudtrail_names()
    test_opcua_certificate_errors()
    test_netdevice_rule_cases()
    test_every_parser()
    for line in FAILS:
        print("FAIL:", line)
    print(f"test_failed_logon_sources: {'FAIL' if FAILS else 'OK'}")
    sys.exit(1 if FAILS else 0)
