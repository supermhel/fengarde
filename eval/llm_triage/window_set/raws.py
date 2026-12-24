"""Raw records in the format each source writes. Every function returns one (source type, time in ms, record, meta)."""
from __future__ import annotations

import datetime
import ipaddress

SEC, MIN, HOUR = 1000, 60_000, 3_600_000


def _iso(t: int) -> str:
    return datetime.datetime.fromtimestamp(t / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _syslog(t: int) -> str:
    d = datetime.datetime.fromtimestamp(t / 1000, datetime.timezone.utc)
    return f"{d:%b} {d.day:2d} {d:%H:%M:%S}"


def in_hours(t: int) -> bool:
    """Mon to Fri 08:00 to 18:00 UTC, the shipped business hours of the after-hours rules."""
    d = datetime.datetime.fromtimestamp(t / 1000, datetime.timezone.utc)
    return d.weekday() < 5 and 8 <= d.hour < 18


# ---- sign-ins
def ad_fail(t, user, ip=None, wks=None):
    rec = {"EventID": 4625, "TimeCreated": t, "TargetUserName": user, "TargetDomainName": "CORP"}
    if ip:
        rec["IpAddress"] = ip
    if wks:
        rec["WorkstationName"] = wks
    return "active_directory", t, rec, {}


def win_logon(t, user, host, ip, wks):
    return "windows_eventlog", t, {"EventID": 4624, "TimeCreated": t, "TargetUserName": user, "TargetDomainName": "CORP",
                                   "Computer": host, "IpAddress": ip, "WorkstationName": wks}, {}


def ssh_fail(t, host, user, ip, port=50122):
    return "linux_ssh", t, f"{_syslog(t)} {host} sshd[2154]: Failed password for {user} from {ip} port {port} ssh2", {}


def ssh_ok(t, host, user, ip, how="publickey", port=50122):
    return "linux_ssh", t, f"{_syslog(t)} {host} sshd[2160]: Accepted {how} for {user} from {ip} port {port} ssh2", {}


def m365_fail(t, user, ip):
    return "m365_audit", t, {"CreationTime": _iso(t), "Operation": "UserLoginFailed", "Workload": "AzureActiveDirectory",
                             "UserId": user, "ClientIP": ip, "ResultStatus": "Failed"}, {}


def m365_login(t, user, ip):
    return "m365_audit", t, {"CreationTime": _iso(t), "Operation": "UserLoggedIn", "Workload": "AzureActiveDirectory",
                             "UserId": user, "ClientIP": ip, "ResultStatus": "Succeeded"}, {}


def aws_login(t, user, ip, mfa):
    return "cloudtrail", t, {
        "eventTime": _iso(t), "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "sourceIPAddress": ip,
        "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::210987654321:user/{user}", "userName": user},
        "additionalEventData": {"MFAUsed": "Yes" if mfa else "No"}, "responseElements": {"ConsoleLogin": "Success"}}, {}


def opcua_session(t, server, user, ip):
    return "opcua_audit", t, {"eventType": "AuditCreateSessionEventType", "sourceName": "Session", "clientUserId": user,
                              "clientAddress": ip, "serverId": server, "status": True, "time": t}, {}


def switch_fail(t, device, user, ip, proto="WBM"):
    return "siemens_netsyslog", t, f"<134>{_syslog(t)} {device} {proto}: User {user} failed to log in from {ip}.", {}


# ---- network
def deny(t, src, dst, dport, sport=51544, proto="tcp", acl="inside_in"):
    return "cisco_asa", t, (f"<164>{_syslog(t)} fw01 %ASA-4-106023: Deny {proto} src inside:{src}/{sport} dst outside:{dst}/"
                            f"{dport} by access-group \"{acl}\" [0x0, 0x0]"), {}


def conn(t, src, dst, dport, sport=51544, proto="tcp", state="REJ", service=None, sent=0, got=0, duration=0.002):
    rec = {"ts": t / 1000, "uid": f"C{t % 10**9:09d}{dport}", "id.orig_h": src, "id.orig_p": sport, "id.resp_h": dst,
           "id.resp_p": dport, "proto": proto, "conn_state": state, "duration": duration, "orig_bytes": sent,
           "resp_bytes": got}
    if service:
        rec["service"] = service
    return "zeek_json", t, rec, {}


def query(t, client, name, kind="A"):
    return "dns_query", t, f"{_syslog(t)} dnsmasq[811]: query[{kind}] {name} from {client}", {}


def program_connects(t, computer, user, image, src, dst, dport, dsthost=None):
    rec = {"EventID": 3, "TimeCreated": t, "Computer": computer, "User": user, "Image": image, "Protocol": "tcp",
           "Initiated": "true", "SourceIp": src, "SourcePort": 50000 + (t // 1000) % 9000, "DestinationIp": dst,
           "DestinationPort": dport}
    if dsthost:
        rec["DestinationHostname"] = dsthost
    return "sysmon", t, rec, {}


# ---- actions
def tool_call(t, session, agent, server, tool, args, ip):
    return "mcp_agent", t, {"ts": t, "session_id": session, "agent": agent, "server": server, "tool": tool,
                            "arguments": args, "outcome": "success"}, {"ip": ip}


def sql(t, op, table, user, ip, host="db-core-01"):
    return "db_audit", t, {"operation": op, "object": table, "user": user, "host": host, "ipAddress": ip,
                           "timestamp": t}, {"sector": "bank"}


def vm_delete(t, user, vm, ip, vcenter="vcenter-02"):
    return "vmware_vsphere", t, {"operation": "VM.Delete", "vm": vm, "userName": user, "host": vcenter,
                                 "ipAddress": ip, "createdTime": t}, {}


def account(t, event_id, actor, target, host, ip):
    """4720 created, 4726 deleted, 4728 added to a global group."""
    return "windows_eventlog", t, {"EventID": event_id, "TimeCreated": t, "SubjectUserName": actor, "TargetUserName": target,
                                   "Computer": host, "IpAddress": ip}, {}


def started(t, computer, user, image, command, ip, parent="C:\\Windows\\explorer.exe"):
    return "sysmon", t, {"EventID": 1, "TimeCreated": t, "Computer": computer, "User": user, "Image": image,
                         "CommandLine": command, "ProcessId": str(4000 + (t // 1000) % 4000), "ParentImage": parent,
                         "ParentProcessId": "3120"}, {"ip": ip}


# ---- what raises one alert of another rule (for the hours before)
SYS = "C:\\Windows\\System32\\"


def privileged_logon(t, user, host, ip):
    """Raises an alert outside business hours only, so the time moves back to the last moment outside them."""
    while in_hours(t):
        t -= 20 * MIN
    return "windows_eventlog", t, {"EventID": 4672, "TimeCreated": t, "SubjectUserName": user, "Computer": host,
                                   "IpAddress": ip}, {}


def group_grant(t, actor, member, host, ip):
    return account(t, 4728, actor, member, host, ip)


def encoded_powershell(t, user, host, ip, parent="C:\\Windows\\System32\\cmd.exe"):
    return started(t, host, user, SYS + "WindowsPowerShell\\v1.0\\powershell.exe",
                   "powershell.exe -NoProfile -enc RwBlAHQALQBDAGgAaQBsAGQASQB0AGUAbQA=", ip, parent)


def service_created(t, user, host, ip, name, path):
    return started(t, host, user, SYS + "sc.exe", f"sc.exe create {name} binPath= \"{path}\" start= auto", ip)


def task_created(t, user, host, ip, name, run):
    return started(t, host, user, SYS + "schtasks.exe", f"schtasks.exe /create /tn {name} /tr {run} /sc daily", ip)


def certutil_download(t, user, host, ip, url):
    return started(t, host, user, SYS + "certutil.exe", f"certutil.exe -urlcache -f {url} C:\\Users\\Public\\a.dat", ip)


def shadow_delete(t, user, host, ip):
    return started(t, host, user, SYS + "vssadmin.exe", "vssadmin.exe delete shadows /for=D: /oldest", ip)


def log_clear(t, user, host, ip, log="Application"):
    return started(t, host, user, SYS + "wevtutil.exe", f"wevtutil.exe cl {log}", ip)


def big_upload(t, src, dst, gib=2):
    return conn(t, src, dst, 443, state="SF", service="ssl", sent=gib * 1024**3, got=80_000, duration=900.0)


def mail_forward(t, user, ip, to):
    return "m365_audit", t, {"CreationTime": _iso(t), "Operation": "New-InboxRule", "Workload": "Exchange", "UserId": user,
                             "ClientIP": ip, "ResultStatus": "True",
                             "Parameters": [{"Name": "Name", "Value": "copy"}, {"Name": "ForwardTo", "Value": to}]}, {}


def plc_write(t, server, user, ip, node, value=1):
    while in_hours(t):
        t -= 20 * MIN
    return "opcua_audit", t, {"eventType": "AuditWriteUpdateEventType", "sourceName": "Write", "clientUserId": user,
                              "clientAddress": ip, "serverId": server, "nodeId": node, "newValue": value, "status": True,
                              "time": t}, {}


def default_login(t, device, user, ip):
    return "siemens_netsyslog", t, f"<134>{_syslog(t)} {device} WBM: Default user {user} logged in from {ip}.", {}


# ---- bursts: many records with a fixed distance
def spread(t, items, gap_ms, make) -> list:
    """make(time, item) for every item; the last one at time t."""
    items = list(items)
    return [make(t - (len(items) - 1 - i) * gap_ms, x) for i, x in enumerate(items)]


def block(first: str, n: int) -> list:
    a = ipaddress.ip_address(first)
    return [str(a + i) for i in range(n)]
