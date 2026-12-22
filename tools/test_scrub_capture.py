"""Contract tests for tools/scrub_capture.py (lab capture scrubber).

Every record here is made up: no line comes from a real capture. The positive tests
scrub one fabricated capture and check that no planted identifier survives, that
Sysmon joins and Windows constants do, and that two runs cannot be joined. The
negative tests check that the tool writes nothing and names no value when it cannot
be sure: unreadable lines, unknown fields, unreadable name or address shapes,
a learned identifier it could not replace, and unsafe output folders.

Run: python tools/test_scrub_capture.py
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import scrub_capture as sc  # noqa: E402

FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


# --------------------------------------------------- a fabricated machine ------
COMPUTER = "sbx-fakebox-longname01"
NETBIOS = COMPUTER[:15].upper()
USER = "Jane Quill Tester"
LAB_USER = "fakeuser7"
DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"
USER_SID = DOMAIN_SID + "-1001"
PREFIX = "DEADBEEF"
LAN_IP = "192.168.77.23"
PUBLIC_IP = "203.0.113.45"
LINK_LOCAL = "fe80::a1b2:c3d4:e5f6:7788"
MAC = "0A-1B-2C-3D-4E-5F"
DEVICE = "02qqqqwwwweeeerr"
CLSID = "{D63B10C5-BB46-4990-A94F-E40B9D520160}"
PROVIDER = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"

# Nothing that contains one of these (any case) may be left anywhere in the output.
PLANTED = ["sbx-fakebox", "jane", "quill", "tester", "janequ~", LAB_USER, "1111111111-2222222222-3333333333",
           PREFIX.lower(), LAN_IP, PUBLIC_IP, "a1b2:c3d4", MAC.lower(), DEVICE, "filesrv-fake9", "svc-fake9",
           "fabrikam-fake", "intranet-fake", "corp-fake"]

PARENT_GUID = "{%s-1A2B-6650-0100-00109A8B0100}" % PREFIX
CHILD_GUID = "{%s-1A2C-6650-0200-00109A8C0100}" % PREFIX
LOGON_GUID = "{%s-1A00-6650-A5A5-050000000000}" % PREFIX
SCRIPT = (f"Get-Content 'C:\\Users\\{USER}\\notes.txt'; ping {COMPUTER}; $a='{LAN_IP}'")
ENCODED = base64.b64encode(SCRIPT.encode("utf-16-le")).decode()


def record(channel: str, event_id: int, data: dict | None = None, message: str = "", **extra: object) -> dict:
    doc: dict = {"ProviderName": "Fabricated", "ProviderGuid": PROVIDER, "EventID": event_id, "Level": 4,
                 "Keywords": "0x8000000000000000", "TimeCreated": "2026-01-02 03:04:05 +0100", "EventRecordID": 7,
                 "ActivityID": "", "ProcessID": 4, "ThreadID": 8, "Channel": channel, "Computer": COMPUTER,
                 "UserID": "NT-AUTORITÄT\\SYSTEM", "Message": message}
    if data is not None:
        doc["EventData"] = data
        doc["StringInserts"] = [v for v in data.values()]
    doc.update(extra)
    return doc


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def capture_records() -> list[dict]:
    account = f"{NETBIOS}\\{USER}"
    parent = {"UtcTime": "2026-01-02 02:04:05.000", "ProcessGuid": PARENT_GUID, "ProcessId": 1000,
              "Image": "C:\\Windows\\System32\\cmd.exe", "FileVersion": "1.2.3.4",
              "CommandLine": f"cmd.exe /c dir C:\\Users\\{USER}\\AppData\\x C:\\Users\\JANEQU~1\\AppData\\Local\\Temp\\a "
                             f"D:\\work\\C--Users-{USER.replace(' ', '-')}-src && ping 127.0.0.1",
              "CurrentDirectory": f"C:\\Users\\{USER}\\", "User": account, "LogonGuid": LOGON_GUID, "LogonId": "0x5a5a5",
              "ParentProcessGuid": "{%s-1900-6650-0000-001000000000}" % PREFIX, "ParentImage": "C:\\Windows\\explorer.exe",
              "ParentCommandLine": "explorer.exe", "ParentUser": account}
    child = dict(parent, ProcessGuid=CHILD_GUID, ProcessId=1001, ParentProcessGuid=PARENT_GUID,
                 FileVersion="10.0.19041.1 (WinBuild.160101.0800)",
                 Image="C:\\Windows\\WinSxS\\amd64_fab_31bf3856ad364e35_10.0.19041.1_none_0\\powershell.exe",
                 CommandLine=f"powershell.exe -NoProfile -EncodedCommand {ENCODED}",
                 ParentCommandLine="cmd.exe")
    network = {"ProcessGuid": CHILD_GUID, "ProcessId": 1001, "Image": "C:\\x\\powershell.exe", "User": account,
               "Protocol": "tcp", "SourceIsIpv6": False, "SourceIp": LAN_IP, "SourceHostname": COMPUTER,
               "SourcePort": 50000, "DestinationIsIpv6": True, "DestinationIp": LINK_LOCAL,
               "DestinationHostname": f"{COMPUTER}.fabnet.corp-fake.local", "DestinationPort": 445}
    logon = {"SubjectUserSid": "S-1-5-18", "SubjectUserName": NETBIOS + "$", "SubjectDomainName": "WORKGROUP",
             "SubjectLogonId": "0x3e7", "TargetUserSid": USER_SID, "TargetUserName": LAB_USER,
             "TargetDomainName": NETBIOS, "TargetLogonId": "0x5a5a5", "LogonType": 3, "WorkstationName": NETBIOS,
             "IpAddress": f"::ffff:{PUBLIC_IP}", "IpPort": "51000", "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
             "ProcessName": "C:\\Windows\\System32\\svchost.exe"}
    credential = {"SubjectUserSid": USER_SID, "SubjectUserName": USER, "SubjectDomainName": NETBIOS,
                  "TargetName": f"WindowsLive:(cert):name={DEVICE};serviceuri=*", "Type": 4, "ReturnCode": 0}
    spawn = {"SubjectUserSid": USER_SID, "SubjectUserName": USER, "SubjectDomainName": NETBIOS,
             "NewProcessName": "C:\\Windows\\System32\\net.exe", "NewProcessId": "0x3e9", "MandatoryLabel": "S-1-16-8192",
             "CommandLine": f"net use \\\\FILESRV-FAKE9\\share /user:svc-fake9 pw & echo jq.tester@fabrikam-fake.test "
                            f"& start https://intranet-fake.corp-fake.local/x & reg query HKU\\{USER_SID}_Classes "
                            f"& reg query HKLM\\SAM\\Domains\\Account\\Users\\Names"}
    dcom = {"param1": "Lokal", "param4": CLSID, "param6": "NT-AUTORITÄT", "param7": "Netzwerkdienst", "param8": "S-1-5-20"}
    return [
        record(SYSMON, 1, parent, f"Process Create:\r\nProcessGuid: {PARENT_GUID.lower()}\r\nFileVersion: 1.2.3.4\r\n"
                                  f"User: {account}\r\nCommandLine: {parent['CommandLine']}"),
        record(SYSMON, 1, child, f"Process Create:\r\nProcessGuid: {CHILD_GUID.lower()}\r\n"
                                 f"FileVersion: {child['FileVersion']}\r\nCommandLine: {child['CommandLine']}"),
        record(SYSMON, 3, network, f"Network connection detected:\r\nSourceIp: {LAN_IP}\r\nDestinationIp: {LINK_LOCAL}."),
        record("Security", 4624, logon, f"Kontoname:\t\t{NETBIOS}\\{LAB_USER}\r\nMAC:\t{MAC}\r\nAdresse:\t{PUBLIC_IP}\r\n"),
        record("Security", 5379, credential, f"TargetName: {credential['TargetName']}"),
        record("Security", 4688, spawn, f"Befehlszeile:\t{spawn['CommandLine']}\r\nnet user\r\n\r\nTokentyp:\t1"),
        record("System", 10016, dcom, f"{USER_SID} Netzwerkdienst", UserID="NT-AUTORIT\ue0c4T\\SYSTEM"),
    ]


def as_capture(records: list[dict], newline: str = "\r\n") -> bytes:
    lines = [f"winevtlog.0: [{1700000000 + i}.000000000, {json.dumps(r, ensure_ascii=False, separators=(',', ':'))}]"
             for i, r in enumerate(records)]
    return (newline.join(lines) + newline).encode("utf-8")


def load(payload: bytes) -> list[dict]:
    return [r for _, _, _, r in sc.parse_capture(payload)]


def run_cli(*args: str) -> tuple[int, str]:
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = sc.main(list(args))
    return code, err.getvalue()


# ----------------------------------------------------------------- positive ----
def test_scrubs_every_planted_identifier(tmp: Path) -> None:
    source = tmp / "records.ndjson"
    source.write_bytes(as_capture(capture_records()))
    out = tmp / "clean"
    code, err = run_cli("--in", str(source), "--out", str(out), "--no-local-identifiers")
    check(code == 0, f"clean fabricated capture must be written, got {code}: {err}")
    if code != 0:
        return
    payload = (out / sc.OUT_RECORDS).read_bytes()
    report = (out / sc.OUT_REPORT).read_text(encoding="utf-8")
    text = payload.decode("utf-8")
    low = text.lower()
    for planted in PLANTED:
        check(planted not in low, f"planted identifier survived: {planted}")
        check(planted not in report.lower(), f"report repeats an original value: {planted}")
    check(payload.count(b"\r\n") == len(capture_records()), "CRLF line ends must be kept")
    check(all(line.startswith("winevtlog.0: [17000000") for line in text.splitlines()), "tag and timestamp must be kept")

    parent, child, network, logon, credential, spawn, dcom = load(payload)
    p, c = parent["EventData"], child["EventData"]
    check(c["ParentProcessGuid"] == p["ProcessGuid"], "parent/child join on ProcessGuid broken")
    check(p["LogonGuid"] == c["LogonGuid"] and p["LogonGuid"][9:] == LOGON_GUID[9:], "LogonGuid join or tail changed")
    check(p["ProcessGuid"][9:] == PARENT_GUID[9:], "only the machine prefix of a GUID may change")
    fake_prefix = p["ProcessGuid"][1:9]
    check(fake_prefix.isupper() or fake_prefix.isdigit(), "prefix case must follow the original")
    check(p["ProcessGuid"].lower() in parent["Message"], "the lower-case GUID in Message must match EventData")

    host = parent["Computer"]
    check(re.fullmatch(r"host-[0-9a-f]{8}", host), f"computer name form: {host}")
    check(logon["EventData"]["TargetDomainName"] == host and logon["EventData"]["WorkstationName"] == host,
          "NetBIOS name and computer name must map to one pseudonym")
    check(logon["EventData"]["SubjectUserName"] == host + "$", "machine account keeps its $")
    check(network["EventData"]["SourceHostname"] == host, "Sysmon host name")

    name_host, user = p["User"].split("\\")
    check(name_host == host and re.fullmatch(r"user-[0-9a-f]{8}", user), "Sysmon User must be host\\user pseudonyms")
    check(f"C:\\Users\\{user}\\AppData\\x" in p["CommandLine"], "profile path must carry the same user pseudonym")
    check(f"C:\\Users\\{user}\\AppData\\Local\\Temp\\a" in p["CommandLine"], "8.3 name must map to the same user")
    check(f"C--Users-{user}-src" in p["CommandLine"], "slug form must map to the same user")
    check(credential["EventData"]["SubjectUserName"] == user, "one account, one pseudonym")
    lab = logon["EventData"]["TargetUserName"]
    check(lab != user and f"{host}\\{lab}" in logon["Message"], "second account and its Message reference")

    sid = logon["EventData"]["TargetUserSid"]
    check(re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-1001", sid) and sid != USER_SID, f"SID form, RID kept: {sid}")
    check(f"HKU\\{sid}_Classes" in spawn["EventData"]["CommandLine"], "SID followed by _ must be replaced")
    check(spawn["EventData"]["CommandLine"].endswith("Users\\Names"), "a registry key is not a profile path")

    ips = network["EventData"]
    check(ips["SourceIp"].startswith("198.1") and ips["SourceIp"] in c_script(c), "IPv4 pseudonym, same inside base64")
    check(ips["DestinationIp"].startswith("fe80::") and ips["DestinationIp"] != LINK_LOCAL, "link-local stays link-local")
    check(ips["DestinationIp"] + "." in network["Message"], "an address before a full stop must be replaced")
    check(re.search(r"MAC:\t02-([0-9a-f]{2}-){4}[0-9a-f]{2}\r", logon["Message"]), "MAC pseudonym keeps separator")
    check(logon["EventData"]["IpAddress"].startswith("::ffff:198.1"), "IPv4-mapped address")
    target = credential["EventData"]["TargetName"]
    check(re.fullmatch(r"WindowsLive:\(cert\):name=02[a-p]{14};serviceuri=\*", target), f"device id form: {target}")

    decoded = c_script(c)
    for planted in PLANTED:
        check(planted not in decoded.lower(), f"encoded command still holds {planted}")
    check(f"C:\\Users\\{user}\\notes.txt" in decoded and host in decoded, "encoded command scrubbed consistently")

    # Windows constants and versions stay readable
    check(p["FileVersion"] == "1.2.3.4" and "FileVersion: 1.2.3.4" in parent["Message"], "a file version is not an address")
    check("10.0.19041.1_none" in c["Image"], "WinSxS version folder kept")
    check("127.0.0.1" in p["CommandLine"], "loopback kept")
    check(logon["EventData"]["SubjectUserSid"] == "S-1-5-18" and spawn["EventData"]["MandatoryLabel"] == "S-1-16-8192",
          "well-known SIDs kept")
    check(dcom["EventData"]["param6"] == "NT-AUTORITÄT" and dcom["EventData"]["param7"] == "Netzwerkdienst", "public account kept")
    check(dcom["EventData"]["param4"] == CLSID and parent["ProviderGuid"] == PROVIDER, "public GUIDs kept")
    check(parent["UserID"] == "NT-AUTORITÄT\\SYSTEM", "UserID of a public account kept")
    check("Tokentyp:\t1" in spawn["Message"], "'net user' at a line end must not swallow the next label")

    check("| guid-prefix | 1 |" in report and "| mac | 1 |" in report and "| Security 4624 | 1 |" in report,
          "report must count categories and events")

    # a second run uses another key
    other = tmp / "again"
    check(run_cli("--in", str(source), "--out", str(other), "--no-local-identifiers")[0] == 0, "second run")
    check(load((other / sc.OUT_RECORDS).read_bytes())[0]["Computer"] != host, "two runs must not be joinable")


def c_script(data: dict) -> str:
    token = data["CommandLine"].rsplit(" ", 1)[1]
    return base64.b64decode(token).decode("utf-16-le")


def test_identifiers_in_awkward_places() -> None:
    """Each command names something made up in a shape that once slipped through."""
    logon = record("Security", 4624, {"TargetUserName": LAB_USER, "IpAddress": LINK_LOCAL, "WorkstationName": NETBIOS})
    for label, command, secret in (
            ("IPv6 after a label", f"echo addr:{LINK_LOCAL} end", "a1b2:c3d4"),
            ("IPv6 written in full", "ping FE80:0000:0000:0000:A1B2:C3D4:E5F6:7788", "c3d4:e5f6"),
            ("account with a forward slash", f"runas {NETBIOS}/{LAB_USER}", LAB_USER),
            ("path quoted twice", 'echo {"p":"C:\\\\Users\\\\zedname\\\\x"}', "zedname"),
            ("URL-encoded path", "start x?p=C%3A%5CUsers%5Czedname%5Cx", "zedname"),
            ("PowerShell drive variable", "dir $env:SystemDrive\\Users\\zedname\\x", "zedname"),
            ("MSYS path", "ls /c/Users/zedname/x", "zedname"),
            ("domain of /user:", "net use \\\\127.0.0.1\\x /user:zeddom\\zedname", "zeddom"),
            ("-ComputerName", "Invoke-Command -ComputerName zedhost9 -ScriptBlock {1}", "zedhost9"),
            ("wmic /node:", 'wmic /node:"zedhost9" os get caption', "zedhost9"),
            ("UPN", "klist zedname@CORPFAKE.LOCAL", "zedname"),
    ):
        raw = as_capture([logon, record("Security", 4688, {"CommandLine": command})])
        try:
            payload, _ = sc.scrub_capture(raw, sc.Scrubber())
        except sc.ScrubError as exc:
            check(False, f"{label}: refused instead of replaced: {exc}")
            continue
        check(secret.lower() not in load(payload)[1]["EventData"]["CommandLine"].lower(), f"{label}: survived")
    try:
        sc.scrub_capture(as_capture([record("Security", 4688, {"CommandLine": "cd /t/C--Users-zedname-proj"})]), sc.Scrubber())
        check(False, "a profile slug of an unknown account must stop the run")
    except sc.ScrubError as exc:
        check("profile-path" in str(exc), f"slug: {exc}")


def test_extra_and_local_identifiers(tmp: Path) -> None:
    rec = record("Security", 4688, {"CommandLine": "ping otherbox-fake77 & echo localperson9 & echo extraperson3"})
    source = tmp / "records.ndjson"
    source.write_bytes(as_capture([rec], "\n"))
    saved = {k: os.environ.get(k) for k in ("USERNAME", "USERPROFILE", "COMPUTERNAME", "USERDOMAIN")}
    os.environ.update(USERNAME="localperson9", USERPROFILE="C:\\Users\\localperson9",
                      COMPUTERNAME="OTHERBOX-FAKE77", USERDOMAIN="OTHERBOX-FAKE77")
    try:
        code, err = run_cli("--in", str(source), "--out", str(tmp / "o"), "--user", "extraperson3")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    check(code == 0, f"local identifiers run failed: {err}")
    if code == 0:
        out = (tmp / "o" / sc.OUT_RECORDS).read_text(encoding="utf-8").lower()
        for name in ("otherbox-fake77", "localperson9", "extraperson3"):
            check(name not in out, f"identifier from this machine or the command line survived: {name}")


# ----------------------------------------------------------------- negative ----
def refused(tmp: Path, name: str, raw: bytes, expect: str, *args: str) -> None:
    source = tmp / f"{name}.ndjson"
    source.write_bytes(raw)
    out = tmp / f"out-{name}"
    code, err = run_cli("--in", str(source), "--out", str(out), "--no-local-identifiers", *args)
    check(code == 1, f"{name}: expected exit 1, got {code} {err}")
    check(expect in err, f"{name}: message must say {expect!r}, got {err!r}")
    check(not out.exists(), f"{name}: nothing may be written")
    for planted in PLANTED:
        check(planted not in err.lower(), f"{name}: the error message quotes a value")


def one(data: dict, event_id: int = 4688, channel: str = "Security", **extra: object) -> bytes:
    return as_capture([record(channel, event_id, data) | extra])


def test_refuses_what_it_cannot_read(tmp: Path) -> None:
    good = as_capture(capture_records())
    refused(tmp, "junk-line", good + b"[2026/01/02 03:04:05] [ info] fluent-bit\r\n", "line 8: not a")
    refused(tmp, "cut-json", good + good[:200] + b"}]\r\n", "line 8: the record is not valid JSON")
    refused(tmp, "dup-key", b'winevtlog: [1.0, {"Channel":"Security","Channel":"Security"}]\n', "repeats a key")
    refused(tmp, "channel", one({}, channel="Application"), "unknown or missing Channel")
    refused(tmp, "empty", b"", "holds no record")
    refused(tmp, "latin1", good + "winevtlog: [1.0, {\"a\":\"ä\"}]\n".encode("latin-1"), "not UTF-8")
    refused(tmp, "new-field", one({"ObjectName": f"C:\\Users\\{USER}"}), "field EventData.ObjectName")
    refused(tmp, "new-top", one({}, MachineName=COMPUTER), "field MachineName")
    refused(tmp, "new-number", one({"SerialNumber": 12345}), "field EventData.SerialNumber")
    refused(tmp, "nested", one({"CommandLine": {"user": USER}}), "unexpected nested value")
    refused(tmp, "system-param", one({"param1": USER}, 7045, "System"), "field EventData.param1")
    refused(tmp, "bad-sid", one({"TargetSid": USER}), "not a SID")
    refused(tmp, "bad-ip", one({"IpAddress": "filesrv-fake9"}), "not an address")
    refused(tmp, "member-dn", one({"MemberName": f"CN={USER},DC=corp-fake"}), "not supported")
    refused(tmp, "credential", one({"TargetName": "git:https://intranet-fake"}), "unknown kind")
    refused(tmp, "encoded", one({"CommandLine": "powershell -enc AAAABBBBCCCCDDD"}), "cannot be decoded")
    surrogate = one({"CommandLine": "x"}).replace(b'"CommandLine":"x"', b'"CommandLine":"\\ud800"')
    refused(tmp, "surrogate", surrogate, "lone surrogate")


def test_refuses_leftovers(tmp: Path) -> None:
    logon = {"TargetUserName": LAB_USER, "TargetUserSid": USER_SID, "IpAddress": LAN_IP}
    for name, tail, category in (
            ("glued-name", f"type {LAB_USER}backup.log", "user"),
            ("glued-sid", "echo X1111111111-2222222222-3333333333Y", "sid"),
            ("glued-mac", f"arp {MAC} & echo {MAC.replace('-', '')}", "mac"),
    ):
        refused(tmp, name, as_capture([record("Security", 4624, logon), record("Security", 4688, {"CommandLine": tail})]),
                f"still identifying after scrubbing ({category})")
    source = tmp / "underscored.ndjson"
    source.write_bytes(as_capture([record("Security", 4624, logon),
                                   record("Security", 4688, {"CommandLine": f"type log_{LAN_IP}_old.txt"})]))
    code, err = run_cli("--in", str(source), "--out", str(tmp / "underscored"), "--no-local-identifiers")
    check(code == 0 and LAN_IP not in (tmp / "underscored" / sc.OUT_RECORDS).read_text(encoding="utf-8"),
          f"a learned address between underscores must be replaced: {code} {err}")
    refused(tmp, "glued-extra", one({"CommandLine": "type svc-fake9backup"}), "(user)", "--user", "svc-fake9")


def test_verify_pass_is_independent_of_replacing() -> None:
    """With replacing switched off, the verify pass alone must stop the run."""
    saved = sc.Scrubber.text
    sc.Scrubber.text = lambda self, text, depth=0: text  # type: ignore[method-assign]
    try:
        for index, rec in enumerate(capture_records()):
            try:
                sc.scrub_capture(as_capture([rec]), sc.Scrubber())
                check(False, f"record {index} passed the verify pass unscrubbed")
            except sc.ScrubError as exc:
                check("still identifying" in str(exc), f"record {index}: {exc}")
    finally:
        sc.Scrubber.text = saved  # type: ignore[method-assign]

    scrubber = sc.Scrubber()
    sc.scrub_capture(as_capture(capture_records()), scrubber)
    samples = {"user": LAB_USER, "host": NETBIOS, "sid": USER_SID, "ip": LAN_IP, "mac": MAC, "guid-prefix": CHILD_GUID,
               "device-id": DEVICE, "email": "nobody@nowhere-fake.test", "profile-path": "C:\\Users\\stranger\\x"}
    for category, value in samples.items():
        check(category in scrubber.leftovers(value), f"verify pass misses a {category}")
    check("sid" in scrubber.leftovers("S-1-5-21-9-8-7-500"), "an unlearned SID must be reported")
    check("ip" in scrubber.leftovers("10.9.8.7"), "an unlearned address must be reported")
    check(scrubber.leftovers("S-1-5-18 127.0.0.1 224.0.0.251 ff02::fb [Convert]::Add 12:34:56 C:\\Users\\Public\\x") == [],
          "constants must not be reported")


def test_output_folder_guards(tmp: Path) -> None:
    source = tmp / "records.ndjson"
    source.write_bytes(as_capture(capture_records()))

    def scrub(out: Path) -> tuple[int, str]:
        return run_cli("--in", str(source), "--out", str(out), "--no-local-identifiers")

    if shutil.which("git"):
        repo = tmp / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        (repo / ".gitignore").write_text("private/\n", encoding="utf-8")
        code, err = scrub(repo / "fixtures")
        check(code == 1 and "not git-ignored" in err, f"work tree must be refused: {code} {err}")
        check(not (repo / "fixtures").exists(), "a refused run must not create the folder")
        code, err = scrub(repo / ".git" / "x")
        check(code == 1 and ".git folder" in err, f".git must be refused: {code} {err}")
        code, err = scrub(repo / "private" / "clean")
        check(code == 0, f"a git-ignored folder is allowed: {code} {err}")
    else:
        check(False, "git is needed to test the work tree guard")

    out = tmp / "once"
    code, err = scrub(out)
    check(code == 0, f"first write: {code} {err}")
    if code != 0:
        return
    before = (out / sc.OUT_RECORDS).read_bytes()
    code, err = scrub(out)
    check(code == 1 and "already exists" in err and (out / sc.OUT_RECORDS).read_bytes() == before, "never overwrite")
    code, err = run_cli("--in", str(tmp / "missing.ndjson"), "--out", str(tmp / "no"))
    check(code == 2 and not (tmp / "no").exists(), "a missing input is an error and writes nothing")


def main() -> int:
    tmp_tests = (test_scrubs_every_planted_identifier, test_extra_and_local_identifiers, test_refuses_what_it_cannot_read,
                 test_refuses_leftovers, test_output_folder_guards)
    for test in tmp_tests:
        with tempfile.TemporaryDirectory(prefix="scrub-capture-") as d:
            test(Path(d))
    test_identifiers_in_awkward_places()
    test_verify_pass_is_independent_of_replacing()
    if FAILS:
        print(f"FAIL ({len(FAILS)}):")
        for f in FAILS:
            print(f"  - {f}")
        return 1
    print("OK: capture scrubber (fabricated records): replaced, verified, fail-closed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
