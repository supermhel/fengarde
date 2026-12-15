"""RD1 real-capture grader (eval/real/rd1_capture_grade.py) can say no, and keeps the capture private.

No real capture is used or needed: every check runs on a FABRICATED Fluent Bit ``out_file`` capture written to a temp
folder (host ``LABHOST-A``, account ``labuser``; both invented). The checks:

  * format and integrity: ``<tag>: [ts, {record}]`` lines parse, a junk line is counted, a changed byte after
    SHA256SUMS.txt makes ``main`` refuse to grade;
  * truth (proposal 6.1): 4688 <-> Sysmon 1 pairing is one-to-one, an ambiguous twin is counted and not used, and the
    ProcessGuid chain gives the truth parent through a PID reuse;
  * independence: the reconstructed system under test sees no Sysmon record (its output is identical with every Sysmon
    record deleted from the capture);
  * can say no: a capture whose Sysmon truth disagrees with the tracker drops precision; one host or thin data stays
    ``insufficient_n`` in both gates; undeclared captures count as ONE machine (fail closed);
  * causal half: a Sysmon process_tree link is mapped to its process step through the 4688 twin and graded against
    the Security audit trail in record order;
  * privacy: every host / account string of the input is found by ``scrub_findings``; the committed aggregate
    ``eval/real/rd1-grade-2026-12-10.json`` carries no host, account or SID shape and states insufficient_n.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import rd1_capture_grade as g  # noqa: E402

FAILS: list = []
HOST = "LABHOST-A"
USER = "labuser"
T0 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone(timedelta(hours=1)))
COMMITTED = HERE / "rd1-grade-2026-12-10.json"
W = "C:\\Windows\\System32\\"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class _Cap:
    """Writes Security and Sysmon records in the Fluent Bit out_file shape the RD1 kit produces."""

    def __init__(self):
        self.lines: list = []
        self.erid = {"Security": 100, "Sysmon": 500}

    def _emit(self, rec: dict, at: datetime):
        self.lines.append(f"winevtlog.0: [{at.timestamp():.6f}, {json.dumps(rec)}]")

    def _base(self, channel: str, eid: int, at: datetime, provider: str) -> dict:
        fam = "Sysmon" if "Sysmon" in channel else "Security"
        self.erid[fam] += 1
        return {"ProviderName": provider, "EventID": eid, "Channel": channel, "Computer": HOST,
                "EventRecordID": self.erid[fam], "TimeCreated": at.strftime("%Y-%m-%d %H:%M:%S %z"),
                "Message": "", "StringInserts": []}

    def start(self, at, pid, image, creator, parent_image, cmd, guid=None, parent_guid=None, sysmon=True):
        rec = self._base("Security", 4688, at, "Microsoft-Windows-Security-Auditing")
        rec["EventData"] = {"SubjectUserName": USER, "SubjectDomainName": HOST, "SubjectUserSid": "S-1-5-21-1-2-3-1001",
                            "NewProcessId": hex(pid), "NewProcessName": W + image, "ProcessId": hex(creator),
                            "ParentProcessName": W + parent_image, "CommandLine": cmd, "TokenElevationType": "%%1936",
                            "TargetUserName": "-", "TargetDomainName": "-", "MandatoryLabel": "S-1-16-12288"}
        self._emit(rec, at)
        if sysmon:
            self.sysmon_start(at, pid, image, creator, parent_image, cmd, guid, parent_guid)

    def sysmon_start(self, at, pid, image, creator, parent_image, cmd, guid, parent_guid):
        s = self._base("Microsoft-Windows-Sysmon/Operational", 1, at, "Microsoft-Windows-Sysmon")
        s["EventData"] = {"RuleName": "-", "UtcTime": (at + timedelta(milliseconds=250)).astimezone(
            timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "ProcessGuid": guid, "ProcessId": str(pid),
            "Image": W + image, "CommandLine": cmd, "CurrentDirectory": W, "User": f"{HOST}\\{USER}",
            "LogonId": "0x1", "IntegrityLevel": "High", "Hashes": "SHA256=00", "ParentProcessGuid": parent_guid,
            "ParentProcessId": str(creator), "ParentImage": W + parent_image, "ParentCommandLine": parent_image,
            "ParentUser": f"{HOST}\\{USER}"}
        self._emit(s, at)

    def exit(self, at, pid, image):
        rec = self._base("Security", 4689, at, "Microsoft-Windows-Security-Auditing")
        rec["EventData"] = {"SubjectUserName": USER, "SubjectDomainName": HOST, "Status": "0x0",
                            "ProcessId": hex(pid), "ProcessName": W + image}
        self._emit(rec, at)

    def write(self, folder: Path, junk: bool = True) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        body = "\n".join(self.lines + (["not a fluent bit line"] if junk else [])) + "\n"
        (folder / "records.ndjson").write_text(body, encoding="utf-8")
        digest = hashlib.sha256((folder / "records.ndjson").read_bytes()).hexdigest()
        (folder / "SHA256SUMS.txt").write_text(f"{digest}  records.ndjson\r\n", encoding="ascii")
        return folder


def G(n: int) -> str:
    return "{6C5FE7FC-0000-0000-%04X-000000000100}" % n


def build(folder: Path, *, wrong_truth: bool = False, ambiguous: bool = False) -> Path:
    """svchost (parent unseen, warms the host) ... 65 s later: powershell -> net -> net1 (net user /add, both alert),
    powershell -> cmd -> whoami, the cmd exits, a NEW cmd reuses its pid and starts another whoami."""
    c = _Cap()
    s = lambda sec: T0 + timedelta(seconds=sec)  # noqa: E731
    c.start(s(0), 0x40, "svchost.exe", 0x4, "services.exe", "svchost.exe -k netsvcs", G(1), G(99))
    c.start(s(65), 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", 0x50, "explorer.exe", "powershell.exe -NoProfile",
            G(2), G(98))
    c.start(s(70), 0x600, "net.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "net user fbtest Pw1 /add",
            G(3), G(2))
    c.start(s(70), 0x700, "net1.exe", 0x600, "net.exe", "C:\\Windows\\system32\\net1 user fbtest Pw1 /add", G(4), G(3))
    c.exit(s(71), 0x700, "net1.exe")
    c.exit(s(71), 0x600, "net.exe")
    # Two more rules on the same host and account, so ws8 promotes an incident (one rule alone never does).
    c.start(s(72), 0x800, "schtasks.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe",
            "schtasks.exe /create /tn fbtest /tr calc.exe /sc once /st 23:59", G(10), G(2))
    c.exit(s(72), 0x800, "schtasks.exe")
    c.start(s(73), 0x900, "WindowsPowerShell\\v1.0\\powershell.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAA=", G(11), G(2))
    c.exit(s(74), 0x900, "powershell.exe")
    c.start(s(75), 0x100, "cmd.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe /c whoami", G(5), G(2))
    c.start(s(76), 0x200, "whoami.exe", 0x100, "cmd.exe", "whoami", G(6), G(5))
    c.exit(s(76), 0x200, "whoami.exe")
    c.exit(s(77), 0x100, "cmd.exe")
    c.start(s(77), 0x100, "cmd.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe /c whoami", G(7), G(2))
    c.start(s(78), 0x300, "whoami.exe", 0x100, "cmd.exe", "whoami", G(8), G(5) if wrong_truth else G(7))
    if ambiguous:  # a second Sysmon 1 for the same pid + image inside 1 s: the 4688 cannot be paired uniquely
        c.sysmon_start(s(78), 0x300, "whoami.exe", 0x100, "cmd.exe", "whoami", G(9), G(7))
    c.exit(s(79), 0x300, "whoami.exe")
    c.exit(s(80), 0x100, "cmd.exe")
    return c.write(folder)


def _load(folder: Path, idx: int = 0, machine: str = g.DEFAULT_MACHINE) -> dict:
    return g.load_capture(folder, idx, machine)


def test_format_and_integrity(tmp: Path):
    check(g.parse_line('t: [1.5, {"a": 1}]') == (1.5, {"a": 1}), "a Fluent Bit out_file line parses")
    check(g.parse_line("garbage") is None and g.parse_line("t: [1, 2]") is None, "a non-record line is refused")
    folder = build(tmp / "fmt")
    cap = _load(folder)
    check(cap["checksums_ok"] and cap["bad_lines"] == 1, f"checksums verified, junk line counted ({cap['bad_lines']})")
    data = (folder / "records.ndjson").read_bytes()
    (folder / "records.ndjson").write_bytes(data.replace(b"fbtest", b"fbtesT", 1))
    check(g.main(["--capture", str(folder), "--no-controls"]) == 2, "NEGATIVE: a changed byte -> main refuses (rc 2)")


def test_truth_and_reconstructed(tmp: Path):
    cap = _load(build(tmp / "base"))
    recs = cap["records"]
    pairing = g.pair_sysmon(recs)
    check(pairing["starts"] == 10 and pairing["paired"] == 10 and pairing["ambiguous"] == 0,
          f"every fabricated 4688 pairs one-to-one ({pairing})")
    truth = g.sysmon_truth(recs, pairing)
    by_cmd = {(g._ed(r).get("NewProcessName", "").rsplit("\\", 1)[-1], g._ed(r).get("NewProcessId"), r["line"]): g._key(r)
              for r in recs if g._is(r, g.SECURITY, 4688)}
    cmds = sorted(k for (img, _p, _l), k in by_cmd.items() if img == "cmd.exe")
    whoamis = sorted(k for (img, _p, _l), k in by_cmd.items() if img == "whoami.exe")
    check(truth[whoamis[1]][0] == cmds[1] and truth[whoamis[0]][0] == cmds[0],
          "ProcessGuid truth follows the PID reuse: the second whoami's parent is the SECOND cmd")
    res = g.grade([cap])
    t = res["reconstructed"]["tracker"]
    check(t["gradable"] == 8 and t["emitted"] == 8 and t["precision"]["value"] == 1.0,
          f"clean capture: 8 gradable children, 8 links, all correct ({t['gradable']}, {t['emitted']}, {t['precision']})")
    cells = res["reconstructed"]["gate"]["cells"]
    check(all(c["verdict"] == "insufficient_n" for c in cells.values()), "NEGATIVE: thin one-host data never passes")
    check(any("hosts 1 < 2" in r for r in cells["win_security/lifetime_tracked"]["reasons"]),
          "the one-host reason is printed")
    ctl = res["reconstructed"]["controls"]
    check(ctl["shift_1h"]["ok"] and ctl["drop_exits"]["ok"], f"shift_1h and drop_exits behave on real-shaped data ({ctl})")

    # Independence: the system under test never sees Sysmon (identical output with every Sysmon record deleted).
    stripped = dict(cap, records=[r for r in recs if r["rec"]["Channel"] == g.SECURITY])
    check(g.run([cap], g.security_only)["pred"] == g.run([stripped], g.security_only)["pred"],
          "Sysmon records never reach the reconstructed system under test")

    # Can say no: Sysmon says the second whoami belongs to the FIRST cmd; the tracker (correctly by 4688) disagrees.
    bad = g.grade([_load(build(tmp / "wrong", wrong_truth=True))], with_controls=False)["reconstructed"]["tracker"]
    check(bad["precision"]["k"] == 7 and bad["precision"]["n"] == 8,
          f"NEGATIVE: a truth disagreement is counted wrong ({bad['precision']})")

    amb = g.pair_sysmon(_load(build(tmp / "amb", ambiguous=True))["records"])
    check(amb["ambiguous"] == 1 and amb["paired"] == 9, f"an ambiguous twin is counted, never used ({amb})")


def test_causal_half(tmp: Path):
    cap = _load(build(tmp / "causal"))
    res = g.grade([cap], with_controls=False)
    c = res["causal"]
    check(c["links_by_basis"].get("process_tree", 0) >= 1, f"net -> net1 gives a process_tree link ({c['links_by_basis']})")
    check(c["graded"]["matched"] >= 1 and c["graded"]["precision"]["value"] == 1.0,
          f"the link maps to its process steps and matches the audit truth ({c['graded']['precision']})")
    check(c["gate"]["verdict"] == "insufficient_n", "NEGATIVE: one capture never passes the causal gate")
    recs = cap["records"]
    audit = g.audit_truth(recs)
    starts = [r for r in recs if g._is(r, g.SECURITY, 4688)]
    who2 = [r for r in starts if g._ed(r)["NewProcessId"] == hex(0x300)][0]
    cmd2 = [r for r in starts if g._ed(r)["NewProcessId"] == hex(0x100)][1]
    check(audit[g._key(who2)] == g._key(cmd2), "audit truth in record order picks the reused pid's NEW cmd")


def test_machines_fail_closed(tmp: Path):
    folder = build(tmp / "m")
    p, m = g._parse_capture_arg(str(folder))
    check(m == g.DEFAULT_MACHINE and p == folder, "an undeclared capture is machine-1")
    check(g._parse_capture_arg(f"{folder}=Bad Name")[1] == g.DEFAULT_MACHINE, "an invalid machine label is machine-1")
    one = g.grade([_load(folder, 0), _load(folder, 1)], with_controls=False)
    check(one["machines"] == [g.DEFAULT_MACHINE] and
          one["reconstructed"]["gate"]["cells"]["win_security/lifetime_tracked"]["hosts"] == 1,
          "NEGATIVE: two undeclared captures count as ONE host")
    two = g.grade([_load(folder, 0), _load(folder, 1, "machine-2")], with_controls=False)
    check(two["reconstructed"]["gate"]["cells"]["win_security/lifetime_tracked"]["hosts"] == 2,
          "declared machines are counted")


def test_privacy(tmp: Path):
    cap = _load(build(tmp / "priv"))
    private = g.private_strings([cap])
    check({"labhost-a", "labuser"} <= private, f"host and account names are collected ({sorted(private)[:6]})")
    check("system" not in private, "built-in principals are not private")
    res = g.grade([cap], with_controls=False)
    check(g.scrub_findings(res, private) == [], "the aggregate output carries no private string")
    check(g.scrub_findings({"x": "seen on LABHOST-A"}, private) == ["labhost-a"], "NEGATIVE: a leak is found")


def test_committed_result():
    check(COMMITTED.is_file(), f"{COMMITTED.name} is committed")
    if not COMMITTED.is_file():
        return
    text = COMMITTED.read_text(encoding="utf-8")
    res = json.loads(text)
    check(res.get("schema") == g.SCHEMA, "committed result has the current schema")
    for pat, what in ((r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "a GUID-shaped computer name"),
                      (r"S-1-5-21-", "a domain SID"), (r"WDAGUtilityAccount", "the sandbox account"),
                      (r"fblabuser", "the lab account"), (r"\\\\Users\\\\", "a user profile path")):
        check(not re.search(pat, text, re.I), f"committed result carries no {what}")
    cells = res["reconstructed"]["gate"]["cells"]
    check(all(c["verdict"] == "insufficient_n" for c in cells.values()) and
          res["causal"]["gate"]["verdict"] == "insufficient_n",
          "committed result: both gates insufficient_n (one host) -- a PASS claim needs a new capture, not an edit")
    check(res["machines"] == ["machine-1"], "committed result: one machine")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        test_format_and_integrity(tmp)
        test_truth_and_reconstructed(tmp)
        test_causal_half(tmp)
        test_machines_fail_closed(tmp)
        test_privacy(tmp)
    test_committed_result()
    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        sys.exit(1)
    print("[OK] rd1_capture_grade: format + checksum refusal, one-to-one Sysmon pairing (ambiguity counted), PID-reuse "
          "truth, Sysmon never reaches the tracker, truth disagreement counted wrong, one host / undeclared captures "
          "stay insufficient_n, causal link graded against record-order audit truth, scrub finds every private string")
