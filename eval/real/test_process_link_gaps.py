"""Known gaps of the process links, pinned on the real code (roadmap D9 and D10). ALL RECORDS ARE MADE UP.

    python eval/real/test_process_link_gaps.py

Hand-written Fluent Bit records (Sysmon 1 / 10, Security 4688) go through the real ws2, ws4 and ws8 and through the
truth functions of the real-capture grader (``rd1_capture_grade``). No capture is read and nothing under lab/ is run.

A check named GAP pins what the code does TODAY, not what it should do. It goes red when the gap is closed: then turn the
check round and say so in ADR-012 and in services/ws8-correlation/INTERFACE.md.

D9, one process with several alerts. A ``process_tree`` link joins a child's parent key to the parent's own key. Since
2026-12-25 (ADR-012 amendment) two alerts of ONE process, which hold the same own key, are joined as ``same_process``:
"the same program", never "caused by", never graded. CLOSED:
  * GAP 1: a shell alerts at its start and again when it reads lsass.
Still open:
  * GAP 2: a parent alerts, its child does not alert at its start but reads lsass later (that record names no parent);
  * GAP 3: one start is logged twice (Sysmon 1 and Security 4688), two alerts; the 4688 holds no key at all.
  The grader's truth leaves these pairs out too, so a missing link costs no recall, and the grader leaves
  ``same_process`` links out of precision.
  * GAP 6: a parent alerts only on a LATER event and starts a child that alerts. ws8 links the two, correctly, but the
    grader's truth knows a process only by its start, so it counts the correct link as WRONG.
    Not expected in the planned kit capture. Some planned processes do start an alerted child without alerting at their
    own start: the storyline roots, the kit's own scripts and the last cmd.exe of a deep chain. But none of them opens a
    connection, and of the shipped rules only ``common_beaconing`` (20 or more regular connections) can fire on the later
    records the lab logs (Sysmon 3, 5, 11). Read from the plan, the kit's scripts and the rules on 2026-12-24, not seen in
    a capture. The storyline roots are checked below.

D10, two machines cloned from one image, with the same host name:
  * same pid, same second, but different ProcessGuids: no Sysmon link (the pid is not in the key);
  * GAP 4: the same ProcessGuid (a process that already ran when a memory snapshot was taken, copied with it) and ONE
    ingest token baked into the image: an alert of one machine links to a child on the other, and it reads ``causal``;
    without tokens it links as ``asserted``; with a token of its own per machine it does not link. The same holds for a
    ``same_process`` link between two alerts of that copied process (never ``causal``);
  * GAP 5: without Sysmon, and without tokens or with ONE token baked into the image, the same pid and program name are
    enough for a ``reconstructed`` link to the wrong machine (ADR-012 S13, limit 5). Never causal. A token per machine
    removes it.
Whether real clones share a ProcessGuid was not checked on a real pair; the records here assume it.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rd1_capture_grade as g  # noqa: E402

import key_controls as kc  # noqa: E402  (eval/twin, on sys.path through rd1_capture_grade)
import link_order_controls as loc  # noqa: E402

rl, cl = g.rl, g.cl
PLAN = Path(__file__).resolve().parents[2] / "lab" / "windows" / "fblab-plan.json"   # read as data, nothing is run
FAILS: list = []
T0 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)   # in the past: ws4 drops future events
PROVIDER = {g.SYSMON: "Microsoft-Windows-Sysmon", g.SECURITY: "Microsoft-Windows-Security-Auditing"}
SYS32 = "C:\\Windows\\System32\\"
PS = SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe"
TOOL = "C:\\Users\\Public\\tool.exe"                        # no rule names it: its start raises no alert
CERTUTIL = SYS32 + "certutil.exe"
ENCODED = f"{PS} -NoProfile -EncodedCommand ZQBjAGgAbwA="
DOWNLOAD = f"{CERTUTIL} -urlcache -split -f http://127.0.0.1:1/a a.bin"
CLOSED = "GAP CLOSED? The code no longer behaves as pinned here. Turn this check round and update the documents: "


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def guid(n: int) -> str:
    return "{0A0B0C0D-0000-0000-0000-%012X}" % n


class Machine:
    """Writes the records of one machine into a shared list. ``token`` is the sender id ws1 verified, None for none."""

    def __init__(self, records: list, host: str, token: "str | None" = None):
        self.records, self.host, self.token = records, host, token

    def _add(self, channel: str, eid: int, at_s: int, data: dict) -> str:
        at = T0 + timedelta(seconds=at_s)
        if channel == g.SYSMON:
            data = {"UtcTime": at.strftime("%Y-%m-%d %H:%M:%S.000"), **data}
        line = len(self.records)
        self.records.append({"cap": 0, "line": line, "read_ts": at.timestamp(), "sender": self.token, "rec": {
            "ProviderName": PROVIDER[channel], "EventID": eid, "Channel": channel, "Computer": self.host,
            "EventRecordID": line + 1, "TimeCreated": at.strftime("%Y-%m-%d %H:%M:%S %z"), "EventData": data}})
        return f"rd1|0|{line}"

    def sysmon_start(self, at_s: int, uid: int, pid: int, image: str, cmd: str, parent: tuple) -> str:
        """``parent`` = (guid number, pid, image)."""
        return self._add(g.SYSMON, 1, at_s, {
            "ProcessGuid": guid(uid), "ProcessId": str(pid), "Image": image, "CommandLine": cmd, "User": "CORP\\jdoe",
            "ParentProcessGuid": guid(parent[0]), "ParentProcessId": str(parent[1]), "ParentImage": parent[2]})

    def security_start(self, at_s: int, pid: int, image: str, cmd: str, parent: tuple) -> str:
        return self._add(g.SECURITY, 4688, at_s, {
            "SubjectUserName": "jdoe", "SubjectDomainName": "CORP", "NewProcessId": hex(pid), "NewProcessName": image,
            "ProcessId": hex(parent[1]), "ParentProcessName": parent[2], "CommandLine": cmd})

    def reads_lsass(self, at_s: int, uid: int, pid: int, image: str) -> str:
        return self._add(g.SYSMON, 10, at_s, {
            "SourceProcessGUID": guid(uid), "SourceProcessId": str(pid), "SourceImage": image, "User": "CORP\\jdoe",
            "TargetProcessGUID": guid(0xFFF), "TargetProcessId": "700", "TargetImage": SYS32 + "lsass.exe",
            "GrantedAccess": "0x1410"})

    def later_records(self, at_s: int, uid: int, pid: int, image: str) -> None:
        """One of each later record the lab's Sysmon config logs: a connection, a file, the exit."""
        me = {"ProcessGuid": guid(uid), "ProcessId": str(pid), "Image": image, "User": "CORP\\jdoe"}
        self._add(g.SYSMON, 3, at_s, {**me, "SourceIp": "127.0.0.1", "SourcePort": "50000", "DestinationIp": "127.0.0.1",
                                      "DestinationPort": "1"})
        self._add(g.SYSMON, 11, at_s, {**me, "TargetFilename": "C:\\fb-lab\\work\\a.bin"})
        self._add(g.SYSMON, 5, at_s + 1, me)


def run(records: list) -> tuple:
    """``(alerts, {(from, to): link}, graphs)``. No sender id on any record: nothing is authenticated."""
    auth = any(r["sender"] for r in records)
    res = g.run([{"index": 0, "records": records}], g.every_record, auth=auth)
    links, graphs = rl.correlate(res["alerts"])
    return res["alerts"], {(x["from_event_id"], x["to_event_id"]): x for x in links}, graphs


def label(graphs: dict, a: str, b: str) -> set:
    return {rl.ws8_module().causal_path_label(gr, [a, b])["label"] for gr in graphs.values()} - {"entity-linked"}


def own_key(alerts: list, event: str) -> set:
    return {k["h"] for a in alerts if a["event_ids"][0] == event for k in a.get("causal_keys") or []
            if (k["ns"], k["role"]) == ("proc", "self")}


def between(links: dict, *events: str) -> list:
    return [p for p in links if set(p) <= set(events)]


# ---------------------------------------------------------------------------
# D9: one process with several alerts
# ---------------------------------------------------------------------------
def test_gap_one_process_several_alerts():
    recs: list = []
    m = Machine(recs, "WKS-1", "wks-1")
    explorer, shell = (1, 1000, "C:\\Windows\\explorer.exe"), (2, 2000, PS)
    m.security_start(0, 900, SYS32 + "svchost.exe", "svchost.exe", (9, 800, SYS32 + "services.exe"))  # host seen: guard starts
    shell_4688 = m.security_start(90, 2000, PS, ENCODED, explorer)
    shell_start = m.sysmon_start(90, 2, 2000, PS, ENCODED, explorer)
    m.security_start(95, 3000, TOOL, TOOL, shell)
    m.sysmon_start(95, 3, 3000, TOOL, TOOL, shell)
    shell_lsass = m.reads_lsass(100, 2, 2000, PS)
    tool_lsass = m.reads_lsass(105, 3, 3000, TOOL)
    m.security_start(110, 4000, CERTUTIL, DOWNLOAD, shell)
    cert_start = m.sysmon_start(110, 4, 4000, CERTUTIL, DOWNLOAD, shell)
    alerts, links, graphs = run(recs)

    alerted = {a["event_ids"][0] for a in alerts}
    check({shell_4688, shell_start, shell_lsass, tool_lsass, cert_start} <= alerted, f"D9: the records alert ({alerted})")
    ids = {a["alert_id"] for a in alerts}
    check(any(ids <= {i for held in gr["tactic_sources"].values() for i in held} for gr in graphs.values()),
          "D9: all alerts are in one incident, so a missing link is not a missing member")
    lk = links.get((shell_start, cert_start), {})
    check((lk.get("basis"), lk.get("order"), lk.get("trust")) == ("process_tree", "forward", "observed"),
          f"D9 control: parent start -> child start is linked, with its direction ({lk})")

    same = own_key(alerts, shell_start)
    check(len(same) == 1 and same == own_key(alerts, shell_lsass), "D9: both alerts of the shell hold the same own key")
    lk = links.get((shell_start, shell_lsass), {})
    check((lk.get("basis"), lk.get("order"), lk.get("trust")) == ("same_process", "forward", "observed"),
          f"GAP 1 (D9, closed): two alerts of one process are joined as the same program ({lk})")
    check(label(graphs, shell_start, shell_lsass) == {"key-linked"} == label(graphs, shell_lsass, shell_start),
          "D9: the same-program link never reads causal, in either direction")
    check(label(graphs, shell_start, cert_start) == {"causal"}, "D9 control: parent -> child still reads causal")
    check([p for p in links if shell_lsass in p] == [(shell_start, shell_lsass)],
          "D9: the later alert has that one link and no link to the process's parent or children")
    check(not any(tool_lsass in p for p in links),
          CLOSED + "GAP 2 (D9): an alert that is not a process start is not linked to its process's alerted parent")
    check(not own_key(alerts, shell_4688) and not between(links, shell_4688, shell_start),
          CLOSED + "GAP 3 (D9): the Sysmon 1 and the Security 4688 alert of one start are not joined")

    items = g.causal_items(recs, g.pair_sysmon(recs), alerts)
    step = {it["alert"]["event_ids"][0]: it["step"] for it in items}
    truth = {(x["from"], x["to"]) for x in g.causal_truth_links(items, g.audit_truth(recs))}
    check((step[shell_start], step[cert_start]) in truth, "D9 control: the grader's truth has parent -> child")
    check(step[shell_start] == step[shell_4688], "D9: the grader counts the two start records of one process as one step")
    check(not any(step[e] in pair for pair in truth for e in (shell_lsass, tool_lsass)),
          CLOSED + "GAP 1 and 2 (D9): the grader's truth misses these links too, so a new link would count as WRONG")
    grade = cl.grade_storyline("d9", list(links.values()), g.causal_truth_links(items, g.audit_truth(recs)), items)
    without = cl.grade_storyline("d9", cl.graded_links(list(links.values())),
                                 g.causal_truth_links(items, g.audit_truth(recs)), items)
    check(grade["same_process_excluded"] == 1 and without["same_process_excluded"] == 0
          and {**grade, "same_process_excluded": 0} == without,
          f"D9: the same-program link is listed on its own and changes no graded figure ({grade})")


def test_same_process_controls():
    """The two ADR-012 s.3 controls on the ``same_process`` links of several processes. ``key_shuffle``: the pairs that
    are truly one process collapse to <= 0.25 x baseline. ``mirror``: the pairs stay and every direction turns round, so
    the direction is only the time order and never evidence (as on network_flow)."""
    recs: list = []
    m = Machine(recs, "WKS-1", "wks-1")
    truth: set = set()
    for i in range(8):
        uid, pid, parent = 0x20 + i, 2000 + 4 * i, (0x10 + i, 1000 + 4 * i, "C:\\Windows\\explorer.exe")
        start = m.sysmon_start(60 + 20 * i, uid, pid, PS, ENCODED, parent)
        truth.add(frozenset((start, m.reads_lsass(70 + 20 * i, uid, pid, PS))))
    alerts, _links, _graphs = run(recs)

    def same(alert_list: list) -> list:
        return [(x["from_event_id"], x["to_event_id"]) for x in rl.correlate(alert_list)[0]
                if x["basis"] == "same_process"]

    def right(pairs: list) -> int:
        return sum(frozenset(p) in truth for p in pairs)

    base = same(alerts)
    check(len(base) == 8 and right(base) == 8, f"controls: baseline, one right link per process ({base})")
    shuffled = same(kc.key_shuffle(alerts)[0])
    check(right(shuffled) <= cl.SHUFFLE_COLLAPSE_FRACTION * right(base)
          and right(shuffled) <= cl.SHUFFLE_COLLAPSE_FRACTION * len(shuffled),
          f"controls: key_shuffle collapses precision and recall ({right(shuffled)} right of {len(shuffled)})")
    mirrored = same(loc.mirror_times(alerts)[0])
    check(sorted(mirrored) == sorted((b, a) for a, b in base),
          f"controls: mirror keeps the pairs and turns every direction round ({mirrored})")


def test_gap_correct_link_from_a_later_event_is_graded_wrong():
    recs: list = []
    m = Machine(recs, "WKS-1", "wks-1")
    tool = (3, 3000, TOOL)
    m.security_start(95, 3000, TOOL, TOOL, (1, 1000, "C:\\Windows\\explorer.exe"))
    m.sysmon_start(95, 3, 3000, TOOL, TOOL, (1, 1000, "C:\\Windows\\explorer.exe"))
    tool_lsass = m.reads_lsass(105, 3, 3000, TOOL)
    m.security_start(110, 4000, CERTUTIL, DOWNLOAD, tool)
    child = m.sysmon_start(110, 4, 4000, CERTUTIL, DOWNLOAD, tool)
    alerts, links, _graphs = run(recs)
    lk = links.get((tool_lsass, child), {})
    check(set(links) == {(tool_lsass, child)} and (lk.get("basis"), lk.get("order")) == ("process_tree", "forward"),
          f"D9: the later alert of the parent is linked to the child it started, and nothing else is ({links})")
    items = g.causal_items(recs, g.pair_sysmon(recs), alerts)
    res = cl.combine([cl.grade_storyline("d9", list(links.values()), g.causal_truth_links(items, g.audit_truth(recs)), items)])
    check((res["precision"]["k"], res["precision"]["n"]) == (0, 1),
          CLOSED + f"GAP 6 (D9): the grader counts this correct link as wrong, 0 of 1 ({res['precision']})")


def test_planned_storyline_roots_raise_no_later_alert():
    """Why GAP 6 is not expected in the planned storylines; goes red when the plan or a rule changes that."""
    silent, recs = {}, []
    for name, attack in json.loads(PLAN.read_text(encoding="utf-8"))["storylines"]["attacks"].items():
        nodes = {x["id"]: x for x in attack["template"]}
        for x in nodes.values():
            if x["rule"] and x["parent"] and not nodes[x["parent"]]["rule"]:
                silent[(name, x["parent"])] = nodes[x["parent"]]
    check(silent and all(n["parent"] is None and n["args"].startswith("/d /c echo ") for n in silent.values()),
          f"GAP 6 can now reach the plan: a process other than an echo root alerts only later ({sorted(silent)})")
    m = Machine(recs, "WKS-1", "wks-1")
    for i, node in enumerate(silent.values()):
        exe = node["exe"].replace("@WORK@", "C:\\fb-lab\\work")
        m.later_records(100 + 10 * i, 0x50 + i, 5000 + 4 * i, exe if ":" in exe else "C:\\Windows\\" + exe)
    alerts, _links, _graphs = run(recs)
    check(not alerts, f"GAP 6 can now reach the plan: a rule fires on a root's connection, file or exit ({alerts})")


# ---------------------------------------------------------------------------
# D10: two machines from one image, same host name
# ---------------------------------------------------------------------------
def clones(token_a, token_b, host_b="WKS-IMG") -> tuple:
    recs: list = []
    return recs, Machine(recs, "WKS-IMG", token_a), Machine(recs, host_b, token_b)


def test_same_pid_and_second_do_not_link_sysmon():
    for tokens in ((None, None), ("image", "image")):
        recs, a, b = clones(*tokens)
        a_shell = a.sysmon_start(90, 0xA2, 2000, PS, ENCODED, (0xA1, 1000, SYS32 + "services.exe"))
        b_shell = b.sysmon_start(90, 0xB2, 2000, PS, ENCODED, (0xB1, 1000, SYS32 + "services.exe"))
        b_child = b.sysmon_start(95, 0xB3, 3000, CERTUTIL, DOWNLOAD, (0xB2, 2000, PS))
        _alerts, links, _graphs = run(recs)
        check(set(links) == {(b_shell, b_child)},
              f"D10: same host name, pid and second, other ProcessGuid: only the machine's own link ({tokens}, {set(links)}, "
              f"other machine's start: {a_shell})")


def shared_guid(token_a, token_b, host_b="WKS-IMG") -> tuple:
    """A shell that ran before the snapshot exists on both machines with one ProcessGuid. Machine A ships its start
    record; on machine B the same shell starts a download. The two machines never talked to each other."""
    recs, a, b = clones(token_a, token_b, host_b)
    shell = a.sysmon_start(90, 0xC2, 2000, PS, ENCODED, (0xC1, 1000, SYS32 + "services.exe"))
    child = b.sysmon_start(300, 0xB3, 3000, CERTUTIL, DOWNLOAD, (0xC2, 2000, PS))
    _alerts, links, graphs = run(recs)
    return links.get((shell, child), {}), label(graphs, shell, child)


def test_gap_clones_share_a_guid():
    lk, lab = shared_guid(None, None)
    check(lk.get("trust") == "asserted" and lab == {"key-linked"},
          CLOSED + f"GAP 4 (D10): clones with one ProcessGuid and no token link across machines, asserted ({lk}, {lab})")
    lk, lab = shared_guid("image", "image")
    check(lk.get("trust") == "observed" and lab == {"causal"},
          CLOSED + f"GAP 4 (D10): with ONE token in the image the link across machines even reads causal ({lk}, {lab})")
    for tokens, trust in (((None, None), "asserted"), (("image", "image"), "observed")):
        recs, a, b = clones(*tokens)
        shell = a.sysmon_start(90, 0xC2, 2000, PS, ENCODED, (0xC1, 1000, SYS32 + "services.exe"))
        reads = b.reads_lsass(300, 0xC2, 2000, PS)
        _alerts, links, graphs = run(recs)
        lk = links.get((shell, reads), {})
        check((lk.get("basis"), lk.get("trust")) == ("same_process", trust) and label(graphs, shell, reads) == {"key-linked"},
              f"GAP 4 (D10): a copied process is taken for the same program across machines, never causal ({lk})")
    lk, _lab = shared_guid("clone-1", "clone-2")
    check(not lk, f"D10: a token per machine separates clones, also with one ProcessGuid ({lk})")
    lk, _lab = shared_guid("image", "image", host_b="WKS-NEW")
    check(not lk, f"D10: a host name per machine separates clones, also with one ProcessGuid and one token ({lk})")


def test_gap_clones_share_a_pid_without_sysmon():
    def once(token_a, token_b, pid_a=2000) -> tuple:
        recs, a, b = clones(token_a, token_b)
        services = (0, 800, SYS32 + "services.exe")
        for m in (a, b):
            m.security_start(0, 900, SYS32 + "svchost.exe", "svchost.exe", services)
        b_shell = b.security_start(90, 2000, PS, ENCODED, services)
        a_shell = a.security_start(92, pid_a, PS, ENCODED, services)
        b_child = b.security_start(95, 3000, CERTUTIL, DOWNLOAD, (0, 2000, PS))
        _alerts, links, graphs = run(recs)
        return ({"right" if p == (b_shell, b_child) else "wrong" if p == (a_shell, b_child) else str(p): x["basis"]
                 for p, x in links.items()}, label(graphs, a_shell, b_child))

    got, lab = once(None, None)
    check(got == {"wrong": rl.BASIS} and lab == {"reconstructed"},
          CLOSED + f"GAP 5 (D10): without Sysmon and tokens the other machine's process is taken for the parent ({got}, {lab})")
    got, lab = once("image", "image")
    check(got == {"wrong": rl.BASIS} and lab == {"reconstructed"},
          CLOSED + f"GAP 5 (D10): ONE token in the image does not help, the wrong machine is still the parent ({got}, {lab})")
    got, _lab = once(None, None, pid_a=2004)
    check(got == {"right": rl.BASIS}, f"D10: another pid on the other machine: only the right link ({got})")
    got, _lab = once("clone-1", "clone-2")
    check(got == {"right": rl.BASIS}, f"D10: a token per machine: only the right link ({got})")


def main() -> int:
    test_gap_one_process_several_alerts()
    test_same_process_controls()
    test_gap_correct_link_from_a_later_event_is_graded_wrong()
    test_planned_storyline_roots_raise_no_later_alert()
    test_same_pid_and_second_do_not_link_sysmon()
    test_gap_clones_share_a_guid()
    test_gap_clones_share_a_pid_without_sysmon()
    if FAILS:
        print(f"[FAIL] process link gaps: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("[OK] process link gaps are as pinned: GAP 1 closed (same_process), 5 KNOWN GAPS still "
          "open (D9: 2-3 and 6, D10: 4-5); made-up records only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
