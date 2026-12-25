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
  * controls: all 12 proposal 6.3 controls run on the records (mirror also with the guard off); one that has nothing
    to exercise (no graded cell, no chain to break, no swap pair, an empty baseline, no link straddling the step) is
    not ok; swap, ancestor_chain a/b, cross_host, clock_step and state_loss are exercised on the fixture, and swap,
    ancestor_chain a/b, cross_host (a copy under the SAME token links across) and clock_step (an epoch-blind tracker
    links across) are shown to say no; ``ctl_pid_compress`` and ``_mid_ms`` are checked directly;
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
DOMAIN = "LABDOM"  # differs from HOST, so the Computer field is the only source of HOST (mutant M8)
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
        rec["EventData"] = {"SubjectUserName": USER, "SubjectDomainName": DOMAIN, "SubjectUserSid": "S-1-5-21-1-2-3-1001",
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
            "Image": W + image, "CommandLine": cmd, "CurrentDirectory": W, "User": f"{DOMAIN}\\{USER}",
            "LogonId": "0x1", "IntegrityLevel": "High", "Hashes": "SHA256=00", "ParentProcessGuid": parent_guid,
            "ParentProcessId": str(creator), "ParentImage": W + parent_image, "ParentCommandLine": parent_image,
            "ParentUser": f"{DOMAIN}\\{USER}"}
        self._emit(s, at)

    def exit(self, at, pid, image):
        rec = self._base("Security", 4689, at, "Microsoft-Windows-Security-Auditing")
        rec["EventData"] = {"SubjectUserName": USER, "SubjectDomainName": DOMAIN, "Status": "0x0",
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


def build(folder: Path, *, wrong_truth: bool = False, ambiguous: bool = False, forge_net1_parent: bool = False,
          unlabelled: bool = False, audit_cases: bool = False, ambiguous_4688: bool = False,
          tail: bool = False, swap_pair: bool = False) -> Path:
    """svchost (parent unseen, warms the host) ... 65 s later: powershell -> net -> net1 (net user /add, both alert),
    powershell -> cmd -> whoami, the cmd exits, a NEW cmd reuses its pid and starts another whoami.

    Variants: ``forge_net1_parent`` (net1's Sysmon ParentProcessGuid names schtasks: the keyed link changes, the
    Security audit does not), ``unlabelled`` (a child with no Sysmon twin that the tracker links), ``audit_cases`` (a
    child of an exited pid; a child naming a live pid with another image), ``ambiguous_4688`` (two 4688 claim one
    Sysmon 1), ``tail`` (a late record 120 s on, so the mirrored cold-host window no longer covers the attack),
    ``swap_pair`` (powershell -> cmd -> ping 3 s apart: a parent with one leaf child, the swap control's pair)."""
    c = _Cap()
    s = lambda sec: T0 + timedelta(seconds=sec)  # noqa: E731
    c.start(s(0), 0x40, "svchost.exe", 0x4, "services.exe", "svchost.exe -k netsvcs", G(1), G(99))
    c.start(s(65), 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", 0x50, "explorer.exe", "powershell.exe -NoProfile",
            G(2), G(98))
    c.start(s(70), 0x600, "net.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "net user fbtest Pw1 /add",
            G(3), G(2))
    c.start(s(70), 0x700, "net1.exe", 0x600, "net.exe", "C:\\Windows\\system32\\net1 user fbtest Pw1 /add", G(4),
            G(10) if forge_net1_parent else G(3))
    c.exit(s(71), 0x700, "net1.exe")
    c.exit(s(71), 0x600, "net.exe")
    # Two more rules on the same host and account, so ws8 promotes an incident (one rule alone never does).
    c.start(s(72), 0x800, "schtasks.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe",
            "schtasks.exe /create /tn fbtest /tr calc.exe /sc once /st 23:59", G(10), G(2))
    c.exit(s(72), 0x800, "schtasks.exe")
    c.start(s(73), 0x900, "WindowsPowerShell\\v1.0\\powershell.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAA=", G(11), G(2))
    c.exit(s(74), 0x900, "powershell.exe")
    if unlabelled:  # its parent (powershell) is tracked, but no Sysmon twin labels it: strict precision counts it wrong
        c.start(s(74), 0xA00, "conhost.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "conhost.exe 0x4",
                sysmon=False)
    if audit_cases:  # creator pid 0x600 (net.exe) has exited; creator 0x500 is alive but the named image is wrong
        c.start(s(74), 0xB00, "conhost.exe", 0x600, "net.exe", "conhost.exe 0x4", sysmon=False)
        c.start(s(74), 0xC00, "conhost.exe", 0x500, "explorer.exe", "conhost.exe 0x4", sysmon=False)
    c.start(s(75), 0x100, "cmd.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe /c whoami", G(5), G(2))
    c.start(s(76), 0x200, "whoami.exe", 0x100, "cmd.exe", "whoami", G(6), G(5))
    c.exit(s(76), 0x200, "whoami.exe")
    c.exit(s(77), 0x100, "cmd.exe")
    c.start(s(77), 0x100, "cmd.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe /c whoami", G(7), G(2))
    c.start(s(78), 0x300, "whoami.exe", 0x100, "cmd.exe", "whoami", G(8), G(5) if wrong_truth else G(7))
    if ambiguous:  # a second Sysmon 1 for the same pid + image inside 1 s: the 4688 cannot be paired uniquely
        c.sysmon_start(s(78), 0x300, "whoami.exe", 0x100, "cmd.exe", "whoami", G(9), G(7))
    if ambiguous_4688:  # a second 4688 for the same pid + image in the window, without a twin of its own
        c.start(s(78), 0x300, "whoami.exe", 0x100, "cmd.exe", "whoami", sysmon=False)
    c.exit(s(79), 0x300, "whoami.exe")
    c.exit(s(80), 0x100, "cmd.exe")
    if swap_pair:
        c.start(s(81), 0xD00, "cmd.exe", 0x500, "WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe /c ping", G(13), G(2))
        c.start(s(84), 0xE00, "PING.EXE", 0xD00, "cmd.exe", "ping -n 1 127.0.0.1", G(14), G(13))
    if tail:
        c.start(s(200), 0x44, "svchost.exe", 0x4, "services.exe", "svchost.exe -k netsvcs", G(12), G(99))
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
    # Independence (review F1): spy on what grade() itself hands to ws2. No Sysmon record may reach a reconstructed run
    # (baseline or any control, guard-off counterfactual included); the causal run must see Sysmon (else the spy
    # proves nothing).
    seen: dict = {}
    g._SPY = lambda label, r: seen.setdefault(label, set()).add(r["rec"].get("Channel"))
    try:
        res = g.grade([cap])
    finally:
        g._SPY = None
    t = res["reconstructed"]["tracker"]
    check(t["gradable"] == 8 and t["emitted"] == 8 and t["precision"]["value"] == 1.0,
          f"clean capture: 8 gradable children, 8 links, all correct ({t['gradable']}, {t['emitted']}, {t['precision']})")
    cells = res["reconstructed"]["gate"]["cells"]
    check(all(c["verdict"] == "insufficient_n" for c in cells.values()), "NEGATIVE: thin one-host data never passes")
    check(any("hosts 1 < 2" in r for r in cells["win_security/lifetime_tracked"]["reasons"]),
          "the one-host reason is printed")
    ctl = res["reconstructed"]["controls"]
    check(ctl["shift_1h"]["ok"] and ctl["drop_exits"]["ok"], f"shift_1h and drop_exits behave on real-shaped data ({ctl})")
    recon = {k: v for k, v in seen.items() if k.startswith("reconstructed")}
    want = {"shift_1h", "mirror", "mirror_guard_off", "drop_exits", "swap", "pid_shuffle", "pid_compress",
            "drop_parent_starts", "arrival_jitter_1s", "arrival_jitter_10s", "arrival_jitter_60s", "state_loss",
            "clock_step", "cross_host_observed", "cross_host_asserted", "ancestor_chain_a", "ancestor_chain_b"}
    check({f"reconstructed:{w}" for w in want} | {"reconstructed", "reconstructed_guard_0"} <= set(recon),
          f"every reconstructed run is observed by the spy ({sorted(seen)})")
    check(any(k.startswith("reconstructed_guard_0:") for k in recon), "the guard-off control runs are spied on too")
    check(all(g.SYSMON not in v for v in recon.values()), "NEGATIVE: no Sysmon record reaches a reconstructed run")
    check(g.SYSMON in seen.get("causal", set()), "the causal run does receive Sysmon (the spy can see it)")

    # All 12 proposal 6.3 controls run on the records (RD1 path to yes item 4).
    check(ctl["controls_not_run"] == [] and all(c in ctl for c in g.REQUIRED_CONTROLS),
          f"every proposal 6.3 control ran ({ctl['controls_not_run']})")
    check(ctl["all_ok"] is False and ctl["swap"]["ok"] is False,
          "NEGATIVE: the fixture's control set is not all_ok (swap and pid_compress cannot be exercised)")
    check(ctl["mirror"]["ok"] == (g.mirror_ok(ctl["mirror"]["emitted"], ctl["mirror"]["baseline"])
                                  and ctl["mirror"]["guard_off"]["ok"]),
          "mirror.ok is the twin's bar, on the shipped guard AND re-measured with the guard off")
    check(ctl["mirror"]["guard_off"]["baseline"] >= ctl["mirror"]["baseline"],
          "the guard-off mirror baseline is not suppressed by the guard")
    check(not g.mirror_ok(1, 2) and g.mirror_ok(0, 2) and g.mirror_ok(5, 100) and not g.mirror_ok(6, 100),
          "NEGATIVE: the mirror bar (<= 5 % of baseline) refuses one link on a baseline of 2")
    off = res["reconstructed"]["guard_off_counterfactual"]
    check(off["controls"].get("gating") is False and "all_ok" not in off["controls"]
          and off["controls"]["state_loss"]["ok"] is None, "the guard-off control set is reported, never gating")
    check(off["tracker"]["emitted"] >= t["emitted"], "the guard-off tracker emits at least the shipped links")
    # Can say no on what the fixture cannot exercise: no cell reaches n 300 (pid_compress), no 9-level chain and no
    # child with two alerted ancestors (ancestor_chain c, d): ran, not exercised, NOT ok.
    check(ctl["pid_compress"]["ok"] is False and all(c["verdict"] == "insufficient_n"
                                                      for c in ctl["pid_compress"]["cells"].values()),
          f"NEGATIVE: pid_compress with no graded cell is not ok ({ctl['pid_compress']})")
    ac = ctl["ancestor_chain"]
    check(ac["c"]["exercised"] is False and ac["c"]["ok"] is False and ac["ok"] is False,
          f"NEGATIVE: an ancestor_chain sub-check with nothing to break is not ok ({ac['c']})")
    # ancestor_chain (a)/(b) ARE exercised: net1 -> net -> powershell is a 2-hop chain; breaking net stops it.
    check(ac["a"]["exercised"] and ac["a"]["ok"] and ac["b"]["exercised"] and ac["b"]["ok"],
          f"ancestor_chain a/b: the 2-hop chain is broken at net and nothing links past it ({ac['a']}, {ac['b']})")
    recs_sec = [r for r in recs if r["rec"].get("Channel") == g.SECURITY]
    net = [g._key(r) for r in recs_sec if g._is(r, g.SECURITY, 4688) and g._img(r) == "net.exe"][0]
    net1 = [g._key(r) for r in recs_sec if g._is(r, g.SECURITY, 4688) and g._img(r) == "net1.exe"][0]
    psh = [g._key(r) for r in recs_sec if g._is(r, g.SECURITY, 4688) and g._img(r) == "powershell.exe"][0]
    check(g._past_broken(recs, pairing, truth, [(psh, net1)], {net}) == [(psh, net1)] and
          g._past_broken(recs, pairing, truth, [(net, net1)], {net}) == [],
          "NEGATIVE: a link from powershell to net1 past the broken net is caught; net -> net1 is not")
    check(ctl["cross_host"]["ok"] and ctl["cross_host"]["observed"]["cross_stream_links"] == 0
          and ctl["cross_host"]["asserted"]["redelivered"] > 0,
          f"cross_host: no link between two senders' copies; unauthenticated, the copy is redelivery ({ctl['cross_host']})")
    check(ctl["clock_step"]["exercised"] and ctl["clock_step"]["baseline_links_across"] >= 1
          and ctl["clock_step"]["clock_steps"] >= 1 and ctl["clock_step"]["links_across_step"] == 0
          and ctl["clock_step"]["ok"],
          f"clock_step: a baseline link straddles the step, the step is seen, nothing links across ({ctl['clock_step']})")
    check(ctl["state_loss"]["exercised"] and ctl["state_loss"]["ok"],
          f"state_loss: a baseline link inside the restart window is suppressed by the restart ({ctl['state_loss']})")
    check(ctl["pid_shuffle"]["exercised"] and ctl["drop_exits"]["exercised"],
          "pid_shuffle and drop_exits run on a non-empty baseline")
    # cross_host can say no: the same copy under the SAME sender token shares the tracker and links across streams.
    same = g.run([cap], lambda c: [x for r in g.security_only(c) for x in
                                   (r, {**r, "cap": r["cap"] + g.COPY_OFFSET, "sender": f"rd1-capture-{r['cap']}"})])
    check(len(g.cross_stream(same)) >= 1 and ctl["cross_host"]["observed"]["cross_stream_links"] == 0,
          f"NEGATIVE: under one token the copy links across streams ({len(g.cross_stream(same))}); per-sender: none")
    # clock_step can say no: an epoch-blind tracker (EPS so large no step is ever seen) links across the step. On the
    # fixture every parent starts < 30 s before its child, so a 30 s step puts each child before its parent; a 5 s
    # step (still > EPS) keeps them in order, with the cold-host guard off so the earlier times stay gradable.
    index = {g._key(r): r for r in recs}
    mids = g._mid_ms(recs)

    def stepped(c):
        return g.ctl_clock_step(g.security_only(c), mids[c["index"]], back_ms=5000)
    real_cs = g.run([cap], stepped, lag_guard_ms=0)
    lin = sys.modules["lineage"]
    init = lin.LineageTracker.__init__

    def blind(self, *a, **k):
        init(self, *a, **k)
        self.eps_ms = 10 ** 12
    lin.LineageTracker.__init__ = blind
    try:
        cs = g.run([cap], stepped, lag_guard_ms=0)
    finally:
        lin.LineageTracker.__init__ = init
    check(len(g.straddling(cs, index, mids)) >= 1 and g._lineage_metric(cs, "clock_step_total") == 0
          and g.straddling(real_cs, index, mids) == [] and g._lineage_metric(real_cs, "clock_step_total") >= 1,
          f"NEGATIVE: a tracker that never sees the step links across it ({len(g.straddling(cs, index, mids))}); "
          f"the real one sees it and links none ({len(g.straddling(real_cs, index, mids))})")
    # _mid_ms is the (upper) median of the Security times, not the middle of the span.
    sec = [r for r in recs if r["rec"].get("Channel") == g.SECURITY][:4]
    t0 = g.time_4688_ms(sec[0]) or 0
    fake = [g._with_time(r, t0 + d) for r, d in zip(sec, (0, 1000, 2000, 100_000))]
    check(g._mid_ms(fake) == {0: t0 + 2000}, f"_mid_ms is the median record time ({g._mid_ms(fake)}, {t0})")
    # ctl_pid_compress: pids drawn from the 64-value pool, reused most-recently-freed first, never two live holders,
    # and each child's creator pid follows its creator (the tracker still links every gradable child correctly).
    comp, spills = g.ctl_pid_compress(g.security_only(cap))
    pool = {4 * (k + 1) for k in range(g.rl.COMPRESS_VALUES)}
    insts = g.instances(comp)
    started = [i for i in insts if i["start"] is not None]
    check(spills == 0 and all(i["pid"] in pool for i in started)
          and len({i["pid"] for i in started}) < len(started),
          f"pid_compress: every started process gets a pool pid and some pid is reused ({spills}, {len(started)})")
    lives: dict = {}
    for i in started:
        lives.setdefault(i["pid"], []).append(
            (g.time_4688_ms(i["start"]) or 0, g.time_4688_ms(i["exit"]) if i["exit"] is not None else None))
    overlap = [p for p, ls in lives.items() for a, b in zip(sorted(ls, key=lambda x: x[0]), sorted(ls, key=lambda x: x[0])[1:])
               if a[1] is None or a[1] > b[0]]
    check(not overlap, f"pid_compress: no two live holders of one pid ({overlap})")
    pc = g.run([cap], lambda c: comp)
    check(len(pc["pred"]) == len(base_pred := g.run([cap], g.security_only)["pred"]) and g._correct(pc, truth) == len(pc["pred"]),
          f"pid_compress keeps every link correct on the fixture ({len(pc['pred'])} vs {len(base_pred)})")
    check(ctl["arrival_jitter"]["reported"] is True and ctl["arrival_jitter"]["ok"] is None
          and set(ctl["arrival_jitter"]["levels"]) == {"1s", "10s", "60s"}, "arrival_jitter is reported per level")

    # swap can say no: the fixture's swap pair is linked in the baseline, and not after its start times are exchanged.
    base = g.run([cap], g.security_only)
    extra = _load(build(tmp / "swap", swap_pair=True))
    xrecs = extra["records"]
    xp = g.pair_sysmon(xrecs)
    xt = g.sysmon_truth(xrecs, xp)
    xbase = g.run([extra], g.security_only)
    pairs = g.pick_swap_pairs(xrecs, xt, xbase, g.rl.LAG_GUARD_MS)
    check(len(pairs) == 1 and xbase["pred"][pairs[0][1]][0] == pairs[0][0],
          f"one swap pair per host, linked in the baseline ({pairs})")
    sw = g.run([extra], lambda c: g.ctl_swap(g.security_only(c), pairs))
    check(pairs and sw["pred"].get(pairs[0][1], (None,))[0] != pairs[0][0],
          "NEGATIVE: after the swap the pair is no longer linked")
    check(g.pick_swap_pairs(recs, truth, base, g.rl.LAG_GUARD_MS) == [] and ctl["swap"]["ok"] is False,
          "NEGATIVE: a capture with no eligible pair fails swap (not a vacuous pass)")

    # controls_ok: every control must have run; a gating one must hold; a reported one counts as run.
    full = {c: {"ok": True} for c in g.REQUIRED_CONTROLS}
    full["arrival_jitter"] = {"ok": None, "reported": True}
    check(g.controls_ok({**full, "controls_not_run": []}), "all 12 controls ran, every gating one held -> controls_ok")
    check(not g.controls_ok({**full, "controls_not_run": ["pid_shuffle"]}) and
          not g.controls_ok({**{c: v for c, v in full.items() if c != "swap"}, "controls_not_run": []}) and
          not g.controls_ok({**full, "mirror": {"ok": False}, "controls_not_run": []}) and
          not g.controls_ok({**full, "state_loss": {"ok": None}, "controls_not_run": []}) and
          not g.controls_ok({**full, "arrival_jitter": {"ok": None}, "controls_not_run": []}),
          "NEGATIVE: a missing, unrun, failing or unreported-None control -> not controls_ok")
    # Mirror can say no (review F4, M7/M9): with the attack outside the mirrored cold-host window, the reused cmd pid
    # gives a wrong mirrored link to the LATER cmd, as on the real capture.
    mt = g.grade([_load(build(tmp / "mirror_tail", tail=True))], guard_off_controls=False)["reconstructed"]["controls"]
    mw = mt["mirror"]["wrong_links"]
    check(mt["mirror"]["emitted"] >= 1 and mt["mirror"]["ok"] is False and mt["all_ok"] is False,
          f"NEGATIVE: a wrong mirrored link fails mirror and all_ok ({mt['mirror']['emitted']})")
    check(mw and all(w["parent_later_than_child_in_stream"] and w["parent_image"] == "cmd.exe" for w in mw),
          f"the mirrored wrong link points at the later cmd.exe on the reused pid ({mw})")
    check(mt["mirror"]["children_outside_guard_in_both"]["mirror_links"] >= 1,
          "the guard-matched mirror count sees the wrong link too")
    plenty = {"cells": {"win_security/lifetime_tracked": {
        "n": 400, "precision": g.rl._rate(400, 400), "hosts": {"machine-1": 200, "machine-2": 200}}}}
    verdict = g.rl.gate(plenty, g.controls_ok(ctl))["cells"]["win_security/lifetime_tracked"]["verdict"]
    check(verdict == "fail", f"NEGATIVE: enough data on 2 machines still fails while controls are missing ({verdict})")

    # Can say no: Sysmon says the second whoami belongs to the FIRST cmd; the tracker (correctly by 4688) disagrees.
    bad = g.grade([_load(build(tmp / "wrong", wrong_truth=True))], with_controls=False)["reconstructed"]["tracker"]
    check(bad["precision"]["k"] == 7 and bad["precision"]["n"] == 8,
          f"NEGATIVE: a truth disagreement is counted wrong ({bad['precision']})")

    amb = g.pair_sysmon(_load(build(tmp / "amb", ambiguous=True))["records"])
    check(amb["ambiguous"] == 1 and amb["paired"] == 9, f"an ambiguous twin is counted, never used ({amb})")
    amb2 = g.pair_sysmon(_load(build(tmp / "amb2", ambiguous_4688=True))["records"])
    check(amb2["ambiguous"] == 2 and amb2["paired"] == 9,
          f"NEGATIVE: two 4688 claiming one Sysmon 1 are both ambiguous ({amb2})")

    # Strict precision (review F4, M3): a linked child that no Sysmon twin labels counts as wrong.
    un = g.grade([_load(build(tmp / "unl", unlabelled=True))], with_controls=False)["reconstructed"]["tracker"]
    check(un["emitted_unlabelled_counted_wrong"] == 1 and un["precision"]["k"] == un["precision"]["n"] - 1,
          f"NEGATIVE: an unlabelled emitted link counts as wrong ({un['precision']})")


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

    # Audit truth rules (review F4, M4/M5): an exited creator and a wrong parent image give no truth parent.
    ac = _load(build(tmp / "audit", audit_cases=True))["records"]
    at = g.audit_truth(ac)
    orphan = [r for r in ac if g._is(r, g.SECURITY, 4688) and g._ed(r)["NewProcessId"] == hex(0xB00)][0]
    misnamed = [r for r in ac if g._is(r, g.SECURITY, 4688) and g._ed(r)["NewProcessId"] == hex(0xC00)][0]
    check(at[g._key(orphan)] is None, "NEGATIVE: a creator pid with a 4689 before the child is no audit parent")
    check(at[g._key(misnamed)] is None, "NEGATIVE: a live creator pid with another image is no audit parent")

    # Independence of the causal truth from the key (review F1, M10): Sysmon says net1's parent is schtasks, so ws8's
    # keyed link becomes schtasks -> net1. The Security audit still says net -> net1: the link must grade as wrong.
    forged = g.grade([_load(build(tmp / "forge", forge_net1_parent=True))], with_controls=False)["causal"]
    check(forged["links_by_basis"].get("process_tree") == 1 and forged["graded"]["precision"]["value"] == 0.0,
          f"NEGATIVE: a forged ProcessGuid link is graded wrong by the audit truth ({forged['graded']['precision']})")


def test_same_process_apart(tmp: Path):
    """A same_process link says no cause: it is never listed or counted with the causal links."""
    cap = _load(build(tmp / "same"))
    real = g.rl.correlate

    def with_same(alerts):
        links, graphs = real(alerts)
        return links + [{**lk, "basis": "same_process"} for lk in links if lk.get("basis") == "process_tree"], graphs

    g.rl.correlate = with_same
    try:
        res = g.grade([cap], with_controls=False)
    finally:
        g.rl.correlate = real
    c, f = res["causal"], res["facts"]
    check(c["same_process_links"] == 1 and "same_process" not in c["links_by_basis"], f"counted apart: {c['links_by_basis']}")
    check([x["basis"] for x in f["same_process_links"]] == ["same_process"]
          and all(x["basis"] != "same_process" for x in f["causal_links"]), "listed apart from facts.causal_links")
    check("same_process links (same program, not graded): 1" in g.summary(res), g.summary(res))


def test_machines_fail_closed(tmp: Path):
    folder = build(tmp / "m")
    p, m = g._parse_capture_arg(str(folder))
    check(m == g.DEFAULT_MACHINE and p == folder, "an undeclared capture is machine-1")
    try:
        g._parse_capture_arg(f"{folder}=Bad Name")
        check(False, "NEGATIVE: an invalid machine label is refused")
    except ValueError:
        pass
    check(g.main(["--capture", f"{folder}=lab_vm", "--no-controls"]) == 2, "main refuses an invalid machine label (rc 2)")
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
    check({"labhost-a", "labuser", "labdom"} <= private,
          f"host (Computer only), account and domain names are collected ({sorted(private)[:6]})")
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
    ctl = res["reconstructed"]["controls"]
    check(ctl.get("controls_not_run") == [] and all(c in ctl for c in g.REQUIRED_CONTROLS),
          "committed result: all 12 proposal 6.3 controls ran on the real records")
    check(ctl.get("all_ok") is g.controls_ok(ctl) and "guard_off" in ctl.get("mirror", {}),
          "committed result: all_ok is what the controls say; mirror re-measured with the guard off")
    check(res["reconstructed"].get("guard_off_counterfactual", {}).get("controls", {}).get("gating") is False,
          "committed result: the guard-off control set is marked reported, not gating")
    check("facts" in res and res["facts"]["causal_links"], "committed result carries the facts the claim rows cite")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        test_format_and_integrity(tmp)
        test_truth_and_reconstructed(tmp)
        test_causal_half(tmp)
        test_same_process_apart(tmp)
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
