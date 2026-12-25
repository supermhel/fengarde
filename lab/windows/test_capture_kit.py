"""The RD1 Windows capture kit (lab/windows) yields a capture the RD1 grader can grade: a PLAN check, not a capture.

Windows Sandbox and a lab VM cannot run in CI, so this test checks the kit's DESIGN against the real grader
(eval/real/rd1_capture_grade.py: ws2 -> ws4 lineage tracker -> ws8, both gates) on SIMULATED captures built from the
same plan the kit runs (fblab-plan.json). What a real run adds (Windows' own pid allocation, timing, Defender, a second
machine) stays unproven until the owner runs the kit. The checks:

  * plan: the warm-up is longer than the grader's cold-host guard; a churn copy restarts only after the pairing window;
    every attack template is one the workload can build, undoes what it changes and names only rules that exist; the
    attacks plus the planned network storyline reach the causal bar (>= 40 links, >= 4 storylines, none above 40 %),
    also with any one attack lost;
  * PowerShell (when powershell.exe or pwsh is on PATH; else SKIP, printed): every kit script parses, and
    ``fblab-workload.ps1 -PlanOnly`` builds exactly the command lines this test grades; no cmd line passes 8191 chars;
  * reconstructed: two machines with 4689 and two without, each one kit capture: both grade cells reach n >= 300 from
    2 hosts, no host above 60 %, precision lower bound >= 0.95, and no gradable child falls in the cold-host window;
    the only thing between them and a pass is the 9 controls the grader does not run yet;
  * causal: one capture's storylines, graded per storyline, clear the n, storyline and share bars; the one reason left
    is the second basis (the grader's truth has process_tree only);
  * rules: every planned process raises exactly the rule the plan says (and the cleanup steps raise none);
  * control shapes the real-record controls need, all after the guard: a chain of >= 9 levels alerted at both ends
    only (ancestor_chain c), a child with two alerted ancestors at two depths (d), and the swap pair the twin's
    pick_swap_pairs takes (an unalerted parent with exactly one unalerted leaf child started >= 2 s after it, under a
    process that does not exit in the capture);
  * can say no: the 2026-12-10 design (churn under the capture script, no warm-up) grades as insufficient_n with
    gradable children inside the guard, and the kit's own PowerShell checks (Read-CaptureRecords /
    Get-CaptureFindings) flag it, flag a 4689 on a -NoExitAudit host and a missing 4689 on an audited one.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "eval" / "real"))

import rd1_capture_grade as g  # noqa: E402

rl, cl = g.rl, g.cl
FAILS: list = []
PLAN = json.loads((HERE / "fblab-plan.json").read_text(encoding="utf-8"))
WINDIR = "C:\\Windows"
WORK = "C:\\fb-lab\\work"
PS_EXE = WINDIR + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
CMD_EXE = WINDIR + "\\System32\\cmd.exe"
WEVT_EXE = WINDIR + "\\System32\\wevtutil.exe"
WHO_EXE = WINDIR + "\\System32\\whoami.exe"
TZ = timezone(timedelta(hours=1))
T0 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=TZ)   # in the past: ws4 drops future-dated events
SCRIPTS = sorted(HERE.rglob("*.ps1"))
#: churn units per GRADED simulated capture: 160 children each, so two machines reach n >= 300 per cell. The full plan
#: is simulated for its pacing only (test_plan_pacing): grading it would take minutes in ws4.
SIM_UNITS = 80


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def rule_ids() -> dict:
    out = {}
    for p in (ROOT / "contracts" / "rules").glob("win_*.yml"):
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.startswith("id:"):
                out[p.stem] = line.split(":", 1)[1].strip()
                break
    return out


# ---------------------------------------------------------------------------
# The plan, built the way fblab-workload.ps1 builds it
# ---------------------------------------------------------------------------
def expand(s: str, n: int) -> str:
    return s.replace("@MARKER@", f"FBLAB-S{n}").replace("@USER@", f"fblabs{n}").replace("@WORK@", WORK)


RUNS = PLAN["storylines"]["runs"]
ATTACKS = PLAN["storylines"]["attacks"]


def template_of(n: int) -> list:
    return ATTACKS[RUNS[(n - 1) % len(RUNS)]]["template"]


def rules_of(node: dict) -> list:
    r = node["rule"]
    return r if isinstance(r, list) else [r] if r else []


def links_of(tpl: list) -> int:
    """Parent/child pairs of one template that are both alerted."""
    by_id = {x["id"]: x for x in tpl}
    return sum(1 for x in tpl if x["parent"] and x["rule"] and by_id[x["parent"]]["rule"])


def links_per_attack() -> dict:
    return {a: links_of(t["template"]) * RUNS.count(a) for a, t in ATTACKS.items()}


def storyline_nodes(n: int) -> list:
    """``[{id, parent, kind, rule, exe, args}]`` for storyline n, exactly as Get-NodeLine in fblab-workload.ps1."""
    tpl = template_of(n)
    kids = defaultdict(list)
    for node in tpl:
        kids[node["parent"]].append(node)

    def line(node):
        exe = node["exe"].replace("@WORK@", WORK) if node["exe"].startswith("@WORK@") else WINDIR + "\\" + node["exe"]
        real = [k for k in kids[node["id"]] if k["kind"] != "implicit"]
        if node["kind"] == "ps":
            path = f"{WORK}\\FBLAB-S{n}-{node['id']}.ps1"
            b64 = base64.b64encode(f"& '{path}'".encode("utf-16-le")).decode()
            return exe, f"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {b64}"
        if node["kind"] == "cmd":
            a = expand(node["args"], n)
            for k in real:
                ke, ka = line(k)
                a += f" & {ke} {ka}"
            return exe, a
        return exe, expand(node["args"], n)

    def script(node):
        lines = ["$ErrorActionPreference = 'Continue'"]
        for i, k in enumerate(k for k in kids[node["id"]] if k["kind"] != "implicit"):
            if i:
                lines.append(f"Start-Sleep -Milliseconds {PLAN['storylines']['gap_ms']}")
            ke, ka = line(k)
            lines.append(f"& {ke} --% {ka}")
        return "\r\n".join(lines) + "\r\n"

    out = []
    for node in tpl:
        e, a = line(node)
        out.append({"id": node["id"], "parent": node["parent"], "kind": node["kind"], "rule": node["rule"],
                    "exe": e, "args": a, "script": script(node) if node["kind"] == "ps" else None})
    return out


def recorded_cmdline(node: dict, parent_kind) -> str:
    """The command line Windows records: PowerShell's ``& exe --% args`` quotes the path and keeps the space before the
    verbatim part; cmd runs the line as written; .NET Process.Start quotes FileName; net.exe starts ``net1`` itself."""
    if node["kind"] == "implicit":
        return node["exe"][:-4] + node["args"]
    if parent_kind == "ps":
        return f'"{node["exe"]}"  {node["args"]}'
    if parent_kind == "cmd":
        return f'{node["exe"]} {node["args"]}'
    return f'"{node["exe"]}" {node["args"]}'


def deep_chain(k: int, depth: int = None) -> dict:
    """Deep chain k as Get-DeepChain builds it: the encoded root's args and script, and per level (outermost first) the
    image and the command line Windows records (.NET quotes the root's FileName; PowerShell's ``& exe --% args`` quotes
    the path and keeps two spaces; each cmd.exe starts the next with the rest of its line as written)."""
    depth = PLAN["deep_chains"]["depth"] if depth is None else depth
    segs = [f"/d /c {CMD_EXE}"] * (depth - 3) + [f"/d /c {WEVT_EXE} cl FBLAB-K{k}-nolog"]
    path = f"{WORK}\\FBLAB-K{k}.ps1"
    b64 = base64.b64encode(f"& '{path}'".encode("utf-16-le")).decode()
    args = f"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {b64}"
    levels = [(PS_EXE, f'"{PS_EXE}" {args}'), (CMD_EXE, f'"{CMD_EXE}"  ' + " ".join(segs))]
    levels += [(CMD_EXE, f"{CMD_EXE} " + " ".join(segs[j - 1:])) for j in range(2, depth - 1)]
    levels.append((WEVT_EXE, f"{WEVT_EXE} cl FBLAB-K{k}-nolog"))
    return {"args": args, "script_path": path, "levels": levels,
            "script": f"$ErrorActionPreference = 'Continue'\r\n& {CMD_EXE} --% " + " ".join(segs) + "\r\n"}


def swap_plan(delay_ms: int = None) -> dict:
    """The swap shapes as Get-SwapPlan builds them: holder args and script, and per shape the parent's args."""
    x = PLAN["swap_shapes"]
    delay_ms = x["child_delay_ms"] if delay_ms is None else delay_ms
    holder, done, stop = (f"{WORK}\\FBLAB-X-holder.ps1", f"{WORK}\\FBLAB-X-done", f"{WORK}\\FBLAB-X-stop")
    lines, parents = ["$ErrorActionPreference = 'Continue'"], []
    for k in range(1, x["count"] + 1):
        a = f"-NoProfile -NonInteractive -Command $null='FBLAB-X{k}'; Start-Sleep -Milliseconds {delay_ms}; & {WHO_EXE}"
        parents.append({"marker": f"FBLAB-X{k}", "args": a})
        if k > 1:
            lines.append(f"Start-Sleep -Milliseconds {x['between_ms']}")
        lines.append(f"& {PS_EXE} --% {a}")
    lines.append(f"Set-Content -LiteralPath '{done}' -Value done")
    lines.append(f"$t = [Diagnostics.Stopwatch]::StartNew(); while (-not (Test-Path -LiteralPath '{stop}') -and "
                 f"$t.Elapsed.TotalSeconds -lt {x['holder_max_seconds']}) {{ Start-Sleep 2 }}")
    return {"args": f"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File {holder}", "parents": parents,
            "script": "\r\n".join(lines) + "\r\n"}


def control_shapes(records: list, alerted: set = None) -> dict:
    """What three real-record controls need, on Sysmon ProcessGuid truth, every start after the guard:
    ``longest_chain`` (starts in a row), ``alerted_ends_chain`` (the longest chain alerted at both ends and nowhere
    between: ancestor_chain c), ``two_alerted_ancestors`` (children with >= 2 alerted ancestors: d) and ``swap`` (the
    twin's pick_swap_pairs rule on real records: an unalerted parent with exactly one child, an unalerted leaf started
    >= 2 s after it by the 4688 times, under a grandparent with no exit in the capture). Without ``alerted`` the
    alert conditions are skipped (looser, for negatives)."""
    pairing = g.pair_sysmon(records)
    truth = g.sysmon_truth(records, pairing)
    t = {g._key(r): g.time_4688_ms(r) for r in records if g._is(r, g.SECURITY, 4688)}
    first = min(g.time_4688_ms(r) for r in records if r["rec"].get("Channel") == g.SECURITY)
    after = {k for k, v in t.items() if v is not None and v >= first + rl.LAG_GUARD_MS}
    par = {k: v[0] for k, v in truth.items() if v[0] is not None and k in after and v[0] in after}
    kids = defaultdict(list)
    for c, pp in par.items():
        kids[pp].append(c)
    exited = {str(g._ed(r).get("ProcessGuid") or "").upper() for r in records if g._is(r, g.SYSMON, 5)}
    guid = {k: str(g._ed(sv).get("ProcessGuid") or "").upper() for k, sv in pairing["pairs"].items()}
    tagged = alerted if alerted is not None else set()
    longest, ends = 0, 0
    for k in after:
        n, cur = 1, k
        while cur in par and n < 100:
            cur, n = par[cur], n + 1
        longest = max(longest, n)
        if alerted is not None and k in alerted:
            n, cur = 1, k
            while cur in par and n < 100:
                cur, n = par[cur], n + 1
                if cur in alerted:
                    ends = max(ends, n)
                    break
    two = None
    if alerted is not None:
        two = sum(1 for k in after if sum(1 for a in g.sysmon_chain(records, pairing, truth, k, 50) if a in alerted) >= 2)
    swap = sum(1 for pp, cs in kids.items()
               if len(cs) == 1 and not kids.get(cs[0]) and pp in par and guid.get(par[pp]) not in exited
               and pp not in tagged and cs[0] not in tagged and t[cs[0]] - t[pp] >= 2000)
    return {"longest_chain": longest, "alerted_ends_chain": ends if alerted is not None else None,
            "two_alerted_ancestors": two, "swap": swap}


# ---------------------------------------------------------------------------
# A simulated kit capture (Fluent Bit out_file lines), timed the way the kit runs
# ---------------------------------------------------------------------------
class Sim:
    def __init__(self, host: str, exit_audit: bool):
        self.host, self.exit_audit = host, exit_audit
        self.events: list = []      # (t_ms, seq, record)
        self.seq = 0
        # FIFO pid pool: a freed pid goes to the back, so pids are reused many times in a capture but never within the
        # same second (the 2026-12-10 capture: 4006 cmd.exe starts on 575 pids, no same-pid restart under 1 s). A LIFO
        # pool would reuse a pid in the same whole second, which the tracker reads as a redelivery.
        self.free = deque(0x2000 + 4 * i for i in range(160))
        self.guid = 0

    def _emit(self, t_ms: int, rec: dict):
        self.seq += 1
        self.events.append((t_ms, self.seq, rec))

    def _sec(self, eid: int, t_ms: int, data: dict) -> dict:
        at = T0 + timedelta(milliseconds=t_ms)
        return {"ProviderName": "Microsoft-Windows-Security-Auditing", "EventID": eid, "Channel": "Security",
                "Computer": self.host, "TimeCreated": at.strftime("%Y-%m-%d %H:%M:%S %z"), "EventData": data}

    def _sys(self, eid: int, t_ms: int, data: dict) -> dict:
        at = (T0 + timedelta(milliseconds=t_ms)).astimezone(timezone.utc)
        data = {"UtcTime": at.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], **data}
        return {"ProviderName": "Microsoft-Windows-Sysmon", "EventID": eid,
                "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": self.host,
                "TimeCreated": (T0 + timedelta(milliseconds=t_ms)).strftime("%Y-%m-%d %H:%M:%S %z"), "EventData": data}

    def outside(self, image: str) -> dict:
        """A process that started before Fluent Bit was reading (the capture script, a service): no records."""
        self.guid += 1
        return {"pid": self.free.popleft(), "image": image, "guid": "{AAAA%04X-0000-0000-0000-000000000000}" % self.guid}

    def start(self, t_ms: int, image: str, cmd: str, parent: dict) -> dict:
        self.guid += 1
        p = {"pid": self.free.popleft(), "image": image, "guid": "{BBBB%04X-0000-0000-0000-000000000000}" % self.guid}
        self._emit(t_ms, self._sec(4688, t_ms, {
            "SubjectUserName": "fbadmin", "SubjectDomainName": self.host, "NewProcessId": hex(p["pid"]),
            "NewProcessName": image, "ProcessId": hex(parent["pid"]), "ParentProcessName": parent["image"],
            "CommandLine": cmd, "TokenElevationType": "%%1936"}))
        self._emit(t_ms + 3, self._sys(1, t_ms + 3, {
            "ProcessGuid": p["guid"], "ProcessId": p["pid"], "Image": image, "CommandLine": cmd,
            "User": f"{self.host}\\fbadmin", "ParentProcessGuid": parent["guid"], "ParentProcessId": parent["pid"],
            "ParentImage": parent["image"]}))
        return p

    def exit(self, t_ms: int, p: dict):
        if self.exit_audit:
            self._emit(t_ms, self._sec(4689, t_ms, {"SubjectUserName": "fbadmin", "ProcessId": hex(p["pid"]),
                                                    "ProcessName": p["image"], "Status": "0x0"}))
        self._emit(t_ms + 2, self._sys(5, t_ms + 2, {"ProcessGuid": p["guid"], "ProcessId": p["pid"],
                                                     "Image": p["image"]}))
        self.free.append(p["pid"])

    def security(self, t_ms: int, eid: int, data: dict):
        self._emit(t_ms, self._sec(eid, t_ms, data))

    def sysmon(self, t_ms: int, eid: int, data: dict):
        self._emit(t_ms, self._sys(eid, t_ms, data))

    def write(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        erid = Counter()
        lines = []
        for t_ms, _s, rec in sorted(self.events, key=lambda e: (e[0], e[1])):
            erid[rec["Channel"]] += 1
            rec = {**rec, "EventRecordID": erid[rec["Channel"]]}
            ts = (T0 + timedelta(milliseconds=t_ms)).timestamp()
            lines.append(f"winevtlog.0: [{ts:.6f}, {json.dumps(rec)}]")
        body = ("\n".join(lines) + "\n").encode("utf-8")
        (folder / "records.ndjson").write_bytes(body)
        (folder / "SHA256SUMS.txt").write_text(f"{hashlib.sha256(body).hexdigest()}  records.ndjson\r\n",
                                               encoding="ascii")
        return folder


def build_capture(folder: Path, host: str, *, exit_audit: bool = True, warmup_s: int = None,
                  churn_under_capture_script: bool = False, storylines: int = None, nodes=None,
                  churn_units: int = None, depth_cycle: list = None, deep_chains: int = None, deep_depth: int = None,
                  swap_shapes: bool = True, swap_delay_ms: int = None, holder_exits: bool = False,
                  started_min: int = 0) -> tuple:
    """One kit capture: W01, the warm-up, scripted phases (children of the capture script), the workload as a fresh
    process (storylines, then churn), Z01. ``churn_under_capture_script`` + a short warm-up is the 2026-12-10 design.
    Returns (folder, the workload result the kit's PowerShell checks read)."""
    warmup_s = PLAN["guard"]["warmup_seconds"] if warmup_s is None else warmup_s
    count = len(RUNS) if storylines is None else storylines
    dc = PLAN["deep_chains"]
    n_deep = dc["count"] if deep_chains is None else deep_chains
    depth_deep = dc["depth"] if deep_depth is None else deep_depth
    sim = Sim(host, exit_audit)
    svc = sim.outside(WINDIR + "\\System32\\services.exe")
    script = sim.outside(PS_EXE)                       # the capture script: started before Fluent Bit read anything
    sim.exit(150, sim.start(100, WINDIR + "\\System32\\svchost.exe", "svchost.exe -k netsvcs", svc))   # first record
    t = 1_000
    sim.exit(t + 40, sim.start(t, CMD_EXE, f'"{CMD_EXE}" /d /c "echo FBLAB-W01>nul"', script))
    t += 3_000 + warmup_s * 1000                       # W01 seen, then the guard wait
    # scripted phases A-F (only what the checks and the rules need): children of the capture script
    for i, (img, cmd) in enumerate([(CMD_EXE, "cmd.exe /c echo FBLAB-A01 & whoami"),
                                    (WINDIR + "\\System32\\net.exe", "net user fblabuser Lb-x /add")]):
        sim.exit(t + 200, sim.start(t, img, cmd, script))
        t += 1_000
    for eid, n in ((4720, 1), (4625, 8), (4624, 2), (4648, 1), (4732, 1), (4726, 1)):
        for _ in range(n):
            sim.security(t, eid, {"TargetUserName": "fblabuser", "SubjectUserName": "fbadmin"})
            t += 50
    sim.sysmon(t, 3, {"Image": PS_EXE, "SourceIp": "127.0.0.1", "DestinationIp": "127.0.0.1", "DestinationPort": "49321"})
    sim.sysmon(t + 10, 11, {"Image": PS_EXE, "TargetFilename": WORK + "\\FBLAB-D01-notes.txt"})
    t += 5_000

    churn_parent = script
    wl_proc = sim.start(t, PS_EXE, f'"{PS_EXE}" -NoProfile -ExecutionPolicy Bypass -File "C:\\fb-in\\fblab-workload.ps1"'
                                   f' -PlanPath "C:\\fb-in\\fblab-plan.json"', script)
    if not churn_under_capture_script:
        churn_parent = wl_proc
    t += PLAN["storylines"]["between_storylines_ms"]

    # S: storylines, timed as the PowerShell runs them
    gap = PLAN["storylines"]["gap_ms"]
    stories = []

    def run(node, t0, parent_proc, parent_kind, byp):
        p = sim.start(t0, node["exe"], recorded_cmdline(node, parent_kind), parent_proc)
        for imp in [k for k in byp[node["id"]] if k["kind"] == "implicit"]:
            sim.exit(t0 + 60, sim.start(t0 + 20, imp["exe"], recorded_cmdline(imp, "net"), p))
        tt = t0 + 80
        real = [k for k in byp[node["id"]] if k["kind"] != "implicit"]
        if node["kind"] == "ps":
            tt = t0 + 400
            for i, k in enumerate(real):
                tt = run(k, tt + (gap if i else 0), p, "ps", byp) + 30
        elif node["kind"] == "cmd":
            for k in real:
                tt = run(k, t0 + 30, p, "cmd", byp) + 20
        sim.exit(tt + 20, p)
        return tt + 20

    for n in range(1, count + 1):
        nn = nodes(n) if nodes else storyline_nodes(n)
        byp = defaultdict(list)
        for x in nn:
            byp[x["parent"]].append(x)
        root = byp[None][0]
        start = t
        t = run(root, t, churn_parent if churn_under_capture_script else wl_proc, None, byp)
        stories.append({"marker": f"FBLAB-S{n}", "attack": RUNS[(n - 1) % len(RUNS)],
                        "finished": True, "start_utc": str(start), "end_utc": str(t),
                        "exit_code": 0, "nodes": [{"id": x["id"], "parent": x["parent"], "rule": x["rule"],
                                                   "exe": x["exe"]} for x in nn]})
        t += PLAN["storylines"]["between_storylines_ms"]

    # X: swap shapes under a holder that does not exit before Fluent Bit stops
    swaps = []
    if swap_shapes:
        xp = swap_plan(swap_delay_ms)
        holder = sim.start(t, PS_EXE, f'"{PS_EXE}" {xp["args"]}', churn_parent)
        t += 500
        for i, sp in enumerate(xp["parents"]):
            t += PLAN["swap_shapes"]["between_ms"] if i else 0
            pp = sim.start(t, PS_EXE, f'"{PS_EXE}"  {sp["args"]}', holder)
            delay = PLAN["swap_shapes"]["child_delay_ms"] if swap_delay_ms is None else swap_delay_ms
            c = sim.start(t + 400 + delay, WHO_EXE, f'"{WHO_EXE}"', pp)
            sim.exit(t + 500 + delay, c)
            sim.exit(t + 560 + delay, pp)
            t += 600 + delay
            swaps.append({"marker": sp["marker"], "finished": True, "holder_running": True,
                          "start_utc": str(t), "end_utc": str(t)})
        if holder_exits:
            sim.exit(t + 50, holder)
        t += PLAN["swap_shapes"]["between_ms"]

    # K: deep chains, one after another
    deep = []
    for k in range(1, n_deep + 1):
        start, parent, chain = t, churn_parent, []
        for i, (img, cmd) in enumerate(deep_chain(k, depth_deep)["levels"]):
            parent = sim.start(t + 25 * i, img, cmd, parent)
            chain.append(parent)
        for i, pr in enumerate(reversed(chain)):
            sim.exit(t + 25 * depth_deep + 10 * i, pr)
        t += 35 * depth_deep + 100
        deep.append({"marker": f"FBLAB-K{k}", "depth": depth_deep, "finished": True, "exit_code": 0,
                     "start_utc": str(start), "end_utc": str(t)})
        t += dc["between_ms"]

    # G: churn, paced exactly like the PowerShell loop (round-robin copies, min_image_gap_ms per image)
    c = PLAN["churn"]
    last: dict = {}
    cursor = {"cmd": 0, "who": 0}
    units = procs = 0
    min_gap = None
    t_end = t + c["max_seconds"] * 1000
    by_depth = Counter()
    for i in range(c["units"] if churn_units is None else churn_units):
        if t >= t_end:
            break
        cyc = depth_cycle or c["depth_cycle"]
        depth = cyc[i % len(cyc)]
        imgs = []
        for _ in range(depth - 1):
            imgs.append(f"{WORK}\\fblab-g-c{cursor['cmd'] % c['copies'] + 1:02d}.exe")
            cursor["cmd"] += 1
        imgs.append(f"{WORK}\\fblab-g-w{cursor['who'] % c['copies'] + 1:02d}.exe")
        cursor["who"] += 1
        wait = max([c["min_image_gap_ms"] - (t - last[x]) for x in imgs if x in last] + [0])
        t += wait + 1 if wait > 0 else 0
        for x in imgs:
            if x in last:
                min_gap = t - last[x] if min_gap is None else min(min_gap, t - last[x])
            last[x] = t
        chain, parent = [], churn_parent
        for k, img in enumerate(imgs):
            rest = " ".join(f"/d /c {x}" for x in imgs[k + 1:])
            cmd = (f'"{img}" {rest}'.rstrip() if k == 0 else f"{img} {rest}".rstrip())
            p = sim.start(t + 30 * k, img, cmd, parent)
            chain.append(p)
            parent = p
        for k, p in enumerate(reversed(chain)):
            sim.exit(t + 30 * depth + 15 * k, p)
        t += 30 * depth + 15 * depth + 60          # the unit's own run time, then the next start
        units += 1
        procs += depth
        by_depth[str(depth)] += 1
    sim.exit(t + 500, wl_proc)
    t += 2_000
    sim.exit(t + 40, sim.start(t, CMD_EXE, f'"{CMD_EXE}" /d /c "echo FBLAB-Z01>nul"', script))
    wl = {"storylines": stories, "swap_shapes": swaps, "deep_chains": deep, "errors": [],
          "churn": {"units": units, "processes": procs, "failed": 0, "units_by_depth": dict(by_depth),
                    "min_image_gap_ms": c["min_image_gap_ms"], "min_observed_same_image_gap_ms": min_gap}}
    sim.write(folder)
    # the metadata the storyline grader reads, as Complete-Capture and the workload write it
    started = (T0 + timedelta(minutes=started_min)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    plan = hashlib.sha256((HERE / "fblab-plan.json").read_bytes()).hexdigest().upper()
    meta = {"environment.json": {"kit_plan_sha256": plan, "simulated": True},
            "workload.json": {**wl, "started_utc": started}}
    with (folder / "SHA256SUMS.txt").open("a", encoding="ascii") as sums:
        for name, doc in meta.items():
            body = json.dumps(doc).encode()
            (folder / name).write_bytes(body)
            sums.write(f"{hashlib.sha256(body).hexdigest()}  {name}\n")
    (folder / "DONE.txt").write_text("simulated\n", encoding="ascii")
    return folder, wl


# ---------------------------------------------------------------------------
# PowerShell side (optional: SKIP when no PowerShell is on PATH)
# ---------------------------------------------------------------------------
def powershell():
    for name in ("powershell.exe", "powershell", "pwsh"):
        p = shutil.which(name)
        if p:
            return p
    return None


def ps_run(ps: str, args: list, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


PS_PARSE = r"""
$bad = 0
foreach ($f in $args) { $t = $null; $e = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e)
  foreach ($x in $e) { $bad++; Write-Output ("{0}:{1}: {2}" -f $f, $x.Extent.StartLineNumber, $x.Message) } }
if ($bad) { exit 1 }
"""

# The workload's own Wait-Clock with a Start-Sleep that always wakes 14 ms early, as Windows did in the first recording.
PS_WAIT = r"""
param([string]$Workload)
$t = $null; $e = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Workload, [ref]$t, [ref]$e)
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $n.Name -eq 'Wait-Clock' }, $true)
. ([scriptblock]::Create($fn.Extent.Text))
$clock = [pscustomobject]@{ ElapsedMilliseconds = 1000 }; $script:naps = 0
function Start-Sleep([int]$Milliseconds) { $script:naps++; $clock.ElapsedMilliseconds += [Math]::Max(1, $Milliseconds - 14) }
Wait-Clock $clock 4200; $a = $clock.ElapsedMilliseconds; $n = $script:naps
Wait-Clock $clock 100
"$a $n $($script:naps - $n)"
"""

PS_CHECKS = r"""
param([string]$Kit, [string]$Records, [string]$Workload, [string]$Tmp, [int]$Audit)
$lab = $Tmp; $work = Join-Path $Tmp 'work'; $rec = Join-Path $Tmp 'out'; $outD = Join-Path $Tmp 'o'
$cfgDir = $Kit; $labUser = 'fblabuser'; $ExitAudit = [bool]$Audit
. (Join-Path $Kit 'fblab-common.ps1')
$f = Read-CaptureRecords $Records ''
$wl = Get-Content -LiteralPath $Workload -Raw | ConvertFrom-Json
$found = Get-CaptureFindings $f $wl
[ordered]@{ problems = @($problems); storylines = $found.storylines; swap_shapes = $found.swap_shapes; deep_chains = $found.deep_chains
  churn_records = $f.churn
  offset = $found.workload_start_after_first_security_record_s } | ConvertTo-Json -Depth 6
"""


def ps_checks(ps: str, tmp: Path, folder: Path, wl: dict, audit: bool) -> dict:
    work = tmp / f"ps-{folder.name}-{int(audit)}"
    work.mkdir(parents=True, exist_ok=True)
    (work / "wl.json").write_text(json.dumps(wl), encoding="utf-8")
    script = work / "checks.ps1"
    script.write_text(PS_CHECKS, encoding="utf-8")
    r = ps_run(ps, ["-File", str(script), "-Kit", str(HERE), "-Records", str(folder / "records.ndjson"),
                    "-Workload", str(work / "wl.json"), "-Tmp", str(work), "-Audit", "1" if audit else "0"])
    if r.returncode != 0:
        FAILS.append(f"PowerShell checks did not run: {r.stderr[-800:]}")
        return {"problems": ["<did not run>"]}
    out = json.loads(r.stdout)
    out["problems"] = [p for p in (out.get("problems") or []) if p]
    return out


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def check_template(attack: str, tpl: list, rules: dict, run_lab: str, workload: str):
    """The shape the workload can build, and every change the tree makes is taken back."""
    ids = [x["id"] for x in tpl]
    by_id = {x["id"]: x for x in tpl}
    check(len(ids) == len(by_id) and sum(1 for x in tpl if x["parent"] is None) == 1, f"{attack}: unique ids, one root")
    check(all(x["parent"] is None or x["parent"] in ids for x in tpl), f"{attack}: every parent exists")
    check(all(" " not in x["exe"] for x in tpl), f"{attack}: no image path has a space (nothing needs quoting)")
    kids = Counter(x["parent"] for x in tpl if x["kind"] != "implicit")
    for x in tpl:
        name, args = f"{attack}/{x['id']}", x.get("args", "")
        check(kids[x["id"]] <= (1 if x["kind"] == "cmd" else 99 if x["kind"] == "ps" else 0), f"{name}: child count")
        # a second chaining cmd level would be run by the outer cmd.exe, not by the inner one
        check(not (x["kind"] == "cmd" and x["parent"] and by_id[x["parent"]]["kind"] == "cmd"), f"{name}: cmd under cmd")
        check(all(r in rules for r in rules_of(x)), f"{name}: every rule the plan names exists")
        check(all(u == "http://127.0.0.1:1/" for u in re.findall(r"\w+://[^/ ]*/?", args)),
              f"{name}: the only address is a closed loopback port ({args})")
        if x["exe"].startswith("@WORK@"):
            check(x["exe"].startswith("@WORK@\\FBLAB-app\\") and x.get("copy_of") == "System32\\cmd.exe"
                  and "Remove-Item -LiteralPath $appDir" in workload and '"$work\\FBLAB-app"' in run_lab,
                  f"{name}: a program copy is in the folder the workload and -Undo remove")
        made = re.search(r"(?:/create /tn |^create )@MARKER@-(task|svc)(\d*)", args)
        if made:
            kind, k = made.groups()
            gone = f"/delete /tn @MARKER@-{kind}{k} /f" if kind == "task" else f"delete @MARKER@-{kind}{k}"
            check(any(y.get("args") == gone for y in tpl) and f'"FBLAB-S$n-{kind}$k"' in run_lab
                  and (not k or f"'{k}'" in run_lab), f"{name}: deleted by the tree and by -Undo")
        if x["exe"].endswith("\\net.exe") and " /add" in args:
            check(any(y.get("args") == "user @USER@ /delete" for y in tpl), f"{name}: the account is deleted")


def test_plan_static():
    gd = PLAN["guard"]
    check(gd["lag_guard_seconds"] * 1000 == rl.LAG_GUARD_MS, "the plan's guard is the tracker's LAG_GUARD_MS")
    check(gd["warmup_seconds"] >= gd["warmup_minimum_seconds"] > gd["lag_guard_seconds"],
          f"warm-up {gd['warmup_seconds']} s >= minimum {gd['warmup_minimum_seconds']} s > guard {gd['lag_guard_seconds']} s")
    # The pairing accepts a Sysmon time in [t - 1 s, t + 2 s) of the 4688's whole second: a same-image restart on a
    # reused pid must come later than that, with room for clock skew between the two channels.
    floor = 2 * g.PAIR_WINDOW_MS + 1000
    check(PLAN["churn"]["min_image_gap_ms"] >= floor and PLAN["storylines"]["gap_ms"] >= floor,
          f"churn and storyline gaps >= {floor} ms ({PLAN['churn']['min_image_gap_ms']}, {PLAN['storylines']['gap_ms']})")
    rules = rule_ids()
    check(PLAN["storylines"]["gap_ms"] >= floor and set(RUNS) == set(ATTACKS), "every run names a template, each is run")
    run_lab = (HERE / "run-lab.ps1").read_text(encoding="utf-8")
    workload = (HERE / "fblab-workload.ps1").read_text(encoding="utf-8")
    for attack, t in ATTACKS.items():
        check_template(attack, t["template"], rules, run_lab, workload)
    check(len({tuple(sorted((x["exe"], x["parent"] or "") for x in t["template"])) for t in ATTACKS.values()}) == len(ATTACKS),
          "no two attacks are the same process tree")
    # the causal bars with the 24 links of the planned network capture as one more storyline
    links = {**links_per_attack(), "network": 24}
    for lost in (None, *ATTACKS):
        left = {k: v for k, v in links.items() if k != lost}
        total = sum(left.values())
        check(len(left) >= cl.MIN_STORYLINES and total >= cl.MIN_GRADABLE_LINKS
              and max(left.values()) / total <= cl.MAX_STORYLINE_SHARE,
              f"the causal bars hold with {lost or 'no'} storyline lost ({left})")
    check(PLAN["storylines"]["attacks_minimum"] + 1 >= cl.MIN_STORYLINES, "the kit asks for enough complete attacks")
    check(PLAN["churn"]["units_minimum"] * 2 >= rl.MIN_N, "two captures at the minimum reach the reconstructed n")
    check(PLAN["deep_chains"]["count"] >= 1 and PLAN["deep_chains"]["depth"] >= 9, "a deep chain of >= 9 levels")
    check(PLAN["swap_shapes"]["count"] >= 1 and PLAN["swap_shapes"]["child_delay_ms"] >= 2500,
          "a swap shape whose child starts >= 2.5 s after its parent (>= 2 s at whole-second 4688 times)")


def test_powershell(ps):
    if ps is None:
        print("SKIP: no PowerShell on PATH: the kit scripts were not parsed and the plan was built in Python only")
        return
    parse = Path(tempfile.mkdtemp()) / "parse.ps1"
    parse.write_text(PS_PARSE, encoding="utf-8")
    r = ps_run(ps, ["-File", str(parse), *[str(p) for p in SCRIPTS]])
    shutil.rmtree(parse.parent, ignore_errors=True)
    check(r.returncode == 0, f"every kit script parses: {r.stdout.strip()[:600]} {r.stderr.strip()[:300]}")
    r = ps_run(ps, ["-File", str(HERE / "fblab-workload.ps1"), "-PlanOnly", "-PlanPath", str(HERE / "fblab-plan.json"),
                    "-WindowsDir", WINDIR, "-WorkDir", WORK])
    if r.returncode != 0:
        FAILS.append(f"fblab-workload.ps1 -PlanOnly failed: {r.stderr[-600:]}")
        return
    got = json.loads(r.stdout)
    check([s["attack"] for s in got["storylines"]] == RUNS, "-PlanOnly plans the plan's runs, each with its attack")
    for s in got["storylines"]:
        n = int(s["marker"].rsplit("S", 1)[1])
        mine = {x["id"]: (x["exe"], x["args"]) for x in storyline_nodes(n)}
        theirs = {x["id"]: (x["exe"], x["args"]) for x in s["nodes"]}
        check(mine == theirs, f"{s['marker']}: PowerShell and this test build the same command lines")
        check(len(s["root_exe"]) + len(s["root_args"]) + 3 < 8191, f"{s['marker']}: the root cmd line fits cmd.exe")
        for x in s["nodes"]:
            if x["kind"] == "ps":
                body = base64.b64decode(x["args"].rsplit(" ", 1)[1]).decode("utf-16-le")
                check(body == f"& '{x['script_path']}'", f"{s['marker']}/{x['id']}: the payload only runs its script")
    for s in got["storylines"]:
        n = int(s["marker"].rsplit("S", 1)[1])
        mine = {x["id"]: x["script"] for x in storyline_nodes(n) if x["kind"] == "ps"}
        theirs = {x["id"]: x["script"] for x in s["nodes"] if x["kind"] == "ps"}
        check(mine == theirs, f"{s['marker']}: PowerShell and this test write the same ps node scripts")
    deep = got.get("deep_chains") or []
    check(len(deep) == PLAN["deep_chains"]["count"], "-PlanOnly plans the deep chains")
    for i, d in enumerate(deep, 1):
        m = deep_chain(i)
        check(d["exe"] == PS_EXE and d["args"] == m["args"] and d["script"] == m["script"] and d["marker"] == f"FBLAB-K{i}",
              f"FBLAB-K{i}: PowerShell and this test build the same deep chain")
    xs, mx = got.get("swap") or {}, swap_plan()
    check(xs.get("exe") == PS_EXE and xs.get("args") == mx["args"] and xs.get("script") == mx["script"]
          and [x["args"] for x in xs.get("parents") or []] == [x["args"] for x in mx["parents"]],
          "PowerShell and this test build the same swap shapes")
    u = got["churn_units_sample"]
    check([x["depth"] for x in u[:6]] == [1, 2, 3, 1, 2, 3] and u[0]["exe"].endswith("fblab-g-w01.exe")
          and u[1]["args"].endswith("fblab-g-w02.exe"), "-PlanOnly churn units: depth 1-3, round-robin copies")


def _rules_by_record(run_result) -> dict:
    """{record key: set of rule ids} from one run's alerts."""
    out = defaultdict(set)
    for a in run_result["alerts"]:
        k = g._key_of_event((a.get("event_ids") or [None])[0])
        if k is not None:
            out[k].add(a.get("rule_id"))
    return out


def _parent_kind(x, n):
    tpl = {k["id"]: k for k in template_of(n)}
    if x["parent"] is None:
        return None
    return "net" if x["kind"] == "implicit" else tpl[x["parent"]]["kind"]


def storyline_of(records: list, audit: dict) -> dict:
    """{4688 key: FBLAB-S<n>} by walking the Security audit truth up to a storyline root (what a grader split needs)."""
    roots = {}
    for r in records:
        if g._is(r, g.SECURITY, 4688):
            cmd = str(g._ed(r).get("CommandLine") or "")
            if "storyline root" in cmd:
                roots[g._key(r)] = cmd.split("echo ", 1)[1].split(" ", 1)[0]
    out = {}
    for k in audit:
        cur, hops = k, 0
        while cur is not None and cur not in roots and hops < 20:
            cur, hops = audit.get(cur), hops + 1
        if cur in roots:
            out[k] = roots[cur]
    return out


def test_wait_clock(tmp: Path, ps):
    """The first recording (2026-12-25) restarted a copy after 3186 ms, because one Start-Sleep ended early."""
    if ps is None:
        print("SKIP: no PowerShell on PATH: Wait-Clock was not run")
        return
    (tmp / "wait.ps1").write_text(PS_WAIT, encoding="utf-8")
    r = ps_run(ps, ["-File", str(tmp / "wait.ps1"), "-Workload", str(HERE / "fblab-workload.ps1")])
    at, naps, late = (r.stdout.split() + ["0", "0", "0"])[:3]
    check(int(at) >= 4200 and int(naps) > 1, f"a sleep that ends early is repeated until the pause is over ({r.stdout!r})")
    check(r.returncode == 0 and late == "0", f"no sleep when the pause is already over ({r.stdout!r} {r.stderr[-300:]!r})")


def test_plan_pacing(tmp: Path):
    """The FULL plan (not graded: too slow for the fast tier) fits its own time box at the simulated unit duration."""
    _folder, wl = build_capture(tmp / "full", "KITHOST-F")
    c, p = wl["churn"], PLAN["churn"]
    check(c["units"] == p["units"] and c["processes"] == 2 * p["units"],
          f"the full plan runs all {p['units']} churn units within {p['max_seconds']} s ({c})")
    check(c["min_observed_same_image_gap_ms"] >= p["min_image_gap_ms"], f"no copy restarts early ({c})")


def test_captures(tmp: Path, ps):
    """Four simulated kit captures (2 machines x with / without 4689), SIM_UNITS churn units each."""
    specs = (("KITHOST-A", "machine-1", True), ("KITHOST-B", "machine-2", True),
             ("KITHOST-C", "machine-1", False), ("KITHOST-D", "machine-2", False))
    caps, wls, folders = [], [], []
    for i, (host, machine, audit) in enumerate(specs):
        folder, wl = build_capture(tmp / f"cap{i}", host, exit_audit=audit, churn_units=SIM_UNITS)
        caps.append(g.load_capture(folder, i, machine))
        wls.append(wl)
        folders.append(folder)
    res = g.grade(caps, with_controls=False)
    t = res["reconstructed"]["tracker"]
    check(res["pairing"]["ambiguous"] == 0 and res["pairing"]["unpaired"] == 0,
          f"every simulated 4688 pairs one to one ({res['pairing']})")
    check(t["gradable_in_cold_host_window"] == 0, f"no gradable child inside the guard ({t['gradable_in_cold_host_window']})")
    check(t["gradable"] >= 0.9 * t["children"], f"most children are gradable ({t['gradable']} of {t['children']})")
    for cell, c in res["reconstructed"]["gate"]["cells"].items():
        check(not c["reasons"], f"{cell}: n, hosts and share bars met ({c})")
        check(c["n"] >= rl.MIN_N and c["hosts"] == 2 and (c["precision_lb"] or 0) >= rl.MIN_PRECISION_LB,
              f"{cell}: n {c['n']}, 2 hosts, precision lower bound {c['precision_lb']}")
        check(c["failures"] == ["a gating control did not behave as stated"],
              f"{cell}: only the controls the grader does not run yet stand between it and a pass ({c['failures']})")
    check(any("storylines contributing 1" in x for x in res["causal"]["gate"]["reasons"]),
          "rd1_capture_grade grades all captures as ONE storyline (eval/real/storyline_gate.py makes the split)")

    # One causal run on capture 0: the rules each planned process raises, and the gate per storyline.
    cap = caps[:1]
    records = cap[0]["records"]
    full = g.run(cap, g.every_record, label="kit-causal")
    ids = rule_ids()
    by_rec = _rules_by_record(full)
    seen = Counter()
    for r in records:
        if not g._is(r, g.SECURITY, 4688):
            continue
        cmd = str(g._ed(r).get("CommandLine") or "")
        for n in range(1, len(RUNS) + 1):
            for x in storyline_nodes(n):
                if cmd == recorded_cmdline(x, _parent_kind(x, n)):
                    want = {ids[r] for r in rules_of(x)}
                    got = {rid for rid in by_rec.get(g._key(r), set()) if rid in ids.values()}
                    check(got == want, f"S{n}/{x['id']}: rules {sorted(got)} == planned {sorted(want)}")
                    seen[(n, x["id"])] += 1
    check(len(seen) == sum(len(template_of(n)) for n in range(1, len(RUNS) + 1)),
          f"every planned process was found in the simulated capture ({len(seen)})")
    # deep chains: a rule at both ends only; swap shapes and their holder: no rule
    want = {}
    for k in range(1, PLAN["deep_chains"]["count"] + 1):
        lv = deep_chain(k)["levels"]
        for i, (_img, cmd) in enumerate(lv):
            want[cmd] = ({ids["win_powershell_encoded_command"]} if i == 0 else
                         {ids["win_event_log_cleared_cmdline"]} if i == len(lv) - 1 else set())
    xp = swap_plan()
    want[f'"{PS_EXE}" {xp["args"]}'] = set()
    for sp in xp["parents"]:
        want[f'"{PS_EXE}"  {sp["args"]}'] = set()
    want[f'"{WHO_EXE}"'] = set()
    found = Counter()
    for r in records:
        cmd = str(g._ed(r).get("CommandLine") or "") if g._is(r, g.SECURITY, 4688) else None
        if cmd in want:
            got = {rid for rid in by_rec.get(g._key(r), set()) if rid in ids.values()}
            check(got == want[cmd], f"{cmd[:70]}...: rules {sorted(got)} == planned {sorted(want[cmd])}")
            found[cmd] += 1
    check(len(found) == len(want), f"every deep chain level and swap process was found ({len(found)} of {len(want)})")

    pairing = g.pair_sysmon(records)
    links, _graphs = rl.correlate(full["alerts"])
    items = g.causal_items(records, pairing, full["alerts"])
    audit = g.audit_truth(records)
    truth = g.causal_truth_links(items, audit)
    story = storyline_of(records, audit)

    def sl(step):
        if not step or not step.startswith("proc:"):
            return None
        _, c, line = step.split(":")
        return story.get((int(c), int(line)))

    step_of_event = {e: it["step"] for it in items for e in it["alert"].get("event_ids") or []}
    results = []
    for n in range(1, len(RUNS) + 1):
        name = f"FBLAB-S{n}"
        its = [it for it in items if sl(it["step"]) == name]
        tr = [lk for lk in truth if sl(lk["to"]) == name]
        em = [lk for lk in links if sl(step_of_event.get(lk.get("from_event_id"))) == name
              and sl(step_of_event.get(lk.get("to_event_id"))) == name]
        results.append(cl.grade_storyline(name, em, tr, its))
    for r in results:
        want_links = links_of(template_of(int(r["storyline"].rsplit("S", 1)[1])))
        check(r["n_gradable"] == want_links and r["matched"] == r["n_gradable"]
              and r["precision"]["value"] == 1.0,
              f"{r['storyline']}: {r['n_gradable']} gradable links, {r['matched']} matched, precision {r['precision']}")
    by_attack = defaultdict(list)
    for r in results:
        by_attack[RUNS[int(r["storyline"].rsplit("S", 1)[1]) - 1]].append(r)
    gate = cl.gate([{**cl.combine(rs), "storyline": a} for a, rs in by_attack.items()])
    check(gate["reasons"] == [f"bases with >= {cl.MIN_PER_BASIS} gradable links: 1 < {cl.MIN_BASES}"],
          f"one capture clears the n, storyline and share bars; only the second basis is left ({gate['reasons']})")

    # The shapes three real-record controls need (ancestor_chain c and d, swap), after the guard.
    alerted = {k for k, v in by_rec.items() if any(rid in ids.values() for rid in v)}
    sh = control_shapes(records, alerted)
    n = len(RUNS)
    check((sh["alerted_ends_chain"] or 0) >= 9, f"a chain of >= 9 levels alerted at both ends only ({sh})")
    check((sh["two_alerted_ancestors"] or 0) >= n, f"children with two alerted ancestors at two depths ({sh})")
    check(sh["swap"] >= PLAN["swap_shapes"]["count"], f"swap pairs as the twin's picker takes them ({sh})")


def test_kit_checks(tmp: Path, ps):
    """The kit's own PowerShell checks (Read-CaptureRecords, Get-CaptureFindings in fblab-common.ps1) on full-size
    simulated captures: a good one passes, and each broken promise is flagged."""
    full, full_wl = build_capture(tmp / "full-a", "KITHOST-A")
    noexit, ne_wl = build_capture(tmp / "full-c", "KITHOST-C", exit_audit=False)
    if ps is None:
        print("SKIP: no PowerShell on PATH: the kit's own record checks (fblab-common.ps1) were not run")
        return
    out = ps_checks(ps, tmp, full, full_wl, True)
    check(out["problems"] == [], f"the kit's checks pass a good capture ({out['problems']})")
    check(all(s and s["ok"] and s["sysmon_tree"] == s["planned"] for s in out.get("storylines") or [None]),
          f"the kit's checks find every storyline process under its root ({out.get('storylines')})")
    check((out.get("offset") or 0) > PLAN["guard"]["lag_guard_seconds"], f"workload offset {out.get('offset')} s")
    check(len(out.get("swap_shapes") or []) == PLAN["swap_shapes"]["count"] and all(x["ok"] for x in out["swap_shapes"]),
          f"the kit's checks find every swap shape ({out.get('swap_shapes')})")
    check(len(out.get("deep_chains") or []) == PLAN["deep_chains"]["count"]
          and all(d["ok"] and d["sysmon_levels"] == PLAN["deep_chains"]["depth"] for d in out["deep_chains"]),
          f"the kit's checks find every deep chain level ({out.get('deep_chains')})")
    out = ps_checks(ps, tmp, full, full_wl, False)
    check(any("-NoExitAudit, yet" in p for p in out["problems"]), "NEGATIVE: 4689 on a -NoExitAudit host is flagged")
    out = ps_checks(ps, tmp, noexit, ne_wl, False)
    check(out["problems"] == [], f"a -NoExitAudit capture passes without 4689 ({out['problems']})")
    out = ps_checks(ps, tmp, noexit, ne_wl, True)
    check(any("Security 4689" in p for p in out["problems"]), "NEGATIVE: a missing 4689 on an audited host is flagged")
    broken = dict(full_wl, churn=dict(full_wl["churn"], processes=full_wl["churn"]["processes"] + 5))
    out = ps_checks(ps, tmp, full, broken, True)
    check(any("churn records are missing" in p for p in out["problems"]), "NEGATIVE: missing churn records are flagged")
    short, short_wl = build_capture(tmp / "neg-short", "KITHOST-A", deep_depth=5, churn_units=10)
    out = ps_checks(ps, tmp, short, short_wl, True)
    check(any(p.startswith("deep chain FBLAB-K1:") for p in out["problems"]), "NEGATIVE: a short deep chain is flagged")
    quick, quick_wl = build_capture(tmp / "neg-quick", "KITHOST-A", swap_delay_ms=500, churn_units=10)
    out = ps_checks(ps, tmp, quick, quick_wl, True)
    check(any("less than 2 s" in p for p in out["problems"]), "NEGATIVE: a swap child started too soon is flagged")
    gone, gone_wl = build_capture(tmp / "neg-gone", "KITHOST-A", holder_exits=True, churn_units=10)
    out = ps_checks(ps, tmp, gone, gone_wl, True)
    check(any("holder exited" in p for p in out["problems"]), "NEGATIVE: a holder that exits in the capture is flagged")
    reused = copy_with_moved_starts(full, tmp / "neg-reused", ("FBLAB-S1 storyline root", "FBLAB-K1-nolog"))
    out = ps_checks(ps, tmp, reused, full_wl, True)
    for want in ("storyline FBLAB-S1:", "deep chain FBLAB-K1:"):
        check(any(p.startswith(want) for p in out["problems"]),
              f"NEGATIVE: {want} a start of the same process number and program at another time does not count")


def copy_with_moved_starts(src: Path, dst: Path, needles: tuple) -> Path:
    """The capture with one 4688 per needle moved two minutes later: the planned start is missing, and the only start
    with its process number and program is another one in time."""
    dst.mkdir(parents=True, exist_ok=True)
    lines, left = [], list(needles)
    for line in (src / "records.ndjson").read_text(encoding="utf-8").splitlines():
        cut = line.index(": [") + 2
        ts, rec = json.loads(line[cut:])
        cmd = str((rec.get("EventData") or {}).get("CommandLine") or "")
        hit = next((n for n in left if rec.get("EventID") == 4688 and n in cmd), None)
        if hit:
            left.remove(hit)
            at = datetime.strptime(rec["TimeCreated"], "%Y-%m-%d %H:%M:%S %z") + timedelta(minutes=2)
            rec["TimeCreated"] = at.strftime("%Y-%m-%d %H:%M:%S %z")
        lines.append(line[:cut] + json.dumps([ts, rec]))
    check(not left, f"the capture has a 4688 for each of {needles} (missing: {left})")
    (dst / "records.ndjson").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return dst


def test_can_say_no(tmp: Path, ps):
    # The 2026-12-10 design: no storylines, depth-1 churn under the capture script (started before Fluent Bit read).
    old, _old_wl = build_capture(tmp / "old", "KITHOST-A", warmup_s=10, churn_under_capture_script=True,
                                 churn_units=SIM_UNITS, storylines=0, depth_cycle=[1], deep_chains=0)
    res = g.grade([g.load_capture(old, 0, "machine-1")], with_controls=False)
    t = res["reconstructed"]["tracker"]
    check(t["gradable"] < 0.1 * t["children"] and t["emitted"] < 10,
          f"NEGATIVE: churn under the capture script is not gradable ({t['gradable']} of {t['children']}, "
          f"{t['emitted']} links)")
    check(all(c["verdict"] == "insufficient_n" for c in res["reconstructed"]["gate"]["cells"].values()),
          "NEGATIVE: the 2026-12-10 design grades insufficient_n")
    sh = control_shapes(g.load_capture(old, 0, "machine-1")["records"])
    check(sh["longest_chain"] < 9 and sh["swap"] == 0,
          f"NEGATIVE: the 2026-12-10 design has no deep chain and no swap pair ({sh})")
    flat, _ = build_capture(tmp / "flat", "KITHOST-A", churn_units=10, deep_chains=0, swap_shapes=False)
    sh = control_shapes(g.load_capture(flat, 0, "machine-1")["records"])
    check(sh["longest_chain"] < 9 and sh["swap"] == 0,
          f"NEGATIVE: without deep chains and swap shapes neither shape is there, even counted loosely ({sh})")
    gone, _ = build_capture(tmp / "gone", "KITHOST-A", churn_units=10, holder_exits=True)
    sh = control_shapes(g.load_capture(gone, 0, "machine-1")["records"])
    check(sh["swap"] == 0, f"NEGATIVE: a holder that exits in the capture gives no swap pair ({sh})")
    # The kit's design with the warm-up cut to 10 s: the workload starts inside the cold-host guard.
    early, early_wl = build_capture(tmp / "early", "KITHOST-A", warmup_s=10, churn_units=SIM_UNITS)
    t = g.grade([g.load_capture(early, 0, "machine-1")], with_controls=False)["reconstructed"]["tracker"]
    check(t["gradable_in_cold_host_window"] > 0,
          f"NEGATIVE: a 10 s warm-up leaves gradable children inside the guard ({t['gradable_in_cold_host_window']})")
    if ps is not None:
        out = ps_checks(ps, tmp, early, early_wl, True)
        check(any("cold-host guard" in p for p in out["problems"]),
              f"NEGATIVE: the kit flags a workload inside the guard ({out['problems']})")


if __name__ == "__main__":
    os.environ.setdefault("BUS_BACKEND", "memory")
    ps = powershell()
    test_plan_static()
    test_powershell(ps)
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        test_wait_clock(tmp, ps)
        test_plan_pacing(tmp)
        test_captures(tmp, ps)
        test_kit_checks(tmp, ps)
        test_can_say_no(tmp, ps)
    if FAILS:
        for f in FAILS:
            print("FAIL:", f.encode("ascii", "replace").decode())
        sys.exit(1)
    print(f"[OK] RD1 capture kit plan: warm-up past the guard, unambiguous pairing, both reconstructed cells reach n "
          f"from 2 hosts on simulated kit captures (controls left), {len(RUNS)} runs of {len(ATTACKS)} attacks clear the "
          f"causal n/storyline/share bars (second basis left), every planned rule fires; old design and kit checks say no"
          f"{'' if ps else ' (PowerShell parts SKIPPED: none on PATH)'}")
