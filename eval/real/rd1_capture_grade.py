#!/usr/bin/env python3
"""rd1_capture_grade -- grade a REAL RD1 Windows capture through FENGARDE's reconstructed-link and causal-link gates.

INPUT
    One or more RD1 capture folders written by ``lab/windows/sandbox/sandbox-capture.ps1`` (or ``run-lab.ps1``):
    ``records.ndjson`` (Fluent Bit ``out_file`` text, one ``<tag>: [<ts>, {record}]`` per line, winevtlog with
    ``Event_Data_As_Map true``) and ``SHA256SUMS.txt``. Captures stay LOCAL: they hold the throwaway computer name,
    account names and SIDs, and nothing from them is committed. Only this tool, its test and the AGGREGATE output
    (counts, rates, Wilson intervals, file hashes, process image basenames) go into the repo. ``scrub_findings``
    refuses an output that contains any value of the capture's ``Computer`` field or of the identity fields listed in
    ``_PRIVATE_FIELDS`` (accounts, domains, SIDs, addresses, host names, GUIDs). It is a deny-list over those fields,
    not a proof that no other field value can leak; hand-written docs are not scrubbed by it.

WHAT IS GRADED
    reconstructed (ADR-012 S13, proposal 6.1 / 6.4)
        System under test: ws2 (fluentbit-winevtlog adapter -> windows_eventlog parser) -> ws4 ``Detector`` (lineage
        tracker) -> ws8, fed the Security channel ONLY, in the order Fluent Bit wrote it. Every Sysmon record is
        removed first (twin circularity rule: the truth source never reaches the system under test).
        Truth (proposal 6.1): each 4688 is paired with its Sysmon 1 twin by ``(host, pid, image, |dt| <= 1 s)``;
        only one-to-one pairs count, ambiguous and unpaired records are counted and reported. The truth parent of a
        4688 child is the 4688 twin of the Sysmon process whose ``ProcessGuid`` equals the child twin's
        ``ParentProcessGuid``. Metrics per grade (``lifetime_tracked`` / ``lifetime_untracked``): precision =
        correct / emitted, STRICT (an emitted link whose child or parent cannot be labelled counts as wrong, so an
        unlabelled link can never lift the lower bound), recall = correct / gradable (truth parent's 4688 in the
        stream), coverage = children with a link / all 4688 children; Wilson 95 % intervals. The verdict is
        ``reconstructed_links.gate`` unchanged (n >= 300, >= 2 hosts, no host above 60 %, Wilson LB >= 0.95).
    causal (ADR-012 section 3)
        System under test: the same pipeline fed EVERY record (Security + Sysmon), sender identified by a per-capture
        ingest token (scope observed). ws8's ``links[]`` are graded by ``causal_links.grade_storyline`` and
        ``causal_links.gate`` unchanged. Truth must not come from the key under test (ProcessGuid), so it comes from
        the Security audit trail in EXACT record order (``EventRecordID``, finer than the whole-second times): the
        parent of 4688 C is the latest earlier 4688 on C's host whose ``NewProcessId`` equals C's creator
        ``ProcessId``, with no 4689 for that pid in between and the same image as C's ``ParentProcessName``;
        otherwise C has no truth parent. An alert maps to a "step" = its process (a Sysmon 1 alert through its
        unique 4688 twin; an unpaired Sysmon 1 or a non-process event is its own step and has no truth link). Known
        choice, strict: a keyed link from a process to a later Sysmon 3/5/11 event of a process is graded as a false
        link, because such an event is its own step. The sender token is stamped by this harness as the twin does
        (scope observed); ws1 is not in the path.

HOSTS (proposal 6.4, owner amendment): a host is a distinct machine or OS install; several sandbox runs on one machine
count as ONE host. The computer name inside a capture cannot tell (every sandbox run gets a fresh one), so the machine
is DECLARED per capture (``--capture DIR=MACHINE``). An undeclared capture is put on machine ``machine-1``: by default
every capture counts as the same machine (fail closed, never an inflated host count).

CONTROLS on real data: all 12 raw controls of proposal 6.3, each with the twin's bar unchanged (``controls``):
``shift_1h``, ``mirror`` (times reversed per host and delivered in that order: emitted links <= 5 % of baseline; also on
the children outside the cold-host window in BOTH runs, and re-measured with the guard off on both sides, a baseline the
guard does not suppress: ``ok`` needs both), ``drop_exits``, ``swap``, ``pid_shuffle``, ``pid_compress``,
``drop_parent_starts``, ``arrival_jitter`` (reported), ``state_loss``, ``clock_step``, ``cross_host`` and
``ancestor_chain``. A control whose bar needs something the capture does not hold (a cell with n >= 300, a chain to
break, a pair to swap, a baseline link for ``pid_shuffle``, a baseline link inside the restart window for
``state_loss``, a baseline link straddling the step for ``clock_step``, any link for ``drop_exits``) is NOT ok: it ran
and could not be exercised, which is never a pass (the twin's bars plus this requirement). The whole set also runs on
the guard-off counterfactual (``guard_off_counterfactual``, reported only, state_loss not applicable).

Usage::

    python eval/real/rd1_capture_grade.py --capture C:/fb-lab/captures/run-20261210-173415=machine-1 \
        --out eval/real/rd1-grade-2026-12-10.json

Deterministic: no wall clock, no randomness; the output is a pure function of the capture bytes and the code.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[2]
for _p in (str(ROOT / "eval" / "twin"), str(ROOT / "services")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault("BUS_BACKEND", "memory")

import causal_links as cl  # noqa: E402
import reconstructed_links as rl  # noqa: E402

SCHEMA = "fengarde.rd1-capture-grade/1"
SECURITY = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
#: |dt| <= 1 s between the Sysmon time (ms) and the 4688 time. Fluent Bit prints the 4688 in WHOLE seconds, so its real
#: time lies in [t, t + 1 s): the pair test accepts a Sysmon time in [t - 1 s, t + 2 s) (both floored to the second and
#: compared within 1 s), i.e. every Sysmon time within 1 s of SOME instant of the 4688's second (review F8 on PR #321).
PAIR_WINDOW_MS = 1_000
SHIPPER = "fluentbit-winevtlog"
DEFAULT_MACHINE = "machine-1"
_MACHINE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
#: Event-data fields whose values identify the capture host or its accounts; scrub_findings looks for them in the output.
_PRIVATE_FIELDS = ("SubjectUserName", "SubjectDomainName", "SubjectUserSid", "TargetUserName", "TargetDomainName",
                   "TargetUserSid", "User", "ParentUser", "MemberName", "MemberSid", "SamAccountName", "UserPrincipalName",
                   "WorkstationName", "TargetSid", "IpAddress", "IpPort", "TargetName", "TargetServerName", "TargetInfo",
                   "SourceIp", "DestinationIp", "SourceHostname", "DestinationHostname", "DisplayName",
                   "TargetOutboundUserName", "TargetOutboundDomainName", "LogonGuid", "ParentProcessGuid",
                   "ProcessGuid")
#: Built-in Windows principals: the same on every install, so not private (and "system" is also a channel name).
_WELL_KNOWN = frozenset({"system", "local service", "network service", "nt authority", "nt-autorität", "lokaler dienst",
                         "netzwerkdienst", "s-1-5-18", "s-1-5-19", "s-1-5-20", "s-1-0-0", "localhost", "127.0.0.1",
                         "::1"})


# ---------------------------------------------------------------------------
# Reading a capture
# ---------------------------------------------------------------------------
def parse_line(line: str) -> Optional[tuple]:
    """``<tag>: [<ts>, {record}]`` -> ``(ts_seconds, record)``; None for a line that is not that shape."""
    head, sep, body = line.partition(": ")
    if not sep:
        return None
    try:
        arr = json.loads(body)
    except ValueError:
        return None
    if not (isinstance(arr, list) and len(arr) == 2 and isinstance(arr[1], dict)):
        return None
    return arr[0], arr[1]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_sums(folder: Path) -> dict:
    out = {}
    p = folder / "SHA256SUMS.txt"
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            out[parts[1].strip().lstrip("*")] = parts[0].lower()
    return out


def load_capture(folder: Path, index: int, machine: str) -> dict:
    """Records of one capture folder, the checksum verdict per file, and the line-format failures."""
    sums = read_sums(folder)
    files = {}
    for name in sorted(sums):
        p = folder / name
        got = _sha256(p) if p.is_file() else None
        files[name] = {"sha256": got, "listed": sums[name], "ok": got == sums[name]}
    if "records.ndjson" not in files:
        p = folder / "records.ndjson"
        files["records.ndjson"] = {"sha256": _sha256(p) if p.is_file() else None, "listed": None, "ok": False}
    recs, bad = [], 0
    with (folder / "records.ndjson").open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            got = parse_line(line)
            if got is None:
                bad += 1
                continue
            ts, rec = got
            recs.append({"cap": index, "line": len(recs), "read_ts": ts, "rec": rec})
    return {"index": index, "name": folder.name, "machine": machine, "files": files, "records": recs,
            "bad_lines": bad, "checksums_ok": bool(sums) and all(v["ok"] for v in files.values())}


def _ed(r: dict) -> dict:
    ed = r["rec"].get("EventData")
    return ed if isinstance(ed, dict) else {}


def _is(r: dict, channel: str, eid: int) -> bool:
    return r["rec"].get("Channel") == channel and r["rec"].get("EventID") == eid


def _hexint(v) -> Optional[int]:
    try:
        return int(str(v), 16) if str(v).lower().startswith("0x") else int(str(v))
    except (TypeError, ValueError):
        return None


def time_4688_ms(r: dict) -> Optional[int]:
    """Security ``TimeCreated`` as Fluent Bit prints it (whole seconds, the host's offset) -> epoch ms."""
    try:
        return int(datetime.strptime(str(r["rec"].get("TimeCreated")), "%Y-%m-%d %H:%M:%S %z").timestamp() * 1000)
    except ValueError:
        return None


def time_sysmon_ms(r: dict) -> Optional[int]:
    """Sysmon ``UtcTime`` (UTC, milliseconds) -> epoch ms."""
    try:
        dt = datetime.strptime(str(_ed(r).get("UtcTime")), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(dt.timestamp() * 1000)


def _host(r: dict) -> str:
    return f"{r['cap']}|{r['rec'].get('Computer')}"


def _key(r: dict) -> tuple:
    return (r["cap"], r["line"])


# ---------------------------------------------------------------------------
# Truth 1: Sysmon twin pairing (proposal 6.1), for the reconstructed tier
# ---------------------------------------------------------------------------
def pair_sysmon(records: list) -> dict:
    """One-to-one pairs ``4688 <-> Sysmon 1`` by (host, pid, image, |dt| <= 1 s at the 4688's whole-second
    resolution). Returns ``{"pairs": {4688 key: sysmon rec}, "rev": {sysmon key: 4688 key}, counts}``."""
    sys1 = defaultdict(list)
    for r in records:
        if _is(r, SYSMON, 1):
            pid = _hexint(_ed(r).get("ProcessId"))
            sys1[(_host(r), pid, str(_ed(r).get("Image") or "").lower())].append(r)
    cand_of: dict = {}
    claimed = Counter()
    starts = [r for r in records if _is(r, SECURITY, 4688)]
    for r in starts:
        ed = _ed(r)
        t = time_4688_ms(r)
        k = (_host(r), _hexint(ed.get("NewProcessId")), str(ed.get("NewProcessName") or "").lower())
        cands = []
        for s in sys1.get(k, ()):
            ts = time_sysmon_ms(s)
            if t is not None and ts is not None and abs(ts // 1000 * 1000 - t) <= PAIR_WINDOW_MS:
                cands.append(s)
        cand_of[_key(r)] = cands
        for s in cands:
            claimed[_key(s)] += 1
    pairs, rev = {}, {}
    ambiguous = unpaired = 0
    for r in starts:
        cands = cand_of[_key(r)]
        if not cands:
            unpaired += 1
        elif len(cands) == 1 and claimed[_key(cands[0])] == 1:
            pairs[_key(r)] = cands[0]
            rev[_key(cands[0])] = _key(r)
        else:
            ambiguous += 1
    n_sys1 = sum(len(v) for v in sys1.values())
    return {"pairs": pairs, "rev": rev, "starts": len(starts), "sysmon_1": n_sys1, "paired": len(pairs),
            "ambiguous": ambiguous, "unpaired": unpaired, "sysmon_1_unpaired": n_sys1 - len(rev)}


def sysmon_truth(records: list, pairing: dict) -> dict:
    """``{4688 key: (truth parent 4688 key or None, reason)}`` from ProcessGuid (proposal 6.1 step 2)."""
    by_guid = {}
    for r in records:
        if _is(r, SYSMON, 1):
            by_guid[(r["cap"], str(_ed(r).get("ProcessGuid") or "").upper())] = r
    out = {}
    for r in records:
        if not _is(r, SECURITY, 4688):
            continue
        k = _key(r)
        s = pairing["pairs"].get(k)
        if s is None:
            out[k] = (None, "child_not_paired")
            continue
        ps = by_guid.get((r["cap"], str(_ed(s).get("ParentProcessGuid") or "").upper()))
        if ps is None:
            out[k] = (None, "parent_sysmon_start_not_in_stream")
            continue
        p = pairing["rev"].get(_key(ps))
        out[k] = (p, "") if p is not None else (None, "parent_not_paired")
    return out


def sysmon_chain(records: list, pairing: dict, truth: dict, child: tuple, max_hops: int = rl.MAX_HOPS) -> list:
    """The child's truth ancestors (4688 keys), nearest first, while each hop is labelled."""
    chain, cur = [], child
    for _ in range(max_hops):
        par = truth.get(cur, (None, ""))[0]
        if par is None:
            break
        chain.append(par)
        cur = par
    return chain


# ---------------------------------------------------------------------------
# Truth 2: Security audit in record order, for the causal tier (independent of ProcessGuid)
# ---------------------------------------------------------------------------
def audit_truth(records: list) -> dict:
    """``{4688 key: parent 4688 key or None}`` from 4688 / 4689 in EventRecordID order, per capture and host."""
    out = {}
    streams = defaultdict(list)
    for r in records:
        if r["rec"].get("Channel") == SECURITY and r["rec"].get("EventID") in (4688, 4689):
            streams[_host(r)].append(r)
    for rs in streams.values():
        rs.sort(key=lambda r: (_hexint(r["rec"].get("EventRecordID")) or 0, r["line"]))
        live: dict = {}   # pid -> latest 4688 rec still open
        for r in rs:
            ed = _ed(r)
            if r["rec"]["EventID"] == 4689:
                pid = _hexint(ed.get("ProcessId"))
                live.pop(pid, None)
                continue
            p = live.get(_hexint(ed.get("ProcessId")))
            if p is not None and str(_ed(p).get("NewProcessName") or "").lower() != str(
                    ed.get("ParentProcessName") or "").lower():
                p = None
            out[_key(r)] = _key(p) if p is not None else None
            live[_hexint(ed.get("NewProcessId"))] = r
    return out


# ---------------------------------------------------------------------------
# The real pipeline
# ---------------------------------------------------------------------------
def _ingest_id(r: dict) -> str:
    return f"rd1|{r['cap']}|{r['line']}"


def _key_of_event(event_id) -> Optional[tuple]:
    parts = str(event_id).split("|")
    if len(parts) != 3 or parts[0] != "rd1":
        return None
    try:
        return (int(parts[1]), int(parts[2]))
    except ValueError:
        return None


#: Test hook: called as ``_SPY(label, record)`` for every record ``run`` hands to ws2 (None in normal use). The test uses it
#: to prove that no Sysmon record reaches a reconstructed run, through ``grade()`` itself.
_SPY = None


def run(captures: list, records_of, *, delivery=None, label: str = "", lag_guard_ms: Optional[int] = None,
        restart_at_ms: Optional[dict] = None, auth: bool = True) -> dict:
    """Feed each capture's records through ws2 -> ws4 (its own Detector and sender token) and collect, per 4688, the
    tracker's 1-hop parent and its whole ancestor chain, plus every alert. ``records_of(capture)`` picks and may rewrite
    the records; a record may carry its own ``sender`` (token id) and ``shipper_ip`` (the cross_host copy).

    ``lag_guard_ms`` overrides the tracker's cold-host guard (the guard-off counterfactual; None keeps the shipped
    60 s). ``restart_at_ms`` ({capture index: ms}) replaces the Detector by a fresh one at the first record at or after
    that event time (state_loss); ``warm`` then holds that record's time. ``auth`` False sends no token (asserted)."""
    ws2, ws4 = rl.ws2_module(), rl.ws4_module()
    pred: dict = {}
    chains: dict = {}
    seen: set = set()
    alerts: list = []
    dlq: Counter = Counter()
    metrics: list = []
    warm: dict = {}

    def detector():
        det = ws4.Detector(plugin_rule_dirs=[])
        if lag_guard_ms is not None and det.lineage is not None:
            det.lineage.lag_guard_ms = lag_guard_ms
        return det

    for cap in captures:
        det = detector()
        restart_at = (restart_at_ms or {}).get(cap["index"])
        restarted = False
        selfmap: dict = {}
        recs = records_of(cap)
        for r in (delivery(recs) if delivery else recs):
            if _SPY is not None:
                _SPY(label, r)
            t = time_4688_ms(r)
            if restart_at is not None and not restarted and t is not None and t >= restart_at:
                metrics.append({k: v for k, v in det.metrics().items() if k.startswith("lineage_")})
                det = detector()
                restarted = True
                warm[cap["index"]] = t
            payload = {"raw": copy.deepcopy(r["rec"]),
                       "meta": {"shipper": SHIPPER, "received_at": int(r["read_ts"]) if isinstance(
                           r["read_ts"], (int, float)) else 0, "ingest_id": _ingest_id(r),
                           "shipper_ip": r.get("shipper_ip", f"10.77.0.{cap['index'] + 1}")}}
            e, errs = ws2.normalize_one(payload)
            if e is None:
                dlq[f"{r['rec'].get('Channel')}|{r['rec'].get('EventID')}"] += 1
                continue
            if auth:
                e.setdefault("siem", {}).setdefault("sender", {})["auth"] = {
                    "method": "token", "id": r.get("sender", f"rd1-capture-{cap['index']}")}
            e2, matched, _ = det.process(e)
            lin = det.alert_lineage(e2) if _is(r, SECURITY, 4688) else None
            if _is(r, SECURITY, 4688):
                seen.add(_key(r))
            if lin is not None:
                selfmap[lin["self"]] = _key(r)
                if lin["ancestors"]:
                    a0 = lin["ancestors"][0]
                    pred[_key(r)] = (selfmap.get(a0["h"]), a0["grade"])
                    chains[_key(r)] = [(selfmap.get(a["h"]), a["hops"], a["grade"]) for a in lin["ancestors"]]
            for rule in matched:
                alerts.append(ws4.make_alert(e2, rule, e2["siem"]["score"], lineage=lin))
        metrics.append({k: v for k, v in det.metrics().items() if k.startswith("lineage_")})
    return {"pred": pred, "chains": chains, "seen": seen, "alerts": alerts, "dlq": dict(sorted(dlq.items())),
            "metrics": metrics, "warm": warm}


def security_only(cap: dict) -> list:
    return [r for r in cap["records"] if r["rec"].get("Channel") == SECURITY]


def every_record(cap: dict) -> list:
    return list(cap["records"])


# ---------------------------------------------------------------------------
# Grading
# ---------------------------------------------------------------------------
def grade_reconstructed(captures: list, records: list, pairing: dict, truth: dict, result: dict) -> dict:
    machine = {c["index"]: c["machine"] for c in captures}
    children = sorted(result["seen"])
    gradable = [k for k in children if truth.get(k, (None, ""))[0] is not None]
    cells = {g: {"n": 0, "correct": 0, "hosts": Counter(), "unlabelled": 0} for g in rl.GRADES}
    correct_total = unlabelled_total = 0
    for k, (got, grade) in sorted(result["pred"].items()):
        tp, _why = truth.get(k, (None, "not_a_4688"))
        ok = tp is not None and got == tp
        cell = cells.setdefault(grade, {"n": 0, "correct": 0, "hosts": Counter(), "unlabelled": 0})
        cell["n"] += 1
        cell["correct"] += ok
        cell["unlabelled"] += tp is None
        cell["hosts"][machine[k[0]]] += 1
        correct_total += ok
        unlabelled_total += tp is None
    correct_gradable = sum(1 for k in gradable if k in result["pred"] and result["pred"][k][0] == truth[k][0])
    reasons = Counter(why for k, (tp, why) in truth.items() if tp is None and k in result["seen"])
    # Gradable children inside the cold-host window (proposal 4.4: the first LAG_GUARD_MS after the tracker first sees
    # a host), measured from the record times, so a reader can tell "guard held" from "tracker missed".
    first: dict = {}
    for r in records:
        if r["rec"].get("Channel") == SECURITY and (t := time_4688_ms(r)) is not None:
            first.setdefault(_host(r), t)
    index = {_key(r): r for r in records}
    cold = sum(1 for k in gradable
               if (t := time_4688_ms(index[k])) is not None and t < first[_host(index[k])] + rl.LAG_GUARD_MS)
    return {
        "children": len(children), "gradable": len(gradable), "emitted": len(result["pred"]),
        "gradable_in_cold_host_window": cold,
        "emitted_unlabelled_counted_wrong": unlabelled_total,
        "not_gradable_by_reason": dict(sorted(reasons.items())),
        "precision": rl._rate(correct_total, len(result["pred"])),
        "recall": rl._rate(correct_gradable, len(gradable)),
        "coverage": rl._rate(len(result["pred"]), len(children)),
        "cells": {f"{rl.FAMILY}/{g}": {"n": c["n"], "precision": rl._rate(c["correct"], c["n"]),
                                       "hosts": dict(sorted(c["hosts"].items())), "unlabelled": c["unlabelled"]}
                  for g, c in cells.items()},
    }


def grade_reconstructed_links(records: list, pairing: dict, truth: dict, links: list) -> dict:
    """ws8 ``process_reconstructed`` links: correct when the ``from`` process is on the ``to`` process's Sysmon truth
    chain within 8 hops (reported only; proposal 6.4 prints it per hop bucket)."""
    by_hop: dict = {}
    k_ok = n = 0
    for lk in links:
        if lk.get("basis") != rl.BASIS:
            continue
        n += 1
        f, t = _key_of_event(lk.get("from_event_id")), _key_of_event(lk.get("to_event_id"))
        ok = f is not None and t is not None and f in sysmon_chain(records, pairing, truth, t)
        hops = lk.get("hops")
        b = "3+" if isinstance(hops, int) and hops >= 3 else str(hops)
        slot = by_hop.setdefault(b, [0, 0])
        slot[0] += ok
        slot[1] += 1
        k_ok += ok
    return {"emitted": n, "precision": rl._rate(k_ok, n),
            "by_hop": {b: rl._rate(k, m) for b, (k, m) in sorted(by_hop.items())}}


def causal_items(records: list, pairing: dict, alerts: list) -> list:
    """``[{step, alert}]``: an alert's step is its process (4688 key; a Sysmon 1 through its unique 4688 twin)."""
    index = {_key(r): r for r in records}
    items = []
    for a in alerts:
        ids = a.get("event_ids") or []
        k = _key_of_event(ids[0]) if ids else None
        r = index.get(k) if k is not None else None
        if r is None:
            step = f"unmapped:{a.get('alert_id')}"
        elif _is(r, SECURITY, 4688):
            step = f"proc:{k[0]}:{k[1]}"
        elif _is(r, SYSMON, 1) and k in pairing["rev"]:
            p = pairing["rev"][k]
            step = f"proc:{p[0]}:{p[1]}"
        else:
            step = f"event:{k[0]}:{k[1]}"
        items.append({"step": step, "alert": a})
    return items


def causal_truth_links(items: list, audit: dict) -> list:
    """Truth ``process_tree`` links for every alerted process whose audit parent is in the stream."""
    out, seen = [], set()
    for it in items:
        step = it["step"]
        if not step.startswith("proc:") or step in seen:
            continue
        seen.add(step)
        _, cap, line = step.split(":")
        par = audit.get((int(cap), int(line)))
        if par is not None:
            out.append({"from": f"proc:{par[0]}:{par[1]}", "to": step, "basis": "process_tree"})
    return out


# ---------------------------------------------------------------------------
# Controls (raw level, on real records)
# ---------------------------------------------------------------------------
def _with_time(r: dict, ms: int) -> dict:
    rec = dict(r["rec"])
    t = str(rec.get("TimeCreated"))
    try:
        offset = datetime.strptime(t, "%Y-%m-%d %H:%M:%S %z").utcoffset() or timedelta(0)
    except ValueError:
        offset = timedelta(0)
    local = datetime.fromtimestamp(ms / 1000, tz=timezone(offset))
    rec["TimeCreated"] = local.strftime("%Y-%m-%d %H:%M:%S %z")
    return {**r, "rec": rec}


def ctl_shift(recs: list, delta_ms: int = rl.HOUR_MS) -> list:
    return [_with_time(r, t + delta_ms) if (t := time_4688_ms(r)) is not None else r for r in recs]


def ctl_mirror(recs: list) -> list:
    """Reverse event times per host and deliver in the mirrored order (last record first)."""
    out = []
    by_host = defaultdict(list)
    for r in recs:
        by_host[_host(r)].append(r)
    for rs in by_host.values():
        ts = [t for r in rs if (t := time_4688_ms(r)) is not None]
        lo, hi = (min(ts), max(ts)) if ts else (0, 0)
        out += [_with_time(r, lo + hi - t) if (t := time_4688_ms(r)) is not None else r for r in rs]
    return sorted(out, key=lambda r: -r["line"])


def ctl_drop_exits(recs: list) -> list:
    return [r for r in recs if not _is(r, SECURITY, 4689)]


def _with_ed(r: dict, **fields) -> dict:
    """``r`` with its EventData fields replaced (the record itself is never changed in place)."""
    rec = dict(r["rec"])
    rec["EventData"] = {**_ed(r), **fields}
    return {**r, "rec": rec}


def _pid_of(r: dict) -> Optional[int]:
    """The pid a Security 4688 starts or a 4689 ends."""
    return _hexint(_ed(r).get("NewProcessId" if _is(r, SECURITY, 4688) else "ProcessId"))


def instances(recs: list) -> list:
    """Process instances of a Security stream, per host in EventRecordID order: ``{host, pid, start, exit}`` (record
    keys). A 4689 ends the latest open instance of its pid; a 4689 with none open is an instance of its own whose start
    is not in the stream (``start`` None). Truth-free: built from the records under test, as the twin's builder knows its
    processes."""
    out: list = []
    streams = defaultdict(list)
    for r in recs:
        if _is(r, SECURITY, 4688) or _is(r, SECURITY, 4689):
            streams[_host(r)].append(r)
    for host, rs in sorted(streams.items()):
        rs = sorted(rs, key=lambda r: (_hexint(r["rec"].get("EventRecordID")) or 0, r["line"]))
        live: dict = {}
        for r in rs:
            pid = _pid_of(r)
            if _is(r, SECURITY, 4688):
                live[pid] = len(out)
                out.append({"host": host, "pid": pid, "start": r, "exit": None})
            elif pid in live:
                out[live.pop(pid)]["exit"] = r
            else:
                out.append({"host": host, "pid": pid, "start": None, "exit": r})
    return out


def _creator_instance(recs: list) -> dict:
    """``{4688 key: index into instances() of the process its creator pid named then, or None}`` in record order."""
    out: dict = {}
    streams = defaultdict(list)
    for r in recs:
        if _is(r, SECURITY, 4688) or _is(r, SECURITY, 4689):
            streams[_host(r)].append(r)
    inst = instances(recs)
    by_start = {_key(i["start"]): n for n, i in enumerate(inst) if i["start"] is not None}
    for rs in streams.values():
        rs = sorted(rs, key=lambda r: (_hexint(r["rec"].get("EventRecordID")) or 0, r["line"]))
        live: dict = {}
        for r in rs:
            if _is(r, SECURITY, 4689):
                live.pop(_pid_of(r), None)
                continue
            out[_key(r)] = live.get(_hexint(_ed(r).get("ProcessId")))
            live[_pid_of(r)] = by_start[_key(r)]
    return out


def _rewrite_pids(recs: list, inst: list, new_pid: dict, creator: Optional[dict] = None) -> list:
    """Records with each instance's start / exit carrying ``new_pid[instance index]``; with ``creator`` a 4688's
    ProcessId becomes the new pid of the instance it named (``creator[key]``), else ``new_pid['unseen', old pid]``."""
    at: dict = {}
    for n, i in enumerate(inst):
        for r in (i["start"], i["exit"]):
            if r is not None:
                at[_key(r)] = n
    out = []
    for r in recs:
        n = at.get(_key(r))
        if n is None:
            out.append(r)
            continue
        field = "NewProcessId" if _is(r, SECURITY, 4688) else "ProcessId"
        fields = {field: hex(new_pid[n])}
        if creator is not None and _is(r, SECURITY, 4688):
            c = creator.get(_key(r))
            old = _hexint(_ed(r).get("ProcessId"))
            fields["ProcessId"] = hex(new_pid[c] if c is not None else new_pid[("unseen", old)])
        out.append(_with_ed(r, **fields))
    return out


def ctl_pid_shuffle(recs: list, seed: int) -> list:
    """Every process instance of a host takes another instance's pid (its 4688 and 4689 carry it); a child's creator
    ProcessId keeps the OLD value, so it now names whatever instance holds that value (twin ``ctl_pid_shuffle``)."""
    import random  # noqa: PLC0415
    inst = instances(recs)
    rng = random.Random(seed * 31 + 5)
    new: dict = {}
    for host in sorted({i["host"] for i in inst}):
        idx = [n for n, i in enumerate(inst) if i["host"] == host]
        pids = [inst[n]["pid"] for n in idx]
        rng.shuffle(pids)
        new.update(zip(idx, pids))
    return _rewrite_pids(recs, inst, new)


#: Fresh values for processes outside the compressed pool: a holder whose start is not in the stream (keyed by its old
#: pid, so its 4689 and its children's creator pid agree) and pool spills. Above every pool value, below 2**32.
_FRESH = 0x10000000


def ctl_pid_compress(recs: list) -> tuple:
    """Re-allocate every process's pid from ``rl.COMPRESS_VALUES`` values per host in start order, the most recently
    freed value first, using each process's real end (its 4689; none = never freed): the harshest legitimate reuse
    (twin ``ctl_pid_compress``). A child's creator pid names the new pid of the instance it named in record order.
    Returns (records, spills)."""
    inst = instances(recs)
    creator = _creator_instance(recs)
    new: dict = {}
    spills = 0
    for n, i in enumerate(inst):
        if i["start"] is None:
            new[n] = _FRESH + i["pid"]
    for host in sorted({i["host"] for i in inst}):
        free = [4 * (k + 1) for k in range(rl.COMPRESS_VALUES)][::-1]
        busy: list = []   # (end ms, pid)
        extra = _FRESH // 2
        order = sorted((n for n, i in enumerate(inst) if i["host"] == host and i["start"] is not None),
                       key=lambda n: (time_4688_ms(inst[n]["start"]) or 0, inst[n]["start"]["line"]))
        for n in order:
            t = time_4688_ms(inst[n]["start"]) or 0
            busy.sort()
            while busy and busy[0][0] < t:
                free.append(busy.pop(0)[1])
            if free:
                pid = free.pop()
            else:
                pid, extra, spills = extra, extra + 4, spills + 1
            new[n] = pid
            end = inst[n]["exit"]
            busy.append(((time_4688_ms(end) or 0) if end is not None else 10 ** 15, pid))
    for r in recs:
        if _is(r, SECURITY, 4688) and creator.get(_key(r)) is None:
            old = _hexint(_ed(r).get("ProcessId")) or 0
            new[("unseen", old)] = _FRESH + old
    return _rewrite_pids(recs, inst, new, creator), spills


def ctl_drop_starts(recs: list, seed: int) -> tuple:
    """Delete a seeded ``rl.DROP_START_FRACTION`` of the 4688s (twin ``ctl_drop_starts``). Returns (records, dropped)."""
    import random  # noqa: PLC0415
    rng = random.Random(seed * 37 + 11)
    starts = sorted(_key(r) for r in recs if _is(r, SECURITY, 4688))
    dropped = set(rng.sample(starts, int(len(starts) * rl.DROP_START_FRACTION)))
    return [r for r in recs if _key(r) not in dropped], dropped


def jitter_delivery(level_s: int, seed: int):
    """Delivery reordered per record by up to ``level_s`` seconds; event times unchanged (twin ``jitter_delivery``)."""
    import random  # noqa: PLC0415

    def order(recs: list) -> list:
        rng = random.Random(seed * 41 + level_s)
        keyed = [((time_4688_ms(r) or 0) + rng.randint(0, level_s * 1000), r["line"], r) for r in recs]
        return [r for _t, _l, r in sorted(keyed, key=lambda x: (x[0], x[1]))]
    return order


def ctl_clock_step(recs: list, at_ms: int, back_ms: int = 30_000) -> list:
    """Every record at or after ``at_ms`` is dated ``back_ms`` earlier; delivery order unchanged (twin)."""
    return [_with_time(r, t - back_ms) if (t := time_4688_ms(r)) is not None and t >= at_ms else r for r in recs]


#: The cross_host copy: another capture index (so its record keys differ) and another sender token / peer address.
COPY_OFFSET = 1000


def ctl_cross_host(recs: list) -> list:
    """The host's stream copied under the SAME host name from a second sender, interleaved record by record. The
    capture has one host, so the copy names that host itself: the hardest case (a sender replaying host A as A)."""
    out = []
    for r in recs:
        out.append(r)
        out.append({**r, "cap": r["cap"] + COPY_OFFSET, "sender": f"rd1-copy-{r['cap']}",
                    "shipper_ip": f"10.78.0.{r['cap'] + 1}"})
    return out


#: The raw-level controls of proposal 6.3. Proposal 6.4 passes a cell only when EVERY one behaves as stated, so a cell can
#: never pass while one of them has not run on the real records (review F3 on PR #321): ``controls_ok`` stays False.
REQUIRED_CONTROLS = ("mirror", "swap", "shift_1h", "pid_shuffle", "pid_compress", "drop_exits", "drop_parent_starts",
                     "arrival_jitter", "state_loss", "clock_step", "cross_host", "ancestor_chain")
#: Reported, not gated (as in the twin: proposal 6.3 asks the claim to NAME the jitter it holds at). Such a control has
#: ``ok`` None and ``reported`` True; it counts as run.
REPORTED_CONTROLS = ("arrival_jitter",)


def mirror_ok(emitted: int, baseline: int) -> bool:
    """The twin's mirror bar, unchanged: emitted links <= MIRROR_MAX_FRACTION x baseline."""
    return emitted <= rl.MIRROR_MAX_FRACTION * baseline


def controls_ok(ctl: dict) -> bool:
    """True only when every REQUIRED control ran and every gating one held (a reported control ran: ok None)."""
    def held(c: str) -> bool:
        v = ctl.get(c) or {}
        if c in REPORTED_CONTROLS:
            return v.get("reported") is True and v.get("ok") is None
        return v.get("ok") is True
    return not ctl.get("controls_not_run") and all(held(c) for c in REQUIRED_CONTROLS)


def _img(r: Optional[dict], field: str = "NewProcessName") -> str:
    return str(_ed(r).get(field) or "").rsplit("\\", 1)[-1].lower() if r is not None else ""


def guard_windows(records: list) -> dict:
    """``{4688 key: (outside the cold-host window in the baseline run, outside it in the mirror run)}``.

    The tracker is cold for LAG_GUARD_MS after the first record it sees from a host (proposal 4.4). In the baseline that
    is the first record in Fluent Bit order; ``ctl_mirror`` delivers the last record first at the mirrored time, so its
    cold window covers the END of the original capture (review F2 on PR #321)."""
    by_host = defaultdict(list)
    for r in records:
        if r["rec"].get("Channel") == SECURITY:
            by_host[_host(r)].append(r)
    out = {}
    for rs in by_host.values():
        ts = [t for r in rs if (t := time_4688_ms(r)) is not None]
        if not ts:
            continue
        lo, hi = min(ts), max(ts)
        first_base = next(t for r in rs if (t := time_4688_ms(r)) is not None)
        first_mirror = lo + hi - next(t for r in reversed(rs) if (t := time_4688_ms(r)) is not None)
        for r in rs:
            t = time_4688_ms(r)
            if _is(r, SECURITY, 4688) and t is not None:
                out[_key(r)] = (t >= first_base + rl.LAG_GUARD_MS, lo + hi - t >= first_mirror + rl.LAG_GUARD_MS)
    return out


def _correct(res: dict, truth: dict) -> int:
    return sum(1 for k, (p, _g) in res["pred"].items() if p is not None and truth.get(k, (None, ""))[0] == p)


def _precision(res: dict, truth: dict) -> dict:
    """Strict pooled precision of a run against the Sysmon truth (an unlabelled link counts as wrong)."""
    return rl._rate(_correct(res, truth), len(res["pred"]))


def _p(rate: dict) -> float:
    """The twin's pooled precision: no emitted link counts as 0 (``reconstructed_links._pooled_precision``)."""
    return rate["value"] or 0.0


def _recall_over(res: dict, truth: dict, gradable: list) -> dict:
    return rl._rate(sum(1 for k in gradable if k in res["pred"] and res["pred"][k][0] == truth[k][0]), len(gradable))


def _lineage_metric(res: dict, name: str) -> int:
    return sum(int(m.get(f"lineage_{name}") or 0) for m in res["metrics"])


def straddling(res: dict, index: dict, at_ms: dict) -> list:
    """Links of ``res`` whose parent starts before the step point of its capture and whose child at or after it."""
    return [k for k, (p, _g) in res["pred"].items() if p is not None and k in index and p in index
            and (time_4688_ms(index[p]) or 0) < at_ms.get(k[0], 0) <= (time_4688_ms(index[k]) or 0)]


def cross_stream(res: dict) -> list:
    """Links between the original stream and its ``ctl_cross_host`` copy (capture index offset by COPY_OFFSET)."""
    return [k for k, (p, _g) in res["pred"].items() if p is not None and (k[0] >= COPY_OFFSET) != (p[0] >= COPY_OFFSET)]


def _first_security_ms(records: list) -> dict:
    first: dict = {}
    for r in records:
        if r["rec"].get("Channel") == SECURITY and (t := time_4688_ms(r)) is not None:
            first.setdefault(_host(r), t)
    return first


def _mid_ms(records: list) -> dict:
    """``{capture index: median of its Security event times}``. The median, not the middle of the span: a stream with
    a long quiet gap would put the span's middle in the gap, and a 30 s step back from there could land after every
    earlier record, so the step would go unseen (the fixture's case)."""
    times: dict = {}
    for r in records:
        if r["rec"].get("Channel") == SECURITY and (t := time_4688_ms(r)) is not None:
            times.setdefault(r["cap"], []).append(t)
    return {c: sorted(ts)[len(ts) // 2] for c, ts in times.items()}


def pick_swap_pairs(records: list, truth: dict, base: dict, guard_ms: int) -> list:
    """One (parent, child) 4688 pair per host, as the twin picks it: the baseline linked the child to its true parent;
    the parent has exactly one truth child in the stream and the child none; both are outside the cold-host window; the
    child starts at least 2 s after the parent; and no other 4688 of either pid falls between them (so the swap makes
    no impossible overlap)."""
    index = {_key(r): r for r in records}
    kids = Counter(tp for tp, _w in truth.values() if tp is not None)
    first = _first_security_ms(records)
    starts = defaultdict(list)
    for r in records:
        if _is(r, SECURITY, 4688):
            starts[(_host(r), _pid_of(r))].append(r)
    pairs: dict = {}
    for k, (p, _g) in sorted(base["pred"].items()):
        if p is None or truth.get(k, (None, ""))[0] != p or kids[p] != 1 or kids[k] or p not in index:
            continue
        rc, rp = index[k], index[p]
        host = _host(rc)
        tc, tp = time_4688_ms(rc), time_4688_ms(rp)
        if host in pairs or tc is None or tp is None or tc - tp < 2000 or tp < first[host] + guard_ms:
            continue
        clash = [r for pid in (_pid_of(rc), _pid_of(rp)) for r in starts[(host, pid)]
                 if _key(r) not in (k, p) and tp <= (time_4688_ms(r) or 0) <= tc]
        if not clash:
            pairs[host] = (p, k)
    return sorted(pairs.values())


def ctl_swap(recs: list, pairs: list) -> list:
    """Exchange the start times AND stream positions of each (parent, child) 4688 pair (twin ``ctl_swap``; delivery
    stays in time order, so the swap is not also a clock step)."""
    pos = {_key(r): i for i, r in enumerate(recs)}
    out = list(recs)
    for p, c in pairs:
        if p not in pos or c not in pos:
            continue
        rp, rc = recs[pos[p]], recs[pos[c]]
        tp, tc = time_4688_ms(rp), time_4688_ms(rc)
        out[pos[p]], out[pos[c]] = _with_time(rc, tp), _with_time(rp, tc)
    return out


def _past_broken(records: list, pairing: dict, truth: dict, pairs: list, broken: set) -> list:
    """Emitted (ancestor, child) pairs whose TRUE chain passes a broken process strictly between them, or whose child
    is itself broken (twin ``_links_past``)."""
    out = []
    for f, t in pairs:
        if f is None or t is None:
            continue
        inter = []
        for par in sysmon_chain(records, pairing, truth, t, rl.MAX_HOPS + 1):
            if par == f:
                break
            inter.append(par)
        if t in broken or any(x in broken for x in inter):
            out.append((f, t))
    return out


def _chain_pairs(res: dict) -> list:
    return [(a, k) for k, ch in res["chains"].items() for a, _h, _g in ch]


def _ws8_pairs(res: dict) -> list:
    links, _graphs = rl.correlate(res["alerts"])
    return [(_key_of_event(lk.get("from_event_id")), _key_of_event(lk.get("to_event_id")), lk.get("hops"))
            for lk in links if lk.get("basis") == rl.BASIS]


#: ancestor_chain (b): the wrong ParentProcessName given to an intermediate (no real image has this name).
WRONG_PARENT = "C:\\Windows\\System32\\fengarde-wrong-parent.exe"


def ancestor_chain(captures: list, records: list, pairing: dict, truth: dict, base: dict, run_kw: dict,
                   label: str) -> dict:
    """Proposal 6.3 ancestor_chain on the real records, at the tracker chain AND at ws8 ``links[]``. Each sub-check
    needs the capture to hold what it breaks; one that has nothing to break is ``exercised`` False and NOT ok (a vacuous
    pass would claim a check that never ran):
      (a) delete the start of every hop-1 ancestor of a baseline chain with >= 2 hops: nothing links past it;
      (b) give that intermediate a wrong ParentProcessName: nothing links past it, and it has no ancestor itself;
      (c) a truth chain >= 9 levels deep: no tracker chain entry and no ws8 link beyond 8 hops;
      (d) a child with two alerted truth ancestors within 8 hops: ws8 links only the nearer."""
    out: dict = {}
    broken = {ch[0][0] for ch in base["chains"].values() if len(ch) >= 2 and ch[0][0] is not None}
    for tag, kind in (("a", "delete"), ("b", "rename")):
        if not broken:
            out[tag] = {"ok": False, "exercised": False, "reason": "no baseline chain with >= 2 hops to break"}
            continue
        if kind == "delete":
            pick = lambda c: [r for r in security_only(c) if _key(r) not in broken]  # noqa: E731
        else:
            pick = lambda c: [_with_ed(r, ParentProcessName=WRONG_PARENT) if _key(r) in broken else r  # noqa: E731
                              for r in security_only(c)]
        res = run(captures, pick, label=f"{label}:ancestor_chain_{tag}", **run_kw)
        past = _past_broken(records, pairing, truth, _chain_pairs(res), broken)
        past_ws8 = _past_broken(records, pairing, truth, [(f, t) for f, t, _h in _ws8_pairs(res)], broken)
        out[tag] = {"ok": not past and not past_ws8, "exercised": True, "broken": len(broken),
                    "tracker_links_past_broken_hop": len(past), "ws8_links_past_broken_hop": len(past_ws8)}
    deep = [k for k in base["seen"] if len(sysmon_chain(records, pairing, truth, k, rl.MAX_HOPS + 1)) > rl.MAX_HOPS]
    over = [k for k, ch in base["chains"].items() if any(h > rl.MAX_HOPS for _a, h, _g in ch)]
    over_ws8 = [t for _f, t, h in _ws8_pairs(base) if isinstance(h, int) and h > rl.MAX_HOPS]
    out["c"] = {"ok": bool(deep) and not over and not over_ws8, "exercised": bool(deep), "deep_children": len(deep),
                "chain_entries_past_8_hops": len(over), "ws8_links_past_8_hops": len(over_ws8)}
    alerted = set()
    for a in base["alerts"]:
        k = _key_of_event((a.get("event_ids") or [None])[0])
        if k is not None and k in truth:
            alerted.add(k)
    links = _ws8_pairs(base)
    far = near = 0
    two = 0
    for x in sorted(alerted):
        anc = [a for a in sysmon_chain(records, pairing, truth, x) if a in alerted]
        if len(anc) < 2:
            continue
        two += 1
        near += sum(1 for f, t, _h in links if t == x and f == anc[0])
        far += sum(1 for f, t, _h in links if t == x and f in anc[1:])
    out["d"] = {"ok": two > 0 and not far and near > 0, "exercised": two > 0, "children_with_two_alerted_ancestors": two,
                "nearer_links": near, "farther_links": far}
    return {"ok": all(v["ok"] for v in out.values()), **out}


def controls(captures: list, base: dict, truth: Optional[dict] = None, records: Optional[list] = None,
             pairing: Optional[dict] = None, *, lag_guard_ms: Optional[int] = None, seed: int = 7,
             base_off: Optional[dict] = None) -> dict:
    """All 12 raw controls of proposal 6.3 on the real records. Bars are the twin's (reconstructed_links), never
    re-tuned here: a control that does not behave is reported with ``ok`` False and what the links were, as a finding.
    A control whose bar needs something this capture does not hold (a graded cell, a chain to break) is NOT ok: it ran
    and could not be exercised, which is not a pass.

    ``lag_guard_ms`` None runs the tracker as shipped (the GATING set). 0 runs the guard-off counterfactual (reported
    only): the 60 s cold-host guard suppressed 20 of the 22 gradable children on this capture, so most bars are
    degenerate on the shipped baseline; state_loss tests the guard itself and does not apply there. ``base_off`` (the
    guard-off baseline) adds the guard-off mirror re-measure to the gating mirror, whose ``ok`` then needs both."""
    out: dict = {}
    truth = truth or {}
    records = records or []
    pairing = pairing or {"pairs": {}, "rev": {}}
    index = {_key(r): r for r in records}
    kw = {"lag_guard_ms": lag_guard_ms}
    tag = "reconstructed" if lag_guard_ms is None else f"reconstructed_guard_{lag_guard_ms}"
    guard_ms = rl.LAG_GUARD_MS if lag_guard_ms is None else lag_guard_ms
    base_prec = _precision(base, truth)
    gradable = sorted(k for k in base["seen"] if truth.get(k, (None, ""))[0] is not None)
    base_recall = _recall_over(base, truth, gradable)

    shifted = run(captures, lambda c: ctl_shift(security_only(c)), label=f"{tag}:shift_1h", **kw)
    out["shift_1h"] = {"emitted": len(shifted["pred"]), "baseline": len(base["pred"]),
                       "ok": shifted["pred"] == base["pred"], "must": "every child's outcome and grade identical"}

    mirrored = run(captures, security_only, delivery=ctl_mirror, label=f"{tag}:mirror", **kw)
    guard = guard_windows(records)
    both = {k for k, (b, m) in guard.items() if b and m}
    wrong_links = []
    for k, (p, _g) in sorted(mirrored["pred"].items()):
        tp = truth.get(k, (None, ""))[0]
        if tp == p:
            continue
        wrong_links.append({
            "child_image": _img(index.get(k)), "parent_image": _img(index.get(p)),
            "true_parent_image": _img(index.get(tp)) if tp else None,
            "parent_later_than_child_in_stream": p is not None and p[1] > k[1],
            "child_outside_guard_in_baseline": guard.get(k, (False, False))[0]})
    mir = {
        "emitted": len(mirrored["pred"]), "baseline": len(base["pred"]),
        "ok": mirror_ok(len(mirrored["pred"]), len(base["pred"])),
        "must": f"emitted <= {rl.MIRROR_MAX_FRACTION} x baseline",
        "wrong_vs_sysmon_truth": len(wrong_links),
        "wrong_links": wrong_links,
        "exits_held": _lineage_metric(mirrored, "exit_held_total"),
        "exits_held_applied": _lineage_metric(mirrored, "exit_held_applied_total"),
    }
    if lag_guard_ms is None:
        # Same children on both sides: only those outside the cold-host window in BOTH runs (review F2).
        mir["children_outside_guard_in_both"] = {
            "children": len(both),
            "baseline_links": sum(1 for k in base["pred"] if k in both),
            "mirror_links": sum(1 for k in mirrored["pred"] if k in both)}
    if base_off is not None:
        # Re-measured on a baseline the cold-host guard does not suppress (RD1 path to yes item 3): guard off on BOTH
        # sides. The gating mirror needs this one to hold too; the bar is unchanged.
        m_off = run(captures, security_only, delivery=ctl_mirror, label=f"{tag}:mirror_guard_off", lag_guard_ms=0)
        mir["guard_off"] = {"emitted": len(m_off["pred"]), "baseline": len(base_off["pred"]),
                            "baseline_correct": _correct(base_off, truth),
                            "wrong_vs_sysmon_truth": len(m_off["pred"]) - _correct(m_off, truth),
                            "ok": mirror_ok(len(m_off["pred"]), len(base_off["pred"]))}
        mir["ok_shipped_guard"] = mir["ok"]
        mir["ok"] = mir["ok"] and mir["guard_off"]["ok"]
    out["mirror"] = mir

    dropped = run(captures, lambda c: ctl_drop_exits(security_only(c)), label=f"{tag}:drop_exits", **kw)
    grades = Counter(g for _p, g in dropped["pred"].values())
    out["drop_exits"] = {"emitted": len(dropped["pred"]), "grades": dict(sorted(grades.items())),
                         "exercised": bool(dropped["pred"]),
                         "ok": bool(dropped["pred"]) and set(grades) <= {"lifetime_untracked"},
                         "must": "at least one link emitted (twin bar), and every emitted link lifetime_untracked"}

    # swap
    pairs = pick_swap_pairs(records, truth, base, guard_ms)
    hosts = sorted({_host(r) for r in records if r["rec"].get("Channel") == SECURITY})
    sw = run(captures, lambda c: ctl_swap(security_only(c), pairs), label=f"{tag}:swap", **kw)
    swapped = {c for _p, c in pairs}
    still = [c for p, c in pairs if sw["pred"].get(c, (None,))[0] == p]
    changed = sorted(k for k in set(base["pred"]) | set(sw["pred"])
                     if k not in swapped and base["pred"].get(k) != sw["pred"].get(k))
    out["swap"] = {"ok": bool(pairs) and len(pairs) == len(hosts) and not still and not changed,
                   "pairs": len(pairs), "hosts": len(hosts), "pair_still_linked": len(still),
                   "swapped_child_linked_elsewhere": sum(1 for c in swapped if c in sw["pred"]),
                   "others_changed": len(changed),
                   "must": "one pair per host; that pair not linked; every other child's outcome unchanged"}

    # pid_shuffle
    sh = run(captures, lambda c: ctl_pid_shuffle(security_only(c), seed), label=f"{tag}:pid_shuffle", **kw)
    sp = _precision(sh, truth)
    out["pid_shuffle"] = {"ok": bool(base["pred"]) and _p(sp) <= rl.SHUFFLE_COLLAPSE_FRACTION * _p(base_prec),
                          "exercised": bool(base["pred"]), "emitted": len(sh["pred"]),
                          "precision": sp["value"], "baseline_precision": base_prec["value"],
                          "must": f"a non-empty baseline; pooled precision <= {rl.SHUFFLE_COLLAPSE_FRACTION} x baseline"}

    # pid_compress
    spills: list = []

    def compressed(c):
        recs, n = ctl_pid_compress(security_only(c))
        spills.append(n)
        return recs
    pc = run(captures, compressed, label=f"{tag}:pid_compress", **kw)
    cells = rl.gate(grade_reconstructed(captures, records, pairing, truth, pc), True)["cells"]
    graded = {k: v for k, v in cells.items() if v["verdict"] != "insufficient_n"}
    out["pid_compress"] = {
        "ok": bool(graded) and all(v["verdict"] == "pass" for v in graded.values()),
        "emitted": len(pc["pred"]), "precision": _precision(pc, truth)["value"], "spills": sum(spills),
        "cells": {k: {"verdict": v["verdict"], "n": v["n"], "precision": v["precision"]} for k, v in cells.items()},
        "rejects": {k[len("lineage_reject_"):-len("_total")]: v for m in pc["metrics"] for k, v in sorted(m.items())
                    if k.startswith("lineage_reject_")},
        "must": "every cell with n >= 300 keeps the precision gate; at least one cell graded"}

    # drop_parent_starts
    gone: set = set()

    def thinned(c):
        recs, d = ctl_drop_starts(security_only(c), seed)
        gone.update(d)
        return recs
    dp = run(captures, thinned, label=f"{tag}:drop_parent_starts", **kw)
    dprec = _precision(dp, truth)
    drec = _recall_over(dp, truth, gradable)
    out["drop_parent_starts"] = {
        "ok": (drec["value"] or 0) < (base_recall["value"] or 0) and _p(dprec) >= _p(base_prec) - rl.PRECISION_TOLERANCE,
        "dropped_starts": len(gone), "recall_vs_baseline_gradable": drec["value"], "baseline_recall": base_recall["value"],
        "precision": dprec["value"], "baseline_precision": base_prec["value"], "emitted": len(dp["pred"]),
        "wrong_links": len(dp["pred"]) - _correct(dp, truth),
        "must": f"recall vs the baseline gradable set drops; pooled precision drops by <= {rl.PRECISION_TOLERANCE}"}

    # arrival_jitter (reported)
    levels = {}
    for lv in rl.JITTER_LEVELS_S:
        jr = run(captures, security_only, delivery=jitter_delivery(lv, seed), label=f"{tag}:arrival_jitter_{lv}s", **kw)
        jp = _precision(jr, truth)
        lb = (jp["wilson95"] or (None,))[0]
        levels[f"{lv}s"] = {"emitted": len(jr["pred"]), "precision": jp["value"],
                            "precision_lb": None if lb is None else round(lb, 4),
                            "recall": _recall_over(jr, truth, gradable)["value"],
                            "clock_steps": _lineage_metric(jr, "clock_step_total"),
                            "exits_held_applied": _lineage_metric(jr, "exit_held_applied_total")}
    holds = [lv for lv in rl.JITTER_LEVELS_S if levels[f"{lv}s"]["emitted"] >= rl.MIN_N
             and (levels[f"{lv}s"]["precision_lb"] or 0) >= rl.MIN_PRECISION_LB]
    out["arrival_jitter"] = {"ok": None, "reported": True, "levels": levels, "holds_at_s": max(holds) if holds else None,
                             "note": "reported, not gated (proposal 6.3): the claim names the jitter it holds at; "
                                     "holds_at_s needs n >= 300 at that level"}

    # state_loss
    mids = _mid_ms(records)
    if lag_guard_ms is not None:
        out["state_loss"] = {"ok": None, "not_applicable": "the cold-host guard is what state_loss tests; it is off here"}
    else:
        sl = run(captures, security_only, label=f"{tag}:state_loss", restart_at_ms=mids, **kw)
        early = [k for k in sl["pred"] if (t := time_4688_ms(index[k])) is not None and k[0] in sl["warm"]
                 and sl["warm"][k[0]] <= t < sl["warm"][k[0]] + rl.LAG_GUARD_MS]
        slp = _precision(sl, truth)
        # Exercised only when the baseline links a child inside that window: the restart must then suppress it.
        base_in = [k for k in base["pred"] if (t := time_4688_ms(index[k])) is not None and k[0] in sl["warm"]
                   and sl["warm"][k[0]] <= t < sl["warm"][k[0]] + rl.LAG_GUARD_MS]
        out["state_loss"] = {"ok": bool(base_in) and not early and _p(slp) >= _p(base_prec) - rl.PRECISION_TOLERANCE,
                             "exercised": bool(base_in), "baseline_links_inside_window": len(base_in),
                             "links_inside_lag_guard_after_restart": len(early), "emitted": len(sl["pred"]),
                             "precision": slp["value"], "baseline_precision": base_prec["value"],
                             "must": "a baseline link inside 60 s after the restart point; no link there after the "
                                     f"restart; precision drops <= {rl.PRECISION_TOLERANCE}"}

    # clock_step
    cs = run(captures, lambda c: ctl_clock_step(security_only(c), mids.get(c["index"], 0)), label=f"{tag}:clock_step",
             **kw)
    across, base_across = straddling(cs, index, mids), straddling(base, index, mids)
    steps = _lineage_metric(cs, "clock_step_total")
    # Exercised only when the baseline has a link the step would cut (review of PR #325, F2): with none, "no link
    # across" holds before any step is applied.
    out["clock_step"] = {"ok": bool(base_across) and not across and steps >= 1, "exercised": bool(base_across),
                         "baseline_links_across": len(base_across), "links_across_step": len(across),
                         "clock_steps": steps, "emitted": len(cs["pred"]),
                         "must": "a baseline link across the step point; none across the 30 s step back; "
                                 "lineage_clock_step_total >= 1"}

    # cross_host (observed gates; asserted reported)
    ch: dict = {}
    for scope, auth in (("observed", True), ("asserted", False)):
        xr = run(captures, lambda c: ctl_cross_host(security_only(c)), label=f"{tag}:cross_host_{scope}", auth=auth,
                 **kw)
        ch[scope] = {"cross_stream_links": len(cross_stream(xr)), "emitted": len(xr["pred"]),
                     "redelivered": _lineage_metric(xr, "redelivered_total")}
    out["cross_host"] = {"ok": ch["observed"]["cross_stream_links"] == 0 and ch["observed"]["emitted"] > 0, **ch,
                         "must": "observed scope (per-sender tokens): zero links between the two streams",
                         "note": "one host per capture: the copy names that same host from a second sender; asserted "
                                 "scope (no token) sees the copy as at-least-once redelivery (reported)"}

    out["ancestor_chain"] = ancestor_chain(captures, records, pairing, truth, base, kw, tag)
    out["controls_not_run"] = [c for c in REQUIRED_CONTROLS if c not in out]
    if lag_guard_ms is None:
        out["all_ok"] = controls_ok(out)
    else:
        out["gating"] = False
        out["held"] = sorted(c for c in REQUIRED_CONTROLS if (out.get(c) or {}).get("ok") is True)
        out["failed"] = sorted(c for c in REQUIRED_CONTROLS if (out.get(c) or {}).get("ok") is False)
    return out


# ---------------------------------------------------------------------------
# Manifest and scrub
# ---------------------------------------------------------------------------
def private_strings(captures: list) -> set:
    vals: set = set()
    for c in captures:
        for r in c["records"]:
            comp = r["rec"].get("Computer")
            if isinstance(comp, str) and len(comp) >= 3:
                vals.add(comp.lower())
            for f in _PRIVATE_FIELDS:
                v = _ed(r).get(f)
                if isinstance(v, str) and len(v) >= 3 and v not in ("-", "N/A"):
                    vals.add(v.lower())
                    vals.update(p.lower() for p in v.split("\\") if len(p) >= 3)
    return {v for v in vals if v not in _WELL_KNOWN and not v.startswith("nt-autorit")}


def scrub_findings(obj: Any, private: set) -> list:
    """Every private string (case-insensitive) that occurs in the serialized output."""
    text = json.dumps(obj, sort_keys=True).lower()
    return sorted(p for p in private if p in text)


def manifest(captures: list) -> list:
    out = []
    for c in captures:
        counts = Counter(f"{r['rec'].get('Channel')}|{r['rec'].get('EventID')}" for r in c["records"])
        out.append({"capture": c["name"], "machine": c["machine"], "records": len(c["records"]),
                    "bad_lines": c["bad_lines"], "checksums_ok": c["checksums_ok"],
                    "files": {k: v["sha256"] for k, v in sorted(c["files"].items())},
                    "computer_names": len({r["rec"].get("Computer") for r in c["records"]}),
                    "event_counts": dict(sorted(counts.items()))})
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def _event_image(r: Optional[dict]) -> str:
    if r is None:
        return ""
    return _img(r, "Image") if r["rec"].get("Channel") == SYSMON else _img(r)


def _link_fact(index: dict, lk: dict) -> dict:
    return {"from_image": _event_image(index.get(_key_of_event(lk.get("from_event_id")))),
            "to_image": _event_image(index.get(_key_of_event(lk.get("to_event_id")))),
            "basis": lk.get("basis"), "order": lk.get("order"), "trust": lk.get("trust")}


def facts(records: list, pairing: dict, truth: dict, base: dict, links_c: list) -> dict:
    """Non-private aggregates that the claim rows cite, so a reader can check them without the capture (review F5):
    image basenames only (no path, account, host or id)."""
    index = {_key(r): r for r in records}
    starts = [r for r in records if _is(r, SECURITY, 4688)]
    per_image: dict = defaultdict(lambda: {"starts": 0, "pids": set()})
    for r in starts:
        slot = per_image[_img(r)]
        slot["starts"] += 1
        slot["pids"].add((_host(r), _hexint(_ed(r).get("NewProcessId"))))
    top = sorted(per_image.items(), key=lambda kv: (-kv[1]["starts"], kv[0]))[:8]
    unseen = Counter()
    for k, (tp, why) in truth.items():
        if why == "parent_sysmon_start_not_in_stream":
            unseen[_img(pairing["pairs"].get(k), "ParentImage")] += 1
    # Gap between consecutive starts of one (host, pid, image), whole seconds: how close PID reuse comes (pairing).
    gaps: Counter = Counter()
    last: dict = {}
    for r in sorted(starts, key=lambda r: (_hexint(r["rec"].get("EventRecordID")) or 0, r["line"])):
        k = (_host(r), _hexint(_ed(r).get("NewProcessId")), _img(r))
        t = time_4688_ms(r)
        if k in last and t is not None and last[k] is not None:
            d = (t - last[k]) // 1000
            gaps["3+" if d >= 3 else str(d)] += 1
        last[k] = t
    audit = audit_truth(records)
    both = [k for k, (tp, _w) in truth.items() if tp is not None and audit.get(k) is not None]
    return {
        "top_images_4688": {img: {"starts": v["starts"], "distinct_pids": len(v["pids"])} for img, v in top},
        "children_whose_parent_start_is_not_in_stream_by_parent_image": dict(unseen.most_common(5)),
        "same_pid_same_image_restart_gap_s": dict(sorted(gaps.items())),
        "truths_agree": {"children_with_both_truths": len(both),
                         "same_parent": sum(1 for k in both if truth[k][0] == audit[k])},
        "reconstructed_links": [{"child_image": _img(index.get(k)), "parent_image": _img(index.get(p)), "grade": g}
                                for k, (p, g) in sorted(base["pred"].items())],
        "causal_links": [_link_fact(index, lk) for lk in cl.graded_links(links_c)],
        # the same program raised both alerts: says no cause, so it is listed apart and never called causal
        "same_process_links": [_link_fact(index, lk) for lk in links_c if lk.get("basis") in cl.SAME_PROGRAM_BASES],
    }


def grade(captures: list, *, with_controls: bool = True, guard_off_controls: bool = True) -> dict:
    records = [r for c in captures for r in c["records"]]
    pairing = pair_sysmon(records)
    truth = sysmon_truth(records, pairing)

    base = run(captures, security_only, label="reconstructed")
    tracker = grade_reconstructed(captures, records, pairing, truth, base)
    links_r, _graphs_r = rl.correlate(base["alerts"])
    ancestors = grade_reconstructed_links(records, pairing, truth, links_r)
    # The guard-off counterfactual (reported, never gated): the tracker with a 0 s cold-host guard, so the first 60 s of
    # the capture are graded too. The shipped tracker keeps its guard; this only shows what the guard held back.
    base_off = run(captures, security_only, label="reconstructed_guard_0", lag_guard_ms=0)
    tracker_off = grade_reconstructed(captures, records, pairing, truth, base_off)
    if with_controls:
        ctl = controls(captures, base, truth, records, pairing, base_off=base_off)
        ctl_off = (controls(captures, base_off, truth, records, pairing, lag_guard_ms=0) if guard_off_controls
                   else {"skipped": True})
    else:
        ctl = {"all_ok": False, "skipped": True, "controls_not_run": list(REQUIRED_CONTROLS)}
        ctl_off = {"skipped": True}
    r_gate = rl.gate(tracker, ctl["all_ok"])

    full = run(captures, every_record, label="causal")
    links_c, graphs_c = rl.correlate(full["alerts"])
    items = causal_items(records, pairing, full["alerts"])
    audit = audit_truth(records)
    story = cl.grade_storyline("rd1-capture", links_c, causal_truth_links(items, audit), items)
    c_gate = cl.gate([story])
    keyed_bases = Counter(lk.get("basis") for lk in cl.graded_links(links_c))
    observed = facts(records, pairing, truth, base, links_c)

    return {
        "schema": SCHEMA,
        "captures": manifest(captures),
        "machines": sorted({c["machine"] for c in captures}),
        "pairing": {k: v for k, v in pairing.items() if k not in ("pairs", "rev")},
        "reconstructed": {
            "stream": "Security channel only, Fluent Bit write order; Sysmon removed (truth only)",
            "tracker": tracker,
            "lineage_metrics": base["metrics"],
            "ws8_links": ancestors,
            "controls": ctl,
            "gate": r_gate,
            "guard_off_counterfactual": {
                "note": ("reported, never gated: the tracker with lag_guard_ms 0 on the same records, so the children of "
                         "the first 60 s are graded too; state_loss does not apply"),
                "tracker": {k: tracker_off[k] for k in ("children", "gradable", "emitted", "precision", "recall",
                                                        "cells")},
                "controls": ctl_off,
            },
        },
        "causal": {
            "stream": ("every record (Security + Sysmon); a per-capture sender token stamped by this harness "
                       "(scope observed as the twin measures it; ws1 is not in the path)"),
            "truth": "Security 4688/4689 in EventRecordID order (independent of ProcessGuid)",
            "alerts": len(full["alerts"]),
            "alerts_keyed": sum(1 for a in full["alerts"] if a.get("causal_keys")),
            "links_by_basis": dict(sorted((str(k), v) for k, v in keyed_bases.items())),
            "same_process_links": len(links_c) - len(cl.graded_links(links_c)),
            "incidents": len(graphs_c),
            "graded": {k: v for k, v in story.items() if k != "non_gradable"},
            "non_gradable_by_reason": dict(sorted(Counter(x["reason"] for x in story["non_gradable"]).items())),
            "gate": {k: v for k, v in c_gate.items() if k != "pooled"},
        },
        "dlq": {"reconstructed_run": base["dlq"], "causal_run": full["dlq"]},
        "facts": observed,
    }


def summary(res: dict) -> str:
    rg, cg = res["reconstructed"]["gate"]["cells"], res["causal"]["gate"]
    cells = "; ".join(f"{k}: {v['verdict']} n={v['n']} hosts={v['hosts']}" for k, v in sorted(rg.items()))
    t = res["reconstructed"]["tracker"]
    return (f"reconstructed: {cells}; emitted {t['emitted']} of {t['children']} children, gradable {t['gradable']} | "
            f"causal: {cg['verdict']} ({'; '.join(cg['reasons']) or 'ok'}), links {res['causal']['links_by_basis']} | "
            f"same_process links (same program, not graded): {res['causal']['same_process_links']}")


def _parse_capture_arg(s: str) -> tuple:
    """``DIR`` -> (DIR, machine-1); ``DIR=LABEL`` -> (DIR, LABEL). A label outside ``[a-z0-9][a-z0-9-]{0,31}`` is refused
    with ValueError (never silently read as part of the path)."""
    path, sep, machine = s.rpartition("=")
    if not sep:
        return Path(s), DEFAULT_MACHINE
    if not _MACHINE.fullmatch(machine):
        raise ValueError(f"machine label {machine!r} must match [a-z0-9][a-z0-9-]{{0,31}}")
    return Path(path), machine


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--capture", action="append", required=True,
                    help="capture folder, optionally =MACHINE (a distinct machine or OS install; default machine-1)")
    ap.add_argument("--out", help="write the aggregate JSON here (refused if it carries a private string)")
    ap.add_argument("--no-controls", action="store_true")
    a = ap.parse_args(argv)
    caps = []
    for i, s in enumerate(a.capture):
        try:
            path, machine = _parse_capture_arg(s)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if not (path / "records.ndjson").is_file():
            print(f"no records.ndjson in {path.name}", file=sys.stderr)
            return 2
        caps.append(load_capture(path, i, machine))
    bad = [c["name"] for c in caps if not c["checksums_ok"]]
    if bad:
        print(f"checksum mismatch or missing SHA256SUMS.txt in {bad}: refusing to grade", file=sys.stderr)
        return 2
    res = grade(caps, with_controls=not a.no_controls)
    leaks = scrub_findings(res, private_strings(caps))
    if leaks:
        print(f"refusing to write: the output carries {len(leaks)} private string(s) from the capture", file=sys.stderr)
        return 3
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(summary(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
