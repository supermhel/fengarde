#!/usr/bin/env python3
"""rd1_capture_grade -- grade a REAL RD1 Windows capture through FENGARDE's reconstructed-link and causal-link gates.

INPUT
    One or more RD1 capture folders written by ``lab/windows/sandbox/sandbox-capture.ps1`` (or ``run-lab.ps1``):
    ``records.ndjson`` (Fluent Bit ``out_file`` text, one ``<tag>: [<ts>, {record}]`` per line, winevtlog with
    ``Event_Data_As_Map true``) and ``SHA256SUMS.txt``. Captures stay LOCAL: they hold the throwaway computer name,
    account names and SIDs, and nothing from them is committed. Only this tool, its test and the AGGREGATE output
    (counts, rates, Wilson intervals, file hashes) go into the repo; ``scrub_findings`` refuses an output that
    contains any computer, account, domain or SID string seen in the input.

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
        unique 4688 twin; an unpaired Sysmon 1 or a non-process event is its own step and has no truth link).

HOSTS (proposal 6.4, owner amendment): a host is a distinct machine or OS install; several sandbox runs on one machine
count as ONE host. The computer name inside a capture cannot tell (every sandbox run gets a fresh one), so the machine
is DECLARED per capture (``--capture DIR=MACHINE``). An undeclared capture is put on machine ``machine-1``: by default
every capture counts as the same machine (fail closed, never an inflated host count).

CONTROLS on real data (reported; they gate nothing while the cells are below n): ``shift_1h`` (every time + 1 h: every
child's outcome identical), ``mirror`` (times reversed per host and delivered in that order: emitted links <= 5 % of
baseline), ``drop_exits`` (every 4689 removed: every emitted link ``lifetime_untracked``).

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
PAIR_WINDOW_MS = 1_000
SHIPPER = "fluentbit-winevtlog"
DEFAULT_MACHINE = "machine-1"
_MACHINE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
#: Event-data fields whose values identify the capture host or its accounts; scrub_findings looks for them in the output.
_PRIVATE_FIELDS = ("SubjectUserName", "SubjectDomainName", "SubjectUserSid", "TargetUserName", "TargetDomainName",
                   "TargetUserSid", "User", "ParentUser", "MemberName", "MemberSid", "SamAccountName", "UserPrincipalName",
                   "WorkstationName", "TargetSid", "IpAddress")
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


def run(captures: list, records_of, *, delivery=None) -> dict:
    """Feed each capture's records through ws2 -> ws4 (its own Detector and sender token) and collect, per 4688, the
    tracker's 1-hop parent, plus every alert. ``records_of(capture)`` picks and may rewrite the records."""
    ws2, ws4 = rl.ws2_module(), rl.ws4_module()
    pred: dict = {}
    seen: set = set()
    alerts: list = []
    dlq: Counter = Counter()
    metrics: list = []
    for cap in captures:
        det = ws4.Detector(plugin_rule_dirs=[])
        selfmap: dict = {}
        recs = records_of(cap)
        for r in (delivery(recs) if delivery else recs):
            payload = {"raw": copy.deepcopy(r["rec"]),
                       "meta": {"shipper": SHIPPER, "received_at": int(r["read_ts"]) if isinstance(
                           r["read_ts"], (int, float)) else 0, "ingest_id": _ingest_id(r),
                           "shipper_ip": f"10.77.0.{cap['index'] + 1}"}}
            e, errs = ws2.normalize_one(payload)
            if e is None:
                dlq[f"{r['rec'].get('Channel')}|{r['rec'].get('EventID')}"] += 1
                continue
            e.setdefault("siem", {}).setdefault("sender", {})["auth"] = {"method": "token",
                                                                       "id": f"rd1-capture-{cap['index']}"}
            e2, matched, _ = det.process(e)
            lin = det.alert_lineage(e2) if _is(r, SECURITY, 4688) else None
            if _is(r, SECURITY, 4688):
                seen.add(_key(r))
            if lin is not None:
                selfmap[lin["self"]] = _key(r)
                if lin["ancestors"]:
                    a0 = lin["ancestors"][0]
                    pred[_key(r)] = (selfmap.get(a0["h"]), a0["grade"])
            for rule in matched:
                alerts.append(ws4.make_alert(e2, rule, e2["siem"]["score"], lineage=lin))
        metrics.append({k: v for k, v in det.metrics().items() if k.startswith("lineage_")})
    return {"pred": pred, "seen": seen, "alerts": alerts, "dlq": dict(sorted(dlq.items())), "metrics": metrics}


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


def controls(captures: list, base: dict, truth: Optional[dict] = None, records: Optional[list] = None) -> dict:
    """The raw controls on the real records. Bars are the twin's (reconstructed_links), never re-tuned here: a control
    that does not behave is reported with ``ok`` False and what the links were, as a finding."""
    out: dict = {}
    truth = truth or {}
    index = {_key(r): r for r in records or []}
    shifted = run(captures, lambda c: ctl_shift(security_only(c)))
    same = {k: v for k, v in shifted["pred"].items()} == base["pred"]
    out["shift_1h"] = {"emitted": len(shifted["pred"]), "baseline": len(base["pred"]), "ok": same,
                       "must": "every child's outcome and grade identical"}
    mirrored = run(captures, lambda c: security_only(c), delivery=ctl_mirror)
    bar = rl.MIRROR_MAX_FRACTION * len(base["pred"])
    wrong = sum(1 for k, (p, _g) in mirrored["pred"].items() if truth.get(k, (None, ""))[0] != p)
    # A mirrored link to a parent that is NOT the child's real parent but has the same pid and image: PID reuse
    # (only meaningful when the records are at hand; aggregate count only).
    reused = sum(1 for k, (p, _g) in mirrored["pred"].items()
                 if p is not None and p in index and k in index and truth.get(k, (None, ""))[0] != p
                 and _hexint(_ed(index[p]).get("NewProcessId")) == _hexint(_ed(index[k]).get("ProcessId")))
    out["mirror"] = {"emitted": len(mirrored["pred"]), "baseline": len(base["pred"]),
                     "wrong_vs_sysmon_truth": wrong, "parent_is_a_pid_reuse": reused,
                     "ok": len(mirrored["pred"]) <= bar, "must": f"emitted <= {rl.MIRROR_MAX_FRACTION} x baseline"}
    dropped = run(captures, lambda c: ctl_drop_exits(security_only(c)))
    grades = Counter(g for _p, g in dropped["pred"].values())
    out["drop_exits"] = {"emitted": len(dropped["pred"]), "grades": dict(sorted(grades.items())),
                         "ok": set(grades) <= {"lifetime_untracked"},
                         "must": "every emitted link lifetime_untracked"}
    out["all_ok"] = all(v["ok"] for v in out.values() if isinstance(v, dict))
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
def grade(captures: list, *, with_controls: bool = True) -> dict:
    records = [r for c in captures for r in c["records"]]
    pairing = pair_sysmon(records)
    truth = sysmon_truth(records, pairing)

    base = run(captures, security_only)
    tracker = grade_reconstructed(captures, records, pairing, truth, base)
    links_r, _graphs_r = rl.correlate(base["alerts"])
    ancestors = grade_reconstructed_links(records, pairing, truth, links_r)
    ctl = controls(captures, base, truth, records) if with_controls else {"all_ok": False, "skipped": True}
    r_gate = rl.gate(tracker, ctl["all_ok"])

    full = run(captures, every_record)
    links_c, graphs_c = rl.correlate(full["alerts"])
    items = causal_items(records, pairing, full["alerts"])
    audit = audit_truth(records)
    story = cl.grade_storyline("rd1-capture", links_c, causal_truth_links(items, audit), items)
    c_gate = cl.gate([story])
    keyed_bases = Counter(lk.get("basis") for lk in links_c)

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
        },
        "causal": {
            "stream": "every record (Security + Sysmon), per-capture ingest token (scope observed)",
            "truth": "Security 4688/4689 in EventRecordID order (independent of ProcessGuid)",
            "alerts": len(full["alerts"]),
            "alerts_keyed": sum(1 for a in full["alerts"] if a.get("causal_keys")),
            "links_by_basis": dict(sorted((str(k), v) for k, v in keyed_bases.items())),
            "incidents": len(graphs_c),
            "graded": {k: v for k, v in story.items() if k != "non_gradable"},
            "non_gradable_by_reason": dict(sorted(Counter(x["reason"] for x in story["non_gradable"]).items())),
            "gate": {k: v for k, v in c_gate.items() if k != "pooled"},
        },
        "dlq": {"reconstructed_run": base["dlq"], "causal_run": full["dlq"]},
    }


def summary(res: dict) -> str:
    rg, cg = res["reconstructed"]["gate"]["cells"], res["causal"]["gate"]
    cells = "; ".join(f"{k}: {v['verdict']} n={v['n']} hosts={v['hosts']}" for k, v in sorted(rg.items()))
    t = res["reconstructed"]["tracker"]
    return (f"reconstructed: {cells}; emitted {t['emitted']} of {t['children']} children, gradable {t['gradable']} | "
            f"causal: {cg['verdict']} ({'; '.join(cg['reasons']) or 'ok'}), links {res['causal']['links_by_basis']}")


def _parse_capture_arg(s: str) -> tuple:
    path, sep, machine = s.rpartition("=")
    if not sep or not _MACHINE.fullmatch(machine or ""):
        return Path(s), DEFAULT_MACHINE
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
        path, machine = _parse_capture_arg(s)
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
