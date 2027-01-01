#!/usr/bin/env python3
"""storyline_gate -- split real captures into storylines and run the ADR-012 causal-link gate over both bases.

``rd1_capture_grade.py`` grades every Windows capture as ONE storyline and knows ``process_tree`` only, so on its own it
can never clear the gate's bars for storylines and bases. This tool adds what is missing and changes nothing else: the
gate (``causal_links.gate``), its thresholds, the rules, ws2, ws4 and ws8 run as they are.

VARIANTS OF ONE ATTACK ARE ONE STORYLINE (ADR-012, owner decision 2026-12-23). Every network marker (``FBLAB-N<n>``) is a
variant of one attack, a DNS tunnel, so the gate counts all of them as ONE storyline, for the number of storylines and
for the 40 % share. The Windows markers (``FBLAB-S<n>``) are grouped the same way, by the attack the kit's plan says each
one runs (``storylines.runs``): all runs of one attack are ONE storyline. A marker the plan gives no attack is unknown:
not gradable, never a storyline of its own. ``storylines`` in the result still shows each marker.

INPUT
    ``--capture DIR``   an RD1 Windows capture folder (``rd1_capture_grade.load_capture``), basis ``process_tree``.
    ``--network DIR``   a network capture folder, basis ``network_flow``: sensor logs as the sensor wrote them (one JSON
                        object per line, the names in ``SENSOR_FILES``), ``network-truth.json`` (``network_truth.py``) and
                        ``SHA256SUMS.txt`` over all of them. A sum for a file of any other name is refused (a rotated ``dns.2.log``
        would be skipped in silence). Captures stay local; only the aggregate may be committed.

WHICH CAPTURE COUNTS (owner decision 2026-12-23). The gate reads ONE Windows and ONE network capture: of each, the first
complete one by the start time in the capture's own metadata (``workload.json`` ``started_utc``; the earliest packet in
the truth file). Nothing is pooled with them. Every other capture given, failed and incomplete attempts included, is
listed in ``captures`` with its time and state and, when it can be graded, graded on its own in ``other_captures``.
The grader trusts these times. Captures made before 2026-12-23 do not count (the plan did not exist; owner
decision 2026-12-23). Two Windows
captures with one start time, or two Zeek captures with one start time or one packet file, are refused: which is first
would be a matter of folder names. A damaged capture (bad checksum) is listed and not graded; if it is the one that
would count, the run is refused.
Complete means: Windows, ``DONE.txt`` and no ``INCOMPLETE.txt``; network, a truth file that lists every planned marker.
Zeek is the sensor that counts; a capture with a Suricata ``eve.json`` is reported and never counted. A capture that was
made and NOT handed to this tool cannot be noticed by it: the operator lists every attempt.

THE PLAN MUST NOT CHANGE AFTER RECORDING. ``environment.json`` carries the sha256 of the plan the kit ran and
``workload.json`` the attack of every marker. If the first complete Windows capture disagrees with the repo's plan on
either, the run is refused.

THE SPLIT never reads a key under test (ProcessGuid, Suricata ``flow_id``, Zeek ``uid``).
    process   a storyline root is the Security 4688 whose command line holds ``<marker> storyline root``
              (``lab/windows/fblab-plan.json``). A process belongs to the one root on its parent chain in the Security audit
              truth (4688 / 4689 in record order). The markers the plan names are the known ones.
    network   a step is one alert document: all versions of one alert id, and alerts raised by the same record. Its
              conversation comes from the truth file, through the address, port, protocol and time of the records that
              triggered it, and the conversation carries the marker. Truth links join the steps of one conversation on
              one sensor in time order, as ADR-012 defines the basis (neighbours, never a clique).

FAIL CLOSED. Not gradable, with the reason counted in ``not_gradable_steps``: no or a refused truth file, a record that
matches no conversation or two, a step whose records name two conversations or two sensors, a marker the plan or the
truth file does not list, a process under two roots or under a marker used twice. Such a step gives no truth link. A
link ws8 emitted onto it counts as WRONG, unless the truth confirms the link and only the storyline is missing: then it
is reported (``outside.correct_not_counted``) and counts for nothing. Wrong links outside every storyline stay in the
pooled precision and in the precision of their basis. The same bytes cannot be given twice: two folders with one
Windows record file or the same sensor logs are refused. A Zeek and a Suricata reading of one packet file may both be
given; they are never pooled.

ORDER CONTROLS (``result["order_controls"]``). A PASS MARK OF A REAL RECORDING (owner decision 2026-12-24, fixed before
the first recording): one ``failed`` control makes the recording ``fail``, whatever the other figures say, and takes its
basis out of ``claimable_bases``. ``not testable`` is not ``failed``: it changes no verdict and is reported beside the
outcome (``result["gate"]["order_controls_not_testable"]``). The synthetic gate (``causal_links.gate``, ``eval/twin``)
is not changed by this.
ws8 runs again with the capture's alert times mirrored, with the times of the two steps of one truth link swapped, and
shifted by 1 h (``link_order_controls``' own perturbations), and each control of each storyline reads ``ok``, ``failed``
or ``not testable``. LINK BY LINK, NO EXCEPTION: in every run, each truth pair ws8 draws must read what the times of its
own key-carrying alerts say (right when the cause is earlier, wrong when it is later, either way round a key-carried
``process_tree`` link never turns child to parent). A record that contradicts the truth is part of that expectation, so
honest data needs no allowance, and an allowance would only hide a linker. A basis is named as evidence for direction
only if a key carries the direction there AND ``mirror`` AND ``swap`` read ``ok`` on every planned storyline. On
``network_flow`` ws8 takes the direction from the time order, so an ``ok`` there is never evidence.

WHAT THE VERDICT DOES NOT SAY. A ``pass`` on captures from the owner's lab is a "real recording, own lab, not
independent", or "... own cloud lab ..." for a recording made on a cloud machine (``label``; "simulated" for made-up
data). The label is the recording's own (``label`` in ``network-truth.json``; in ``environment.json``, where a Windows
capture without one is "own lab"); any other value refuses the run, and two halves with two labels show both.
The gate's floors hold for the pooled links AND for each basis
on its own (``causal_links.gate``). Network direction is right by construction (truth and ws8 both order by time), and an
alert FENGARDE misses takes its links out of the gradable ones, not out of recall: compare ``planned_links``.

Usage::

    python eval/real/storyline_gate.py --capture <rd1 folder>=machine-1 --network <network folder> --out <file outside the repo>

with one ``--capture`` or ``--network`` for EVERY attempt, the failed ones too.

Deterministic: no wall clock, one fixed shuffle seed.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import network_truth as nt  # noqa: E402
import rd1_capture_grade as g  # noqa: E402

rl, cl = g.rl, g.cl
import key_controls as kc  # noqa: E402  (eval/twin, on sys.path through rd1_capture_grade)
import link_order_controls as loc  # noqa: E402

SCHEMA = "fengarde.storyline-gate/1"
PLAN = g.ROOT / "lab" / "windows" / "fblab-plan.json"
TRUTH_FILE = "network-truth.json"
#: Sensor log name -> FENGARDE source type. Suricata writes one file, Zeek one per stream.
SENSOR_FILES = {"eve.json": "suricata_eve", "conn.log": "zeek_json", "dns.log": "zeek_json", "notice.log": "zeek_json",
                "modbus.log": "zeek_json", "modbus_detailed.log": "zeek_json"}
BASIS = "network_flow"
OUTSIDE = "outside-storylines"
#: The one storyline all network markers count as.
NETWORK_ATTACK = "FBLAB-N: DNS tunnel"
#: The planned network capture (note, section 4): clients FBLAB-N1..N3, connections each, bursts per connection.
NETWORK_PLAN = {"stories": 3, "conns": 6, "rounds": 3}
#: Pins the numbers above, as ``kit_plan_sha256`` pins the Windows plan: a changed plan fails the test.
NETWORK_PLAN_SHA256 = "007f77c7699223cc82c73809f59582e3ee82c3b82870ee99e32a13a31e23686f"
NETWORK_MARKERS = frozenset(f"FBLAB-N{i}" for i in range(1, NETWORK_PLAN["stories"] + 1))
REAL_LABEL = "real recording, own lab, not independent"
CLOUD_LABEL = "real recording, own cloud lab, not independent"
#: The only labels a recording may describe itself with (owner decision 2026-12-24). Nothing here says "independent".
LAB_LABELS = (REAL_LABEL, CLOUD_LABEL)
#: The day the plans were fixed. A capture that started earlier never counts (owner decision 2026-12-23).
PLAN_SINCE_MS = int(datetime(2026, 12, 23, tzinfo=timezone.utc).timestamp() * 1000)
#: The twin's pre-registered ``key_shuffle`` seed (report.CAUSAL_SHUFFLE_SEED). Never chosen after looking at a result.
SHUFFLE_SEED = 7
_ROOT = re.compile(r"\b(FBLAB-[A-Z][0-9]{1,3}) storyline root\b")


# ---------------------------------------------------------------------------
# Process half: the split of an RD1 capture
# ---------------------------------------------------------------------------
def plan_attacks() -> dict:
    """``{marker: attack}`` from the kit's plan; a run that names no attack of the plan has no entry."""
    s = json.loads(PLAN.read_text(encoding="utf-8"))["storylines"]
    return {f"FBLAB-S{i}": a for i, a in enumerate(s.get("runs") or [], 1) if a in (s.get("attacks") or {})}


def plan_markers() -> frozenset:
    return frozenset(plan_attacks())


def planned_links() -> dict:
    """Truth links the two plans hold: parent and child both raise a rule; neighbouring bursts of one connection."""
    attacks = json.loads(PLAN.read_text(encoding="utf-8"))["storylines"]["attacks"]
    per = {}
    for name, a in attacks.items():
        by_id = {x["id"]: x for x in a["template"]}
        per[name] = sum(1 for x in a["template"] if x["parent"] and x["rule"] and by_id[x["parent"]]["rule"])
    n = NETWORK_PLAN
    return {"process_tree": sum(per[a] for a in plan_attacks().values()),
            BASIS: n["stories"] * n["conns"] * (n["rounds"] - 1)}


def _label(said, name: str) -> str:
    """The label a recording gives itself, one of ``LAB_LABELS``. Anything else refuses the whole run; the message
    never repeats what the file said."""
    if said not in LAB_LABELS:
        raise ValueError(f"{name}: the recording's description must give its label, exactly "
                         f"{' or '.join(repr(x) for x in LAB_LABELS)}: refusing to grade")
    return said


def _utc_ms(text) -> Optional[int]:
    """``2026-12-23T10:00:00.1234567Z`` (PowerShell's ``o`` format) -> epoch ms."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)", str(text))
    if not m:
        return None
    try:
        return int(datetime.fromisoformat(m[1] + m[2].replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return None


def load_process(folder: Path, index: int, machine: str) -> dict:
    """``rd1_capture_grade.load_capture`` plus what the capture says about itself (``meta``). A metadata file counts
    only when SHA256SUMS.txt confirms it. A failed attempt may hold no records."""
    if not folder.is_dir():
        raise ValueError(f"no capture folder {folder.name}")
    cap: dict[str, Any] = {"index": index, "name": folder.name, "machine": machine, "files": {}, "records": [], "bad_lines": 0,
           "checksums_ok": False}
    if (folder / "records.ndjson").is_file():
        try:
            cap = g.load_capture(folder, index, machine)
        except UnicodeDecodeError:
            pass   # damaged beyond reading

    def doc(name: str, confirmed: bool = True) -> dict:
        if confirmed and not cap["files"].get(name, {}).get("ok"):
            return {}
        try:
            got = json.loads((folder / name).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, RecursionError):
            return {}
        return got if isinstance(got, dict) else {}

    env, wl = doc("environment.json"), doc("workload.json")
    stories = wl.get("storylines")
    stories = [stories] if isinstance(stories, dict) else stories
    cap["meta"] = {
        "plan_sha256": str(env.get("kit_plan_sha256") or "").lower(),
        "attacks": {str(s.get("marker")): str(s.get("attack")) for s in stories or [] if isinstance(s, dict)},
        # a damaged capture's own time is read unconfirmed, only to see whether it is the one that would count
        "started_ms": _utc_ms((wl if cap["checksums_ok"] else doc("workload.json", False)).get("started_utc")),
        "workload": bool(wl) or not cap["checksums_ok"],
        # the old kit recorded no plan hash; an unreadable environment.json proves nothing of the kind
        "old_kit": (lambda e: bool(e) and not e.get("kit_plan_sha256"))(doc("environment.json", False)),
        "simulated": bool(env.get("simulated")),
        # the Windows kit writes no label: its recordings are made on the owner's PC
        "label": _label(env["label"], folder.name) if "label" in env else REAL_LABEL,
        "complete": (folder / "DONE.txt").is_file() and not (folder / "INCOMPLETE.txt").is_file(),
    }
    return cap


def plan_mismatch(cap: dict) -> str:
    """Why this capture was not recorded with the repo's plan, or ``""``."""
    meta = cap["meta"]
    if meta["plan_sha256"] != g._sha256(PLAN):
        return ("environment.json records another fblab-plan.json" if meta["plan_sha256"]
                else "no confirmed kit_plan_sha256 in environment.json")
    if not meta["attacks"]:
        return "no confirmed workload.json"
    runs = json.loads(PLAN.read_text(encoding="utf-8"))["storylines"]["runs"]
    for marker, attack in meta["attacks"].items():
        m = re.fullmatch(r"FBLAB-S([0-9]{1,3})", marker)
        if not m or attack != runs[(int(m[1]) - 1) % len(runs)]:
            return "workload.json gives a marker another attack than the plan"
    return ""


def process_storylines(records: list, audit: dict, known: frozenset) -> dict:
    """``{4688 key: (marker or None, reason)}`` over the Security audit parent chain; no Sysmon field is read."""
    roots = {}
    for r in records:
        if g._is(r, g.SECURITY, 4688):
            m = _ROOT.search(str(g._ed(r).get("CommandLine") or ""))
            if m:
                roots[g._key(r)] = m.group(1)
    used = Counter((k[0], m) for k, m in roots.items())
    out: dict = {}
    for k in audit:
        chain, cur = set(), k
        while cur is not None and cur not in chain:
            chain.add(cur)
            cur = audit.get(cur)
        mine = [r for r in chain if r in roots]
        if not mine:
            out[k] = (None, "no_storyline")
        elif len(mine) > 1:
            out[k] = (None, "several_storyline_roots")
        elif roots[mine[0]] not in known:
            out[k] = (None, "unknown_storyline")
        elif used[(mine[0][0], roots[mine[0]])] > 1:
            out[k] = (None, "storyline_marker_used_twice")
        else:
            out[k] = (roots[mine[0]], "")
    return out


def process_case(cap: dict, known: frozenset) -> dict:
    known = known & set(cap["meta"]["attacks"])   # a marker the workload did not report is not gradable
    records = cap["records"]
    alerts = _own_ids(g.run([cap], g.every_record, label="storyline")["alerts"], f"rd1-{cap['index']}")
    items = g.causal_items(records, g.pair_sysmon(records), alerts)
    audit = g.audit_truth(records)
    story = process_storylines(records, audit, known)
    marker: dict = {}
    for it in items:
        step = it["step"]
        if step.startswith("proc:"):
            _, c, line = step.split(":")
            marker[step] = story.get((int(c), int(line)), (None, "no_storyline"))
        else:
            marker[step] = (None, "not_a_process_start")
    return {"basis": "process_tree", "alerts": alerts, "items": items, "truth": g.causal_truth_links(items, audit),
            "marker": marker, "sensor": {}}


# ---------------------------------------------------------------------------
# Network half: reading, the pipeline, steps and truth
# ---------------------------------------------------------------------------
def load_network(folder: Path, index: int) -> dict:
    if not folder.is_dir():
        raise ValueError(f"no capture folder {folder.name}")
    sums = g.read_sums(folder)
    unknown = sorted(set(sums) - set(SENSOR_FILES) - {TRUTH_FILE})
    if unknown:
        raise ValueError(f"SHA256SUMS.txt of {folder.name} lists file(s) this tool does not read: {', '.join(unknown)}")
    names = [n for n in (*SENSOR_FILES, TRUTH_FILE) if (folder / n).is_file()]
    files = {n: g._sha256(folder / n) for n in names}
    records: list = []
    bad = 0
    for name in names:
        if name == TRUTH_FILE:
            continue
        with (folder / name).open(encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except (ValueError, RecursionError):
                    rec = None
                if not isinstance(rec, dict):
                    bad += 1
                    continue
                records.append({"cap": index, "line": len(records), "source_type": SENSOR_FILES[name], "rec": rec})
    truth, why = nt.read_truth(folder / TRUTH_FILE)
    label = None   # a real network recording has no default: it may have been made on either machine
    if truth is not None and (truth.recording_label is not None or not truth.simulated):
        label = _label(truth.recording_label, folder.name)
    return {"label": label, "index": index, "name": folder.name, "files": files, "records": records, "bad_lines": bad,
            "has_sums": bool(sums),
            "checksums_ok": bool(records) and all(
                sums.get(n) == files.get(n) for n in (*SENSOR_FILES, TRUTH_FILE)),   # listed but gone is not ok either
            "truth": truth, "truth_error": why}


def _own_ids(alerts: list, prefix: str) -> list:
    """Alert ids made unique per capture: two captures of one plan can mint the same (rule, group, minute) id."""
    return [dict(a, alert_id=f"{prefix}|{a.get('alert_id')}") for a in alerts]


def run_network(cap: dict) -> tuple:
    """Every record through ws2 and one ws4 ``Detector``, in event-time order: ``(alerts, counts)``.

    The harness stamps one sender token per capture as ``rd1_capture_grade.run`` does (scope ``observed``; ws1 is not in
    the path) and takes the record's own time as the receipt time (the logs are read after the fact)."""
    ws2, ws4 = rl.ws2_module(), rl.ws4_module()
    counts: Counter = Counter()
    events = []
    for r in cap["records"]:
        t = nt.record_ms(r["source_type"], r["rec"])
        if t is None:
            counts["record_without_time"] += 1   # ws2 would stamp the wall clock
            continue
        e, _errs = ws2.normalize_one({"source_type": r["source_type"], "raw": copy.deepcopy(r["rec"]), "meta": {
            "received_at": t, "ingest_id": f"net|{r['cap']}|{r['line']}", "shipper_ip": f"10.78.0.{r['cap'] + 1}"}})
        if e is None:
            counts["not_normalized"] += 1
            continue
        e.setdefault("siem", {}).setdefault("sender", {})["auth"] = {"method": "token", "id": f"network-{r['cap']}"}
        events.append((e["time"], r["line"], e))
    det = ws4.Detector(plugin_rule_dirs=[])
    alerts = []
    for _t, _line, e in sorted(events, key=lambda x: x[:2]):
        e2, matched, _action = det.process(e)
        alerts += [ws4.make_alert(e2, rule, e2["siem"]["score"]) for rule in matched]
    counts["normalized"] = len(events)
    return _own_ids(alerts, f"net-{cap['index']}"), dict(sorted(counts.items()))


def _steps(alerts: list) -> list:
    """The step number of each alert: alerts that share an alert id or a triggering record are one step."""
    parent: dict = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            x = parent[x]
        return x

    for a in alerts:
        parent[find(("alert", a["alert_id"]))] = find(("record", a.get("trigger_event_id")))
    number: dict = {}
    return [number.setdefault(find(("alert", a["alert_id"])), len(number)) for a in alerts]


def network_case(cap: dict) -> dict:
    alerts, counts = run_network(cap)
    by_id = {f"net|{r['cap']}|{r['line']}": r for r in cap["records"]}
    truth: Optional[nt.FlowTruth] = cap["truth"]
    grouped: dict = defaultdict(list)
    items = []
    for a, n in zip(alerts, _steps(alerts)):
        step = f"flow:{cap['index']}:{n}"
        items.append({"step": step, "alert": a})
        grouped[step].append(a)
    marker, sensor_of, chains = {}, {}, defaultdict(list)
    for step, group in grouped.items():
        convs, sensors, whys = {}, set(), set()
        for rid in {a.get("trigger_event_id") for a in group}:
            r = by_id[rid]
            sensors.add((r["source_type"], str(r["rec"].get("host") or "")))
            conv, why = (truth.label(nt.seen(r["source_type"], r["rec"])) if truth is not None
                         else (None, "no_truth_file"))
            if conv is None:
                whys.add(why)
            else:
                convs[conv.id] = conv
        sensor_of[step] = sorted(sensors)
        if len(sensors) > 1:
            whys.add("several_sensors")
        if len(convs) > 1:
            whys.add("several_conversations")
        if whys:
            marker[step] = (None, sorted(whys)[0])
            continue
        conv = next(iter(convs.values()))
        assert truth is not None
        # The alert document ws8 and the indexer keep is the last version, so its time places the step.
        chains[(conv.id, sensor_of[step][0])].append((max(a["time"] for a in group), step))
        marker[step] = ((conv.storyline, "") if conv.storyline in truth.storylines else
                        (None, "unknown_storyline" if conv.storyline else "no_storyline"))
    links = []
    for chain in chains.values():
        order = [step for _t, step in sorted(chain)]
        links += [{"from": x, "to": y, "basis": BASIS} for x, y in zip(order, order[1:])]
    return {"basis": BASIS, "alerts": alerts, "items": items, "truth": links, "marker": marker, "sensor": sensor_of,
            "counts": counts}


# ---------------------------------------------------------------------------
# Split, shuffle, gate
# ---------------------------------------------------------------------------
def _outside(basis: str) -> str:
    return f"{OUTSIDE}:{basis}"


def _split(case: dict, emitted: list, parts: dict) -> int:
    """Put one capture's items, truth links and emitted links under their storyline; returns the emitted links outside
    every storyline that the truth confirms (reported, counted for nothing)."""
    marker = {s: m for s, (m, _why) in case["marker"].items()}
    outside = parts[_outside(case["basis"])]
    index = cl.index_items(cl.owner_items(case["items"]))
    true_pairs = {cl.pair_key(lk["basis"], lk["from"], lk["to"]) for lk in case["truth"]}

    def part(a, b=None):
        m = marker.get(a)
        return parts[m] if m is not None and (b is None or marker.get(b) == m) else outside

    for it in case["items"]:
        part(it["step"])["items"].append(it)
    for lk in case["truth"]:
        slot = part(lk["from"], lk["to"])
        if slot is not outside:
            slot["truth"].append(lk)
    confirmed = 0
    for lk in emitted:
        a = cl.endpoint_step(index, lk.get("from_event_id"), lk.get("from_ts_ms"))
        b = cl.endpoint_step(index, lk.get("to_event_id"), lk.get("to_ts_ms"))
        slot = part(a, b)
        if slot is outside and a is not None and b is not None and cl.pair_key(lk.get("basis"), a, b) in true_pairs:
            confirmed += 1
            continue
        slot["emitted"].append(lk)
    return confirmed


def _grade(cases: list, emitted_of: list) -> tuple:
    """``(per-storyline results, confirmed links outside every storyline)``. A marker met in several captures is ONE
    storyline: a second run of a plan adds links, not a storyline."""
    parts: dict = defaultdict(lambda: {"items": [], "truth": [], "emitted": []})
    confirmed = sum(_split(case, links, parts) for case, links in zip(cases, emitted_of))
    return [cl.grade_storyline(m, p["emitted"], p["truth"], p["items"]) for m, p in sorted(parts.items())], confirmed


def _counted_as(name: str, attacks: dict) -> str:
    if nt.MARKER.fullmatch(name):
        return NETWORK_ATTACK
    return f"FBLAB-S: {attacks[name]}" if name in attacks else name   # else: an outside-storylines bucket


def _by_attack(results: list, attacks: dict) -> list:
    """The per-marker results as the gate counts them: one result per attack, variants merged."""
    groups: dict = defaultdict(list)
    for r in results:
        groups[_counted_as(r["storyline"], attacks)].append(r)
    return [{**cl.combine(rs), "storyline": name} for name, rs in groups.items()]


def _shuffled(case: dict, seed: int) -> list:
    """``key_controls.key_shuffle`` inside each (storyline, sensor), the scope the twin shuffles in."""
    scope = {it["alert"]["alert_id"]: (case["marker"][it["step"]][0], case["sensor"].get(it["step"]))
             for it in case["items"]}
    return kc.key_shuffle(case["alerts"], seed, lambda a, _k: scope[a["alert_id"]])[0]


# ---------------------------------------------------------------------------
# Order controls (mirror, swap, shift_1h): a failed one fails the recording
# ---------------------------------------------------------------------------
NOT_TESTABLE = "not testable"
#: Owner decision 2026-12-24, fixed before the first recording: a ``failed`` order control makes the recording fail.
#: ``not testable`` is a separate result and fails nothing. Never changed after a result has been seen.
FAILED_ORDER_CONTROL_FAILS_GATE = True
#: The key namespace that carries the links of a basis (ws8 links only these).
KEY_NS = {"process_tree": "proc", BASIS: "flow"}
RUNS = ("baseline", *loc.ORDER_CONTROLS)
PAIR_KINDS = ("in_truth_order", "against_truth_order", "same_time", "without_time")
#: What an ``ok`` of ``mirror`` / ``swap`` is worth on each basis.
DIRECTION_EVIDENCE = {
    "process_tree": "a key carries the direction, so mirror and swap can fail here",
    BASIS: "NOT evidence for direction: the direction is the time order by construction, so mirror and swap follow it "
           "whether or not it is right. An ok here is weak",
}


def _keyed(alert: dict, ns: str) -> bool:
    return any(isinstance(k, dict) and k.get("ns") == ns for k in alert.get("causal_keys") or [])


def _signs(alerts: list, items: list, truth: list, basis: str) -> dict:
    """``{(cause, effect): 1, 0, -1 or None}`` for the gradable truth links: is the effect later, at the same time or
    earlier than the cause? Read from the times of the alerts that carry the key, as ws8 reads them (integer ms, the
    last version of an alert), never from a label ws8 put on a link. ``None``: one side has no such time."""
    owned = cl.owner_items(items)
    owner = cl.step_of_alert(owned)
    last = {a.get("alert_id"): a.get("time") for a in alerts
            if a.get("alert_id") in owner and _keyed(a, KEY_NS[basis])}
    times: dict = defaultdict(list)
    for aid, t in last.items():
        if isinstance(t, int) and not isinstance(t, bool):
            times[owner[aid]].append(t)
    pick = max if basis in cl.SYMMETRIC_BASES else min   # network truth places a step at its latest alert
    at = {step: pick(ts) for step, ts in times.items()}
    alerted = {it["step"] for it in owned}
    return {(lk["from"], lk["to"]): ((at[lk["to"]] > at[lk["from"]]) - (at[lk["to"]] < at[lk["from"]])
                                     if lk["from"] in at and lk["to"] in at else None)
            for lk in truth if lk["from"] in alerted and lk["to"] in alerted}


def _drawn(links: list, items: list, pairs: dict, basis: str) -> dict:
    """The truth pairs ws8 drew, in either direction: ``backwards`` (a link runs from effect to cause) and ``right``
    (every link runs from cause to effect and none is ``conflict``)."""
    index = cl.index_items(cl.owner_items(items))
    out: dict = {}
    for lk in links:
        if lk.get("basis") != basis:
            continue
        fs = cl.endpoint_step(index, lk.get("from_event_id"), lk.get("from_ts_ms"))
        ts = cl.endpoint_step(index, lk.get("to_event_id"), lk.get("to_ts_ms"))
        for a, b in ((fs, ts), (ts, fs)):
            if a != b and (a, b) in pairs:
                d = out.setdefault((a, b), {"backwards": False, "right": True})
                d["backwards"] |= fs == b
                d["right"] &= cl.direction_ok(fs, ts, a, b, lk.get("order"))
    return out


def _wrong_pairs(drawn: dict, signs: dict, must_draw, directed: bool) -> int:
    """Truth pairs that do not read what their alert times say, or that vanished. A time-less pair, and a tie on a basis
    with no direction of its own, can read either way."""
    wrong = 0
    for pair in set(drawn) | set(must_draw):
        d, sign = drawn.get(pair), signs.get(pair)
        if d is None:
            wrong += pair in must_draw
        elif directed and d["backwards"]:
            wrong += 1
        elif sign is not None and (directed or sign):
            wrong += d["right"] != (sign >= 0 if directed else sign > 0)
    return wrong


def _status(wrong: int, why_not_testable: str) -> dict:
    if wrong:
        return {"status": "failed", "wrong_pairs": wrong}
    if why_not_testable:
        return {"status": NOT_TESTABLE, "why": why_not_testable}
    return {"status": "ok"}


def _storyline_controls(name: str, case: dict, marker: str, correlate) -> dict:
    """The three controls for one marker of one capture. ws8 sees the WHOLE capture, as in the gate's own run; only the
    links ``_split`` gives this marker are graded. See "ORDER CONTROLS" above for the rule."""
    basis = case["basis"]
    directed = basis not in cl.SYMMETRIC_BASES

    def part(alerts: list) -> dict:
        parts: dict = defaultdict(lambda: {"items": [], "truth": [], "emitted": []})
        _split({**case, "items": kc._items_with_keys(case["items"], alerts)}, correlate(alerts)[0], parts)
        return parts[marker]

    base = part(case["alerts"])
    items, truth = base["items"], base["truth"]
    signs = _signs(case["alerts"], items, truth, basis)
    drawn = _drawn(base["emitted"], items, signs, basis)
    movable = [pair for pair in signs if pair in drawn and signs[pair]]
    nothing = "" if drawn else "no emitted link joins a truth pair"

    keyed = [it for it in items if _keyed(it["alert"], KEY_NS[basis])]
    swapped = movable[0] if movable else None
    swap_alerts, swap_info = (loc.swap_step_times(case["alerts"], keyed, *swapped) if swapped
                              else (case["alerts"], {}))
    runs = {"baseline": case["alerts"], "mirror": loc.mirror_times(case["alerts"])[0], "swap": swap_alerts,
            "shift_1h": loc.shift_times(case["alerts"])[0]}
    wrong, direction, conflict, rates, grades, links, times = {}, {}, {}, {}, {}, {}, {}
    for run, alerts in runs.items():
        got = base if run == "baseline" else part(alerts)
        now = kc._items_with_keys(items, alerts)
        seen = _drawn(got["emitted"], now, signs, basis)
        # without a key-carried direction, a swap also changes WHICH neighbours a chain joins: only the swapped pair
        # itself has to stay
        must = drawn if run != "swap" or directed else [p for p in (swapped,) if p in drawn]
        times[run] = _signs(alerts, now, truth, basis)
        wrong[run] = _wrong_pairs(seen, times[run], must, directed)
        direction[run] = {"k": sum(d["right"] for d in seen.values()), "n": len(seen),
                          "backwards": sum(d["backwards"] for d in seen.values())}
        grades[run] = cl.grade_storyline(name, got["emitted"], truth, now)
        links[run] = got["emitted"]
        conflict[run] = loc.conflict_links(got["emitted"])
        rates[run] = {m: grades[run][m]["value"] for m in ("precision", "recall")}

    shift = loc.check_shift(grades["baseline"], grades["shift_1h"], links["baseline"], links["shift_1h"])
    if not (shift["links_identical"] and shift["grades_identical"]):
        wrong["shift_1h"] += 1
    mirror_why = nothing or ("" if movable else "no linked truth pair has two different alert times")
    # a swap that leaves the pair's own times in their old order has tested nothing, whatever ws8 then reads
    swap_why = mirror_why or ("" if swapped and times["swap"].get(swapped) == -signs[swapped]
                              else "the swap did not turn the order of the pair's times round")
    counts = dict.fromkeys(PAIR_KINDS, 0)
    for sign in signs.values():
        counts[{1: "in_truth_order", -1: "against_truth_order", 0: "same_time", None: "without_time"}[sign]] += 1
    return {
        "basis": basis,
        "gradable_pairs": counts,
        "controls": {"mirror": _status(wrong["baseline"] + wrong["mirror"], mirror_why),
                     "swap": _status(wrong["baseline"] + wrong["swap"], swap_why),
                     "shift_1h": _status(wrong["baseline"] + wrong["shift_1h"], nothing)},
        "direction": direction, "conflict": conflict, "precision_recall": rates,
    }


def _one_storyline(statuses: list) -> str:
    """The runs or variants of one attack: any failure fails it; else one testable run is enough for ``ok``."""
    return "failed" if "failed" in statuses else "ok" if "ok" in statuses else NOT_TESTABLE


def _roll_up(statuses: list) -> dict:
    """One basis: ``failed`` if any storyline failed; ``ok`` only if there is one and EVERY one is ok."""
    n = Counter(statuses)
    status = "failed" if n["failed"] else "ok" if n["ok"] and n["ok"] == len(statuses) else NOT_TESTABLE
    return {"status": status, "storylines": {k: n[k] for k in ("ok", "failed", NOT_TESTABLE)}}


def order_controls(cases: list, attacks: dict, correlate=None) -> dict:
    """The order controls of every storyline and, per basis, their roll-up. ``storylines`` is per marker; the counts
    under ``per_basis`` are over STORYLINES as the gate counts them (all runs or variants of one attack are one).
    ``correlate`` is ``reconstructed_links.correlate`` unless a test hands in a broken linker."""
    real = correlate or rl.correlate
    done: dict = {}

    def cached(alerts: list) -> tuple:
        key = json.dumps(alerts, sort_keys=True)   # mirror and shift are the same run for every storyline
        if key not in done:
            done[key] = real(alerts)
        return done[key]

    stories: dict = {}
    for index, case in enumerate(cases):
        for marker in sorted({m for m, _why in case["marker"].values() if m is not None}):
            name = marker if marker not in stories else f"{marker} (capture {index + 1})"
            stories[name] = _storyline_controls(name, case, marker, cached)
    planned = {"process_tree": [f"FBLAB-S: {a}" for a in sorted(set(attacks.values()))], BASIS: [NETWORK_ATTACK]}
    per_basis: dict = {}
    for basis, evidence in DIRECTION_EVIDENCE.items():
        # every PLANNED storyline has a row: an attack that raised no alert at all reads "not testable", not nothing
        counted: dict = {name: [] for name in planned[basis]}
        for name, s in stories.items():
            if s["basis"] == basis:
                counted.setdefault(_counted_as(name.split(" ")[0], attacks), []).append(s)
        rows = [s for group in counted.values() for s in group]
        by_name = {n: {c: _one_storyline([s["controls"][c]["status"] for s in group]) for c in loc.ORDER_CONTROLS}
                   for n, group in counted.items()}
        per_basis[basis] = {
            "note": evidence,
            "controls": {c: _roll_up([v[c] for v in by_name.values()]) for c in loc.ORDER_CONTROLS},
            "storylines": by_name,
            "gradable_pairs": {k: sum(s["gradable_pairs"][k] for s in rows) for k in PAIR_KINDS},
            "direction_correct": {r: {f: sum(s["direction"][r][f] for s in rows) for f in ("k", "n", "backwards")}
                                  for r in RUNS},
        }
    return {
        "in_gate_verdict": FAILED_ORDER_CONTROL_FAILS_GATE,
        "direction_evidence_from": _direction_evidence(per_basis),
        "per_basis": per_basis,
        "storylines": stories,
    }


def _direction_evidence(per_basis: dict) -> list:
    """The bases that are evidence for direction: a key carries it AND ``mirror`` AND ``swap`` read ``ok``."""
    return [b for b, v in per_basis.items() if b not in cl.SYMMETRIC_BASES
            and all(v["controls"][c]["status"] == "ok" for c in ("mirror", "swap"))]


def apply_order_controls(gate: dict, res: dict) -> dict:
    """The gate of a recording with its order controls. ``order_controls_not_testable`` names what could not be
    tested; it changes nothing else. With ``FAILED_ORDER_CONTROL_FAILS_GATE`` a ``failed`` control is a gate failure,
    the verdict is ``fail`` (also on too little data) and its basis is not claimable."""
    untested = [f"{c} on {b}: {x['storylines'][NOT_TESTABLE]} of {sum(x['storylines'].values())} storylines"
                for b, v in res["per_basis"].items() for c, x in v["controls"].items() if x["storylines"][NOT_TESTABLE]]
    gate = {**gate, "order_controls_not_testable": untested}
    if not FAILED_ORDER_CONTROL_FAILS_GATE:
        return gate
    bad = [f"order control {c} failed on {b}" for b, v in res["per_basis"].items()
           for c, x in v["controls"].items() if x["status"] == "failed"]
    hit = {b for b, v in res["per_basis"].items() if any(x["status"] == "failed" for x in v["controls"].values())}
    return {**gate, "failures": gate["failures"] + bad,
            "claimable_bases": [b for b in gate["claimable_bases"] if b not in hit],
            "verdict": "fail" if bad else gate["verdict"]}


def order_controls_text(res: dict) -> str:
    """The order controls in plain words, for the terminal."""
    lines = ["order controls (" + ("a failed one fails the recording; not testable is not a failure" if res["in_gate_verdict"]
                                   else "reported, not part of the gate verdict") + "):"]
    for basis, v in res["per_basis"].items():
        states = ", ".join(f"{c} {x['status']}" for c, x in v["controls"].items())
        lines.append(f"  {basis}: {states}. {v['note']}.")
        pairs, seen = v["gradable_pairs"], v["direction_correct"]["baseline"]
        lines.append(f"    truth pairs: {seen['k']} of {seen['n']} drawn ones right, {seen['backwards']} backwards; "
                     f"{pairs['same_time']} at the same time, {pairs['against_truth_order']} with times against the "
                     f"truth, {pairs['without_time']} without a time")
        for name, c in v["storylines"].items():
            if set(c.values()) != {"ok"}:
                lines.append(f"    {name}: " + ", ".join(f"{k} {x}" for k, x in c.items()))
    lines.append(f"  evidence that direction follows time and keys: "
                 f"{', '.join(res['direction_evidence_from']) or 'none'}")
    return "\n".join(lines)


def grade_set(captures: list, networks: list) -> dict:
    """One set of captures through the split and the gate. ``grade`` decides which set counts."""
    attacks = plan_attacks()
    known = frozenset(attacks)
    cases = [process_case(c, known) for c in captures] + [network_case(n) for n in networks]
    results, confirmed = _grade(cases, [rl.correlate(c["alerts"])[0] for c in cases])
    shuffled, _ = _grade(cases, [rl.correlate(_shuffled(c, SHUFFLE_SEED))[0] for c in cases])
    gate = cl.gate(_by_attack(results, attacks), _by_attack(shuffled, attacks))
    pooled = gate.pop("pooled")
    controls = order_controls(cases, attacks)
    simulated = [c["meta"]["simulated"] for c in captures] + [
        n["truth"].simulated for n in networks if n["truth"] is not None]
    said = {basis: label for basis, label in
            [("process_tree", c["meta"]["label"]) for c in captures] + [(BASIS, n["label"]) for n in networks]
            if label}
    # two machines, two labels: each half keeps its own, neither is printed for both
    real_label = (next(iter(said.values()), None) if len(set(said.values())) < 2
                  else "; ".join(f"{basis}: {label}" for basis, label in said.items()))
    return {
        "schema": SCHEMA,
        "label": None if not simulated else "simulated" if any(simulated) else real_label,
        "kit_plan_sha256": g._sha256(PLAN),
        "planned_links": {b: {"planned": n, "gradable": pooled["per_basis"].get(b, {}).get("gradable", 0)}
                          for b, n in planned_links().items()},
        "network_truth_simulated": any(n["truth"] is not None and n["truth"].simulated for n in networks),
        "process_captures": g.manifest(captures),
        "network_captures": [{
            "capture": n["name"], "files": n["files"], "records": len(n["records"]), "bad_lines": n["bad_lines"],
            "checksums_ok": n["checksums_ok"], "pipeline": case["counts"],
            "truth": ({"status": n["truth_error"]} if n["truth"] is None else {
                "status": "read", "source_sha256": n["truth"].source_sha256, "reader": n["truth"].reader,
                "simulated": n["truth"].simulated, "conversations": len(n["truth"].conversations)}),
        } for n, case in zip(networks, cases[len(captures):])],
        "storylines": {r["storyline"]: {"counted_as": _counted_as(r["storyline"], attacks), **{k: r[k] for k in (
            "n_gradable", "n_predicted", "matched", "unmapped", "precision", "recall", "direction_accuracy", "coverage",
            "per_basis")}} for r in results if not r["storyline"].startswith(OUTSIDE)},
        "counted_storylines": {s: n for s, n in pooled["per_storyline_gradable"].items() if not s.startswith(OUTSIDE)},
        "outside": {"wrong_links": sum(r["n_predicted"] for r in results if r["storyline"].startswith(OUTSIDE)),
                    "correct_not_counted": confirmed},
        # "the same program" links (ADR-012 amendment 2026-12-25): listed, in no figure above or below
        "same_process_links": sum(r["same_process_excluded"] for r in results),
        "not_gradable_steps": dict(sorted(Counter(
            why for c in cases for m, why in c["marker"].values() if m is None).items())),
        "pooled": {**{k: pooled[k] for k in ("n_gradable", "n_predicted", "matched", "precision", "recall",
                                             "direction_accuracy", "coverage", "per_basis")}},
        "gate": apply_order_controls(gate, controls),
        "order_controls": controls,
    }


# ---------------------------------------------------------------------------
# Which capture counts
# ---------------------------------------------------------------------------
DAMAGED = "damaged, not graded"
BEFORE_PLAN = "made before the plan, not counted"


def _process_state(cap: dict) -> tuple:
    """``(state, can it be graded, start time)`` of one Windows capture."""
    meta = cap["meta"]
    started = meta["started_ms"]
    if started is not None and started < PLAN_SINCE_MS:
        return BEFORE_PLAN, False, started
    if not meta["complete"]:
        return "incomplete: no DONE.txt, or INCOMPLETE.txt", cap["checksums_ok"], started
    if not cap["checksums_ok"]:
        return DAMAGED, False, started
    if not meta["workload"]:
        # from the new kit this is damage: it must not hand the count to a later capture
        return ("no workload.json, not graded" if meta["old_kit"] else DAMAGED), False, started
    if started is None:
        raise ValueError(f"{cap['name']}: a complete capture without a start time in workload.json")
    return "complete", True, started


def _network_state(net: dict) -> tuple:
    truth = net["truth"]
    started = min((c.first_ms for c in truth.conversations), default=None) if truth is not None else None
    if started is not None and started < PLAN_SINCE_MS:
        return BEFORE_PLAN, False, started
    if not net["has_sums"]:
        return "incomplete: no SHA256SUMS.txt", False, started
    if not net["checksums_ok"]:
        return (f"Suricata run: {DAMAGED}" if "eve.json" in net["files"] else DAMAGED), False, started
    if truth is None:
        return f"incomplete: truth file {net['truth_error']}", True, started
    if "eve.json" in net["files"]:
        return "Suricata run: reported, never counted", True, started
    if started is None or not NETWORK_MARKERS <= {c.storyline for c in truth.conversations}:
        return "incomplete: a planned marker has no conversation", True, started
    return "complete", True, started


TIE = "which one counts cannot be told; if you leave one out, name it in the report"


def _refuse_ties(basis: str, rows: list) -> None:
    """Two captures the start time (for Zeek also the packet file) cannot tell apart: a folder name must not decide."""
    rows = [r for r in rows if not r[0].endswith(DAMAGED) and r[2] is not None]
    if basis == BASIS:
        rows = [r for r in rows if "eve.json" not in r[3]["files"]]
        packets = [r[3]["truth"].source_sha256 for r in rows if r[3]["truth"] is not None]
        if len(set(packets)) != len(packets):
            raise ValueError(f"two Zeek captures read the same packet file: {TIE}")
    times = [r[2] for r in rows]
    if len(set(times)) != len(times):
        raise ValueError(f"two {basis} captures have the same start time: {TIE}")


def grade(captures: list, networks: list) -> dict:
    """``captures`` from ``load_process``, ``networks`` from ``load_network``: every attempt."""
    prints = ([c["files"]["records.ndjson"]["sha256"] for c in captures if c["files"]]
              + [tuple(sorted(h for f, h in n["files"].items() if f != TRUTH_FILE)) for n in networks if n["records"]])
    if len(set(prints)) != len(prints):
        raise ValueError("the same record or sensor files are given twice: one capture is one piece of evidence")
    listed: list = []
    counted: dict = {"process_tree": [], BASIS: []}
    for basis, items, state_of in (("process_tree", captures, _process_state), (BASIS, networks, _network_state)):
        rows = [(*state_of(c), c) for c in items]
        _refuse_ties(basis, rows)
        rows.sort(key=lambda r: (r[2] is None, r[2] or 0, r[3]["name"]))   # the name only orders the listing
        first_at = next((r[2] for r in rows if r[0] == "complete"), None)
        for state, gradable, started, c in rows:
            if state == DAMAGED and (started is None or first_at is None or started <= first_at):
                raise ValueError(f"{c['name']}: the capture that would count is damaged (a file that cannot be read "
                                 "or that SHA256SUMS.txt does not confirm): refusing to grade")
            first = state == "complete" and not counted[basis]
            why = plan_mismatch(c) if basis == "process_tree" and state != BEFORE_PLAN else ""
            if first:
                if why:
                    raise ValueError(f"{c['name']}: {why}: the plan must not change after recording")
                counted[basis].append(c)
            elif why and gradable:
                state, gradable = f"{state}; refused: {why}", False
            listed.append((c, {"capture": c["name"], "basis": basis, "state": state, "counted": first,
                               "started_utc": None if started is None else
                               datetime.fromtimestamp(started / 1000, tz=timezone.utc).isoformat()}, gradable))
    result = grade_set(counted["process_tree"], counted[BASIS])
    result["captures"] = [row for _c, row, _g in listed]
    result["other_captures"] = [
        {"capture": row["capture"], "basis": row["basis"],
         "result": grade_set([c], []) if row["basis"] == "process_tree" else grade_set([], [c])}
        for c, row, gradable in listed if gradable and not row["counted"]]
    return result


# ---------------------------------------------------------------------------
# Scrub and CLI
# ---------------------------------------------------------------------------
def private_strings(networks: list) -> set:
    """Addresses, sensor and host names and queried names of a network capture (a deny-list, as in the RD1 grader)."""
    vals: list = []
    for r in (r["rec"] for n in networks for r in n["records"]):
        vals += [r.get(k) for k in ("src_ip", "dest_ip", "id.orig_h", "id.resp_h", "host", "query")]
        dns = r.get("dns")
        if isinstance(dns, dict):
            queries = dns.get("queries")
            vals += [q.get("rrname") for q in [dns, *(queries if isinstance(queries, list) else [])] if isinstance(q, dict)]
    return {v.lower() for v in vals if isinstance(v, str) and len(v) >= 3} - g._WELL_KNOWN


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--capture", action="append", default=[], help="RD1 capture folder, optionally =MACHINE")
    ap.add_argument("--network", action="append", default=[], help="network capture folder")
    ap.add_argument("--out", help="write the aggregate JSON here (refused if it carries a private string)")
    a = ap.parse_args(argv)
    if not a.capture and not a.network:
        ap.error("give at least one --capture or --network folder")
    try:
        caps = [load_process(path, i, machine)
                for i, (path, machine) in enumerate(g._parse_capture_arg(s) for s in a.capture)]
        nets = [load_network(Path(s), i) for i, s in enumerate(a.network)]
        res = grade(caps, nets)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    leaks = g.scrub_findings(res, g.private_strings(caps) | private_strings(nets))
    if leaks:
        print(f"refusing to write: the output carries {len(leaks)} private string(s) from the capture", file=sys.stderr)
        return 3
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    gate, p = res["gate"], res["pooled"]
    print(f"{gate['verdict']} ({'; '.join(gate['reasons'] + gate['failures']) or 'ok'}); gradable {p['n_gradable']}, "
          f"precision {p['precision']['value']}, recall {p['recall']['value']}"
          f"{' [' + res['label'] + ']' if res['label'] else ''}")
    print("order controls not testable (not a failure): "
          f"{'; '.join(gate['order_controls_not_testable']) or 'none'}")
    print(f"same_process links (same program, not graded): {res['same_process_links']}")
    print(order_controls_text(res["order_controls"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
