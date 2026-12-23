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
                        ``SHA256SUMS.txt`` over all of them. Captures stay local; only the aggregate may be committed.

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
pooled precision and in the precision of their basis. The same bytes cannot be graded twice: two folders with one
Windows record file or one packet file are refused, because one conversation seen by two sensors is one piece of evidence.

WHAT THE VERDICT DOES NOT SAY. A ``pass`` on captures from the owner's lab is a "real recording, own lab, not
independent". The gate's quality floors hold for the POOLED links; ``pooled.per_basis`` shows a weak basis.

Usage::

    python eval/real/storyline_gate.py --capture <rd1 folder>=machine-1 --network <network folder> --out <file outside the repo>

Deterministic: no wall clock, one fixed shuffle seed.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import network_truth as nt  # noqa: E402
import rd1_capture_grade as g  # noqa: E402

rl, cl = g.rl, g.cl
import key_controls as kc  # noqa: E402  (eval/twin, on sys.path through rd1_capture_grade)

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
    sums = g.read_sums(folder)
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
    return {"index": index, "name": folder.name, "files": files, "records": records, "bad_lines": bad,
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


def _per_basis(results: list) -> dict:
    """Links per basis, with the wrong links outside every storyline in the precision (``causal_links.combine`` cannot
    name the basis of a link it could not map)."""
    out = {}
    for basis, b in cl.combine([r for r in results if not r["storyline"].startswith(OUTSIDE)])["per_basis"].items():
        wrong = sum(r["n_predicted"] for r in results if r["storyline"] == _outside(basis))
        out[basis] = {"gradable": b["gradable"], "matched": b["matched"], "predicted": b["predicted"] + wrong,
                      "precision": cl._rate(b["matched"], b["predicted"] + wrong),
                      "recall": cl._rate(b["matched"], b["gradable"])}
    return out


def _shuffled(case: dict, seed: int) -> list:
    """``key_controls.key_shuffle`` inside each (storyline, sensor), the scope the twin shuffles in."""
    scope = {it["alert"]["alert_id"]: (case["marker"][it["step"]][0], case["sensor"].get(it["step"]))
             for it in case["items"]}
    return kc.key_shuffle(case["alerts"], seed, lambda a, _k: scope[a["alert_id"]])[0]


def grade(captures: list, networks: list) -> dict:
    """``captures`` from ``rd1_capture_grade.load_capture``, ``networks`` from ``load_network``."""
    same = [n for n, k in Counter(
        [c["files"]["records.ndjson"]["sha256"] for c in captures]
        + [n["truth"].source_sha256 for n in networks if n["truth"] is not None]
        + [h for n in networks for f, h in n["files"].items() if f != TRUTH_FILE]).items() if k > 1]
    if same:
        raise ValueError("the same record or packet file is given twice: one capture is one piece of evidence")
    attacks = plan_attacks()
    known = frozenset(attacks)
    cases = [process_case(c, known) for c in captures] + [network_case(n) for n in networks]
    results, confirmed = _grade(cases, [rl.correlate(c["alerts"])[0] for c in cases])
    shuffled, _ = _grade(cases, [rl.correlate(_shuffled(c, SHUFFLE_SEED))[0] for c in cases])
    gate = cl.gate(_by_attack(results, attacks), _by_attack(shuffled, attacks))
    pooled = gate.pop("pooled")
    return {
        "schema": SCHEMA,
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
        "not_gradable_steps": dict(sorted(Counter(
            why for c in cases for m, why in c["marker"].values() if m is None).items())),
        "pooled": {**{k: pooled[k] for k in ("n_gradable", "n_predicted", "matched", "precision", "recall",
                                             "direction_accuracy", "coverage")}, "per_basis": _per_basis(results)},
        "gate": gate,
    }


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
        parsed = [g._parse_capture_arg(s) for s in a.capture]
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    for path, _machine in parsed:
        if not (path / "records.ndjson").is_file():
            print(f"no records.ndjson in {path.name}", file=sys.stderr)
            return 2
    caps = [g.load_capture(path, i, machine) for i, (path, machine) in enumerate(parsed)]
    nets = [load_network(Path(s), i) for i, s in enumerate(a.network)]
    bad = [c["name"] for c in caps + nets if not c["checksums_ok"]]
    if bad:
        print(f"no records, or a file that SHA256SUMS.txt does not confirm, in {bad}: refusing to grade", file=sys.stderr)
        return 2
    try:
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
          f"{' [SIMULATED network truth]' if res['network_truth_simulated'] else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
