"""No alert is lost, and none is added, by the corrected OCSF class and activity values of 2026-12-25.

Fourteen kinds of record were written with a class or activity that said more than the record does (a CEF line without
an action as Accept, a plain syslog line as a process launch, ...). Every rule that selected the old value must select
the new one as well. Everything here runs the real WS-2 normalizer and the real WS-4 Detector with the shipped rules.

Run: python services/ws4-detection/test_corrected_activities.py
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WS2 = ROOT / "services" / "ws2-normalization"
sys.path[:0] = [str(WS2), str(ROOT / "services"), str(HERE)]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ws2 = _load("ws2_main", WS2 / "main.py")
ws4 = _load("ws4_main", HERE / "main.py")

from engine import load_rules  # noqa: E402

RULES = load_rules(ROOT / "contracts" / "rules")
SAMPLES = {(s["source_type"], s["kind"]): s
           for s in json.loads((WS2 / "mocks" / "class_samples.json").read_text(encoding="utf-8"))["samples"]}
T0 = 1_750_000_000_000
FAILS: list[str] = []

#: (source_type, kind in class_samples.json) -> [class_uid, activity_id] as the parser wrote it before.
BEFORE = {
    ("cef", "another action (quarantine)"): [4001, 7],
    ("cef", "no action stated"): [4001, 7],
    ("cloudtrail", "unknown call (StopLogging)"): [6003, 2],
    ("db_audit", "unknown operation (call)"): [6005, 1],
    ("db_audit", "no operation stated"): [6005, 1],
    ("generic_syslog", "plain syslog line"): [1002, 1],
    ("generic_syslog", "plain syslog line, RFC 5424 header"): [1002, 1],
    ("inventory_diff", "new device seen"): [4001, 1],
    ("m365_audit", "unknown operation (SharingSet)"): [6003, 2],
    ("mcp_agent", "tool with an unknown effect (send_invoice)"): [6003, 2],
    ("n8n_audit", "unknown event (workflow.executed)"): [6003, 2],
    ("opcua_audit", "certificate accepted"): [3002, 1],
    ("opcua_audit", "method called"): [6003, 1],
    ("sysmon", "EID 3 connection made"): [4001, 7],
    ("vmware_vsphere", "unknown operation (VM.PowerOff)"): [6003, 2],
    ("vmware_vsphere", "no operation stated"): [6003, 2],
}
#: (source_type, field): some rule selected the old value and not the new one, but it needs this field, which the parser
#: never writes. So it never counted the record. (An OPC UA record has api.operation, but it is always the audit event
#: type, never the "webhook.created" that the n8n rule asks for.)
NEVER_WRITTEN = {   # one line per reason, checked below: an entry that no rule needs fails
    ("generic_syslog", "unmapped.process_launch.command_line_lc"),
    ("generic_syslog", "unmapped.process_launch.suspicious"),
    ("inventory_diff", "unmapped.ot.anomaly_type"),
    ("inventory_diff", "unmapped.zeek.conn.conn_state"),
    ("opcua_audit", "dst_endpoint.hostname"),
    ("opcua_audit", "api.operation"),
}
_ID_KEYS = ("class_uid", "activity_id", "siem.source_type", "status")


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def event(source, raw, i=0, step_ms=1000):
    t = T0 + i * step_ms
    ev, errors = ws2.normalize_one({"source_type": source, "raw": raw, "ingest_id": f"{source}-{i}",
                                    "meta": {"received_at": t, "ingest_id": f"{source}-{i}"}})
    assert ev is not None and not errors, f"{source}: {errors}"
    ev["time"] = t
    return ev


def as_before(ev, ids):
    old = copy.deepcopy(ev)
    old["class_uid"], old["activity_id"] = ids
    old["category_uid"], old["type_uid"] = ids[0] // 1000, ids[0] * 100 + ids[1]
    old.pop("activity_name", None)
    old.pop("device", None)
    return old


def field(ev, path):
    for part in path.split("."):
        ev = ev.get(part) if isinstance(ev, dict) else None
    return ev


def reach(rule, ev) -> dict:
    """What a rule still asks of an event once the class, the activity, the source and the outcome match: {those conditions: name}."""
    out = {}
    for name, sel in rule.selections.items():
        ids = {k: v for k, v in sel.items() if k in _ID_KEYS}
        if "class_uid" in ids and rule._selection_matches([(tuple(k.split(".")), v) for k, v in ids.items()], ev):
            out[repr(sorted((k, repr(v)) for k, v in sel.items() if k not in _ID_KEYS))] = name
    return out


def test_every_rule_reaches_the_same_records():
    skipped = set()
    for (source, kind), ids in BEFORE.items():
        new = event(source, SAMPLES[source, kind]["raw"])
        old = as_before(new, ids)
        check([new["class_uid"], new["activity_id"]] == SAMPLES[source, kind]["expect"][1:] != ids, f"{source} {kind}: {new['type_uid']}")
        for rule in RULES:
            was, now = reach(rule, old), reach(rule, new)
            check(set(now) <= set(was), f"{rule.title}: newly selects {source} {kind}")
            matched = rule._eval_condition(old)
            counts = matched and all(field(old, f) is not None for f in (rule.group_by, rule.distinct_field) if f)
            check(rule._eval_condition(new) if counts else True, f"{rule.title}: counted {source} {kind}, does no longer")
            for rest in set(was) - set(now):
                needs = {f for sel in rule.selections.values() for f in sel} | {rule.group_by, rule.distinct_field} - {None}
                never = {f for s, f in NEVER_WRITTEN if s == source and f in needs and not counts
                         and (field(new, f) is None or (s, f) == ("opcua_audit", "api.operation"))}
                skipped |= {(source, f) for f in never}
                check(never, f"{rule.title}: no longer selects {source} {kind}: {[f for f in needs if field(new, f) is None]}")
    check(skipped == NEVER_WRITTEN, f"NEVER_WRITTEN has an entry no rule needs: {NEVER_WRITTEN - skipped}")


def fired(events) -> set:
    detector = ws4.Detector()
    return {rule.title for ev in events for rule in detector.process(ev)[1]}


def changed(source, kind, i, step_ms, **raw):
    base = SAMPLES[source, kind]["raw"]
    return event(source, base if isinstance(base, str) else {**base, **raw}, i, step_ms)


def test_real_alerts():
    minute = 60_000
    countries = ("198.51.100.7", "203.0.113.7")
    cases = [
        ("beaconing", ("cef", "no action stated"), [{}] * 20, minute),
        ("beaconing", ("cef", "another action (quarantine)"), [{}] * 20, minute),
        ("beaconing", ("sysmon", "EID 3 connection made"), [{}] * 20, minute),
        ("Mass cardholder", ("db_audit", "unknown operation (call)"), [{}] * 20, 1000),
        ("Mass cardholder", ("db_audit", "no operation stated"), [{}] * 20, 1000),
        ("New OT device", ("inventory_diff", "new device seen"), [{}], 1000),
        ("Multiple distinct sources", ("opcua_audit", "certificate accepted"),
         [{"clientAddress": f"10.0.5.{i}"} for i in (30, 31)], 1000),
        ("Impossible travel", ("opcua_audit", "certificate accepted"),
         [{"clientAddress": ip} for ip in countries], minute),
    ]
    for want, key, raws, step in cases:
        new = [changed(*key, i, step, **raw) for i, raw in enumerate(raws)]
        old = [as_before(ev, BEFORE[key]) for ev in new]
        # half the burst from before the update, half from after it: the rule counts both in one window
        mixed = old[:len(old) // 2] + new[len(old) // 2:]
        for name, events in (("before", old), ("after", new), ("across the update", mixed)):
            check(any(want in title for title in fired(events)), f"{want}: silent on {key} {name}: {fired(events)}")
        check(fired(old) == fired(new), f"{key}: {fired(old) ^ fired(new)}")
        check(len(raws) < 20 or not fired(new[:19]), f"{want}: fires on 19 of {key}")


def main():
    for test in (test_every_rule_reaches_the_same_records, test_real_alerts):
        test()
    if FAILS:
        print(f"[FAIL] corrected activities: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] {len(RULES)} rules alert on the {len(BEFORE)} corrected kinds of record as before")


if __name__ == "__main__":
    main()
