"""keyed_coverage -- acceptance test for the B4 keyed-coverage split (eval/twin/keyed_coverage.py).

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Run:

    python eval/twin/test_keyed_coverage.py

  (a) REASONS   every unkeyed reason is produced by ws4's REAL candidate extraction and the REAL shared hash on a
                hand-built trigger event: pid_only, scope_missing, weak_value, no_candidate, key_not_on_alert.
  (b) POOL      no_candidate resolves against the corpus census (source_emits_no_key vs no_producer_key_on_record);
                the record type comes from the raw EventID; a split that does not add up is rejected.
  (c) PIPELINE  one keyed storyline through the real parsers and ws4: the split adds up to its coverage; then a
                MUTANT ws4 key builder that drops process keys lowers sysmon coverage, the dropped alerts surface as
                key_not_on_alert (a defect, never folded away), and the ratchet atoms regress.
  (d) RULES     every contracts/rules file maps to a family.
  (e) LINKABLE  ``keyed_linkable`` counts proc / flow / agent keys only: a logon-only alert is keyed, not linkable.
  (f) TWIN LOGON  every twin 4624 / 4672 / 4648 record carries the logon id real Windows records carry
                (TargetLogonId / SubjectLogonId), so its alerts are keyed (logon) through the real parser and ws4 and
                not linkable; a MUTANT payload source that strips the ids drops exactly those keys.
"""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "eval" / "adversarial", ROOT / "eval" / "twin", ROOT / "services"):
    sys.path.insert(0, str(_p))

import report  # noqa: E402  (loads ws4 as 'main' first)
import keyed_coverage as kcov  # noqa: E402
import scenario_registry as reg  # noqa: E402
from shared import causal_keys as ck  # noqa: E402

ca = importlib.import_module("causal_alert")
_FAILURES: list = []
GUID = "{6f9619ff-8b86-d011-b42d-00c04fc964ff}"


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        _FAILURES.append(name)


def _ev(actor=None, scope=None, conn=None, unmapped=None, source="sysmon"):
    e = {"siem": {"source_type": source, "tenant": "t"}, "actor": actor or {}}
    if scope is not None:
        e["siem"]["key_scope"] = scope
    if conn is not None:
        e["connection_info"] = conn
    if unmapped is not None:
        e["unmapped"] = unmapped
    return e


def test_reasons() -> None:
    c = lambda e: kcov.classify_unkeyed(e, ca._candidates, ck.key_hash)  # noqa: E731
    _check("(a) pid_only: a process named by PID alone (Security 4688 shape)",
           c(_ev(actor={"process": {"pid": 4242}}, scope={"host": "h1"})) == "pid_only")
    _check("(a) scope_missing: an MCP session id with no key scope fails closed",
           c(_ev(unmapped={"mcp": {"session_id": "s-1"}}, source="mcp_agent")) == "scope_missing")
    _check("(a) weak_value: a non-GUID process uid is dropped by the real canonicaliser",
           c(_ev(actor={"process": {"uid": "1234"}}, scope={"host": "h1"})) == "weak_value")
    _check("(a) no_candidate: a record with no producer id at all", c(_ev(source="cisco_asa")) == "no_candidate")
    _check("(a) key_not_on_alert: a valid GUID + scope that never reached the alert is a defect, not a reason to hide",
           c(_ev(actor={"process": {"uid": GUID}}, scope={"host": "h1"})) == "key_not_on_alert")


def test_pool() -> None:
    rows_a = [{"step": "s1", "family": "win", "rule": "win_x", "source": "sysmon", "record_type": "sysmon:3",
               "keyed": False, "pre_reason": "no_candidate"},
              {"step": "s2", "family": "common", "rule": "common_y", "source": "cisco_asa",
               "record_type": "cisco_asa", "keyed": False, "pre_reason": "no_candidate"},
              {"step": "s3", "family": "win", "rule": "win_z", "source": "sysmon", "record_type": "sysmon:1",
               "keyed": True, "keyed_linkable": True, "pre_reason": None}]
    census = {"sysmon": {"events": 3, "keyed": 1}, "cisco_asa": {"events": 2, "keyed": 0}}
    p = kcov.pool({"a": {"rows": rows_a, "census": census}})
    _check("(b) no_candidate on a source that keys other records -> no_producer_key_on_record; on a keyless source "
           "-> source_emits_no_key",
           p["unkeyed"]["no_producer_key_on_record"] == 1 and p["unkeyed"]["source_emits_no_key"] == 1, str(p["unkeyed"]))
    _check("(b) totals and groups", p["total"] == {"keyed": 1, "keyed_linkable": 1, "alerts": 3, "value": 0.3333,
                                                   "linkable_value": 0.3333}
           and p["by_source"]["sysmon"] == {"keyed": 1, "keyed_linkable": 1, "alerts": 2, "value": 0.5,
                                            "linkable_value": 0.5}
           and p["by_family"]["common"]["alerts"] == 1 and p["sources_with_keys"] == ["sysmon"], str(p))
    _check("(b) the split is consistent with the coverage it splits", kcov.check_consistent(p, 1, 3) is None)
    _check("(b) NEGATIVE: a split that lost a row is rejected", kcov.check_consistent(p, 1, 4) is not None)
    _check("(b) NEGATIVE: a split that invented a keyed alert is rejected", kcov.check_consistent(p, 2, 3) is not None)
    _check("(b) record type from a raw JSON string and from a dict; no EventID -> source type",
           kcov.record_type("windows_eventlog", {"raw": json.dumps({"EventID": 4104})}) == "windows_eventlog:4104"
           and kcov.record_type("sysmon", {"raw": {"EventID": 1}}) == "sysmon:1"
           and kcov.record_type("cisco_asa", {"raw": "%ASA-6-302013"}) == "cisco_asa")


def test_linkable() -> None:
    idx = {"r1": ("win", "win_a"), "r2": ("win", "win_b"), "r3": ("common", "common_c")}
    items = [{"step": "a", "alert": {"rule_id": "r1", "causal_keys": [{"ns": "logon", "role": "self", "h": "x"}]},
              "event": {"siem": {"source_type": "windows_eventlog", "ingest_id": "i1"}}},
             {"step": "b", "alert": {"rule_id": "r2", "causal_keys": [{"ns": "proc", "role": "self", "h": "y"},
                                                                   {"ns": "logon", "role": "self", "h": "z"}]},
              "event": {"siem": {"source_type": "sysmon", "ingest_id": "i2"}}},
             {"step": "c", "alert": {"rule_id": "r3", "causal_keys": [{"ns": "flow", "role": "self", "h": "w"}]},
              "event": {"siem": {"source_type": "zeek_json", "ingest_id": "i3"}}}]
    rows = kcov.storyline_rows(items, {}, idx, ca._candidates, ck.key_hash)
    p = kcov.pool({"s": {"rows": rows, "census": {}}})
    _check("(e) keyed_linkable: a logon-only alert is keyed but NOT linkable; proc / flow keys are both",
           [r["keyed_linkable"] for r in rows] == [False, True, True]
           and p["total"]["keyed"] == 3 and p["total"]["keyed_linkable"] == 2
           and p["by_source"]["windows_eventlog"] == {"keyed": 1, "keyed_linkable": 0, "alerts": 1, "value": 1.0,
                                                       "linkable_value": 0.0}, str(p["total"]))
    _check("(e) the linkable namespaces are exactly ws8's link bases (proc, flow, agent; never logon)",
           kcov.LINKABLE_NS == {"proc", "flow", "agent"})


def _grade(name: str) -> dict:
    sdef = reg.get(name)
    return report.grade_causal_links(name, reg.run(sdef, 7), reg.load_oracle(sdef), sweep=())


def test_pipeline() -> None:
    import ratchet  # noqa: PLC0415
    import ratchet_measure  # noqa: PLC0415
    name = "endpoint_macro_c2"
    g = _grade(name)
    p = kcov.pool({name: g["keyed_coverage"]})
    _check("(c) the split of a real keyed storyline adds up to its coverage",
           kcov.check_consistent(p, g["coverage"]["k"], g["coverage"]["n"]) is None, str(p["total"]))
    sys_base = p["by_source"].get("sysmon", {})
    _check("(c) its Sysmon-triggered alerts are keyed on the real pipeline", sys_base.get("keyed", 0) > 0, str(sys_base))

    real = report._WS4_MOD.build_causal_keys

    def drop_proc(event):  # MUTANT: ws4 stops emitting process keys
        return [k for k in real(event) if k.get("ns") != "proc"]

    report._WS4_MOD.build_causal_keys = drop_proc
    try:
        gm = _grade(name)
    finally:
        report._WS4_MOD.build_causal_keys = real
    pm = kcov.pool({name: gm["keyed_coverage"]})
    sys_mut = pm["by_source"].get("sysmon", {})
    good = ratchet_measure.atoms_from_causal_links({"pooled": {"keyed_coverage": p}})
    bad = ratchet_measure.atoms_from_causal_links({"pooled": {"keyed_coverage": pm}})
    ids = {f.atom for f in ratchet.compare(good, bad, {"waivers": []}, today="2026-12-02").failures
           if f.kind == "REGRESSED"}
    _check("(c) MUTANT: a ws4 key builder that drops process keys moves sysmon coverage down and the ratchet goes red",
           sys_mut.get("keyed", 0) < sys_base.get("keyed", 0) and "causal/coverage/source/sysmon/keyed" in ids
           and "causal/coverage/value" in ids, f"{sys_mut} {sorted(ids)}")
    _check("(c) ... and the dropped alerts surface as key_not_on_alert (a ws4 defect), never as a source limit",
           pm["unkeyed"]["key_not_on_alert"] == sys_base.get("keyed", 0) - sys_mut.get("keyed", 0)
           and "causal/coverage/unkeyed/key_not_on_alert" in ids, str(pm["unkeyed"]))
    _check("(c) every coverage atom has an explicit ratchet direction", not ratchet.unmatched_direction_atoms(good),
           str(ratchet.unmatched_direction_atoms(good)))
    _check("(c) the real ws4 key builder is restored", report._WS4_MOD.build_causal_keys is real)


#: The Windows record types the parser maps to an ADR-012 ``logon`` key, and the field it reads (windows_eventlog.py).
_LOGON_FIELD = {4624: "TargetLogonId", 4672: "SubjectLogonId", 4648: "SubjectLogonId"}


def _raw(payload: dict) -> dict:
    """The raw record as a dict; {} for a non-JSON line (syslog, CEF, ...), which is never a logon record."""
    raw = payload.get("raw")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    return raw if isinstance(raw, dict) else {}


def _logon_payloads(seed: int, *, with_meta: bool = False) -> list:
    """(storyline, EventID, raw) for every twin windows_eventlog record the parser would key by logon; with
    ``with_meta`` the record's ``meta`` and whether ANY record of its storyline carries ``meta.shipper_ip`` follow."""
    out = []
    for sdef in reg.ALL:
        payloads = sdef.build(seed)[0]
        sender_scoped = any((p.get("meta") or {}).get("shipper_ip") for _s, p in payloads)
        for _spec, payload in payloads:
            raw = _raw(payload)
            if payload.get("source_type") == "windows_eventlog" and raw.get("EventID") in _LOGON_FIELD:
                row = (sdef.name, raw["EventID"], raw)
                out.append(row + (payload.get("meta") or {}, sender_scoped) if with_meta else row)
    return out


def _strip_logon(build):
    """MUTANT payload source: the same twin records with every logon id removed (the pre-fix twin data)."""
    def source(seed: int):
        payloads, readings, notes, baseline = build(seed)
        bare = []
        for spec, payload in payloads:
            raw = _raw(payload)
            if payload.get("source_type") == "windows_eventlog" and raw.get("EventID") in _LOGON_FIELD:
                payload = {**payload, "raw": {k: v for k, v in raw.items() if k != _LOGON_FIELD[raw["EventID"]]}}
            bare.append((spec, payload))
        return bare, readings, notes, baseline
    return source


def test_twin_logon() -> None:
    for seed in (7, 11):
        recs = _logon_payloads(seed)
        missing = [(n, e) for n, e, r in recs if ck.canon_logon_id(r.get(_LOGON_FIELD[e])) is None]
        _check(f"(f) DATA seed {seed}: every twin 4624 / 4672 / 4648 record carries the logon id the parser keys "
               "(TargetLogonId / SubjectLogonId, as real Windows records do)",
               len(recs) >= 12 and not missing, f"{len(recs)} records, missing {missing[:5]}")
    recs = _logon_payloads(7)
    ids = [ck.canon_logon_id(r.get(_LOGON_FIELD[e])) for _n, e, r in recs]
    _check("(f) DATA: the ids are distinct per (host, user, time), never the reserved SYSTEM / zero session",
           len(set(ids)) == len(ids) and not {"3e7", "3e4", "3e5", "0"} & set(ids), str(sorted(ids)[:5]))

    # A storyline whose records ship under their own sender (the ones graded at observed scope) must ship its
    # logon-keyed records the same way, or their keys stay ``asserted`` and the observed pass is not observed.
    unsent = sorted({n for n, _e, _r, m, scoped in _logon_payloads(7, with_meta=True)
                     if scoped and not (m.get("shipper_ip") and m.get("shipper_ip") == m.get("ip"))})
    _check("(f) DATA: in every sender-scoped storyline the logon-keyed records carry meta.shipper_ip == meta.ip",
           not unsent, str(unsent))
    fdef = reg.get("flow_suricata_c2_exfil")
    fg = report.grade_causal_links(fdef.name, reg.run(fdef, 7), reg.load_oracle(fdef), sweep=(), scope="observed")
    keys_t = fg["trust_census"]["keys"]
    _check("(f) PIPELINE: at observed scope every key on flow_suricata_c2_exfil's alerts (its 4624 logon keys "
           "included) is observed", set(keys_t) == {"observed"}, str(keys_t))

    sdef = reg.get("ransomware")
    oracle = reg.load_oracle(sdef)
    g = report.grade_causal_links(sdef.name, reg.run(sdef, 7), oracle, sweep=())
    win = kcov.pool({sdef.name: g["keyed_coverage"]})["by_source"].get("windows_eventlog", {})
    _check("(f) PIPELINE: ransomware's 4624 / 4672-triggered alerts are keyed (logon) through the real parser and ws4, "
           "and NOT linkable (ws8 has no logon basis)",
           win.get("keyed", 0) > 0 and win.get("keyed_linkable", 0) == 0, str(win))
    gm = report.grade_causal_links(sdef.name, reg.run(sdef, 7, payload_source=_strip_logon(sdef.build)), oracle,
                                   sweep=())
    pm = kcov.pool({sdef.name: gm["keyed_coverage"]})
    win_m = pm["by_source"].get("windows_eventlog", {})
    _check("(f) MUTANT: the same records without logon ids lose exactly those keys, and the reason is a source "
           "property again (source_emits_no_key), not a defect",
           win_m.get("keyed", 0) == 0 and pm["unkeyed"]["key_not_on_alert"] == 0
           and pm["unkeyed"]["source_emits_no_key"] >= win.get("keyed", 0), f"{win_m} {pm['unkeyed']}")


def test_rules() -> None:
    idx = kcov.rule_index()
    files = sorted((ROOT / "contracts" / "rules").glob("*.yml"))
    _check("(d) every rule file maps to a family (file prefix)", len(idx) == len(files) and len(files) > 0
           and {f for f, _ in idx.values()} >= {"win", "common", "ot", "agent"}, f"{len(idx)} of {len(files)}")


def main() -> int:
    test_reasons()
    test_pool()
    test_linkable()
    test_pipeline()
    test_twin_logon()
    test_rules()
    print()
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("all keyed_coverage checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
