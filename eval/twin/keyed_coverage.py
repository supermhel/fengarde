"""keyed_coverage -- ADR-012 keyed coverage per SOURCE and per RULE FAMILY, with the reason for every unkeyed alert
(roadmap B4).

The pooled causal-link gate grades the links that DO exist; ``coverage`` says how much of the attack is keyed at all
(126 of 297 attack alerts on the twin when this module was written; 143 since S12 put a declared agent key
on the 17 MCP alerts). This module splits that one number so the
claim can name where keys come from and why the rest has none:

    by_source   ``siem.source_type`` of the alert's TRIGGER event (sysmon, windows_eventlog, suricata, ...)
    by_family   the rule file's name prefix (``win``, ``common``, ``ot``, ``agent``, ...: ``contracts/rules/<family>_*.yml``)
    by_rule     the rule file stem, for the detail table
    unkeyed     one reason per alert WITHOUT ``causal_keys``, read off ws4's OWN key extraction
                (``causal_alert._candidates``) on the trigger event, never off a hand-written source list:

      pid_only                   the record names a process by PID only (``actor.process.pid``, no producer GUID):
                                 ADR-012 s.1 says a PID without a start time is not causal-grade (Security 4688,
                                 or a synthetic Sysmon record the twin builds without ProcessGuid)
      scope_missing              a key value is present but its scope (``siem.key_scope`` host / sensor qualifier)
                                 is not, so ws4 emits no key (an MCP record with no agent id, or an agent key with
                                 no sender to qualify the runtime: the ADR-012 agent_session scope, S12). Checked
                                 before weak_value: a value with no scope is scope_missing whatever its shape
      weak_value                 value and scope are present but the shared canonicaliser drops the value
                                 (``0``, ``0x0``, ``-``, a non-GUID process id, ...)
      no_producer_key_on_record  the record carries no producer key at all, while OTHER records of the same source
                                 in the same corpus do (e.g. a Sysmon record type without a GUID field)
      source_emits_no_key        CORPUS-relative: no record of this source in THIS corpus carried a key. That covers
                                 sources with no producer id (syslog, ASA, DNS, CloudTrail, OPC UA, ...) AND twin
                                 records authored without a field the parser would key (twin Windows 4624 / 4672 lack
                                 TargetLogonId / SubjectLogonId, which the parser maps to a logon key when present).
                                 A parser regression that dropped e.g. ProcessGuid from every record of a source would
                                 also land here; the per-source keyed ratchet atom still goes red on it
      key_not_on_alert           ws4's candidates hash to a key, yet the alert carries none: a defect in the alert
                                 path, never expected; counted so it cannot hide

    keyed_linkable  next to ``keyed`` (owner decision 2026-12-02): an alert counts only if it carries a key in a
                 LINK-CAPABLE namespace (``proc``, ``flow``, ``agent``). A ``logon`` key counts as keyed but never as
                 linkable: ws8 has no logon basis (no boot epoch, ADR-012 s.1), so it can never form a link.

    causal_eligible  (S12 review SF3, total only) an alert counts only if it carries a linkable key that is NOT
                 ``declared``, i.e. one that could back a causal link (``proc`` / ``flow``). An ``agent`` key is
                 keyed and linkable but declared by the agent, so it never makes a link causal.

    record_type  ``<source_type>:<EventID>`` from the RAW record when it carries one (Windows / Sysmon), else the
                 source type: the "which trigger record" column of the unkeyed table.

A MEASUREMENT, not a gate: nothing here passes or fails, nothing is tuned. Pure functions; the report wires them to
the real ws4 key builder (``build_causal_keys``) and the real candidate extraction.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Optional

ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = ROOT / "contracts" / "rules"

#: Namespaces ws8 can link (``correlator._KEY_BASIS``); ``logon`` is stored but never linked.
LINKABLE_NS = frozenset({"proc", "flow", "agent"})

REASONS = ("pid_only", "scope_missing", "weak_value", "no_producer_key_on_record", "source_emits_no_key",
           "key_not_on_alert")
_ID_RE = re.compile(r"^id:\s*['\"]?([0-9a-fA-F-]{8,})['\"]?\s*$", re.M)


def rule_index(rules_dir: Path = RULES_DIR) -> dict:
    """``{rule_id: (family, stem)}`` for every ``contracts/rules/*.yml`` (family = the file name up to the first
    ``_``). Read with a regex on the top-level ``id:`` line, so the eval needs no YAML import here."""
    out: dict = {}
    for p in sorted(Path(rules_dir).glob("*.yml")):
        m = _ID_RE.search(p.read_text(encoding="utf-8"))
        if m:
            out[m.group(1).lower()] = (p.stem.split("_", 1)[0], p.stem)
    return out


def record_type(source_type: Any, raw_payload: Any) -> str:
    """``<source_type>:<EventID>`` when the raw record carries an EventID, else the source type."""
    raw = (raw_payload or {}).get("raw") if isinstance(raw_payload, dict) else None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = None
    eid = raw.get("EventID") if isinstance(raw, dict) else None
    return f"{source_type}:{eid}" if eid not in (None, "") else str(source_type)


def _d(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def classify_unkeyed(event: dict, candidates_fn: Callable, hash_fn: Callable) -> str:
    """Pre-reason for ONE unkeyed trigger event from ws4's own candidates: ``scope_missing`` / ``weak_value`` when a
    value exists, ``pid_only`` when only a PID names the process, else ``no_candidate`` (resolved to
    ``no_producer_key_on_record`` / ``source_emits_no_key`` at pool time, where the corpus is known)."""
    present = [(ns, raw, scope) for ns, _role, raw, scope in candidates_fn(event) if raw not in (None, "")]
    if present:
        if any(not (isinstance(scope, str) and scope.strip()) for _ns, _raw, scope in present):
            return "scope_missing"
        tenant = _d(event.get("siem")).get("tenant") or "default"
        if all(hash_fn(tenant, ns, "", scope, raw) is None for ns, raw, scope in present):
            return "weak_value"
        return "key_not_on_alert"  # hashes, yet the alert carries none: a ws4 defect, reported, never folded away
    if _d(_d(event.get("actor")).get("process")).get("pid") not in (None, ""):
        return "pid_only"
    return "no_candidate"


def storyline_rows(items: list, raw_by_ingest: dict, rules: dict, candidates_fn: Callable,
                   hash_fn: Callable) -> list:
    """One row per ATTACK alert (``items`` = ``[{step, alert, event}]``): family, rule, source, record type,
    keyed, and the pre-reason when unkeyed."""
    rows = []
    for it in items or []:
        alert, event = it.get("alert") or {}, it.get("event") or {}
        fam, stem = rules.get(str(alert.get("rule_id") or "").lower(), ("unknown", str(alert.get("rule_id"))))
        src = _d(event.get("siem")).get("source_type") or "unknown"
        ingest = _d(event.get("siem")).get("ingest_id") or alert.get("trigger_event_id")
        keys = [k for k in alert.get("causal_keys") or [] if isinstance(k, dict)]
        keyed = bool(keys)
        rows.append({"step": it.get("step"), "family": fam, "rule": stem, "source": src,
                     "record_type": record_type(src, raw_by_ingest.get(ingest)), "keyed": keyed,
                     "keyed_linkable": any(k.get("ns") in LINKABLE_NS for k in keys),
                     "causal_eligible": any(k.get("ns") in LINKABLE_NS and k.get("scope_trust") != "declared"
                                            for k in keys),
                     "pre_reason": None if keyed else classify_unkeyed(event, candidates_fn, hash_fn)})
    return rows


def event_census(events: list, build_keys: Callable) -> dict:
    """``{source_type: {"events": n, "keyed": k}}`` over EVERY parsed event of a storyline (attack, decoy, benign):
    how often the real ws4 key builder finds a key on that source at all. Decides ``source_emits_no_key``."""
    out: dict = {}
    for ev in events or []:
        src = _d(_d(ev).get("siem")).get("source_type") or "unknown"
        slot = out.setdefault(src, {"events": 0, "keyed": 0})
        slot["events"] += 1
        slot["keyed"] += bool(build_keys(ev))
    return out


def _rate(k: int, n: int, kl: int) -> dict:
    return {"keyed": k, "keyed_linkable": kl, "alerts": n, "value": round(k / n, 4) if n else None,
            "linkable_value": round(kl / n, 4) if n else None}


def pool(per_story: dict) -> dict:
    """Pool ``{storyline: {"rows": [...], "census": {...}}}`` into the published record: totals, by source, by
    family, by rule, and the unkeyed reasons (also per record type). Pure."""
    census: dict = {}
    for v in per_story.values():
        for src, c in (v.get("census") or {}).items():
            slot = census.setdefault(src, {"events": 0, "keyed": 0})
            slot["events"] += c["events"]
            slot["keyed"] += c["keyed"]
    rows = [r for v in per_story.values() for r in v.get("rows") or []]

    def group(field: str) -> dict:
        g: dict = {}
        for r in rows:
            slot = g.setdefault(r[field], [0, 0, 0])
            slot[0] += r["keyed"]
            slot[1] += 1
            slot[2] += r.get("keyed_linkable", False)
        return {k: _rate(*v) for k, v in sorted(g.items())}

    unkeyed: dict = {r: 0 for r in REASONS}
    by_record: dict = {}
    for r in rows:
        if r["keyed"]:
            continue
        reason = r["pre_reason"]
        if reason == "no_candidate":
            reason = ("no_producer_key_on_record" if (census.get(r["source"]) or {}).get("keyed")
                      else "source_emits_no_key")
        r["reason"] = reason
        unkeyed[reason] = unkeyed.get(reason, 0) + 1
        slot = by_record.setdefault(r["record_type"], {"alerts": 0, "reasons": {}})
        slot["alerts"] += 1
        slot["reasons"][reason] = slot["reasons"].get(reason, 0) + 1
    k = sum(r["keyed"] for r in rows)
    kl = sum(r.get("keyed_linkable", False) for r in rows)
    ce = sum(r.get("causal_eligible", False) for r in rows)
    total = _rate(k, len(rows), kl)
    total.update({"causal_eligible": ce, "causal_eligible_value": round(ce / len(rows), 4) if rows else None})
    return {
        "basis": "harness-measured (SYNTHETIC, builder-authored telemetry); attack alerts of every storyline",
        "total": total,
        "by_source": group("source"),
        "by_family": group("family"),
        "by_rule": group("rule"),
        "unkeyed": unkeyed,
        "unkeyed_by_record_type": dict(sorted(by_record.items())),
        "event_census": dict(sorted(census.items())),
        "sources_with_keys": sorted(s for s, c in census.items() if c["keyed"]),
    }


def check_consistent(pooled: dict, coverage_k: int, coverage_n: int) -> Optional[str]:
    """The split must add up to the pooled coverage the gate already reports (else a row was lost or invented)."""
    t = pooled["total"]
    if (t["keyed"], t["alerts"]) != (coverage_k, coverage_n):
        return f"split totals {t['keyed']}/{t['alerts']} != coverage {coverage_k}/{coverage_n}"
    for field in ("by_source", "by_family", "by_rule"):
        s = pooled[field]
        if (sum(v["keyed"] for v in s.values()), sum(v["alerts"] for v in s.values())) != (coverage_k, coverage_n):
            return f"{field} does not add up to the coverage"
    if sum(pooled["unkeyed"].values()) != coverage_n - coverage_k:
        return "unkeyed reasons do not cover every unkeyed alert"
    return None
