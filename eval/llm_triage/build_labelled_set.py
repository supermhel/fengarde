"""Build the WS-5 triage-verdict labelled set (eval/llm_triage/labelled_cases.json).

Every case is an alert the REAL pipeline raises: raw envelope -> ws2 `normalize_one`
-> a fresh ws4 `Detector.process()` (which stamps `siem.score` and picks the funnel
tier) -> the `ai.requests` payload WS-4 would enqueue (`event`, `reason` = matched rule
titles). Nothing is hand-written into the event.

LABELS come from material the repo already owns, never from model or stub output:

  true_positive   a fired alert on an ATTACK step of a twin storyline
                  (`eval/twin/scenario_registry`, oracle-graded chains), or a hard-positive
                  case of the curated adversarial corpus (`eval/adversarial/corpus_b`).
  false_positive  a fired alert on benign activity built to look like the attack:
                  the storylines' `decoy` builders (disjoint benign entities that DO trip
                  rules) and the twin's `negative_controls` (an approved-maintenance write).

`needs_review` is deliberately NOT a ground-truth label: the repo has no ground truth
for "ambiguous", so it exists only as a model output (an abstention) in the scorer.

`expected_level` is the highest `level` declared by the rules that fired (true_positive)
or `low` (false_positive). It is rule-declared severity, not analyst-judged severity.

Alerts that fire no rule never reach WS-5, so they are not cases (reported in `excluded`).
One case per (group, step, rule-set): a 40-event brute-force burst is one case, not 40.

Regenerate:  python eval/llm_triage/build_labelled_set.py   (the contract test fails if the
committed file drifts from what the current rules/parsers produce).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (ROOT / "eval" / "twin", ROOT / "eval" / "adversarial", ROOT / "services"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import report  # noqa: E402  (eval/twin/report.py: loads the real ws2/ws4 modules)
import negative_controls as nc  # noqa: E402
import corpus_b  # noqa: E402
import scenario_registry  # noqa: E402

OUT = HERE / "labelled_cases.json"
SEED = 7
_OPT_IN = ["e7a14b6d-3c52-4d90-8f1b-5a9c0d2e6b47"]  # same deterministic rule set as the twin
_LEVEL_ORDER = ["low", "medium", "high", "critical"]
_LEAK_WORDS = ("decoy", "negative_control", "twin_step", "true_positive", "false_positive")


# The nine storylines that existed when the evaluation was run (2026-10-28). The labelled set is a FROZEN snapshot: every
# committed result is keyed to its sha256, so a storyline registered later (it also shifts the global event ids) must not
# change it silently. To add one, append its name here, regenerate, and re-run run_eval.py and variants.py for every
# model; the staleness check (`--check`) then passes again and the old results fail the sha test until they are redone.
FROZEN_STORYLINES = (
    "ai_to_ot", "it_intrusion", "infra_takeover", "cloud_iam_abuse", "insider_exfil",
    "ot_opcua_sabotage", "phishing_bec", "ransomware", "supply_chain_ci",
)

# Causal-key fields added to the OCSF event AFTER the measured snapshot (ADR-012 WP 3: Sysmon/Windows/AD parsers).
# The committed real-model results (qwen2.5 3b/7b via Ollama, not reproducible here) were measured on events that
# did not carry them, so the frozen set records the model-visible payload WITHOUT them. Detection still ran on the
# full event (`det.process` sees everything); only the stored `ai.requests` payload is projected back. Adding a field
# to this tuple is a deliberate, reviewed act; including a new field in the set requires re-running every model.
# Paths are dotted; a missing path is a no-op, and emptied parents are pruned.
POST_SNAPSHOT_FIELDS = (
    "actor.process.uid",
    "actor.process.parent_process",
    "actor.session.uid",
    "siem.key_scope",
    # 2026-12-03 (S12 review): the twin's MCP records now carry ws1's meta.shipper_ip, which WS-2 copies to
    # siem.sender; the committed model runs saw no sender on those cases.
    "siem.sender",
    # 2026-11-21: lower-cased match keys the EID 1 process-creation rules read (proc_launch.launch_info).
    "unmapped.process_launch.image_base",
    "unmapped.process_launch.command_line_lc",
)

# Rules added AFTER the measured snapshot (2026-11-21, the Sysmon EID 1 process-creation rules). They fire inside two
# frozen storylines (phishing_bec user_execution, ransomware inhibit_recovery), which would add a rule to one case's
# reason, change its score, and add a case: all of it changes the set the committed real-model results are keyed to.
# So the builder runs its detector with these rules DISABLED for the eval tenant (the per-tenant `disabled_rules`
# mechanism, nothing special-cased in ws4) and the frozen set stays byte-identical. Consequence, stated plainly: the
# triage evaluation does not cover alerts from these rules. Including them means removing them here, regenerating, and
# re-running run_eval.py and variants.py for every model (the old results then fail the sha test until redone).
POST_SNAPSHOT_RULES = (
    "df8465f8-c959-404a-b7dd-611c7f084ee2",  # win_powershell_encoded_command
    "c933c309-6991-402e-ad83-332213c30856",  # win_lsass_dump_cmdline
    "cebb9ee4-a72c-48d3-9aad-06b3aff0860c",  # win_event_log_cleared_cmdline
    "1abfb057-d081-401d-be13-547958235343",  # win_service_created_cmdline
    "d34cce6e-4cb8-4566-a8cf-ee13dc054256",  # win_shadow_copy_deleted
    "976d13c4-7cb5-4b94-be44-1e623af130b9",  # win_scheduled_task_created
    "0de0758f-a62c-405b-adcf-fb1d602cd321",  # win_certutil_download
    "f909babc-7b4d-46f3-a2eb-b0ea711fa8c9",  # win_local_account_created
)
# Steps a shipped rule began to catch AFTER the measured snapshot, as (case group, step). 2026-12-23: the failed-logon
# rules now count CloudTrail console failures, so this step raises credential stuffing. A new case would change the set
# the committed model results are keyed to, so the builder treats the step as it was measured (no alert). Consequence,
# stated plainly: the triage evaluation does not cover this alert. Same way out as POST_SNAPSHOT_RULES.
# Its "why" in labelled_cases.json still reads "no rule fired": the committed results hash that file byte for byte.
POST_SNAPSHOT_STEPS = frozenset({("twin-cloud_iam_abuse", "console_stuffing")})
# S6 (2026-12, #270): live events name OCSF 1.10.0; the committed real-model results were measured on events that
# said 1.1.0, so the STORED eval payload keeps that one string. Only metadata.version, only in the stored payload:
# detection runs on the full 1.10.0 event. Consequence, stated plainly: the models have no committed measurement on
# the new string. Dropping this pin means regenerating and re-running run_eval.py and variants.py for every model.
# test_llm_triage_eval.py fails if the live version or the pinned value stops matching this comment.
FROZEN_OCSF_VERSION = "1.1.0"

# 2026-12-29: some parsers wrote a class or activity that said more than the record does; they were corrected
# (changelog.d/fix-ocsf-activity-values.*). The models were measured on the old values, so the STORED payload keeps
# them. (source_type, class, activity) now -> (category, class, activity) as measured. Detection runs on the corrected
# event. Consequence, stated plainly: the models have no committed measurement on the corrected values. Dropping this
# pin means regenerating and re-running run_eval.py and variants.py for every model.
MEASURED_ACTIVITIES = {
    ("inventory_diff", 5001, 2): (4, 4001, 1),
    ("mcp_agent", 6003, 99): (6, 6003, 2),
    ("sysmon", 4001, 1): (4, 4001, 7),
}
_EVAL_TENANT = "llm-eval"
_FROZEN_TENANTS: list = []  # one temp tenants dir per process, created on first use

_EVENT_SEQ = [0]  # ingest ids are label-neutral and GLOBALLY unique (WS-5 dedups on event id)


def _ws2():
    return report.scenario._get_ws2()


def _frozen_tenants_dir() -> Path:
    """A tenants dir whose only file disables POST_SNAPSHOT_RULES for the eval tenant."""
    if not _FROZEN_TENANTS:
        import atexit
        import shutil
        import tempfile

        import yaml
        d = Path(tempfile.mkdtemp(prefix="llm-eval-tenants-"))
        (d / f"{_EVAL_TENANT}.yml").write_text(yaml.safe_dump({"disabled_rules": list(POST_SNAPSHOT_RULES)}),
                                               encoding="utf-8")
        atexit.register(shutil.rmtree, d, ignore_errors=True)
        _FROZEN_TENANTS.append(d)
    return _FROZEN_TENANTS[0]


def _detector():
    return report._WS4_MOD.Detector(tenants_dir=_frozen_tenants_dir(), plugin_rule_dirs=[], opt_in_rules=_OPT_IN)


def _level(rule_levels: list[str]) -> str:
    """Highest declared rule level, clamped into WS-5's low..critical scale
    (`informational` has no WS-5 equivalent -> low)."""
    idx = max((_LEVEL_ORDER.index(l) for l in rule_levels if l in _LEVEL_ORDER), default=0)
    return _LEVEL_ORDER[idx]


def _pin_version(event: dict) -> dict:
    """Set metadata.version of a stored payload to the measured value (see FROZEN_OCSF_VERSION)."""
    if "version" in event.get("metadata", {}):
        event["metadata"]["version"] = FROZEN_OCSF_VERSION
    return event


def _pin_activity(event: dict) -> dict:
    """Write a corrected class and activity as the models were shown it (see MEASURED_ACTIVITIES)."""
    source = event.get("siem", {}).get("source_type")
    old = MEASURED_ACTIVITIES.get((source, event.get("class_uid"), event.get("activity_id")))
    if old:
        event["category_uid"], event["class_uid"], event["activity_id"] = old
        event["type_uid"] = old[1] * 100 + old[2]
        event.pop("activity_name", None)
        event.pop("device", None)
        if source == "mcp_agent":
            event["message"] = event["message"].replace(" called via agent ", " called (read) agent ", 1)
    return event


def _project_frozen(event: dict) -> dict:
    """Return a deep copy of `event` without the POST_SNAPSHOT_FIELDS (empty parents pruned), version and activity
    as measured."""
    out = copy.deepcopy(event)
    for path in POST_SNAPSHOT_FIELDS:
        parts = path.split(".")
        chain = [out]
        for k in parts[:-1]:
            nxt = chain[-1].get(k) if isinstance(chain[-1], dict) else None
            if not isinstance(nxt, dict):
                break
            chain.append(nxt)
        else:
            chain[-1].pop(parts[-1], None)
            for depth in range(len(parts) - 1, 0, -1):  # prune parents the removal emptied
                if not chain[depth]:
                    chain[depth - 1].pop(parts[depth - 1], None)
    return _pin_activity(_pin_version(out))


def _run(items, group: str, label: str, source: str, cases: list, excluded: list):
    """items: [(step_label, envelope)] processed in order by ONE fresh Detector (stateful
    windows need the burst). Appends one case per distinct (step, matched-rule-set)."""
    ws2, det, seen = _ws2(), _detector(), set()
    for i, (step, env) in enumerate(items):
        event, errors = ws2.normalize_one(copy.deepcopy(env))
        if event is None or errors:
            excluded.append({"group": group, "step": step, "why": "did not normalize"})
            continue
        _EVENT_SEQ[0] += 1
        event.setdefault("siem", {}).update({"tenant": _EVAL_TENANT, "ingest_id": f"llmeval:{_EVENT_SEQ[0]:04d}"})
        if "trace_id" in event["siem"]:  # some parsers mint a random uuid; pin it so the file is reproducible
            event["siem"]["trace_id"] = f"trace-{event['siem']['ingest_id']}"
        event, matched, tier = det.process(event)
        event = _project_frozen(event)
        if not matched or (group, step) in POST_SNAPSHOT_STEPS:
            excluded.append({"group": group, "step": step, "why": "no rule fired (never reaches WS-5)"})
            continue
        key = (step, tuple(sorted(r.id for r in matched)))
        if key in seen:
            continue
        seen.add(key)
        blob = json.dumps(event).lower()
        leaks = [w for w in _LEAK_WORDS if w in blob]
        cases.append({
            "case_id": f"{group}:{step}:{len(seen):02d}",
            "label": label,
            "expected_level": _level([r.level for r in matched]) if label == "true_positive" else "low",
            "provenance": {"source": source, "group": group, "step": step,
                           "seed": SEED, "rules": sorted(r.id for r in matched)},
            "prod_tier": tier,
            "label_leak_words": leaks,
            "request": {"event_id": event["siem"]["ingest_id"], "event": event,
                        "reason": [r.title for r in matched]},
        })


def build() -> dict:
    _EVENT_SEQ[0] = 0
    cases: list = []
    excluded: list = []

    for sdef in scenario_registry.ALL:
        if sdef.name not in FROZEN_STORYLINES:
            continue  # added after the measured snapshot; see FROZEN_STORYLINES
        payloads = sdef.build(SEED)[0]
        _run([(spec.label, p) for spec, p in payloads], f"twin-{sdef.name}", "true_positive",
             f"eval/twin storyline `{sdef.name}` (oracle {Path(sdef.oracle_path).name}); fired alert on an attack step",
             cases, excluded)
        if sdef.decoy:
            _run([(spec.label, p) for spec, p in sdef.decoy(SEED)], f"decoy-{sdef.name}", "false_positive",
                 f"eval/twin storyline `{sdef.name}` decoy builder: benign look-alike, disjoint entities",
                 cases, excluded)

    for c in corpus_b.CORPUS:
        if not c.get("hard_positive"):
            excluded.append({"group": "corpus-b", "step": c["id"], "why": "documented evasion / non-hard-positive"})
            continue
        env = {"source_type": c["source_type"], "raw": c["raw"], "meta": c.get("meta") or {}}
        _run([(c["id"], env)], "corpus-b", "true_positive",
             "eval/adversarial/corpus_b.CORPUS hard_positive case (curated attack payload)", cases, excluded)

    captured: list = []
    orig = nc.run_pipeline
    nc.run_pipeline = lambda raw, tenant: (captured.append((tenant, raw)), orig(raw, tenant))[1]
    try:
        for fn in (nc.scenario_maintenance_window, nc.scenario_authorized_operator,
                   nc.scenario_unrelated_writes, nc.scenario_benign_n8n_edits):
            fn(SEED)
    finally:
        nc.run_pipeline = orig
    for tenant, raw in captured:
        items = [("benign_write", {"source_type": e[0], "raw": e[1], "meta": (e[2] if len(e) > 2 and isinstance(e[2], dict) else {})})
                 for e in raw]
        _run(items, f"negctl-{tenant}", "false_positive",
             "eval/twin/negative_controls: benign operational write the maintainers assert is NOT an incident",
             cases, excluded)

    return {
        "schema_version": 1,
        "seed": SEED,
        "label_space": ["true_positive", "false_positive"],
        "note": "needs_review is a model output (abstention) only; no ground truth exists for it.",
        "counts": {
            "n": len(cases),
            "true_positive": sum(c["label"] == "true_positive" for c in cases),
            "false_positive": sum(c["label"] == "false_positive" for c in cases),
            "reach_llm_tier_in_prod": sum(c["prod_tier"] == "llm" for c in cases),
        },
        "excluded": excluded,
        "cases": cases,
    }


def main(argv=None) -> int:
    check = "--check" in (argv if argv is not None else sys.argv[1:])
    doc = build()
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if check:  # drift guard: committed file must equal what today's rules/parsers produce
        have = OUT.read_bytes().decode("utf-8").replace("\r\n", "\n")
        if have != text:
            print("labelled_cases.json is STALE vs the current rules/parsers/storylines: "
                  "run python eval/llm_triage/build_labelled_set.py and re-run the eval", file=sys.stderr)
            return 1
        print(f"labelled_cases.json up to date: {doc['counts']}")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)}: {doc['counts']}  excluded={len(doc['excluded'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
