"""WP-1-F: the FENGARDE twin scorecard (`eval/twin/report.py`).

Runs the FULL AI-to-OT twin (WP-1-A..E) in one pass and emits a machine-readable
scorecard (`report.json`) carrying every metric the harness spec + Phase 3.5
operational set demand. This is the integration package that turns the twin's
individual modules into a single, longitudinal, honest measurement.

METRIC HONESTY (the whole point of this file)
---------------------------------------------
Every metric is emitted with a `basis` of ``"harness-measured"`` (simulation /
replay numbers, never field numbers — Phase 3.5 discipline). Metrics the twin
genuinely cannot measure today are emitted with their true value, never a
fabricated one:

  * chain_fidelity             = 0.6 for seed 7 (WP-3-C, 2026-09-02): measured
                                       against the REAL WS-8 v2 incident graph.
                                       The chain's real alerts are run through
                                       the real Correlator (fixed now_fn); the
                                       v2 graph's typed edges are graded against
                                       every oracle allowed_relationship that
                                       has both steps detected and entity-
                                       bearing. Explicit non-edges (allowed:
                                       false) that a graph edge joins count
                                       AGAINST the fraction (a false
                                       correlation, never hidden). Stays None
                                       when no incident promotes or no
                                       denominator exists -- never fabricated.
                                       The seed-7 graph carries ONE typed edge
                                       (actor:ot-engineer -> ip:10.20.0.50,
                                       kind invoked, evidenced by the
                                       agent_mcp_tool_call egress alert), which
                                       satisfies all 5 graded allowed joins AND
                                       2 of the 2 forbidden pairs (the actor+ip
                                       pair is present on both sides of every
                                       step cut, so entity-presence joins cannot
                                       discriminate direction): fidelity =
                                       (5 correct - 2 forbidden) / 5 = 0.6,
                                       with the breakdown reported in context.
  * causal_order_fidelity /
    order_concordance /
    alert_order_ok             = CO-METRICS (2026-10-02), reported BESIDE the
                                       legacy pair above, never instead of it.
                                       chain_fidelity and false_correlation_rate
                                       never read a clock: a time-MIRRORED copy
                                       of every storyline scores identically on
                                       both (measured, eval/adversarial/
                                       order_controls.py). eval/twin/
                                       causal_order.py grades the oracle's
                                       allowed_relationships on EVENT TIME
                                       (order_concordance, edge-free) and on
                                       the time already carried by the WS-8 v2
                                       edges (causal_order_fidelity). READ THE
                                       LABEL: order_concordance is a TIMESTAMP
                                       INVARIANT, 1.0 BY CONSTRUCTION on the
                                       harness's own chains -- it records that
                                       the ingested clock agrees with the
                                       oracle, it is NOT evidence that WS-8
                                       reconstructs causal order (an edge is
                                       evidenced by ONE alert, its direction
                                       comes from entity type). Which metric
                                       LEADS the report is an owner decision
                                       (Stage 3, not applied): chain_fidelity
                                       keeps its name, value and position.
  * fpr                        = 0.0 (measured: an INCIDENT count, i.e.,
                                       medium+ alerts only — see
                                       negative_controls.is_incident(). The
                                       approved-maintenance-window write still
                                       fires an alert (the parser has no
                                       signal to discriminate it from the
                                       real attack chain's identical coil
                                       address + source IP), but at LOW
                                       severity via the ticketed-write
                                       companion rule, so it's not counted
                                       as an incident. See negative_controls.py.)
  * mtti / mttr                = mtti is now REAL (WP-3.5-A, 2026-09-03): a
                                       scripted investigation walk over the
                                       REAL incident graph (member alerts +
                                       entities + causal edges counted), at
                                       the documented _ANALYST_STEP_SECONDS
                                       per step. mttr stays honest null: the
                                       twin harness has no remediation/closure
                                       event (no triage-API replay; incidents
                                       never close in the sim) -- fabricating
                                       a remediation time would lie about what
                                       the twin measures (see
                                       context.mttr_null_reason)
  * false_correlation_rate /
    alert_reduction_ratio      = NOW REAL (WP-3.5-A, 2026-09-03), computed
                                       from the SAME real WS-8 artifacts
                                       chain_fidelity grades: FCR is the
                                       fraction of oracle-DECLARED forbidden
                                       (allowed: false) relationships that a
                                       real graph edge joined (the negative-
                                       control half of chain fidelity); ARR
                                       is 1 - (incidents/alerts) over the
                                       same window. Both None only when no
                                       denominator exists -- not a fabricated
                                       zero. (Before this, null: not
                                       implemented.)
  * causal_links (context)     = ADR-012 W3b (2026-11-26): the KEY-evidence grade of
                                       a chain's emitted incident.graph.links[] against
                                       the oracle's ``causal_links`` (causal_links.py)
                                       with the key_shuffle / key_drop / key_collide
                                       controls (key_controls.py). The AI-to-OT chain
                                       declares none, so its row is the honest
                                       ``no_keys`` with its alert coverage; the POOLED
                                       gate over every keyed storyline lives in
                                       eval/adversarial/scenario_matrix.py
                                       (``grade_causal_links`` / ``causal_links_pooled``
                                       here). SYNTHETIC, builder-authored telemetry.
                                       W3c: the same grade runs at scope trust ``observed``
                                       (S2: every shipper authenticated by its own ingest
                                       token, ``siem.sender.auth``) with ``key_forge`` and the
                                       scope negatives (``scope_negative_controls``).
  * incident_reconstruction_time_ms = NOW REAL (WP-3.5-A, 2026-09-03): the
                                       assembly wall-clock (median of N
                                       samples) of building the REAL WS-3
                                       evidence package from the chain's real
                                       incident/alerts/events/graph, verified
                                       (hash chain intact). Wall-clock is
                                       informational (date carve-out --
                                       excluded from the byte-determinism
                                       assertion); package_id/block_count are
                                       deterministic. None when no incident.
  * mttd_seconds                = real: (first chain step whose oracle-expected
                                       rule fired) minus (chain start), both
                                       pulled from the actual raw-payload
                                       timestamps of the real chain run
  * mutation_robustness        = Phase 4 (2026-09-03): the deterministic
                                       Layer A matrix's overall robustness
                                       (fraction of mutations that PASS on
                                       detection-retained AND fidelity-
                                       retained AND fcr-unchanged), read from
                                       eval/adversarial/out/matrix.latest.json;
                                       None + context note when the lane has
                                       not run yet in this environment
  * evidence_completeness      = fraction of oracle per-step evidence fields
                                 present on real-parsed steps; gapped steps
                                 (external_content has no parser) count against
                                 it honestly
  * attribution_accuracy       = computed on ACTOR-BEARING steps only
                                 (OT alerts carry `actor={}` today — crediting
                                 them would fabricate attribution)

Determinism: same seed -> byte-identical report *except* the informational
wall-clock fields: ``date``, ``elapsed_seconds``, and WP-3.5-A's
``incident_reconstruction_time_ms`` (a real assembly-latency measurement --
reported as measured; excluded from the byte-determinism assertion by the
same carve-out ``date`` enjoys). All graded times are seed-derived fixed
constants, never wall-clock; the correlator is given a fixed ``now_fn``
(a constant 1h after the chain's last alert, so every chain alert is
in-window and no entry falls back to a wall-clock processing time).

Safety: this is a SIMULATION harness. No real control action is ever issued;
everything runs in-process on the memory bus against the loopback twin.

Usage:
    python eval/twin/report.py [--seed N] [--out PATH]
Wired as `make twin` (see Makefile) and as the twin lane of the nightly
evaluation workflow (.github/workflows/nightly-eval.yml).
"""
from __future__ import annotations

import argparse
import copy
import json
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[2]
TWIN = ROOT / "eval" / "twin"
APPROOT_SERVICES = ROOT / "services"
# NOTE: do NOT insert ws2-normalization onto sys.path here. scenario.py manages
# its own ws2 path (its _get_ws2() pops 'main' and re-imports ws2's own main).
# Inserting ws2 at module top then importing negative_controls (which loads ws4's
# Detector as module 'main') corrupts 'main' resolution later. ws4 is loaded via
# spec_from_file_location below, exactly as the WP-1-F exploration verified.
sys.path.insert(0, str(TWIN))
sys.path.insert(0, str(APPROOT_SERVICES))

import importlib.util  # noqa: E402
import yaml  # noqa: E402

import causal_order  # noqa: E402  (stdlib-only + import-pure: cannot collide on sys.modules['main'])
import causal_links  # noqa: E402  (stdlib-only + import-pure; owns the ONE folded-alert attribution rule)
import degradation  # noqa: E402
import scenario  # noqa: E402
from fingerprint import system_fingerprint  # noqa: E402

# ---------------------------------------------------------------------------
# Module-name collision guard (WP-1-F exploration verified this exact trap):
# scenario.py loads ws2's `main` module; negative_controls.py imports ws4's
# `Detector` as module `main`. Both share the bare name `main`, so whichever is
# cached in sys.modules["main"] first wins and the other ImportError's. The
# chain must run FIRST (ws2 main cached), and ws4's main must be injected as
# sys.modules["main"] BEFORE negative_controls imports it — so ws4's Detector
# is bound, not ws2's normalize_one. This is the same ordering discipline the
# exploration proved: run chain first; pre-seed sys.modules["main"] with ws4.
_WS4_MAIN = (ROOT / "services" / "ws4-detection" / "main.py")
_WS4_SPEC = importlib.util.spec_from_file_location("main", _WS4_MAIN)
assert _WS4_SPEC is not None
_WS4_MOD = importlib.util.module_from_spec(_WS4_SPEC)
sys.modules["main"] = _WS4_MOD  # ws4's main must be what `from main import Detector` sees
if _WS4_SPEC and _WS4_SPEC.loader:
    _WS4_SPEC.loader.exec_module(_WS4_MOD)

import negative_controls  # noqa: E402

ORACLE_PATH = TWIN / "oracle.yaml"
REPORT_PATH = TWIN / "report.json"
# WP-1-G frozen baseline: the delta contract in baseline.json's header says
# new runs must emit the SAME metric keys and report a documented delta vs it.
# `run()` loads it (if present) and emits `report["delta_vs_baseline"]`.
BASELINE_PATH = TWIN / "baseline.json"
TREND_PATH = ROOT / "eval" / "trend.jsonl"

# ---------------------------------------------------------------------------
# Phase 4: mutation_robustness source -- the DETERMINISTIC Layer A matrix
# (eval/adversarial/layer_a.py). The matrix is a pure function of the seed:
# same seed -> same byte-identical variant set -> same graded matrix, written
# to a GITIGNORED artifact (the same convention eval/twin/report.latest.json
# uses). The scorecard READS it (never re-runs the whole lane -- that would
# multiply the twin's runtime) and reports the overall + per-axis robustness
# with the matrix as the basis. When the lane has not run yet the metric is
# an honest null with context.mutation_robustness_note naming the reason --
# never a fabricated number.
# ---------------------------------------------------------------------------
MATRIX_PATH = (ROOT / "eval" / "adversarial" / "out" / "matrix.latest.json")


def _load_mutation_robustness(seed: int) -> tuple[Optional[float], dict]:
    """Read the Layer A matrix (if present) -> (overall, per-axis) robustness.

    Deterministic: the matrix file is a pure function of its seed and is
    regenerated by layer_a.py, never by this module; reading it does not
    disturb the twin's own byte-determinism (two same-seed report runs read
    the same unchanged file). Returns (None, {}) when the artifact is absent
    -- the honest "not measured by this run" encoding.

    ``seed`` is THIS report run's seed. A matrix generated under a different
    seed describes a different chain and must not be silently attributed to
    this run -- the honest-null contract applies here too: mismatched seeds
    return (None, context-with-stale-flag) rather than a number that looks
    like it measures the current run.
    """
    path = MATRIX_PATH
    if not path.exists():
        return None, {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            mx = json.load(fh)
        matrix_seed = mx.get("seed")
        overall = mx.get("overall") or {}
        per_axis = mx.get("per_axis") or {}
        context = {
            "total_variants": overall.get("total_variants"),
            "passed": overall.get("passed"),
            "per_axis": {ax: s.get("robustness") for ax, s in sorted(per_axis.items())},
            "matrix_seed": matrix_seed,
            "report_seed": seed,
            # POSIX separators: the artifact must be byte-identical across OSes.
            "source": (path.relative_to(ROOT) if path.is_relative_to(ROOT) else path).as_posix(),
        }
        if matrix_seed != seed:
            context["stale"] = True
            context["stale_reason"] = (
                f"matrix.latest.json was generated for seed={matrix_seed!r}, "
                f"this report run is seed={seed!r} -- mutation_robustness kept "
                "an honest null rather than attributing a different seed's "
                "number to this run; regenerate via "
                "`python eval/adversarial/layer_a.py --seed "
                f"{seed}` to populate it for this seed")
            return None, context
        robust = overall.get("mutation_robustness")
        robust = float(robust) if robust is not None else None
        return robust, context
    except (OSError, ValueError, TypeError):
        return None, {}

# ---------------------------------------------------------------------------
# Phase 3.5 constants (WP-3.5-A). Every number below is either a REAL
# measurement of the harness or a DOCUMENTED SIMULATION constant. Nothing is
# fabricated: the step latency below is the harness's declared analyst model
# (the roadmap's own Phase 3.5 cell: "wall-clock on a human run once a design
# partner exists" -- until then the twin reports a stated per-step model).
# ---------------------------------------------------------------------------
# Scripted analyst walk latency model: each investigation step (a graph edge
# traversed, an entity resolved, a member alert fetched) is modeled at this
# many seconds. Real step COUNTS are the measured quantity; seconds is the
# conversion the twin must use until a design partner supplies wall-clock
# data (roadmap Phase 3.5 "analyst investigation time").
_ANALYST_STEP_SECONDS = 30.0
# Informational wall-clock: how many times the REAL evidence package is
# rebuilt to measure assembly latency (median). Not part of the determinism
# contract -- same reason `date`/`elapsed_seconds` are exempt.
_RECONSTRUCTION_SAMPLES = 3

# The tenant the twin stamps on the chain's normalized events before detection
# (negative_controls.run_pipeline) -- the correlator's track/incident/canonical
# ids all key off it, so the WS-8 grading MUST use the identical tenant or the
# canonical entity ids would not match the graph nodes.
_CHAIN_TENANT = "twin-chain"

# ---------------------------------------------------------------------------
# WS-8 Correlator loading (WP-3-C). CRITICAL MODULE-COLLISION TRAP: loading
# the correlator file executes ITS OWN `sys.path.insert(0, str(HERE))` (HERE =
# services/ws8-correlation, which contains a top-level `main.py`), so loading
# it BEFORE scenario.run_chain would hijack scenario's bare `import main`
# (ws2 resolution) and crash with "module 'main' has no attribute
# 'normalize_one'". It is therefore loaded LAZILY, under a UNIQUE module name
# ("ws8_correlator_mod"), only after the chain has already been run in-process:
# scenario._get_ws2() caches ws2's module on first use, so later path
# pollution cannot re-resolve `main` to the wrong module. The unique name also
# means the correlator is never cached under a bare name another workstream
# might collide with.
_WS8_PATH = APPROOT_SERVICES / "ws8-correlation" / "correlator.py"
_WS8_MOD_NAME = "ws8_correlator_mod"


def _ensure_ws8():
    """Load the REAL WS-8 Correlator (spec_from_file_location, unique module
    name) once; return the module. See the trap note above for why this is
    lazy and why the name is unique."""
    mod = sys.modules.get(_WS8_MOD_NAME)
    if mod is not None:
        return mod
    spec = importlib.util.spec_from_file_location(_WS8_MOD_NAME, _WS8_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot locate {_WS8_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_WS8_MOD_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# WP-3.5-A: the REAL WS-3 evidence package as the incident-reconstruction
# artifact. Loaded the same way as WS-8 (spec_from_file_location, unique
# module name) -- evidence_package.py is stdlib-only (copy/hashlib/json/
# Counter), so it cannot hijack any bare module name, but the unique-name +
# lazy discipline is kept for consistency with the correlator.
# ---------------------------------------------------------------------------
_EVIDENCE_PATH = APPROOT_SERVICES / "ws3-indexer" / "evidence_package.py"
_EVIDENCE_MOD_NAME = "ws3_evidence_mod"


def _ensure_evidence():
    """Load the REAL WS-3 evidence_package module once; return the module."""
    mod = sys.modules.get(_EVIDENCE_MOD_NAME)
    if mod is not None:
        return mod
    spec = importlib.util.spec_from_file_location(_EVIDENCE_MOD_NAME, _EVIDENCE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot locate {_EVIDENCE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_EVIDENCE_MOD_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def _pick_full_coverage_incident(alerts_by_step: list[dict], by_id: dict) -> Optional[str]:
    """The incident id whose member_alert_ids covers every chain alert, else
    the lexicographically-first promoted incident id. None when no incident
    was promoted at all.

    Shared by every WP-3.5-A metric that needs to name ONE incident to
    describe (reconstruction, investigation) so they can never silently
    disagree about which incident that is -- a single tie-break policy
    edited in one place instead of two independently-maintained copies.
    """
    if not by_id:
        return None
    chain_ids = {a["alert"]["alert_id"] for a in alerts_by_step}
    pick = next(
        (iid for iid, inc in by_id.items()
         if chain_ids <= set(inc.get("member_alert_ids") or [])),
        None)
    return pick if pick is not None else sorted(by_id)[0]


def _evidence_reconstruction(alerts_by_step: list[dict], by_id: dict,
                             graph_fn, now_ms: int) -> Optional[dict]:
    """WP-3.5-A incident reconstruction time: build the REAL WS-3 evidence
    package for the chain's full-coverage incident from the REAL chain
    artifacts the Correlator already produced, verify its hash chain, and
    measure REAL wall-clock assembly latency (median of a few builds).

    Determinism: ``now_ms`` is injected (the same fixed ``now`` the
    correlator used), so the package CONTENT and package_id are
    byte-identical across rebuilds; the measured assembly ms is wall-clock
    and is *informational* -- the exact carve-out ``date`` already enjoys
    (see the module docstring's determinism note). Returns None when no
    incident promoted (no artifact to reconstruct -- never fabricated).
    """
    pick = _pick_full_coverage_incident(alerts_by_step, by_id)
    if pick is None:
        return None
    incident = by_id[pick]
    member_ids = set(incident.get("member_alert_ids") or [])
    alerts = [a["alert"] for a in alerts_by_step
              if a["alert"].get("alert_id") in member_ids]
    # Underlying normalized events: the chain's real parsed OCSF events for
    # THIS incident's own member alerts only (same member_ids filter as
    # `alerts` above) -- a package for a partial incident must never bundle
    # in events belonging to a different incident's alerts. Passed straight
    # through (no defensive copy needed: build_evidence_package deep-copies
    # every event itself, and siem.ingest_id is already stamped correctly by
    # _build_chain_alerts before this function ever sees the event).
    events = [a["event"] for a in alerts_by_step
              if a["alert"].get("alert_id") in member_ids and a.get("event")]
    graph = graph_fn(pick)

    evpkg = _ensure_evidence()
    samples = []
    pkg = None
    for _ in range(_RECONSTRUCTION_SAMPLES):
        t0 = time.perf_counter()
        pkg = evpkg.build_evidence_package(
            incident, alerts, events, graph,
            now_ms=now_ms, package_id_prefix="twin-recon")
        samples.append(round((time.perf_counter() - t0) * 1000.0, 4))
    median_ms = round(statistics.median(samples), 4) if samples else None
    failures = evpkg.verify_evidence_package(pkg) if pkg is not None else ["no package"]
    provenance = (pkg or {}).get("provenance") or []
    unresolved = sum(len(p.get("unresolved_event_ids") or []) for p in provenance)
    # The order the WS-3 package PRESENTS the attack in (its alert blocks), as
    # (oracle step, alert time) -- graded by causal_order.story_order_ok.
    # Two chain events can mint ONE alert_id (a stateful rule grouped by a key two steps share, e.g. a Suricata
    # flow_id inside one window): the indexer holds one alert for the id, so the alert belongs to the FIRST step
    # that raised it (the same earliest-wins rule ws8 timeline.build_timeline applies to duplicate ids, and the
    # one the causal-link grader uses: causal_links.step_of_alert).
    step_of: dict = causal_links.step_of_alert(alerts_by_step)
    package_alert_order = [
        [step_of.get((b.get("content") or {}).get("alert_id")), (b.get("content") or {}).get("time")]
        for b in ((pkg or {}).get("blocks") or []) if b.get("type") == "alert"]
    return {
        "basis": "harness-measured (wall-clock, informational like date)",
        "package_id": (pkg or {}).get("package_id"),
        "incident_id": pick,
        "block_count": ((pkg or {}).get("chain") or {}).get("block_count"),
        "verified": not failures,
        "verification_failures": failures,
        "assembly_median_ms": median_ms,
        "assembly_samples_ms": samples,
        "provenance_unresolved_event_ids": unresolved,
        "package_alert_order": package_alert_order,
    }


# Level ranks for the severity confusion matrix (OCSF-ish ordering used by
# the rules: informational < low < medium < high < critical). Over/under are
# counted in rank space -- a HIGH firing where the oracle expected MEDIUM is
# an over-alert; a LOW where the oracle expected HIGH is an under-alert.
_LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _investigation_walk(alerts_by_step: list[dict], by_id: dict,
                        graph_fn) -> Optional[dict]:
    """WP-3.5-A analyst investigation time: a SCRIPTED walk over the ONE
    incident's own REAL incident graph, counting the steps + API round-trips
    a scripted analyst needs to reach the causal answer.

    Walk model (documented, deterministic, all counts from real data):
      1  open the incident (1 API round-trip: list member alerts)
      + member alerts fetched (one per incident member)
      + distinct entities resolved (each graph node = 1 entity lookup)
      + causal edges traversed (each graph edge = 1 step)
      + 1  assemble the causal answer (the graph)
    `investigation_steps` is the REAL counted quantity; `mtti_seconds`
    converts it with the documented per-step analyst latency model
    (_ANALYST_STEP_SECONDS). ``graph_fn`` must return THIS incident's own
    ``incident.graph`` payload (never a union across other promoted
    incidents -- an analyst investigating incident X never has to traverse
    incident Y's entities/edges). Entities are counted from the graph's own
    ``nodes`` list, not derived from edge endpoints, so an entity with no
    edge (e.g. a lone co-occurring device) is still counted. Returns None
    when no incident promoted (no graph to investigate -- never fabricated).
    """
    full = _pick_full_coverage_incident(alerts_by_step, by_id)
    if full is None:
        return None
    incident = by_id[full]
    members = incident.get("member_alert_ids") or []
    graph = graph_fn(full) or {}
    edges = graph.get("edges") or []
    node_ids = {n["entity_id"] for n in (graph.get("nodes") or []) if n.get("entity_id")}
    steps = 1 + len(members) + len(node_ids) + len(edges) + 1
    return {
        "basis": "harness-measured (step count real; seconds = documented "
                 "analyst latency model until a design partner supplies "
                 "wall-clock)",
        "incident_id": full,
        "member_alert_count": len(members),
        "entity_count": len(node_ids),
        "edge_count": len(edges),
        "investigation_steps": steps,
        "api_round_trips": 1 + len(members) + len(node_ids),
        "analyst_step_seconds_model": _ANALYST_STEP_SECONDS,
        "mtti_seconds": round(steps * _ANALYST_STEP_SECONDS, 3),
    }


def _severity_confusion(oracle: dict, alerts_by_step: list[dict]) -> dict:
    """WP-3.5-A severity calibration: confusion matrix of EXPECTED level
    (oracle detection_points, per step) vs ACTUAL fired-alert level.

    Each fired alert's rule_id is looked up in the oracle's
    detection_points[step].expected_rules to find its declared level; the
    actual level is the real fired alert's level. The matrix counts
    correct / over-alerting / under-alerting in rank space, plus a
    per-rule row. A rule the oracle does not declare at its step is counted
    as ``unexpected`` (an alert the oracle never expected -- a signal, not
    silently folded into correct). A level string outside ``_LEVEL_RANK``'s
    known vocabulary (a typo, or an unmapped future level) is counted as
    ``unrecognized-level`` rather than silently defaulting to rank 0
    (informational) -- a data-quality problem must never be indistinguishable
    from a genuine informational-level match. Real data both sides.
    """
    dp = oracle.get("detection_points") or {}
    expected_by_step_rule: dict[str, dict] = {}
    for step, spec in dp.items():
        for r in (spec.get("expected_rules") or []):
            expected_by_step_rule.setdefault(step, {})[r.get("rule_id")] = r.get("level")
    matrix: dict[str, dict] = {}
    over = under = correct = unexpected = unrecognized = 0
    rows = []
    for item in alerts_by_step:
        step = item["step"]
        alert = item["alert"]
        actual = alert.get("level")
        exp = (expected_by_step_rule.get(step) or {}).get(alert.get("rule_id"))
        if exp is None:
            unexpected += 1
            rows.append({"step": step, "rule_id": alert.get("rule_id"),
                         "expected_level": None, "actual_level": actual,
                         "verdict": "unexpected"})
            continue
        a_rank = _LEVEL_RANK.get(actual)
        e_rank = _LEVEL_RANK.get(exp)
        if a_rank is None or e_rank is None:
            unrecognized += 1
            rows.append({"step": step, "rule_id": alert.get("rule_id"),
                         "expected_level": exp, "actual_level": actual,
                         "verdict": "unrecognized-level"})
            continue
        matrix.setdefault(str(exp), {})
        if a_rank == e_rank:
            verdict = "correct"
            correct += 1
        elif a_rank > e_rank:
            verdict = "over-alert"
            over += 1
        else:
            verdict = "under-alert"
            under += 1
        matrix[str(exp)][verdict] = matrix[str(exp)].get(verdict, 0) + 1
        rows.append({"step": step, "rule_id": alert.get("rule_id"),
                     "expected_level": exp, "actual_level": actual,
                     "verdict": verdict})
    total = correct + over + under + unexpected + unrecognized
    return {
        "basis": "harness-measured",
        "correct": correct,
        "over_alerting": over,
        "under_alerting": under,
        "unexpected": unexpected,
        "unrecognized_level": unrecognized,
        "total_alerts": total,
        "matrix": matrix,
        "per_alert": rows,
    }


def _event_ts(ev: "scenario.ChainEvent") -> Optional[int]:
    """Epoch-ms this chain step's RAW payload was emitted at (works for gapped
    steps too, since raw_payload is always recorded -- see scenario.ChainEvent).
    """
    payload = ev.raw_payload or {}
    raw = payload.get("raw")
    if isinstance(raw, dict):
        ts = raw.get("ts")
        ts = ts if ts is not None else raw.get("time")
        if ts is not None:
            return ts
    # Syslog-style sources (cisco_asa, linux_ssh, dns_query) carry their raw
    # record as a STRING with no structured timestamp; the envelope's
    # ``received_at`` is the clock the parser itself uses for them.
    return (payload.get("meta") or {}).get("received_at")


def _load_oracle(path: Optional[Path] = None) -> dict:
    """Load a grading oracle. Default: the AI-to-OT chain's ``oracle.yaml``;
    other storylines (``scenario_registry``) pass their own path."""
    with open(path or ORACLE_PATH, "r", encoding="utf-8") as fh:
        oracle = yaml.safe_load(fh)
    return oracle


def _run_chain(seed: int) -> scenario.ChainResult:
    """Run the full chain through the real parsers (strict integrity)."""
    return scenario.run_chain(seed=seed, strict=True)


def _run_negatives(seed: int) -> tuple[dict, dict]:
    """Run all four negative controls; return (INCIDENT count per scenario,
    LOW-explained-alert count per scenario).

    A low/informational-severity alert (e.g. the ticketed-write companion
    rule firing instead of the HIGH one) is not an incident -- see
    negative_controls.is_incident(). Counting it as a false positive would
    misreport the fixed FPR as still nonzero. The explained dict is surfaced
    so the gate's floor can assert scenario 1 still emits the LOW ticketed
    alert (PR #80 finding 2: zero incidents alone cannot distinguish a clean
    FPR from a regression back to silent suppression).
    """
    per_scenario: dict[str, int] = {}
    explained: dict[str, int] = {}
    for fn in negative_controls._ALL_SCENARIOS:
        name, alerts = fn(seed)
        per_scenario[name] = sum(1 for a in alerts if negative_controls.is_incident(a))
        explained[name] = sum(1 for a in alerts if not negative_controls.is_incident(a))
    return per_scenario, explained


_TACTIC_CACHE: dict = {}


def _rule_tactic(rule_id: str) -> Optional[str]:
    """The ATT&CK tactic a rule declares in its ``mitre:`` block (``TA0106``), or
    None. Read from contracts/rules/*.yml -- the engine itself does not carry it."""
    if not _TACTIC_CACHE:
        for f in sorted((ROOT / "contracts" / "rules").glob("*.yml")):
            try:
                d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            except Exception:  # noqa: BLE001 - a broken rule file is validate_rules.py's job
                continue
            if d.get("id"):
                tac = (d.get("mitre") or {}).get("tactic")
                _TACTIC_CACHE[d["id"]] = str(tac) if tac else None
    return _TACTIC_CACHE.get(rule_id)


def _tactic_covered_steps(oracle: dict, fired: list) -> list:
    """Steps whose ORACLE-EXPECTED detection is still delivered, judged by ATT&CK
    TACTIC rather than rule identity.

    Why (2026-10-01). "Did the expected RULE fire" fails a mutation that
    legitimately moves the same behaviour onto a different source: re-shape a
    Modbus write as an OPC UA write and ``ot_modbus_unauthorized_write`` (T0855)
    can never fire -- a different parser feeds a different rule
    (``ot_write_outside_maintenance``, T0836) -- though the attack is caught, by a
    rule for the same tactic (TA0106, Impair Process Control). "Did ANY alert fire
    at the step" is too lenient the other way: an incidental unrelated rule
    (impossible-travel, TA0001, on a lateral-movement pivot, TA0008) kept a step
    looking detected after its real detection was evaded. A step counts as covered
    when a rule declaring the SAME TACTIC as one of its expected rules fires there;
    an expected rule that declares no tactic falls back to rule identity."""
    out = []
    for step, pt in (oracle.get("detection_points") or {}).items():
        exp = [r.get("rule_id") for r in (pt.get("expected_rules") or [])]
        if not exp:
            continue
        want_tac = {_rule_tactic(r) for r in exp} - {None}
        want_ids = {r for r in exp if _rule_tactic(r) is None}
        for a in fired:
            if a.get("step") != step:
                continue
            if a.get("rule_id") in want_ids or _rule_tactic(a.get("rule_id")) in want_tac:
                out.append(step)
                break
    return sorted(out)


def _grade_chain(result: scenario.ChainResult, oracle: dict) -> dict:
    """Grade the chain against the oracle; return the metric sub-table.

    Honest by construction: TPR is computed from a REAL detection run (the
    scenario's raw payloads are fed through negative_controls.run_pipeline's
    genuine WS-2 -> WS-4 cascade), and evidence completeness from the REAL
    parsed OCSF events. Nothing is estimated.
    """
    expected_seq: list[str] = oracle["expected_sequence"]
    chain_labels = {e.step for e in result.events}
    seq_ok = all(label in chain_labels for label in expected_seq)

    parsed = [e for e in result.events if e.parsed]
    gaps = [e for e in result.events if e.gap]

    # Real detection run over the chain's own raw payloads (same shape the
    # negative controls use). Returns fired {rule_id, rule_title,
    # source_type, step}. Step labels are threaded through so a fired rule is
    # attributed to the EXACT chain step that triggered it -- not pooled by
    # source_type (plausible-A of the PR #80 review: two chain steps share
    # source_type `mcp_agent`, so source_type-pooling could credit a rule to
    # the wrong step).
    raw_pairs = [(e.source_type, (e.raw_payload or {}).get("raw", {}),
                  (e.raw_payload or {}).get("meta"), e.step) for e in parsed]
    fired = _real_detection(raw_pairs)

    # TPR: fraction of real-parsed chain steps whose oracle-expected rule fired.
    # Also track the RAW timestamp of the first step whose expected rule fired
    # (chain steps are emitted in strictly increasing time order -- see
    # scenario._build_chain_payloads -- so the first match encountered here is
    # the earliest), for an honest, sourced MTTD (see run()).
    matched_steps = 0
    first_matched_ts: Optional[int] = None
    # A step may own SEVERAL events (a burst -- stateful volume rules need
    # one). TPR is per STEP, so each step is graded once, at its first event.
    seen_steps: set = set()
    step_first_events: list = []
    for ev in parsed:
        if ev.step not in seen_steps:
            seen_steps.add(ev.step)
            step_first_events.append(ev)
    for ev in step_first_events:
        pt = (oracle.get("detection_points") or {}).get(ev.step) or {}
        expected_ids = {r.get("rule_id") for r in (pt.get("expected_rules") or [])}
        if not expected_ids:
            continue  # no expected rule (oracle gap) -> not counted against TPR
        # PR #80 review (plausible-A): attribute fired rules by STEP, not by
        # source_type -- two chain steps can share a source_type (mcp_agent),
        # and source_type-pooling would let a rule fired on one step credit
        # another step sharing the same source.
        step_fired = {a["rule_id"] for a in fired if a.get("step") == ev.step}
        if step_fired & expected_ids:
            matched_steps += 1
            # MTTD is to the event the expected rule actually FIRED on. For a
            # single-event step that is the step's own event; for a volume
            # (burst) step it is the threshold-crossing event, not the first
            # one -- using the step's first event reported 0.0s to detect a
            # port scan that is only visible on its 15th denied connection.
            fire_times = [a["time"] for a in fired
                          if a.get("step") == ev.step and a.get("rule_id") in expected_ids
                          and isinstance(a.get("time"), (int, float))]
            this_ts = min(fire_times) if fire_times else _event_ts(ev)
            if this_ts is not None and (first_matched_ts is None or this_ts < first_matched_ts):
                first_matched_ts = this_ts
    tpr_numer = matched_steps
    tpr_denom = sum(
        1 for ev in step_first_events if (oracle.get("detection_points") or {}).get(ev.step, {})
        .get("expected_rules")
    )
    # No denominator (every parsed step is an oracle gap) -> null, not a
    # fabricated 0.0 -- same discipline as chain_fidelity below.
    tpr = (tpr_numer / tpr_denom) if tpr_denom else None

    # Evidence completeness: oracle per-step evidence fields present on the real
    # parsed OCSF event for that step; gapped steps count against honestly.
    total_fields = 0
    present_fields = 0
    ev_by_step = {e.step: e for e in result.events}
    per_step = (oracle.get("evidence") or {}).get("per_step") or {}
    for step, meta in per_step.items():
        fields = meta.get("fields") or []
        total_fields += len(fields)
        # Every CHAIN_STEPS label is always a key in ev_by_step (scenario.py
        # emits exactly one ChainEvent per step, gapped or not) -- a gapped
        # step's .event is None, so `.event or {}` is `{}` and every field
        # lookup below correctly returns None -> counts against honestly,
        # with no separate "missing step" branch needed.
        the_event = ev_by_step[step].event or {} if step in ev_by_step else {}
        for f in fields:
            present_fields += 1 if _dot_get(the_event, f) is not None else 0
    evidence_completeness = present_fields / total_fields if total_fields else None

    # Earliest event time -- NOT ``events[0]``: arrival order is not event
    # order once a mutation scrambles delivery (the ``delivery`` axis), and a
    # list-order "start" would report a negative time-to-detect.
    _ts_all = [t for t in (_event_ts(e) for e in result.events) if t is not None]
    chain_start_ts = min(_ts_all) if _ts_all else None
    mttd_seconds = (
        round((first_matched_ts - chain_start_ts) / 1000.0, 3)
        if first_matched_ts is not None and chain_start_ts is not None
        else None  # nothing matched (or no timestamped events) -> honest null,
                   # never a fabricated "detected instantly" 0
    )

    # WP-3-C: grade the chain against the REAL WS-8 v2 incident graph (real
    # make_alert-shaped alerts -> real Correlator -> real v2 graph). Runs AFTER
    # the chain (so scenario's ws2 main resolution is already cached) and
    # lazily loads the WS-8 module (whose sys.path inserts would otherwise
    # hijack a later bare `import main`). None when nothing promotes -- never
    # a fabricated number.
    ws8_grade = _grade_ws8(result, oracle, len(fired))

    return {
        "tpr": round(tpr, 4) if tpr is not None else None,
        "tpr_numerator": tpr_numer,
        "tpr_denominator": tpr_denom,
        "sequence_present": bool(seq_ok),
        "parsed_steps": len(parsed),
        "gap_steps": len(gaps),
        "fired_alerts": len(fired),
        "fired": fired,  # the real fired-alert dicts, so run() need not re-detect
        "tactic_covered_steps": _tactic_covered_steps(oracle, fired),
        "mttd_seconds": mttd_seconds,
        "evidence_completeness": (
            round(evidence_completeness, 4) if evidence_completeness is not None else None
        ),
        # WP-3-C: now measured against the REAL WS-8 v2 incident graph (see
        # _grade_ws8 / _grade_chain_fidelity). A real fraction with the
        # numerator / forbidden-join breakdown reported in context; None only
        # when no incident promoted (no graph evidence) or no denominator.
        "chain_fidelity": ws8_grade["chain_fidelity"],
        "directional_discrimination": ws8_grade["directional_discrimination"],
        "alert_order_ok": ws8_grade["alert_order_ok"],
        "causal_order": ws8_grade["causal_order"],
        "causal_order_fidelity": ws8_grade["causal_order_fidelity"],
        "order_concordance": ws8_grade["order_concordance"],
        "campaign_count": ws8_grade["campaign_count"],
        "campaign_full_coverage": ws8_grade["campaign_full_coverage"],
        "campaign_decoy_contamination": ws8_grade["campaign_decoy_contamination"],
        "decoy_alert_count": ws8_grade["decoy_alert_count"],
        "decoy_absorbed_count": ws8_grade["decoy_absorbed_count"],
        "decoy_contamination": ws8_grade["decoy_contamination"],
        "fidelity_numerator": ws8_grade["fidelity_numerator"],
        "forbidden_joins": ws8_grade["forbidden_joins"],
        "forbidden_denominator": ws8_grade["forbidden_denominator"],
        "fidelity_denominator": ws8_grade["fidelity_denominator"],
        "per_allowed_pair": ws8_grade["per_allowed_pair"],
        "per_forbidden_pair": ws8_grade["per_forbidden_pair"],
        "incident_promotions": ws8_grade["incident_promotions"],
        "incident_count": ws8_grade["incident_count"],
        "incident_membership_ok": ws8_grade["incident_membership_ok"],
        "full_coverage_incident_ids": ws8_grade["full_coverage_incident_ids"],
        "cross_step_rule_co_location": ws8_grade["cross_step_rule_co_location"],
        "incident_summary": ws8_grade["incident_summary"],
        "graph_edges": ws8_grade["graph_edges"],
        "chain_alert_count": ws8_grade["chain_alert_count"],
        "false_correlation_rate": ws8_grade["false_correlation_rate"],
        "alert_reduction_ratio": ws8_grade["alert_reduction_ratio"],
        "incident_reconstruction": ws8_grade["incident_reconstruction"],
        "investigation": ws8_grade["investigation"],
        "severity_confusion": ws8_grade["severity_confusion"],
        "attribution_accuracy": _attribution(parsed),
    }


def _real_detection(raw_pairs: list[tuple]) -> list[dict]:
    """Run raw (source_type, record, meta, step) pairs through the REAL detector cascade."""
    try:
        return negative_controls.run_pipeline(raw_pairs, tenant=_CHAIN_TENANT)
    except Exception as exc:  # pragma: no cover - defensive
        sys.stderr.write(f"[warn] detection run failed: {exc!r}\n")
        return []


# ---------------------------------------------------------------------------
# WP-3-C: grade the chain against the REAL WS-8 v2 incident graph.
# ---------------------------------------------------------------------------
def _fire_alerts(detector, event: dict) -> tuple[dict, list[dict]]:
    """Run one parsed OCSF event through a real Detector and build the full
    production alert shape (make_alert) for every matched rule.

    Shared by _build_chain_alerts (the twin chain, below) and
    eval/adversarial/corpus_b.py (the external curated corpus) so alert
    construction has one implementation instead of two independently
    maintained copies of the same detect -> make_alert sequence.
    """
    event, matched, _action = detector.process(event)
    score = (event.get("siem") or {}).get("score")
    alerts = [_WS4_MOD.make_alert(event, rule, score) for rule in matched]
    return event, alerts


def _chain_ingest_ids(parsed: list["scenario.ChainEvent"]) -> list[str]:
    """The ``siem.ingest_id`` each parsed chain event gets (one per event, same order). Window dedup is keyed on
    ingest_id, so a BURST step (many events, one label) needs a distinct id per event. The FIRST event of a step
    keeps the historical ``twin:<step>`` id, so every single-event chain's alert ids -- and the frozen baseline --
    are unchanged. ONE definition: ``_build_chain_alerts`` stamps these and the keyed-coverage split maps an alert's
    ``trigger_event_id`` back to its raw record through them."""
    out: list[str] = []
    per_step_n: dict = {}
    for ev in parsed:
        n = per_step_n.get(ev.step, 0)
        per_step_n[ev.step] = n + 1
        out.append(f"twin:{ev.step}" if n == 0 else f"twin:{ev.step}:{n}")
    return out


def _build_chain_alerts(parsed: list["scenario.ChainEvent"]) -> list[dict]:
    """Re-run the chain's REAL parsed OCSF events through a fresh real Detector
    and build the FULL production alert shape (ws4-detection/main.py::make_alert)
    for every fired rule -- the exact alerts a production WS-4 would emit.

    This mirrors negative_controls.run_pipeline's detection leg byte-for-byte
    (fresh Detector(plugin_rule_dirs=[]), the same siem.tenant / ingest_id /
    twin_step stamping, events processed in chain order so stateful windows see
    the same hits) but keeps the (event, rule) pairs so make_alert -- NOT a
    hand-rolled reduced alert -- can be called. The Correlator needs
    actor/src_endpoint/mitre/event_ids on the alert for its tracks + typed
    signals, which run_pipeline's reduced dicts don't carry.

    Returns [{step, alert, event}] in detection (== chain) order -- `event`
    is the alert's underlying OCSF event, consumed by
    _evidence_reconstruction's provenance join. Deterministic: a fresh
    detector per call + all chain timestamps fixed in the past.
    """
    detector = _WS4_MOD.Detector(plugin_rule_dirs=[], opt_in_rules=['e7a14b6d-3c52-4d90-8f1b-5a9c0d2e6b47'])
    out: list[dict] = []
    for ev, ingest in zip(parsed, _chain_ingest_ids(parsed)):
        event = copy.deepcopy(ev.event or {})
        siem = event.setdefault("siem", {})
        siem.update({"tenant": _CHAIN_TENANT, "ingest_id": ingest})
        siem["twin_step"] = ev.step
        event, alerts = _fire_alerts(detector, event)
        for alert in alerts:
            # WP-3.5-A: the alert carries its underlying OCSF event so the
            # evidence-package reconstruction can join provenance to a REAL
            # normalized event (the report's other grading paths re-derive
            # events from chain.events themselves).
            out.append({"step": ev.step, "alert": alert, "event": event})
    return out


def _step_entity_ids(result: "scenario.ChainResult", tenant: str) -> dict:
    """Map each chain step to the canonical entity_ids its OCSF event evidences,
    using the SAME canonical identity the v2 graph nodes use
    (services/ws8-correlation/correlator.py::canonical_entity_id -- sha256 of
    the pipe-joined tenant/entity_type/canonical_value).

    Entities per step: actor.user.name, canonical src_endpoint.ip, and device
    (src_endpoint.mac falling back to hostname). A gapped/unparsed step (no
    event) contributes no entities -- it can never be graded, honestly.
    """
    ws8 = _ensure_ws8()
    out: dict[str, set] = {}
    for ev in result.events:
        event = ev.event or {}
        ids: set = set()
        actor = event.get("actor") or {}
        user: dict = actor["user"] if isinstance(actor.get("user"), dict) else {}
        if user.get("name"):
            eid = ws8.canonical_entity_id(tenant, "actor", str(user["name"]))
            if eid:
                ids.add(eid)
        src = event.get("src_endpoint") or {}
        if src.get("ip"):
            eid = ws8.canonical_entity_id(tenant, "ip", str(src["ip"]))
            if eid:
                ids.add(eid)
        device = src.get("mac") or src.get("hostname")
        if device:
            eid = ws8.canonical_entity_id(tenant, "device", str(device))
            if eid:
                ids.add(eid)
        out.setdefault(ev.step, set()).update(ids)
    return out


def _fidelity_join(edges: list[dict], from_side: set, to_side: set) -> bool:
    """True iff some typed v2 graph edge joins the earlier-step side to the
    to-step: the edge's ``from`` entity must belong to the earlier side and its
    ``to`` entity to the to-step -- the DIRECTION check (from-entity belongs to
    the earlier step side). Kept tiny + pure so test_chain_fidelity.py can
    mutate it and prove the check is load-bearing."""
    for ed in edges:
        f = ed.get("from")
        t = ed.get("to")
        if f in from_side and t in to_side:
            return True
    return False


def _grade_chain_fidelity(edges: list[dict], step_entities: dict,
                          allowed_rels: list[dict], step_order: list[str]) -> dict:
    """PURE grader: score the oracle's allowed_relationships against the REAL v2
    graph edges.

    For each oracle relationship (from-step -> to-step, allowed: true): the
    graph must contain at least one typed edge from an entity evidenced at the
    from-step OR AN EARLIER step (the union of the from-step's entity set and
    every earlier step's, per the chain's causal order) to an entity evidenced
    AT the to-step, in the right direction (from-entity on the earlier side).
    Explicit non-edges (allowed: false) MUST NOT be joined: a graph edge
    satisfying the same predicate for a forbidden pair is a FALSE CORRELATION
    and counts AGAINST the fraction -- never hidden.

    chain_fidelity = (correct allowed joins - forbidden joins) / denominator,
    where the denominator is the number of allowed relationships whose BOTH
    steps are detected (parsed) and entity-bearing. Unclamped: if
    ``forbidden`` exceeds ``correct`` (more false correlations than genuine
    joins) the score goes NEGATIVE -- intentional, not a bug, per "counts
    AGAINST the fraction, never hidden" above; a floor at 0 would silently
    launder a graph that is mostly false correlations into a merely-mediocre
    score. No denominator, or no incident evidence at all (empty ``edges``
    from an unpromoted chain) -> fidelity None, never a fabricated number."""
    idx = {label: i for i, label in enumerate(step_order)}
    allowed = [r for r in allowed_rels if r.get("allowed")]
    forbidden_rels = [r for r in allowed_rels if not r.get("allowed")]

    def _earlier_side(f) -> set:
        side: set = set()
        if f not in idx:
            return side
        for i in range(idx[f] + 1):
            side |= set(step_entities.get(step_order[i], ()))
        return side

    denominator = 0
    correct = 0
    per_pair: list[dict] = []
    for rel in allowed:
        f, t = rel.get("from"), rel.get("to")
        from_set = set(step_entities.get(f, ()))
        to_set = set(step_entities.get(t, ()))
        if not from_set or not to_set:
            # a step with no parsed event / no entity can never be joined --
            # excluded from the denominator honestly (spec: both steps
            # detected and entity-bearing)
            per_pair.append({"from": f, "to": t, "graded": False,
                             "reason": "step-not-entity-bearing"})
            continue
        denominator += 1
        joined = _fidelity_join(edges, _earlier_side(f), to_set)
        correct += 1 if joined else 0
        # ORDER-REVERSAL CONTROL (2026-10-01). A grader that says "joined" is
        # only measuring causal order if it would NOT say "joined" for the
        # same two steps in the opposite order. When the entity sets overlap
        # (one actor and one IP across the whole chain -- exactly the AI-to-OT
        # storyline) a single edge satisfies BOTH directions, so "joined"
        # carries no ordering information at all. Recorded per pair and
        # summarised as ``directional_discrimination``; the legacy
        # ``chain_fidelity`` is deliberately left as it was.
        reverse = _fidelity_join(edges, _earlier_side(t), from_set)
        per_pair.append({"from": f, "to": t, "graded": True, "joined": bool(joined),
                         "reverse_joined": bool(reverse)})

    forbidden = 0
    forbidden_denominator = 0
    per_forbidden: list[dict] = []
    for rel in forbidden_rels:
        f, t = rel.get("from"), rel.get("to")
        from_set = set(step_entities.get(f, ()))
        to_set = set(step_entities.get(t, ()))
        if not from_set or not to_set:
            # a forbidden pair whose from- or to-step has no parsed event /
            # no entity can never be falsely joined -- excluded from the
            # denominator honestly (same both-steps-entity-bearing rule as
            # allowed joins, above)
            per_forbidden.append({"from": f, "to": t, "graded": False,
                                  "reason": "step-not-entity-bearing"})
            continue
        forbidden_denominator += 1
        joined = _fidelity_join(edges, _earlier_side(f), to_set)
        forbidden += 1 if joined else 0
        per_forbidden.append({"from": f, "to": t, "graded": True, "joined": bool(joined)})

    if not edges or denominator == 0:
        fidelity = None  # nothing promoted / no graded joins -> honest null
    else:
        fidelity = (correct - forbidden) / denominator
    graded_pairs = [p for p in per_pair if p.get("graded")]
    directional = (
        round(sum(1 for p in graded_pairs if p["joined"] and not p["reverse_joined"])
              / len(graded_pairs), 4)
        if graded_pairs and edges else None)
    return {
        "directional_discrimination": directional,
        "chain_fidelity": round(fidelity, 4) if fidelity is not None else None,
        "fidelity_numerator": correct,
        "forbidden_joins": forbidden,
        "forbidden_denominator": forbidden_denominator,
        "fidelity_denominator": denominator,
        "per_allowed_pair": per_pair,
        "per_forbidden_pair": per_forbidden,
    }


def _incident_membership_grade(alerts_by_step: list[dict], incidents: list[dict],
                               membership: dict) -> dict:
    """Grade the oracle's incident_membership against the REAL promoted
    incidents:

      * incident_count        -- real number of DISTINCT incidents the chain's
                                 alerts promoted (the ip + actor tracks both
                                 promote for this chain: each track is an
                                 independent real incident).
      * incident_membership_ok -- exactly ``incident_count`` (oracle) incidents
                                 carry the FULL chain (every chain alert is a
                                 member), and every fired cross_step_rule_ids
                                 rule has all its alerts co-located in ONE
                                 incident (a rule whose alerts were split
                                 across incidents would violate "all in the
                                 same incident").
    """
    chain_ids = [item["alert"]["alert_id"] for item in alerts_by_step]
    chain_set = set(chain_ids)
    by_id: dict[str, dict] = {inc["incident_id"]: inc for inc in incidents}

    _expected_raw = membership.get("incident_count", 1)
    expected = int(_expected_raw) if _expected_raw is not None else 1
    if not by_id or not chain_set:
        # an oracle that EXPECTS zero full-chain incidents (one alert, one tactic: nothing can
        # reach the two-tactic promotion -- cloud_iam_abuse) is met when nothing promotes
        return {"incident_count": 0, "incident_membership_ok": bool(chain_set) and expected == 0,
                "full_coverage_incident_ids": [],
                # Phase-4 seam: a MUTATED chain can legitimately promote
                # nothing (a mutation that destroys detection is a measured
                # failure, never a crash) -- the early return must carry the
                # same key shape _grade_ws8 reads, or the grading path
                # KeyErrors on exactly the interesting case.
                "cross_step_rule_co_location": {},
                "reason": "no chain alerts promoted an incident"}

    full_coverage = [iid for iid, inc in by_id.items()
                     if chain_set <= set(inc["member_alert_ids"])]

    cross_ok = True
    cross_details: dict[str, object] = {}
    for rule_id in membership.get("cross_step_rule_ids") or []:
        rule_alerts = {a["alert"]["alert_id"] for a in alerts_by_step
                       if a["alert"]["rule_id"] == rule_id}
        if not rule_alerts:
            cross_details[rule_id] = "not-fired"  # a listed rule that never fired has no alerts to co-locate
            continue
        co_located = any(set(inc["member_alert_ids"]) >= rule_alerts
                         for inc in by_id.values())
        cross_details[rule_id] = bool(co_located)
        cross_ok = cross_ok and co_located

    ok = len(full_coverage) == expected and cross_ok
    return {
        "incident_count": len(by_id),
        "incident_membership_ok": bool(ok),
        "full_coverage_incident_ids": sorted(full_coverage),
        "cross_step_rule_co_location": cross_details,
    }


_CAMPAIGNS_MOD_NAME = "ws8_campaigns_mod"


def _ensure_campaigns():
    """Load WS-8's read-side campaign linker (stdlib-only; unique module name,
    same discipline as the correlator)."""
    mod = sys.modules.get(_CAMPAIGNS_MOD_NAME)
    if mod is not None:
        return mod
    path = APPROOT_SERVICES / "ws8-correlation" / "campaigns.py"
    spec = importlib.util.spec_from_file_location(_CAMPAIGNS_MOD_NAME, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot locate {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_CAMPAIGNS_MOD_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def _alert_order_ok(alerts_by_step: list[dict], expected_seq: list) -> Optional[bool]:
    """Do the ATTACK alerts, ordered by their own event time, follow the
    oracle's ``expected_sequence``?

    The oracle has always declared ``strict_order: true`` ("a later step's
    first evidence must not predate an earlier step's"), and nothing ever
    enforced it: ``sequence_present`` only checks that every LABEL exists.
    A mutation that reorders telemetry therefore could not fail on order. This
    grades the order of the chain as the detector actually saw it.

    Per step the first alert time is used; steps are then sorted by that time
    (ties broken by oracle position, so simultaneous steps never read as
    out-of-order) and the oracle ranks of that sequence must be non-decreasing.
    ``None`` when fewer than two steps raised an alert -- no order to grade.
    """
    idx = {label: i for i, label in enumerate(expected_seq)}
    first: dict = {}
    for item in alerts_by_step:
        t = (item.get("alert") or {}).get("time")
        step = item.get("step")
        if t is None or step not in idx:
            continue
        first[step] = t if step not in first else min(first[step], t)
    if len(first) < 2:
        return None
    ordered = sorted(first, key=lambda st: (first[st], idx[st]))
    ranks = [idx[st] for st in ordered]
    return ranks == sorted(ranks)


def _grade_ws8(result: "scenario.ChainResult", oracle: dict, alerts_total: int) -> dict:
    """Run the chain's real alerts through the REAL WS-8 Correlator and grade
    chain_fidelity + incident membership against the REAL v2 incident graphs.

    ``alerts_total`` is the SAME canonical alert count ``run()`` exposes as
    ``context.alert_count`` (from the report's one real ``_real_detection``
    pass) -- used as alert_reduction_ratio's denominator instead of a second
    count re-derived from this function's own correlator-shaped detector
    re-run (``_build_chain_alerts``), so the two never risk silently
    diverging into two different "total alerts" numbers.

    Determinism: Correlator is constructed with a FIXED now_fn -- a constant
    1h after the chain's last alert (all chain timestamps are fixed past
    values, so every member stays in-window and no entry falls back to a
    wall-clock processing time). Everything else is a pure function of the
    same deterministic inputs as the rest of the report.
    """
    ws8 = _ensure_ws8()
    parsed = [e for e in result.events if e.parsed]
    all_items = _build_chain_alerts(parsed)
    # DECOYS (2026-10-01). Events whose step label is NOT in the oracle's
    # expected_sequence are benign look-alike activity injected by the
    # ``noise`` mutation axis (a different admin, a different scanner). They
    # go through the correlator like everything else -- a real SOC does not
    # get a pre-filtered feed -- but they are NOT part of the attack: they are
    # graded separately, below, as FALSE-CORRELATION evidence. With no decoys
    # (every pre-existing run) this split is a no-op.
    attack_steps = set(oracle.get("expected_sequence") or [])
    alerts_by_step = ([i for i in all_items if i["step"] in attack_steps]
                      if attack_steps else all_items)
    decoy_items = [i for i in all_items if i["step"] not in attack_steps] if attack_steps else []
    last_ts = max((a["alert"].get("time") or 0) for a in all_items) if all_items else 0
    now_ms = last_ts + 3_600_000  # fixed seed-derived "now" (see above)
    corr = ws8.Correlator(now_fn=lambda: now_ms / 1000.0)

    incidents: list[dict] = []
    for item in all_items:
        incidents.extend(corr.ingest_alert(item["alert"]))
    by_id: dict[str, dict] = {inc["incident_id"]: inc for inc in incidents}

    # Union of the REAL v2 graphs across every promoted incident: every edge
    # any chain alert's incident evidence carries (used only for
    # chain_fidelity's cross-step joins, which are legitimately about the
    # whole chain). Each incident's own graph is cached in graphs_by_id so
    # the per-INCIDENT WP-3.5-A metrics below (reconstruction, investigation)
    # can look up exactly one incident's own graph -- never this union --
    # without a second corr.incident_graph() fetch+deepcopy for an incident
    # this loop already fetched.
    edges: list[dict] = []
    seen: set = set()
    graphs_by_id: dict[str, Optional[dict]] = {}
    for iid in sorted(by_id):
        graph = corr.incident_graph(iid)
        graphs_by_id[iid] = graph
        for ed in (graph or {}).get("edges") or []:
            key = (ed.get("from"), ed.get("to"), ed.get("kind"))
            if key not in seen:
                seen.add(key)
                edges.append(ed)

    step_entities = _step_entity_ids(result, _CHAIN_TENANT)
    fidelity = _grade_chain_fidelity(
        edges, step_entities, oracle.get("allowed_relationships") or [],
        oracle.get("expected_sequence") or list(step_entities))
    membership = _incident_membership_grade(
        alerts_by_step, list(by_id.values()),
        oracle.get("incident_membership") or {})
    # CAUSAL ORDER (2026-10-02). Graded from the PER-INCIDENT graphs (not the
    # deduped union above: two incidents can carry different ts_ms for the same
    # pair, and an incident-id sort must not decide credit) on the ATTACK
    # alerts only, with the SAME direction predicate chain_fidelity uses.
    causal = causal_order.grade_causal_order(
        [graphs_by_id[iid] for iid in sorted(graphs_by_id)],
        step_entities, oracle.get("allowed_relationships") or [],
        oracle.get("expected_sequence") or list(step_entities),
        causal_order.step_times(parsed), alerts_by_step, join_fn=_fidelity_join)

    chain_alerts = [a["alert"]["alert_id"] for a in alerts_by_step]
    chain_set = set(chain_alerts)
    incident_summary = [
        {
            "incident_id": iid,
            "entity": f"{inc['entity_type']}:{inc['entity_value']}",
            "tactics": inc["tactics"],
            "member_count": inc["member_count"],
            "covers_full_chain": bool(chain_set <= set(inc["member_alert_ids"])),
        }
        for iid, inc in sorted(by_id.items())
    ]

    # ------------------------------------------------------------------
    # WP-3.5-A: the operational-outcome metric set, all computed from the
    # SAME real WS-8 artifacts graded above (nothing hand-picked).
    # ------------------------------------------------------------------
    # 1) False correlation rate: fraction of oracle-DECLARED forbidden
    #    relationships (allowed: false) that a real graph edge joined. The
    #    negative-control half of chain fidelity -- the metric that keeps
    #    the causal graph honest. Denominator = forbidden relationships
    #    whose to-step is entity-bearing (a forbidden pair whose to-step has
    #    no parsed event can never be falsely joined). None when no
    #    denominator exists.
    fcr_denom = fidelity["forbidden_denominator"]
    false_correlation_rate = (
        round(fidelity["forbidden_joins"] / fcr_denom, 4) if fcr_denom else None
    )
    # 2) Alert reduction ratio: raw WS-4 alerts in vs WS-8 incidents out
    #    over the same window -- 1 - (incidents/alerts) is the fraction of
    #    alert volume correlation absorbed. `incident_promotions == 0` is a
    #    perfectly well-defined ratio of 1.0 (100% of alert volume failed to
    #    consolidate), NOT a missing denominator -- only `alerts_total == 0`
    #    means there is no denominator to measure a fraction over.
    incident_promotions = len(by_id)
    alert_reduction_ratio = (
        round(1 - (incident_promotions / alerts_total), 4) if alerts_total else None
    )
    # 3) Incident reconstruction time: build the REAL WS-3 evidence package
    #    from the chain's real incident/alerts/events/graph and measure REAL
    #    assembly wall-clock (median of a few builds). Wall-clock is
    #    informational (date carve-out); package_id/block_count are
    #    deterministic. None when no incident promoted.
    reconstruction = _evidence_reconstruction(
        alerts_by_step, by_id, graphs_by_id.get, now_ms)
    alert_order = _alert_order_ok(alerts_by_step, oracle.get("expected_sequence") or [])
    causal["story_order_ok"] = causal_order.story_order_ok(
        (reconstruction or {}).get("package_alert_order") or [],
        oracle.get("expected_sequence") or [])
    causal["parser_time_agreement"] = causal_order.parser_time_agreement(parsed, _event_ts)
    causal["reporting_policy"] = causal_order.reporting_policy(fidelity["directional_discrimination"])
    # 4) Analyst investigation time (MTTI): scripted walk over the picked
    #    incident's OWN graph (graphs_by_id.get, never the cross-incident
    #    union), counting steps + API round-trips; seconds = steps x the
    #    documented analyst latency model.
    investigation = _investigation_walk(alerts_by_step, by_id, graphs_by_id.get)
    # 5) Severity calibration: confusion matrix (expected level from the
    #    oracle detection_points vs actual fired-alert level).
    severity_confusion = _severity_confusion(oracle, alerts_by_step)

    # 6) DECOY CONTAMINATION -- the real false-correlation test. Of the benign
    #    decoy alerts, how many ended up inside an incident that also contains
    #    attack alerts? (An analyst triaging that incident would be handed
    #    unrelated activity as part of the attack.) None when no decoy alert
    #    fired -- there is nothing to measure, and 0.0 would be a claim.
    attack_ids = {a["alert"]["alert_id"] for a in alerts_by_step}
    decoy_ids = {d["alert"]["alert_id"] for d in decoy_items}
    attack_incident_members: set = set()
    for inc in by_id.values():
        if attack_ids & set(inc["member_alert_ids"]):
            attack_incident_members |= set(inc["member_alert_ids"])
    absorbed = sorted(decoy_ids & attack_incident_members)
    decoy_contamination = (round(len(absorbed) / len(decoy_ids), 4) if decoy_ids else None)

    # 7) CAMPAIGN VIEW. Incidents are per entity track by ratified design, so a
    #    pivoting attack is several incidents. The read-side campaign view links
    #    incidents that share a MEMBER ALERT (direct evidence). Graded here:
    #    does ONE campaign cover the whole attack, and did a decoy get dragged
    #    into it? Reported next to -- never instead of -- the per-incident grade.
    campaigns = _ensure_campaigns().link_campaigns(list(by_id.values()))
    attack_set = set(attack_ids)
    covering = [c for c in campaigns if attack_set <= set(c["member_alert_ids"])]
    campaign_absorbed = sorted(decoy_ids & {a for c in campaigns
                                            if attack_set & set(c["member_alert_ids"])
                                            for a in c["member_alert_ids"]})

    return {
        "campaign_count": len(campaigns),
        "campaign_full_coverage": bool(covering),
        "campaign_decoy_contamination": (round(len(campaign_absorbed) / len(decoy_ids), 4)
                                         if decoy_ids else None),
        "alert_order_ok": alert_order,
        "causal_order": causal,
        "causal_order_fidelity": causal["causal_order_fidelity"],
        "order_concordance": causal["order_concordance"],
        "decoy_alert_count": len(decoy_ids),
        "decoy_absorbed_count": len(absorbed),
        "decoy_contamination": decoy_contamination,
        "directional_discrimination": fidelity["directional_discrimination"],
        "chain_fidelity": fidelity["chain_fidelity"],
        "fidelity_numerator": fidelity["fidelity_numerator"],
        "forbidden_joins": fidelity["forbidden_joins"],
        "forbidden_denominator": fidelity["forbidden_denominator"],
        "fidelity_denominator": fidelity["fidelity_denominator"],
        "per_allowed_pair": fidelity["per_allowed_pair"],
        "per_forbidden_pair": fidelity["per_forbidden_pair"],
        "incident_promotions": len(by_id),
        "incident_count": membership["incident_count"],
        "incident_membership_ok": membership["incident_membership_ok"],
        "full_coverage_incident_ids": membership["full_coverage_incident_ids"],
        "cross_step_rule_co_location": membership["cross_step_rule_co_location"],
        "incident_summary": incident_summary,
        "graph_edges": edges,
        "chain_alert_count": len(chain_alerts),
        # WP-3.5-A operational outcomes
        "false_correlation_rate": false_correlation_rate,
        "alert_reduction_ratio": alert_reduction_ratio,
        "incident_reconstruction": reconstruction,
        "investigation": investigation,
        "severity_confusion": severity_confusion,
    }


def _raw_identity(ev: "scenario.ChainEvent") -> Optional[str]:
    """The actor identity the RAW payload declares for this step (the only
    ground truth INDEPENDENT of parser output -- the oracle for attribution)."""
    raw = (ev.raw_payload or {}).get("raw")
    if not isinstance(raw, dict):
        return None
    return raw.get("agent") or raw.get("user")


def _attribution(parsed: list[scenario.ChainEvent]) -> Optional[float]:
    """Attribution accuracy on ACTOR-BEARING steps only: the fraction whose
    parsed actor identity MATCHES the identity the step's RAW input declared.

    PR #80 review (finding 6): the old check compared every parsed identity
    against ``identities[0]`` -- the FIRST identity *of the same run's parser
    output*. That is a self-comparison: if parsing/enrichment mangled the
    actor name uniformly on every step, it reads 1.0 even when nothing
    matches the true actor. The honest oracle is the RAW payload's own
    identity field (`agent` for mcp steps, `user` for n8n steps) -- what the
    pipeline SHOULD have preserved. A mismatch here means enrichment/parsing
    lost or corrupted the actor between the input and the OCSF event.

    Steps whose raw input declares no identity (e.g. OT modbus frames, which
    carry no actor) are not attributable and are not credited.
    """
    correct = 0
    total = 0
    for ev in parsed:
        expected = _raw_identity(ev)
        if not expected:
            continue  # raw input declares no actor -> not attributable
        ocsf = ev.event or {}
        actor = ocsf.get("actor") or {}
        user: dict = actor["user"] if isinstance(actor.get("user"), dict) else {}
        process: dict = actor["process"] if isinstance(actor.get("process"), dict) else {}
        ident = user.get("name") or process.get("name")
        if not ident:
            continue  # actor dropped entirely -> not credited
        total += 1
        correct += 1 if ident == expected else 0
    if not total:
        return None  # no actor-bearing steps at all -> no denominator, honest null
    return round(correct / total, 4)


def _dot_get(d: dict, dotted: str):
    cur: Any = d
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _severity_band_check(oracle: dict, fired: list[dict]) -> dict:
    """Check the REAL fired alerts' score_weight sits inside the oracle band.

    ``fired`` is the real fired-alert list from the chain's own detector run
    (see _grade_chain / _real_detection) -- peak_score is the actual max
    score_weight observed, never a hand-picked constant.
    """
    band = (oracle.get("severity_band") or {}).get("score") or {}
    lo, hi = band.get("min"), band.get("max")
    scores = [s for s in (a.get("score_weight") for a in fired) if s is not None]
    peak_score = max(scores) if scores else None
    in_band = (
        peak_score is not None and lo is not None and hi is not None
        and lo <= peak_score <= hi
    )
    return {
        "severity_calibration_error": (
            None if peak_score is None else (0.0 if in_band else 1.0)
        ),
        "peak_alert_score": peak_score,
        "in_band": in_band,
        "band": {"min": lo, "max": hi},
    }


def _degradation_behavior() -> dict:
    """Run degradation.py's own selfcheck and report its REAL pass/fail per
    property, rather than asserting determinism/subset-ness without proof."""
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()):
        ok = degradation.selfcheck() == 0
    return {
        "delay": "deterministic" if ok else "unverified",
        "duplicate": "deterministic" if ok else "unverified",
        "reorder": "deterministic" if ok else "unverified",
        "loss": "deterministic" if ok else "unverified",
        "loss_is_strict_subset": ok,  # degradation.selfcheck() proves this on real output
        "basis": "harness-measured",
    }


def _baseline_delta(metrics: dict, path: Path = BASELINE_PATH) -> Optional[dict]:
    """Compare this run's metrics against the frozen baseline (WP-1-G delta
    contract: baseline.json's header requires new runs to emit the SAME metric
    keys and report a documented delta vs it -- previously UNIMPLEMENTED).

    Honest null-vs-0.0 handling: only keys present in BOTH are compared; a
    null on either side means "no denominator / not measured", reported as
    ``"n/a"``, never coerced into a numeric 0.0 that would read as
    "measured and zero" (same discipline as the metrics themselves -- the frozen baseline
    holds chain_fidelity, false_correlation_rate and mutation_robustness as
    null, so they compare as "n/a" although the live run now measures them).
    A metric that is NEW since the freeze (causal_order_fidelity,
    order_concordance, alert_order_ok) is absent from the baseline and is
    never compared: it appears in the report and the trend row only. Non-numeric values (bools, the
    degradation_behavior dict) that are byte-equal get delta 0.0 ("no change");
    if they ever differ they are reported as ``"n/a"`` rather than given a
    made-up numeric. Returns None when no baseline file exists.
    """
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as fh:
        baseline = json.load(fh)
    base_metrics = baseline.get("metrics") or {}

    def _is_num(v) -> bool:
        return isinstance(v, (int, float)) and not isinstance(v, bool)

    key_comparison: dict = {}
    for key, cur in metrics.items():
        if key not in base_metrics:
            continue  # schema drift: only keys present in both are compared
        prev = base_metrics[key]
        if cur is None or prev is None:
            delta: object = "n/a"  # null on either side: not compared, not coerced
        elif _is_num(cur) and _is_num(prev):
            delta = round(float(cur) - float(prev), 4)
        elif cur == prev:
            delta = 0.0  # byte-equal non-numeric (e.g. degradation_behavior)
        else:
            delta = "n/a"  # unequal non-numeric: no honest numeric delta exists
        key_comparison[key] = {"baseline": prev, "current": cur, "delta": delta}
    return {
        "baseline": path.relative_to(ROOT).as_posix(),  # repo-relative, e.g. eval/twin/baseline.json
        "frozen_at": baseline.get("frozen_at"),
        "seed": baseline.get("seed"),
        "basis": baseline.get("basis"),
        "key_comparison": key_comparison,
    }


# ---------------------------------------------------------------------------
# ADR-012 W3b/W3c: key-evidence (causal link) grading and the pooled gate, at two scope trusts
# ---------------------------------------------------------------------------
#: The ``key_shuffle`` seed the gate is graded at. Pre-registered = the repo-wide twin seed 7 (the seed every
#: other lane and test uses); it is NOT chosen after looking at results. ``CAUSAL_SHUFFLE_SWEEP`` re-runs the same
#: control at other seeds and is INFORMATIONAL: it shows how stable the collapse is, it never changes the verdict.
CAUSAL_SHUFFLE_SEED = 7
CAUSAL_SHUFFLE_SWEEP = tuple(range(20))

#: The two scope trusts the gate is run at (ADR-012 s.1 "Scope trust", as amended by S2 2026-12-02). ``asserted``
#: = the twin's records as the builders write them: they carry ``siem.sender.ip`` (one shipper ip per host) but no
#: authenticated-channel marker, so the sender is NOT in the key hash. ``observed`` = the SAME records, each shipper
#: authenticated by its OWN per-sender ingest token: ``siem.sender.auth = {"method": "token", "id": ...}`` with one
#: id per shipper ip (``_with_sender_auth``), which is what ws1 writes for such a request. In this harness
#: ``observed`` therefore means "a per-sender token marker injected by the harness for every shipper" (no ws1
#: listener involved), NOT that any real deployment issues tokens.
CAUSAL_SCOPES = ("asserted", "observed")
#: One shipper ip for every host: the gateway / proxy / NAT topology (B8 measured it on Docker Desktop: every outside
#: sender reaches ws1 as the gateway). A shared address is never an identity (S2).
PROXY_SHIPPER_IP = "198.51.100.1"
#: The id prefix of the per-sender token identity the observed pass gives each twin shipper.
TWIN_SENDER_PREFIX = "twin-sender:"
_WS1_DIRECT_ENV = "FENGARDE_WS1_DIRECT"


def _sender_auth_for(ip: str) -> dict:
    return {"method": "token", "id": TWIN_SENDER_PREFIX + ip}


def _with_sender_auth(parsed: list, on: bool, ip_map: Optional[dict] = None) -> list:
    """Copies of the chain events with ``siem.sender.auth`` set (``on``: one per-sender token identity per shipper
    ip, as ws1 stamps it for a request that presented that sender's token) or removed (``not on``). ``ip_map``
    (event index -> original shipper ip) lets a gateway run keep one identity per ORIGINAL host while every event
    carries the shared gateway ip. Events without ``siem.sender.ip`` stay unauthenticated (fail closed)."""
    out = []
    for n, e in enumerate(parsed):
        e2 = copy.copy(e)
        e2.event = copy.deepcopy(e.event or {})
        sender = (e2.event.get("siem") or {}).get("sender")
        if isinstance(sender, dict):
            sender.pop("auth", None)
            ip = (ip_map or {}).get(n, sender.get("ip"))
            if on and isinstance(ip, str) and ip.strip():
                sender["auth"] = _sender_auth_for(ip.strip())
        out.append(e2)
    return out


class _ws1_direct:
    """Context manager: set (``on``) or clear (``not on``) the RETIRED ``FENGARDE_WS1_DIRECT`` and restore the old
    value. Since S2 ws4 ignores it; the scope negatives run with it SET to show it upgrades nothing."""

    def __init__(self, on: bool):
        self.on = on
        self.old: Optional[str] = None

    def __enter__(self):
        import os  # noqa: PLC0415
        self.old = os.environ.get(_WS1_DIRECT_ENV)
        if self.on:
            os.environ[_WS1_DIRECT_ENV] = "1"
        else:
            os.environ.pop(_WS1_DIRECT_ENV, None)
        return self

    def __exit__(self, *exc):
        import os  # noqa: PLC0415
        if self.old is None:
            os.environ.pop(_WS1_DIRECT_ENV, None)
        else:
            os.environ[_WS1_DIRECT_ENV] = self.old
        return False


def _trust_census(alerts: list, links: list) -> dict:
    """What scope trust the keys on the alerts and the emitted links actually carry (never inferred from the env)."""
    keys: dict = {}
    agent_keys: dict = {}
    for a in alerts:
        for k in a.get("causal_keys") or []:
            if isinstance(k, dict):
                t = str(k.get("scope_trust"))
                target = agent_keys if k.get("ns") == "agent" else keys
                target[t] = target.get(t, 0) + 1
    lk: dict = {}
    agent_lk: dict = {}
    by_basis: dict = {}
    ungraded = 0
    for link in links:
        ungraded += link.get("basis") in causal_links.SAME_PROGRAM_BASES
        t = str(link.get("trust"))
        target = agent_lk if link.get("basis") == "agent_session" else lk
        target[t] = target.get(t, 0) + 1
        b = by_basis.setdefault(str(link.get("basis")), {})
        b[t] = b.get(t, 0) + 1
    # ``agent`` keys and ``agent_session`` links are ALWAYS ``declared`` (self-declared by the monitored software,
    # ADR-012 s.1): counted apart, never part of the scope check (``scope_verified``).
    return {"keys": dict(sorted(keys.items())), "links": dict(sorted(lk.items())),
            "agent_keys": dict(sorted(agent_keys.items())), "agent_links": dict(sorted(agent_lk.items())),
            "links_by_basis": {b: dict(sorted(v.items())) for b, v in sorted(by_basis.items())},
            "ungraded_same_process_links": ungraded}


def _forge_specs(items_all: list) -> dict:
    """``{event handle: [key spec]}`` for ``key_controls.key_forge``: the raw key material (namespace, role, scope,
    value, sender) of each alert's TRIGGER event, taken from ws4's own candidate extraction
    (``causal_alert._candidates``) and ws4's own ``sender_binding`` (S2: only an authenticated-channel identity is a
    sender), so a spec reproduces the genuine alert's hash exactly. Only events that carry at least one key."""
    import importlib  # noqa: PLC0415
    import key_controls  # noqa: PLC0415
    ca = importlib.import_module("causal_alert")  # ws4's module, already on sys.path once ws4 `main` is loaded
    out: dict = {}
    for it in items_all:
        ev = it.get("event") or {}
        sender, bound = ca.sender_binding(ev)
        specs = [{"ns": ns, "role": role, "scope": scope.strip(), "value": raw, "sender": sender,
                  "trust": "declared" if ns == "agent" else ("observed" if bound else "asserted")}
                 for ns, role, raw, scope in ca._candidates(ev) if isinstance(scope, str) and scope.strip()]
        tenant = (ev.get("siem") or {}).get("tenant") or "default"
        if key_controls.make_keys(tenant, specs):
            out[key_controls._handle(it["alert"])] = specs
    return out


def _event_level_forge(items_all: list, forged_sender: str = "twin-forger", limit: int = 3) -> dict:
    """key_forge at EVENT level, through the REAL ws4 key builder (never the eval's own hash).

    For up to ``limit`` keyed trigger events: deep-copy the genuine parsed event and let ws4's
    ``build_causal_keys`` (the function ``make_alert`` calls, looked up on the ws4 module at call time) build the
    keys. Two runs:

    * ``forged``  a DIFFERENT authenticated sender (its own per-sender token, ``siem.sender.auth.id`` =
                  ``forged_sender``) replays the genuine scope and values FROM THE SAME ADDRESS (``siem.sender.ip``
                  untouched: behind a gateway every sender shares it). The keys must differ from the genuine
                  ones and ws8 must emit no link between a forged and a genuine event.
    * ``replay``  the SAME sender replays them (positive control). The keys must equal the genuine ones exactly and
                  the link must form, so a green ``forged`` run cannot come from a forger that never matched anything.

    A ws4 that labels keys ``observed`` but leaves the sender out of the hash makes ``forged`` produce the genuine
    hashes, so this goes red (``test_causal_gate_wiring`` mutation-tests exactly that)."""
    import key_controls  # noqa: PLC0415
    build = _WS4_MOD.build_causal_keys
    alerts = [i["alert"] for i in items_all]
    keyed = [i for i in items_all if i["alert"].get("causal_keys")][:limit]
    t0 = max((a.get("time") for a in alerts if isinstance(a.get("time"), int)), default=0)

    def run(mode: str) -> dict:
        extra: list = []
        equal = 0
        for n, it in enumerate(keyed, 1):
            ev = copy.deepcopy(it["event"])
            siem = ev.setdefault("siem", {})
            sender_d = siem.setdefault("sender", {})
            if mode == "forged":
                sender_d["auth"] = {"method": "token", "id": forged_sender}
            keys = build(ev)
            a = copy.deepcopy(it["alert"])
            a["alert_id"], a["event_ids"], a["time"] = f"{mode}-{n}", [f"{mode}-ev-{n}"], t0 + n
            a["causal_keys"] = keys
            same = ({(k["ns"], k["h"]) for k in keys}
                    == {(k["ns"], k["h"]) for k in it["alert"].get("causal_keys") or []})
            equal += bool(same)
            extra.append(a)
        handles = {key_controls._handle(a) for a in extra}
        links = key_controls.run_correlation(alerts + extra)
        cross = [lk for lk in links
                 if (str(lk.get("from_event_id")) in handles) != (str(lk.get("to_event_id")) in handles)]
        return {"events": len(extra), "keys_equal_to_genuine": equal, "links_to_genuine": len(cross)}

    forged, replay = run("forged"), run("replay")
    ok = (bool(keyed) and forged["keys_equal_to_genuine"] == 0 and forged["links_to_genuine"] == 0
          and replay["keys_equal_to_genuine"] == replay["events"] and replay["links_to_genuine"] > 0)
    return {"ok": ok, "forged_sender": forged_sender, "forged": forged, "replay": replay}


def _keyed_coverage(parsed: list, items: list, scope: str) -> dict:
    """B4: the per-alert keyed-coverage rows (family, rule, source, record type, reason when unkeyed) and the
    per-source event census of ONE storyline, read off the REAL ws4 key extraction (``causal_alert._candidates``,
    ``build_causal_keys``) under the same ``FENGARDE_WS1_DIRECT`` setting as the pass (``keyed_coverage.py``)."""
    import importlib  # noqa: PLC0415
    import keyed_coverage  # noqa: PLC0415
    from shared import causal_keys as ck  # noqa: PLC0415
    ca = importlib.import_module("causal_alert")
    raw_by_ingest = {i: e.raw_payload for e, i in zip(parsed, _chain_ingest_ids(parsed))}
    with _ws1_direct(scope == "observed"):
        census = keyed_coverage.event_census([e.event for e in parsed], _WS4_MOD.build_causal_keys)
        rows = keyed_coverage.storyline_rows(items, raw_by_ingest, keyed_coverage.rule_index(),
                                             ca._candidates, ck.key_hash)
    return {"rows": rows, "census": census}


def grade_causal_links(name: str, result: "scenario.ChainResult", oracle: dict, *,
                       seed: int = CAUSAL_SHUFFLE_SEED, sweep: tuple = CAUSAL_SHUFFLE_SWEEP,
                       scope: str = "asserted") -> dict:
    """Grade ONE storyline's ``incident.graph.links[]`` against its oracle's ``causal_links`` (ADR-012 s.3).

    The chain's real alerts (real WS-2 parsers -> real WS-4 detector, ``causal_keys`` on the alert) go through a
    fresh REAL WS-8 Correlator (``key_controls.run_correlation``); the emitted ``links[]`` are graded by
    ``causal_links.grade_storyline`` and the controls re-run on the SAME alerts. DECOY alerts go through ws8 like
    everything else (a real SOC feed is not pre-filtered) and a link that joins one is a false link.

    ``scope`` picks the sender identity the alerts are built with: ``asserted`` (default, unchanged W3b behaviour:
    no authenticated-channel marker) or ``observed`` (S2: each shipper authenticated by its own ingest token,
    ``_with_sender_auth``). ``trust_census`` reports the scope trust the keys on the alerts and the links ws8
    emitted REALLY carry, so a pass is never labelled ``observed`` because the harness asked for it.

    A storyline whose oracle declares no ``causal_links`` is ``no_keys``: it is excluded from the link
    denominators (never scored as a miss) and its alert coverage is still reported, so a high pooled link score
    cannot hide a low coverage. ``key_forge`` runs ONLY at ``observed`` (its premise is that the sender is in the
    hash): a second sender replays a genuine event's scope and value; the raw key material comes from ws4's own
    candidate extraction (``_forge_specs``). At ``asserted`` it is recorded as not applied.
    """
    import key_controls  # noqa: PLC0415  (lazy: loads shared.causal_keys; shares the ws8 module name with this file)
    import link_order_controls  # noqa: PLC0415  (lazy, same reason)

    if scope not in CAUSAL_SCOPES:
        raise ValueError(f"scope must be one of {CAUSAL_SCOPES}, got {scope!r}")
    parsed = _with_sender_auth([e for e in result.events if e.parsed], scope == "observed")
    all_items = _build_chain_alerts(parsed)
    forge_specs = _forge_specs(all_items) if scope == "observed" else {}
    attack_steps = set(oracle.get("expected_sequence") or [])
    items = [i for i in all_items if i["step"] in attack_steps] if attack_steps else all_items
    truth = list(oracle.get("causal_links") or [])
    cov = causal_links.grade_storyline(name, [], [], items)["coverage"]
    base: dict = {"storyline": name, "scope": scope, "n_attack_alerts": len(items), "coverage": cov,
                  "keyed_coverage": _keyed_coverage(parsed, items, scope)}
    alerts = [i["alert"] for i in all_items]
    census = _trust_census(alerts, key_controls.run_correlation(alerts))
    if not truth:
        return {**base, "status": "no_keys", "trust_census": census}
    case = {"name": name, "alerts": alerts, "items": items, "truth": truth}
    ctl = key_controls.run_controls(case, seed)
    # B3: the ADR-012 s.3 ORDER controls (mirror / swap / shift_1h) on the SAME alerts, keys untouched.
    order_ctl = link_order_controls.run_order_controls(case)
    rows = []
    for s in sweep:
        if s == seed:
            g = ctl["key_shuffle"]
        else:
            sa, _ = key_controls.key_shuffle(alerts, s)
            g = causal_links.grade_storyline(name, key_controls.run_correlation(sa), truth,
                                             key_controls._items_with_keys(items, sa))
        rows.append({"seed": s, "matched": g["matched"], "n_predicted": g["n_predicted"],
                     "n_gradable": g["n_gradable"]})
    if scope == "observed":
        f_alerts, f_info = key_controls.key_forge(alerts, forge_specs)
        forge: dict = {"applied": bool(f_info["applied"]), "forged_events": len(f_info["forged_handles"]),
                       "forged_sender": f_info["forged_sender"]}
        if f_info["applied"]:
            hash_level = key_controls.check_forge(key_controls.run_correlation(f_alerts), f_info)
            event_level = _event_level_forge(all_items)
            forge["event_level"] = event_level
            # ``hash_level`` forges with the eval's own shared key_hash (sender-in-hash + injective encoding of the
            # shared helper); ``event_level`` forges through the real ws4. BOTH must hold.
            forge["verdict"] = {**hash_level, "hash_level_ok": hash_level["ok"], "event_level_ok": event_level["ok"],
                                "ok": bool(hash_level["ok"] and event_level["ok"])}
        else:
            forge["reason"] = "no alert of this storyline carries key material to replay"
    else:
        forge = {"applied": False,
                 "reason": "key_forge needs the sender in the hash (observed scope); at asserted scope it is "
                           "exercised on the synthetic fixture by eval/twin/test_key_controls.py"}
    return {
        **base, "status": "graded", "n_truth_links": len(truth),
        "trust_census": census,
        "baseline": ctl["baseline"],
        "key_shuffle": ctl["key_shuffle"], "key_shuffle_info": ctl["key_shuffle_info"],
        "key_shuffle_sweep": rows,
        "key_drop": {"verdict": ctl["key_drop_verdict"], "info": ctl["key_drop_info"]},
        "key_collide": {k: {"applied": v["applied"], "ok": (v["verdict"]["ok"] if v["applied"] else None)}
                        for k, v in sorted(ctl["key_collide"].items())},
        "key_forge": forge,
        "order_controls": order_ctl,
    }


def scope_negative_controls(name: str, result: "scenario.ChainResult", oracle: dict,
                            proxy_result: "scenario.ChainResult") -> dict:
    """The ADR-012 scope negatives for ONE keyed storyline, measured on the real pipeline (W3c, reworked by S2).

    Every run has the RETIRED ``FENGARDE_WS1_DIRECT`` SET, so none of them can pass because the flag is off.

    ``no_auth``                the twin's records as built (``siem.sender.ip`` per host, no authenticated-channel
                               marker): every key and every emitted link stays ``asserted``.
    ``no_sender``              the events carry no ``siem.sender`` at all: nothing reads ``observed`` (a Sysmon run
                               keeps its host-scoped keys at ``asserted``; a sensor run fails closed, no flow key).
    ``gateway_shared_ip``      every host ships through ONE address (``proxy_result``: same events with
                               ``meta.shipper_ip`` rewritten, the B8 Docker Desktop gateway topology) with the shared
                               token: only ``asserted``, and a forger reaching ws1 through the same address joins
                               genuine events at ``asserted`` only (a shared address is never an identity).
    ``gateway_authenticated``  the same gateway topology, each ORIGINAL host with its own per-sender token: every
                               key and link ``observed``, the links still form, and a forger through the same
                               gateway with its own token joins NO genuine event. This is what S2 buys: identity
                               survives the gateway because it comes from the credential, not the address.
    """
    import key_controls  # noqa: PLC0415

    def census_for(res, auth: bool = False, strip_sender: bool = False, forge_via: Optional[str] = None,
                   ip_map: Optional[dict] = None) -> dict:
        parsed = [e for e in res.events if e.parsed]
        if strip_sender:
            stripped = []
            for e in parsed:
                e2 = copy.copy(e)
                e2.event = copy.deepcopy(e.event or {})
                (e2.event.get("siem") or {}).pop("sender", None)
                stripped.append(e2)
            parsed = stripped
        if ip_map is not None and len(ip_map) != len(parsed):
            raise ValueError(f"{name}: gateway run has {len(parsed)} parsed events, the original {len(ip_map)}")
        parsed = _with_sender_auth(parsed, auth, ip_map=ip_map)
        with _ws1_direct(True):
            items = _build_chain_alerts(parsed)
            specs = _forge_specs(items) if forge_via is not None else {}
        alerts = [i["alert"] for i in items]
        links = key_controls.run_correlation(alerts)
        c = _trust_census(alerts, links)
        c["n_links"] = len(links)
        c["n_keys"] = sum(c["keys"].values())
        if forge_via is not None:
            # a forger that reaches ws1 THROUGH the shared gateway address: unauthenticated -> ws4 binds no sender for
            # anyone, so the forger hashes like the genuine host (asserted); authenticated -> the forger's own token
            # identity is in its hash and it can join no genuine event
            f_alerts, f_info = key_controls.key_forge(alerts, specs, forged_sender=forge_via)
            forged = {str(h) for h in f_info["forged_handles"]}
            cross = [lk for lk in key_controls.run_correlation(f_alerts)
                     if (str(lk.get("from_event_id")) in forged) != (str(lk.get("to_event_id")) in forged)]
            t: dict = {}
            for lk in cross:
                t[str(lk.get("trust"))] = t.get(str(lk.get("trust")), 0) + 1
            c["forge_via_gateway"] = {"applied": bool(f_info["applied"]), "forged_vs_genuine_links": len(cross),
                                      "trust": dict(sorted(t.items()))}
        return c

    def only(c: dict, trust: str) -> bool:
        return (c["n_keys"] > 0 and set(c["keys"]) == {trust}
                and c["n_links"] > 0 and set(c["links"]) == {trust})

    def never_observed(c: dict) -> bool:
        return "observed" not in c["keys"] and "observed" not in c["links"]

    # one identity per ORIGINAL host for the authenticated gateway run (the proxy run's events carry the gateway ip)
    orig_parsed = [e for e in result.events if e.parsed]
    ip_map = {n: ((e.event or {}).get("siem") or {}).get("sender", {}).get("ip") for n, e in enumerate(orig_parsed)}
    out: dict = {
        "no_auth": census_for(result),
        "no_sender": census_for(result, strip_sender=True),
        "gateway_shared_ip": census_for(proxy_result, forge_via=""),
        "gateway_authenticated": census_for(proxy_result, auth=True, ip_map=ip_map,
                                            forge_via='["token","twin-forger"]'),
    }
    out["no_auth"]["ok"] = only(out["no_auth"], "asserted")
    out["no_sender"]["ok"] = never_observed(out["no_sender"])
    gs = out["gateway_shared_ip"]
    gs["ok"] = only(gs, "asserted") and set(gs["forge_via_gateway"]["trust"]) <= {"asserted"}
    ga = out["gateway_authenticated"]
    ga["ok"] = (only(ga, "observed") and ga["forge_via_gateway"]["applied"]
                and ga["forge_via_gateway"]["forged_vs_genuine_links"] == 0)
    out["storyline"] = name
    out["ok"] = all(out[k]["ok"] for k in ("no_auth", "no_sender", "gateway_shared_ip", "gateway_authenticated"))
    return out


def causal_links_pooled(per_story: dict, scope: str = "asserted") -> dict:
    """ADR-012 pooled gate over every graded storyline (``grade_causal_links`` results keyed by storyline).

    ``gate`` is ``causal_links.gate`` unchanged: ``insufficient_n`` / ``pass`` / ``fail`` at the ADR's thresholds
    with ``key_shuffle`` graded at ``CAUSAL_SHUFFLE_SEED``. Around it, never inside it: the pooled coverage over
    ALL storylines (``no_keys`` ones included), the pooled ``key_drop`` / ``key_collide`` (and, at ``observed``,
    ``key_forge``) control verdicts, the informational seed sweep of ``key_shuffle`` (is the collapse a property
    of the linker or of one lucky seed?) and ``scope_verified``: whether the trust the keys on the graded
    alerts and on the emitted links carry is REALLY the scope the pass was run at (never read off the env).
    B3: ``order_controls`` pools the ADR-012 s.3 ``mirror`` / ``swap`` / ``shift_1h`` controls
    (``link_order_controls.pooled``) and their three verdicts join ``controls``.
    """
    graded = {n: v for n, v in sorted(per_story.items()) if v.get("status") == "graded"}
    no_keys = sorted(n for n, v in per_story.items() if v.get("status") == "no_keys")
    gate = causal_links.gate([v["baseline"] for v in graded.values()],
                             [v["key_shuffle"] for v in graded.values()])
    drop_ok = all(v["key_drop"]["verdict"]["ok"] for v in graded.values())
    collide = [c for v in graded.values() for c in v["key_collide"].values() if c["applied"]]
    collide_ok = all(c["ok"] for c in collide)

    def _r(k: int, n: int) -> Optional[float]:
        return round(k / n, 4) if n else None

    per_seed = []
    for s in sorted({r["seed"] for v in graded.values() for r in v["key_shuffle_sweep"]}):
        rs = [r for v in graded.values() for r in v["key_shuffle_sweep"] if r["seed"] == s]
        m, p, g = (sum(r[k] for r in rs) for k in ("matched", "n_predicted", "n_gradable"))
        shuf = {"precision": {"value": _r(m, p)}, "recall": {"value": _r(m, g)}, "n_predicted": p}
        ok = bool(graded) and causal_links.shuffle_collapsed(gate["pooled"], shuf)["ok"]
        per_seed.append({"seed": s, "precision": shuf["precision"]["value"], "recall": shuf["recall"]["value"],
                         "collapsed": ok})
    n_keyed = sum(v["coverage"]["k"] for v in per_story.values())
    n_alerts = sum(v["coverage"]["n"] for v in per_story.values())
    key_t: dict = {}
    link_t: dict = {}
    agent_t: dict = {}
    for v in graded.values():
        for t, n in v["trust_census"]["keys"].items():
            key_t[t] = key_t.get(t, 0) + n
        for t, n in v["trust_census"]["links"].items():
            link_t[t] = link_t.get(t, 0) + n
        for t, n in v["trust_census"].get("agent_keys", {}).items():
            agent_t[t] = agent_t.get(t, 0) + n
    controls: dict = {"key_drop_ok": drop_ok, "key_collide_ok": collide_ok, "key_collide_applied": len(collide)}
    # B4: keyed coverage split by source / rule family / rule with the reason for every unkeyed alert, over ALL
    # storylines (no_keys ones included), next to the gate and never inside it.
    import keyed_coverage  # noqa: PLC0415
    kc_pool = keyed_coverage.pool({n: v["keyed_coverage"] for n, v in per_story.items() if "keyed_coverage" in v})
    # B3: the ADR-012 s.3 ORDER controls, pooled (link_order_controls.pooled); beside the gate, never inside it.
    import link_order_controls  # noqa: PLC0415
    order = link_order_controls.pooled({n: v["order_controls"] for n, v in graded.items() if "order_controls" in v})
    controls.update({"mirror_ok": order["mirror_ok"], "swap_ok": order["swap_ok"],
                     "shift_1h_ok": order["shift_1h_ok"]})
    if scope == "observed":
        forged = [v["key_forge"] for v in graded.values() if v["key_forge"].get("applied")]
        controls["key_forge_applied"] = len(forged)
        controls["key_forge_ok"] = bool(forged) and all(f["verdict"]["ok"] for f in forged)
    else:
        controls["key_forge"] = "not applied at asserted scope (see grade_causal_links)"
    return {
        "basis": "harness-measured (SYNTHETIC, builder-authored telemetry; no real Sysmon / Zeek / Suricata capture)",
        "scope": scope,
        "gate": gate,
        "graded_storylines": sorted(graded),
        "no_keys_storylines": no_keys,
        "coverage_all_storylines": {"keyed_attack_alerts": n_keyed, "attack_alerts": n_alerts,
                                    "value": _r(n_keyed, n_alerts)},
        "keyed_coverage": kc_pool,
        "keyed_coverage_consistent": keyed_coverage.check_consistent(kc_pool, n_keyed, n_alerts) is None,
        "trust": {"keys": dict(sorted(key_t.items())), "links": dict(sorted(link_t.items())),
                  "agent_keys_declared": dict(sorted(agent_t.items())),
                  # same_process links among those: emitted by ws8, never graded (shown apart by the scorecard).
                  "ungraded_same_process_links": sum(v["trust_census"]["ungraded_same_process_links"]
                                                     for v in graded.values()),
                  "scope_verified": bool(link_t) and set(link_t) == {scope} and set(key_t) == {scope}},
        "controls": controls,
        "order_controls": order,
        "key_shuffle_sweep": {
            "gate_seed": CAUSAL_SHUFFLE_SEED, "informational": True, "per_seed": per_seed,
            "collapsed": sum(1 for r in per_seed if r["collapsed"]), "of": len(per_seed),
            "worst_precision": max((r["precision"] or 0.0 for r in per_seed), default=None),
            "worst_recall": max((r["recall"] or 0.0 for r in per_seed), default=None),
        },
    }


def run(seed: int = 7) -> dict:
    """Run the full twin and return the complete metric dict (the report)."""
    started = time.time()
    # Phase 4: mutation_robustness comes from the Layer A matrix artifact --
    # read once here, consumed by the metrics + context dicts below. Guarded
    # against a stale seed (see _load_mutation_robustness's seed check).
    mutation_robustness, mutation_matrix = _load_mutation_robustness(seed)
    oracle = _load_oracle()
    chain = _run_chain(seed)
    negatives, negatives_explained = _run_negatives(seed)

    grade = _grade_chain(chain, oracle)  # single real detection run; every
                                          # metric below is sliced from this
    tpr = grade["tpr"]
    evidence = grade["evidence_completeness"]
    fired = grade["fired"]

    # alerts_total/incident_promotions from the SAME real run graded above,
    # never a separately-asserted constant. incident_promotions is the REAL
    # count of distinct incidents the chain's alerts promoted through the REAL
    # WS-8 Correlator (WP-3-C: the actor + ip tracks both promote for this
    # chain -- each track is an independent, real incident).
    alerts_total = len(fired)
    incident_promotions = grade["incident_promotions"]
    incident_count = grade["incident_count"]

    # No denominator for FPR only if there are no negative scenarios at all
    # (there always are four, but guard rather than assume).
    fpr = (sum(1 for n in negatives.values() if n) / len(negatives)) if negatives else None

    severity = _severity_band_check(oracle, fired)

    report = {
        "report": {
            "schema_version": "1",
            "run_type": "twin",
            "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "seed": seed,
            "basis": "harness-measured",  # Phase 3.5 discipline: sim/replay, not field
            "system_fingerprint": system_fingerprint(ROOT),
        },
        "metrics": {
            "tpr": tpr,          # already rounded (or None) by _grade_chain
            "fpr": round(fpr, 4) if fpr is not None else None,
            "mttd_seconds": grade["mttd_seconds"],  # real: first-matched-step ts minus chain-start ts
            # WP-3.5-A: analyst investigation time (MTTI) -- a REAL scripted
            # walk count over the real incident graph x the documented analyst
            # latency model; None only when no incident promoted.
            "mtti": (grade["investigation"] or {}).get("mtti_seconds"),
            # WP-3.5-A: MTTR stays an honest null -- the twin harness has no
            # remediation/closure event (no triage-API status transition is
            # replayed; incidents never close in the sim). Fabricating a
            # remediation time would be a lie about what the twin measures.
            # See context.mttr_null_reason.
            "mttr": None,
            # WP-3-C: a REAL fraction measured against the REAL WS-8 v2 incident
            # graph (see _grade_chain_fidelity); None only when no incident
            # promoted or no denominator exists -- never a fabricated number.
            "chain_fidelity": grade["chain_fidelity"],
            # CO-METRICS (2026-10-02), co-reported beside chain_fidelity. NOT in
            # eval/twin/baseline.json (frozen before they existed), so they never
            # enter delta_vs_baseline. order_concordance is a TIMESTAMP INVARIANT
            # (1.0 by construction on this harness's own chain); see
            # context.causal_order_details.order_concordance_basis. alert_order_ok
            # was graded (and forwarded) before but never emitted as a metric.
            "causal_order_fidelity": grade["causal_order_fidelity"],
            "order_concordance": grade["order_concordance"],
            # WP-4.1 (2026-11-04): the TIME-AWARE counterpart of the order-blind
            # false_correlation_rate, graded on the SAME oracle forbidden pairs
            # (same denominator rule) but on EVENT TIME (causal_order.py): the
            # share of timed forbidden pairs whose first-event clock says the
            # forbidden direction actually happened. 0.0 on the true chain -- the
            # oracle's anti-causal directions (process_anomaly->modbus_write,
            # credential_use->agent_mcp_tool_call) are never realised in time,
            # even though the entity-bridge join reports a saturated 1.0.
            # Co-reported beside the legacy key, never folded into it (the
            # ratchet-frozen FCR baseline stays untouched).
            "forbidden_order_realised_rate": grade["causal_order"]["forbidden_order_realised_rate"],
            "forbidden_timed": grade["causal_order"]["forbidden_timed"],
            "temporal_discrimination": grade["causal_order"]["temporal_discrimination"],
            "alert_order_ok": grade["alert_order_ok"],
            "evidence_completeness": evidence,  # already rounded (or None) by _grade_chain
            # WP-3.5-A: real ratio of oracle-forbidden relationships that a
            # real graph edge joined (the negative-control half of chain
            # fidelity). None only when no forbidden pair is gradeable.
            "false_correlation_rate": grade["false_correlation_rate"],
            # WP-3.5-A: 1 - (incidents/alerts) over the same window -- the
            # fraction of raw alert volume correlation absorbed. None when no
            # alerts or no incidents.
            "alert_reduction_ratio": grade["alert_reduction_ratio"],
            # WP-3.5-A: REAL wall-clock assembly of the REAL WS-3 evidence
            # package (median of a few builds). Wall-clock is informational
            # (date carve-out), so it is excluded from the byte-determinism
            # assertion -- package_id/block_count ARE deterministic.
            "incident_reconstruction_time_ms": (
                (grade["incident_reconstruction"] or {}).get("assembly_median_ms")),
            "severity_calibration_error": severity["severity_calibration_error"],
            "peak_alert_score": severity["peak_alert_score"],  # the real max score_weight observed, not discarded
            "severity_in_band": severity["in_band"],
            # Phase 4: mutation_robustness -- the deterministic Layer A
            # matrix's overall robustness (harness-measured; see
            # _load_mutation_robustness). None + context.mutation_robustness
            # note when the lane hasn't run yet -- never a fabricated number.
            "mutation_robustness": mutation_robustness,
            "degradation_behavior": _degradation_behavior(),
            "attribution_accuracy": grade["attribution_accuracy"],
        },
        "context": {
            "chain_steps": [e.step for e in chain.events],
            "parsed_count": chain.parsed_count(),
            "gap_count": chain.gap_count(),
            "gap_steps": [e.step for e in chain.events if e.gap],
            "negative_controls": negatives,  # per-scenario INCIDENT count (see _run_negatives)
            # PR #80 finding 2: per-scenario LOW-explained alert count, so the
            # FPR floor can prove scenario 1 still emits the ticketed downgrade
            # alert (zero incidents alone cannot distinguish clean FPR from a
            # regression to silent suppression).
            "negative_explained_low": negatives_explained,
            "oracle_expected_sequence": oracle["expected_sequence"],
            "alert_count": alerts_total,
            # WP-3-C: real numbers from the REAL WS-8 Correlator run on the
            # chain's real alerts -- nothing hand-picked.
            "incident_promotions": incident_promotions,
            "incident_count": incident_count,
            "incident_membership_ok": grade["incident_membership_ok"],
            "full_coverage_incident_ids": grade["full_coverage_incident_ids"],
            "cross_step_rule_co_location": grade["cross_step_rule_co_location"],
            "incident_summary": grade["incident_summary"],
            "chain_fidelity_details": {
                "correct_allowed_joins": grade["fidelity_numerator"],
                "forbidden_joins": grade["forbidden_joins"],
                "forbidden_denominator": grade["forbidden_denominator"],
                "denominator": grade["fidelity_denominator"],
                "per_allowed_pair": grade["per_allowed_pair"],
                "per_forbidden_pair": grade["per_forbidden_pair"],
            },
            # Per-pair breakdown, forbidden_order_realised_rate, temporal_discrimination,
            # edge attribution stats, story_order_ok (WS-3 package presents the attack in
            # order) and parser_time_agreement (WS-2 time normalisation). Co-reported:
            # reporting_policy.mode == "co_reported" (headline switch is owner-gated).
            "causal_order_details": grade["causal_order"],
            # ADR-012 W3b: key-evidence grading for THIS chain. The AI-to-OT oracle declares no causal_links
            # (its logs carry no builder-minted keys), so this is the honest ``no_keys`` row with the chain's
            # own alert coverage; the POOLED gate over every keyed storyline is
            # eval/adversarial/scenario_matrix.py -> ``causal_links`` (causal_links_pooled).
            "causal_links": grade_causal_links("ai_to_ot", chain, oracle),
            "chain_graph_edges": [
                {"from": e["from"], "to": e["to"], "kind": e["kind"],
                 "event_id": e["event_id"], "ts_ms": e["ts_ms"]}
                for e in grade["graph_edges"]
            ],
            # WP-3.5-A operational-outcome context (all real data from the
            # SAME WS-8 run graded above; see each block's own basis field).
            "false_correlation_details": {
                "rate": grade["false_correlation_rate"],
                "forbidden_joins": grade["forbidden_joins"],
                "forbidden_denominator": grade["forbidden_denominator"],
                "per_forbidden_pair": grade["per_forbidden_pair"],
            },
            # raw_alert_count/incident_count are the SAME canonical counts
            # context.alert_count/incident_promotions expose above -- never
            # a second, independently-sourced count that could silently
            # drift from them.
            "alert_reduction": {
                "ratio": grade["alert_reduction_ratio"],
                "raw_alert_count": alerts_total,
                "incident_count": incident_promotions,
            },
            "incident_reconstruction": grade["incident_reconstruction"],
            "analyst_investigation": grade["investigation"],
            "severity_confusion": grade["severity_confusion"],
            # WP-3.5-A: MTTR is honestly null because the twin harness has no
            # remediation/closure event -- no triage-API status transition is
            # replayed and incidents never close in the simulation. The
            # roadmap's Phase 3.5 MTTR cell says "triage-API status
            # transitions on real replays", which is a live-replay measure,
            # not a twin measure; fabricating a remediation time here would
            # lie about what the twin measures.
            "mttr_null_reason": (
                "no remediation/closure event exists in the twin harness "
                "(no triage-API status transition is replayed; incidents "
                "never close in the simulation) -- MTTR requires a "
                "live-replay or design-partner measure per the roadmap's "
                "own Phase 3.5 cell; an honest null, never a fabricated 0"),
            # Phase 4: the Layer A mutation-robustness context (real matrix
            # numbers when the lane has run; honest null note otherwise).
            "mutation_robustness_matrix": mutation_matrix,
            "mutation_robustness_note": (
                mutation_matrix.get("stale_reason")
                if mutation_matrix.get("stale") else
                "measured by the deterministic Layer A lane "
                "(eval/adversarial/layer_a.py): each mutation of the base "
                "chain replayed through the REAL WS-2->WS-4->WS-8 path and "
                "graded on detection retained + chain fidelity retained + "
                "false-correlation unchanged; a row whose alert survives but "
                "whose causal join breaks is recorded causal_join_broken and "
                "counts AGAINST robustness, never folded into a pass. "
                "Missing here = the lane has not run in this environment yet "
                "(see the matrix source in context)."
                if mutation_matrix else
                "the Layer A matrix artifact (eval/adversarial/out/"
                "matrix.latest.json) was not present when this scorecard ran "
                "-- mutation_robustness stays an honest null; run "
                "eval/adversarial/layer_a.py --seed 7 first (the gate order "
                "ensures it runs before the scorecard)"),
        },
        "finding": (
            f"FPR={round(fpr, 4) if fpr is not None else 'null'}: "
            f"{sum(1 for n in negatives.values() if n)}/"
            f"{len(negatives)} negative control(s) produced an INCIDENT-level "
            f"(medium+) alert: "
            + (", ".join(name for name, n in negatives.items() if n) or "none")
            + ". A low-severity ticketed alert doesn't count as an incident -- "
              "see negative_controls.is_incident(). See eval/twin/"
              "negative_controls.py for the per-scenario cause."
            + (  # WP-3-C: the chain_fidelity finding is now measured (never fabricated)
                " chain_fidelity=" + str(grade["chain_fidelity"])
                + " measured against the REAL WS-8 v2 incident graph: "
                + str(grade["fidelity_numerator"]) + " correct allowed join(s), "
                + str(grade["forbidden_joins"]) + " forbidden-pair join(s), "
                + "denominator " + str(grade["fidelity_denominator"])
                + "; incident_membership_ok=" + str(grade["incident_membership_ok"])
                + " with " + str(incident_count) + " real incident(s) promoted ("
                + (", ".join(f"{s['entity']} = {s['member_count']} alerts"
                             for s in grade["incident_summary"])
                   if grade["incident_summary"] else "no incident")
                + ")."
            )
            + (  # CO-metrics: co-reported, with the invariant labelled as such
                " Causal order (co-reported, timestamp-based): order_concordance="
                + str(grade["order_concordance"]) + " [" + causal_order.ORDER_BASIS + "]"
                + ", causal_order_fidelity=" + str(grade["causal_order_fidelity"])
                + ", alert_order_ok=" + str(grade["alert_order_ok"]) + "."
            )
        ),
        "elapsed_seconds": round(time.time() - started, 3),
    }
    # WP-1-G delta contract: compare this run against the frozen baseline
    # (only when the baseline file exists; emit the section into the report).
    delta = _baseline_delta(report["metrics"])
    if delta is not None:
        report["delta_vs_baseline"] = delta
    return report


def _append_trend(report: dict, path: Path = TREND_PATH) -> None:
    """Append one twin row to eval/trend.jsonl (JSON Lines, schema-stable).

    The file's first line is a `#` header comment and later `#` NOTE lines
    annotate history (e.g. the pre-fix fabricated pilot row) -- append-only
    discipline: rows are never rewritten or deleted, and any reader MUST skip
    lines starting with ``#`` before json.loads per line.
    """
    row = {
        "_schema": report["report"]["schema_version"],
        "run_type": report["report"]["run_type"],
        "date": report["report"]["date"],
        "seed": report["report"]["seed"],
        "basis": report["report"]["basis"],
        "twin_metrics": report["metrics"],
    }
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="FENGARDE twin scorecard (WP-1-F)")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", type=Path, default=REPORT_PATH)
    ap.add_argument("--no-trend", action="store_true",
                    help="do not append a row to eval/trend.jsonl")
    args = ap.parse_args(argv)

    report = run(seed=args.seed)

    # Floor assertions -- this is a PR-gate step (run_all_tests.sh). A smoke
    # run whose only failure mode is a Python exception isn't gate coverage:
    # _real_detection() swallows every exception and returns [], which would
    # otherwise silently produce TPR=0/alert_count=0 and still print [OK].
    m, ctx = report["metrics"], report["context"]
    floor_failures = []
    if ctx["alert_count"] == 0:
        floor_failures.append("alert_count == 0 -- the WS-2->WS-4 cascade produced no alerts at all")
    if m["tpr"] != 1.0:
        floor_failures.append(f"tpr == {m['tpr']!r}, expected 1.0 on this deterministic chain")
    if m["fpr"] != 0.0:
        floor_failures.append(f"fpr == {m['fpr']!r}, expected 0.0 (see negative_controls.is_incident())")
    # PR #80 finding 2: FPR 0.0 alone cannot distinguish a clean run from a
    # regression to silent suppression. Scenario 1 must STILL emit the LOW
    # ticketed downgrade alert -- prove the downgrade mechanism is alive.
    neg_explained = (ctx.get("negative_explained_low") or {}).get(
        negative_controls._MAINTENANCE_NAME, 0)
    if neg_explained == 0:
        floor_failures.append(
            f"{negative_controls._MAINTENANCE_NAME} produced 0 LOW explained "
            "alerts -- the ticketed downgrade mechanism has silently regressed "
            "to suppression (see negative_controls.py / SECURITY.md 12)")
    # Order floors (2026-10-02). Both are timestamp invariants on this
    # deterministic chain: they trip on a mutation/parser/WS-3 clock bug, not on
    # a correlator regression. causal_order_fidelity gets NO floor (an owner call:
    # it would block PRs on an edge-timing change).
    if m["alert_order_ok"] is not True:
        floor_failures.append(f"alert_order_ok == {m['alert_order_ok']!r}, expected True (the chain's "
                              "alerts no longer follow the oracle's expected_sequence in time)")
    if m["order_concordance"] != 1.0:
        floor_failures.append(f"order_concordance == {m['order_concordance']!r}, expected 1.0 "
                              "(timestamp invariant on the harness's own chain)")
    if floor_failures:
        for f in floor_failures:
            print(f"[FAIL] twin report floor assertion: {f}")
        print(f"[FAIL] twin report (seed={args.seed}) is below its known-good floor -- "
              f"treat as a regression, not a metric fluctuation.")
        return 1

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    if not args.no_trend:
        _append_trend(report)
    # print a human summary line for the gate
    summary = (f"[OK] twin report (seed={args.seed}): TPR={m['tpr']} FPR={m['fpr']} "
               f"chain_fidelity={m['chain_fidelity']} "
               f"causal_order_fidelity={m['causal_order_fidelity']} "
               f"order_concordance={m['order_concordance']}(timestamp invariant) "
               f"evidence={m['evidence_completeness']} "
               f"fcr={m['false_correlation_rate']} "
               f"arr={m['alert_reduction_ratio']} "
               f"mtti={m['mtti']} mttr={m['mttr']} "
               f"recon_ms={m['incident_reconstruction_time_ms']} "
               f"basis={report['report']['basis']}")
    db = report.get("delta_vs_baseline")
    if db is not None:
        parts = []
        for k, cmp in db["key_comparison"].items():
            if isinstance(cmp.get("current"), dict) or isinstance(cmp.get("baseline"), dict):
                continue  # dict values live in the report's delta section, not the terse line
            if cmp["delta"] == "n/a":
                parts.append(f"{k} n/a")
            else:
                parts.append(f"{k} {cmp['baseline']}->{cmp['current']} ({cmp['delta']})")
        summary += f" | delta: {', '.join(parts)}"
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())