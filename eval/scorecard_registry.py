"""scorecard_registry -- the single place every fact in ``eval/SCORECARD.md``.

This module is PURE DATA. It performs no file I/O at import time and imports
nothing outside the standard library, so a test or a lint can import it
cheaply (and so importing it cannot pull in ``report``/``services`` path
setup, which the registry must not depend on -- see the guard for limit #1,
which reads its evidence out of the *artifact*, never by importing
``eval/twin/oracle_consistency.py``).

What lives here
---------------
``ARTIFACTS``         the gate-written JSON artifacts the card is rendered from,
                      each with its OWN provenance rule (the artifacts do not
                      share a shape -- see ``seed_path``/``basis_path``).
``METRICS``           every metric the card may render, with its direction, its
                      blind spot, and the negative control that can prove it
                      can move (or ``None``, rendered as a bold NONE).
``LIMITS``            the "what this harness cannot prove" bullets. Each one is
                      tied to a measured fact through an optional ``guard``
                      callable, so the sentence EXPIRES when it stops being true
                      instead of quietly outliving its evidence.
``ALIASES``           the doc-lint's metric vocabulary (``mttd_seconds`` and
                      ``mttd`` are the same claim; ``attribution_accuracy`` is
                      deliberately the ONLY attribution alias -- a bare
                      ``attribution`` would match prose about the ATT&CK
                      ``attribution`` column and dates).
``VOLATILE``          key names the renderer must NEVER read (wall-clock and
                      date fields). A test asserts no registry path points into
                      one of them.
``CONTROLS``          ``ControlRef``s: a test file plus a needle. Existence is
                      checked, gate-wiring is checked, and -- because a needle
                      can sit in a function nothing calls -- the enclosing
                      function is resolved with ``ast`` and required to be
                      CALLED from the module's ``main()``/``__main__`` block
                      (the dormant-test class this repo already fixed once, in
                      a9b9313 / tools/check_lane_coverage.py).
``RATCHET_BASELINE_FILE`` the step-6 atom baseline. (Its predecessor named a
                      FUTURE file, ``eval/scorecard.floor.json``, so the guard of
                      "this card does not block a regression" would expire when
                      the ratchet landed. The ratchet landed under a different
                      name and the sentence stayed "OK" while false -- exactly
                      the failure the constant existed to prevent; external
                      review 2026-10-14. The limit is now about what the landed
                      ratchet does NOT cover, see ``RATCHET_ATOMS``.)

Maintenance note (ordering coupling)
------------------------------------
``tools/generate_scorecard.py --check`` must run AFTER every instrument stanza
in ``run_all_tests.sh``: a new instrument added BELOW the scorecard stanza
would produce an artifact after the card was already checked. The gate-wiring
test in ``tools/test_generate_scorecard.py`` asserts the order over the
instrument list in ``INSTRUMENTS_RUN_BEFORE_CHECK``; add a new instrument to
that tuple in the same PR that adds it to the gate.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

# --------------------------------------------------------------------------
# Repository-relative inputs
# --------------------------------------------------------------------------
#: The committed atom baseline of eval/twin/ratchet.py (see the module docstring).
RATCHET_BASELINE_FILE = "eval/twin/baseline_scenarios.json"

#: metric key -> the ratchet atom prefix that freezes it (``{s}`` = storyline).
#: A metric absent here is rendered on the card but NOT ratcheted; the
#: ``ratchet_scope`` limit lists those, and its guard fails if a prefix below
#: matches no committed atom (a stale claim that something is ratcheted).
RATCHET_ATOMS: dict[str, str] = {
    "tpr": "scn/{s}/base/tpr",
    "chain_fidelity": "scn/{s}/base/chain_fidelity",
    "false_correlation_rate": "scn/{s}/base/false_correlation_rate",
    "directional_discrimination": "scn/{s}/base/directional_discrimination",
    "alert_order_ok": "scn/{s}/base/alert_order_ok",
    "incident_membership_ok": "scn/{s}/base/incident_membership_ok",
    "mutation_robustness": "scn/{s}/mut/",
    "mutation_variants": "scn/{s}/mut/",
    "fpr": "twin/fpr",
    "mttd_seconds": "twin/mttd_seconds",
    "mtti": "twin/mtti",
    "evidence_completeness": "twin/evidence_completeness",
    "alert_reduction_ratio": "twin/alert_reduction_ratio",
    "severity_calibration_error": "twin/severity_calibration_error",
    "attribution_accuracy": "twin/attribution_accuracy",
    "mutation_robustness_twin": "lane_a/mut/",
    "layer_a_mutation_robustness": "lane_a/mut/",
    "corpus_cases_matched": "corpus_b/",
    "evasion_rows_searched": "scn/{s}/evasion/",
    "evasion_boundary_agreement": "scn/{s}/evasion/",
    # ADR-012 W3b: the pooled key-evidence gate (eval/twin/ratchet_measure.py::atoms_from_causal_links).
    "causal_links_gate": "causal/gate_pass",
    "causal_links_gradable": "causal/gradable",
    "causal_links_by_basis": "causal/basis/",
    "causal_links_precision": "causal/precision",
    "causal_links_recall": "causal/recall",
    "causal_links_direction_accuracy": "causal/direction_accuracy",
    "causal_links_max_storyline_share": "causal/max_storyline_share",
    "causal_key_shuffle_precision": "causal/key_shuffle/precision",
    "causal_key_shuffle_recall": "causal/key_shuffle/recall",
    "causal_key_shuffle_sweep": "causal/key_shuffle_sweep/",
    "causal_controls_hold": "causal/controls/",
    # B4: keyed coverage, overall and split (eval/twin/keyed_coverage.py).
    "causal_coverage_all_storylines": "causal/coverage/value",
    "causal_linkable_coverage_all_storylines": "causal/coverage/linkable_value",
    "causal_coverage_by_source": "causal/coverage/source/",
    "causal_coverage_by_family": "causal/coverage/family/",
    "causal_unkeyed_reasons": "causal/coverage/unkeyed/",
    "causal_observed_gate": "causal/observed/gate_pass",
    "causal_observed_gradable": "causal/observed/gradable",
    "causal_observed_by_basis": "causal/observed/basis/",
    "causal_observed_precision": "causal/observed/precision",
    "causal_observed_recall": "causal/observed/recall",
    "causal_observed_direction_accuracy": "causal/observed/direction_accuracy",
    "causal_observed_key_shuffle_precision": "causal/observed/key_shuffle/precision",
    "causal_observed_key_shuffle_recall": "causal/observed/key_shuffle/recall",
    "causal_observed_trust": "causal/observed/scope_verified",
    "causal_observed_key_forge": "causal/observed/controls/key_forge_ok",
    "causal_observed_negatives": "causal/observed/negatives_ok",
    # B3: the ADR-012 s.3 order controls on the causal links (both scopes).
    "causal_order_controls": "causal/order/",
    "causal_observed_order_controls": "causal/observed/order/",
    # ADR-012 S13: the reconstructed process link twin (its own namespace; never under causal/).
    "reconstructed_gate": "reconstructed/gate/",
    "reconstructed_precision": "reconstructed/gate/",
    "reconstructed_recall": "reconstructed/recall",
    "reconstructed_ancestors": "reconstructed/ancestors/",
    "reconstructed_controls_hold": "reconstructed/controls/",
}

#: The card itself.
CARD_PATH = "eval/SCORECARD.md"

#: Files the doc lint reads. SSOT.md is scanned in sections 2 and 3 only.
DOC_LINT_FILES = ("README.md", "SSOT.md", "docs/guides/capabilities.md")
SSOT_SCANNED_SECTIONS = ("2", "3")

#: ``run_all_tests.sh`` is read by the gate-wiring check, the control-wiring
#: check and the limit-#9 guard.
GATE_SH = "run_all_tests.sh"

#: Instrument invocations that MUST appear in the gate BEFORE the scorecard
#: ``--check`` stanza, in (a) the order the gate runs them and (b) the same order
#: ``--run`` replays them. Keep this in sync with ``run_all_tests.sh``.
INSTRUMENTS_RUN_BEFORE_CHECK: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("fire_check", ("eval/attack/fire_check.py",)),
    ("oracle_consistency", ("eval/twin/oracle_consistency.py",
                            "--out", "eval/twin/out/oracle_consistency.latest.json")),
    ("layer_a", ("eval/adversarial/layer_a.py", "--seed", "7")),
    ("corpus_b", ("eval/adversarial/corpus_b.py",)),
    ("scenario_matrix", ("eval/adversarial/scenario_matrix.py", "--seed", "7")),
    ("evasion", ("eval/adversarial/evasion_search.py", "--seed", "7")),
    ("twin", ("eval/twin/report.py", "--no-trend", "--out",
              "eval/twin/report.latest.json")),
)

#: The gate stanza text the wiring check looks for (the anchored form).
CHECK_STANZA = "tools/generate_scorecard.py --check"

# --------------------------------------------------------------------------
# Freshness
# --------------------------------------------------------------------------
# The artifacts are gitignored and a developer can hold an older one. Freshness
# is judged by CONTENT, not by file time: every producer stamps its artifact
# with ``eval/twin/fingerprint.py``'s ``system_fingerprint`` (a sha256 over the
# LF-normalized bytes of every instrument input), and the card is refused when
# any artifact's stamp differs from the fingerprint of the tree being checked.
# The earlier guard compared file mtimes: git does not keep mtimes, so on a CI
# checkout it judged nothing, and locally `touch` (or setting a time back)
# defeated it. ``stamp`` says where each artifact keeps its fingerprint: a dotted
# path inside the artifact, or ``sidecar:<repo path>`` for the two shapes that
# cannot hold one (fire_check is a bare list; oracle_consistency is keyed by
# scenario name). The input set is fingerprint.py's ``_FINGERPRINT_GLOBS``; a
# test asserts it covers every ws4 contract file and every repo module the
# producers import.
SIDECAR = "sidecar:"

#: ws4-detection's contract roots, asserted covered by FRESHNESS_INPUT_GLOBS.
WS4_CONTRACT_DIRS: tuple[str, ...] = (
    "contracts/rules",
    "contracts/allowlists",
    "contracts/tenants",
    "contracts/ot-points",
)
WS4_CONTRACT_FILES: tuple[str, ...] = ("contracts/scoring.yaml",)

# --------------------------------------------------------------------------
# Volatile fields the renderer must never read
# --------------------------------------------------------------------------
VOLATILE: tuple[str, ...] = (
    "date",
    "elapsed_seconds",
    "assembly_median_ms",
    "assembly_samples_ms",
    "incident_reconstruction_time_ms",
)

# --------------------------------------------------------------------------
# Storylines
# --------------------------------------------------------------------------
#: Registered storylines. ``phishing_bec`` was added to
#: ``scenario_registry.ALL`` AFTER the design spec was written (the spec assumes
#: three). The generator CROSS-CHECKS this tuple against the artifact's own
#: ``scenario_list`` and refuses to render if they disagree, so a new storyline
#: cannot silently disappear from the card. It is a deliberate snapshot: every
#: storyline that lands must extend this list in the same commit (5th storyline
#: ``ot_opcua_sabotage``, 2026-10-14; P1 storylines 6-9 ``ransomware``, ``insider_exfil``,
#: ``cloud_iam_abuse``, ``supply_chain_ci``, 2026-10-14; storylines 10-11 ``win_credential_theft``,
#: ``network_credential_abuse``, 2026-10-28, which name the last 8 rules no oracle named;
#: the three ``flow_*`` network-flow storylines, 2026-11-20; the five process-tree-keyed storylines
#: ``endpoint_macro_c2``, ``excel_loader_domain_abuse``, ``pdf_exploit_lateral``,
#: ``outlook_script_backdoor``, ``reader_staged_loader``, 2026-11-19, ADR-011 n gap / ADR-012 WP 7).
STORYLINES: tuple[str, ...] = ("ai_to_ot", "it_intrusion", "infra_takeover",
                               "phishing_bec", "ot_opcua_sabotage", "ransomware",
                               "insider_exfil", "cloud_iam_abuse", "supply_chain_ci",
                               "win_credential_theft", "network_credential_abuse",
                               "flow_suricata_c2_exfil", "flow_suricata_modbus_sabotage",
                               "flow_zeek_ot_pivot", "flow_suricata_ci_runner_tunnels",
                               "endpoint_macro_c2", "excel_loader_domain_abuse", "pdf_exploit_lateral",
                               "outlook_script_backdoor", "reader_staged_loader")

#: ``eval/twin/report.latest.json`` and ``matrix.latest.json`` cover this
#: storyline only; every twin-only metric reads ``twin_only``.
TWIN_STORYLINE = "ai_to_ot"


# --------------------------------------------------------------------------
# Artifacts
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ArtifactSpec:
    key: str
    path: str                      # repo-relative POSIX path
    producer: str                  # the gate command that writes it
    kind: str                      # "dict" | "list"
    required_keys: tuple[str, ...]
    seed_path: str | None          # dotted path; None = artifact carries no seed
    basis_path: str | None         # dotted path; None = artifact carries no basis
    seed_per_scenario: bool = False    # dict[scenario] -> {seed, basis}
    note: str = ""
    stamp: str = "system_fingerprint"  # dotted path, or "sidecar:<repo path>" (see Freshness above)


ARTIFACTS: tuple[ArtifactSpec, ...] = (
    ArtifactSpec(
        key="layer_a",
        path="eval/adversarial/out/matrix.latest.json",
        producer="python eval/adversarial/layer_a.py --seed 7",
        kind="dict",
        required_keys=("seed", "basis", "lanes", "baseline", "rows", "per_axis", "overall"),
        seed_path="seed",
        basis_path="basis",
        note="Layer A mutation matrix (AI-to-OT only).",
    ),
    ArtifactSpec(
        key="scenario_matrix",
        path="eval/adversarial/out/scenario_matrix.latest.json",
        producer="python eval/adversarial/scenario_matrix.py --seed 7",
        kind="dict",
        required_keys=("seed", "basis", "scenario_list", "inputs_fingerprint",
                       "scenarios", "pooled", "metric_controls", "causal_links", "reconstructed_links"),
        seed_path="seed",
        basis_path="basis",
        note="Per-storyline mutation lane; the only source of per-storyline baselines.",
    ),
    ArtifactSpec(
        key="evasion",
        path="eval/adversarial/out/evasion_search.latest.json",
        producer="python eval/adversarial/evasion_search.py --seed 7",
        kind="dict",
        required_keys=("seed", "basis", "scenarios"),
        seed_path="seed",
        basis_path="basis",
        note="Measured volume boundary per burst step vs the rule's declared threshold.",
    ),
    ArtifactSpec(
        key="corpus_b",
        path="eval/adversarial/out/corpus.latest.json",
        producer="python eval/adversarial/corpus_b.py",
        kind="dict",
        required_keys=("schema", "basis", "seed", "per_case", "incidents_promoted"),
        seed_path="seed",
        basis_path="basis",
        note="Layer B curated corpus.",
    ),
    ArtifactSpec(
        key="twin",
        path="eval/twin/report.latest.json",
        producer="python eval/twin/report.py --no-trend --out eval/twin/report.latest.json",
        kind="dict",
        required_keys=("report", "metrics", "context", "finding"),
        seed_path="report.seed",
        basis_path="report.basis",
        stamp="report.system_fingerprint",
        note="Twin scorecard (AI-to-OT only); seed/basis live under `report.`.",
    ),
    ArtifactSpec(
        key="fire_check",
        path="eval/attack/out/fire_check.json",
        producer="python eval/attack/fire_check.py",
        kind="list",
        required_keys=("id", "title", "framework", "tactic", "technique", "fired",
                       "harness_blocked", "boundary", "near_miss"),
        seed_path=None,       # a bare list: no seed and no basis anywhere
        basis_path=None,
        note="A bare LIST of tagged-rule results; it carries no seed and no basis.",
        stamp=SIDECAR + "eval/attack/out/fire_check.fingerprint.json",
    ),
    ArtifactSpec(
        key="oracle_consistency",
        path="eval/twin/out/oracle_consistency.latest.json",
        producer=("python eval/twin/oracle_consistency.py --out "
                  "eval/twin/out/oracle_consistency.latest.json"),
        kind="dict",
        required_keys=(),     # top level is keyed by SCENARIO name; each value is validated
        seed_path=None,       # seed/basis are PER SCENARIO: {scenario: {seed, basis}}
        basis_path=None,
        seed_per_scenario=True,
        note="``--out`` writes {scenario: {seed, basis, new, accepted_count, ...}}.",
        stamp=SIDECAR + "eval/twin/out/oracle_consistency.latest.fingerprint.json",
    ),
)

ARTIFACTS_BY_KEY: dict[str, ArtifactSpec] = {a.key: a for a in ARTIFACTS}


# --------------------------------------------------------------------------
# Controls
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ControlRef:
    """A negative control: the cited assertion must EXIST, its file must be
    gate-wired, and its enclosing function must be CALLED from the module's
    ``main()``/``__main__`` block."""
    test_file: str          # repo-relative POSIX path
    needle: str             # unique substring inside the enclosing function
    what: str               # one line: what this control can prove


CONTROLS: dict[str, ControlRef] = {
    "matrix_gate": ControlRef(
        "eval/adversarial/test_scenario_harness.py",
        "def test_matrix_gate",
        "the per-storyline pass-rate gate flips red on a dropped variant"),
    "evasion_search": ControlRef(
        "eval/adversarial/test_scenario_harness.py",
        "def test_evasion_search",
        "a measured boundary that disagrees with the declared threshold is caught"),
    "directional_discrimination": ControlRef(
        "eval/adversarial/test_scenario_harness.py",
        "def test_directional_discrimination",
        "the join predicate is proven order-blind, so chain_fidelity/FCR are entity-sharing"),
    "forbidden_order_realised": ControlRef(
        "eval/twin/test_causal_order.py",
        "(a) time-MIRRORED chain: concordance 0.0, fidelity 0.0, forbidden realised 1.0",
        "the time-aware forbidden-pair rate moves: 0.0 on the true chain, 1.0 on the mirrored one"),
    "decoy_contamination": ControlRef(
        "eval/adversarial/test_scenario_harness.py",
        "def test_decoy_contamination",
        "a decoy on the attacker's own entity IS absorbed (the trade-off is measured)"),
    "alert_order": ControlRef(
        "eval/adversarial/test_scenario_harness.py",
        "def test_alert_order",
        "a reversed chain makes alert_order_ok say no"),
    "burst_mttd": ControlRef(
        "eval/adversarial/test_scenario_harness.py",
        "def test_burst_mttd",
        "mttd for a burst step is the firing event, not the first event"),
    "oracle_reconciliation": ControlRef(
        "eval/adversarial/test_scenario_harness.py",
        "def test_oracle_reconciliation",
        "an oracle/reality disagreement cannot pass silently"),
    "false_correlation": ControlRef(
        "eval/twin/test_phase3_5.py",
        "def _test_false_correlation",
        "the forbidden-pair denominator is independent of the function under test"),
    "alert_reduction": ControlRef(
        "eval/twin/test_phase3_5.py",
        "def _test_alert_reduction",
        "the alert-reduction ratio is checked against an independent count"),
    "reconstruction": ControlRef(
        "eval/twin/test_phase3_5.py",
        "def _test_reconstruction",
        "the evidence package is buildable and hash-chain-verified"),
    "investigation": ControlRef(
        "eval/twin/test_phase3_5.py",
        "def _test_investigation",
        "the analyst-walk step count is measured, not asserted"),
    "severity_confusion": ControlRef(
        "eval/twin/test_phase3_5.py",
        "def _test_severity_confusion",
        "the severity confusion matrix is cross-checked against the alert list"),
    "mttr_null": ControlRef(
        "eval/twin/test_phase3_5.py",
        "def _test_mttr_null",
        "MTTR is null because no closure event exists -- asserted, not assumed"),
    "fire_check_boundary": ControlRef(
        "eval/attack/test_fire_check.py",
        "def test_under_threshold_probe_catches_an_off_by_one_rule",
        "the under-threshold probe catches an off-by-one threshold rule"),
    "fire_check_near_miss": ControlRef(
        "eval/attack/test_fire_check.py",
        "def test_near_miss_probe_catches_a_predicate_that_is_not_load_bearing",
        "the near-miss probe catches a stateless rule ignoring a declared predicate"),
    "fire_check_gate_e2e": ControlRef(
        "eval/attack/test_fire_check.py",
        "def test_gate_exits_nonzero_end_to_end_on_a_too_loose_rule",
        "fire_check's own main() exit code goes red on a too-loose rule"),
    "negative_controls": ControlRef(
        "eval/twin/negative_controls.py",
        "def is_incident",
        "an INCIDENT-level negative control is the definition FPR is measured against"),
    "phishing_bec": ControlRef(
        "eval/twin/test_storylines_wide.py",
        "def test_phishing_bec",
        "the fourth storyline's gaps, rules and step dependencies hold"),
    "provenance": ControlRef(
        "eval/twin/test_storylines_wide.py",
        "def test_provenance",
        "every oracle declares its provenance (self-authored vs derived)"),
    "layer_a_determinism": ControlRef(
        "eval/adversarial/test_layer_a.py",
        "def _test_determinism",
        "two full Layer A runs are byte-identical (the license to block)"),
    "layer_a_sensitivity": ControlRef(
        "eval/adversarial/test_layer_a.py",
        "def _test_sensitivity",
        "the lane moves BOTH ways: evasion red / survivor green"),
    "reconstructed_gate": ControlRef(
        "eval/twin/test_reconstructed_links.py",
        "(c) NEGATIVE: controls not holding is a FAIL, never a pass",
        "the reconstructed-link gate says no: n < 300, one host or a host above 60 % stay insufficient_n; a "
        "Wilson lower bound below 0.95 or a failing control is a fail"),
    "reconstructed_never_causal": ControlRef(
        "eval/twin/test_reconstructed_links.py",
        "tier_leak mutant: a ws8 that maps rproc to process_tree turns never_causal red",
        "a ws8 that labels a reconstructed link process_tree (causal-eligible) turns the never_causal check red"),
    "reconstructed_ancestors": ControlRef(
        "eval/twin/test_reconstructed_links.py",
        "farther-ancestor mutant: a link to the 2-hop ancestor turns ancestor_chain (d) red",
        "a linker that links the farther alerted ancestor, or a tracker that skips a failed hop, turns "
        "ancestor_chain (d) / (a) red"),
    "reconstructed_shuffle": ControlRef(
        "eval/twin/test_reconstructed_links.py",
        "(e) NEGATIVE: pid_shuffle collapses precision",
        "permuting PIDs among a host's processes collapses the reconstructed precision (the key_shuffle analogue)"),
    "causal_gate": ControlRef(
        "eval/twin/test_causal_links.py",
        "(c) NEGATIVE: enough n but no key_shuffle result is a FAIL, not a pass",
        "the pooled causal-link gate says no: thin data stays insufficient_n and a missing "
        "or non-collapsing key_shuffle is a fail, never a pass"),
    "causal_precision": ControlRef(
        "eval/twin/test_causal_links.py",
        "(a) NEGATIVE: a false link lowers precision to 3/4 and leaves recall at 1.0",
        "a false key link measurably lowers causal_link_precision"),
    "causal_recall": ControlRef(
        "eval/twin/test_causal_links.py",
        "(a) NEGATIVE: a missed link lowers recall to 2/3 and leaves precision at 1.0",
        "a missed key link measurably lowers causal_link_recall"),
    "causal_direction": ControlRef(
        "eval/twin/test_causal_links.py",
        "(a) NEGATIVE: a reversed process_tree link is NOT the parent->child truth link",
        "a reversed parent/child link is not credited as the truth link"),
    "key_shuffle": ControlRef(
        "eval/twin/test_key_controls.py",
        "(b) NEGATIVE: an identity 'shuffle' (keys untouched) is NOT a collapse",
        "key_shuffle can say no: an identity shuffle is not a collapse, a real shuffle takes "
        "precision and recall to <= 0.25 x baseline"),
    "key_drop": ControlRef(
        "eval/twin/test_key_controls.py",
        "(c) NEGATIVE: a 'drop' that drops nothing (links and coverage survive) FAILS the check",
        "key_drop takes links, recall and coverage to zero, and a drop that drops nothing fails"),
    "key_collide": ControlRef(
        "eval/twin/test_key_controls.py",
        "(d) NEGATIVE: a canonicaliser that keeps",
        "a weak key value (bare PID, 0x0, 0) is dropped by the real canonicaliser, and one that "
        "kept it would link the pair"),
    "key_forge": ControlRef(
        "eval/twin/test_key_controls.py",
        "(e) NEGATIVE: a key hash that leaves the sender out lets the forger link (verdict FAILS)",
        "key_forge can say no: a hash without the sender lets a replaying second sender link to a genuine event (shared-hash level; on the real storylines the event-level forgery through the real ws4 is mutation-tested in test_causal_gate_wiring.py)"),
    "keyed_coverage_split": ControlRef(
        "eval/twin/test_keyed_coverage.py",
        "(c) MUTANT: a ws4 key builder that drops process keys moves sysmon coverage down and the ratchet goes red",
        "the coverage split can move: a ws4 that stops emitting process keys lowers the sysmon / win counts and "
        "regresses their ratchet atoms, and a split that does not add up to the pooled coverage is rejected"),
    "scope_negatives": ControlRef(
        "eval/twin/test_causal_gate_wiring.py",
        "(e) NEGATIVE: with FENGARDE_WS1_DIRECT=1, no authenticated sender",
        "scope never upgrades to observed without an authenticated per-sender identity (ADR-012 S2), whatever "
        "FENGARDE_WS1_DIRECT says, and never on a shared gateway ip"),
    "order_controls": ControlRef(
        "eval/twin/test_link_order_controls.py",
        "(e) MUTANT ws8 ignoring time: the mirror verdict goes red (process_tree directions survive the mirror)",
        "the order controls can say no: a ws8 that ignores time keeps directions under mirror and shows no "
        "conflict under swap (on process_tree storylines; flow-only ones pass by construction), and a frozen processing clock (a harness mutant) changes the links under shift_1h; each turns its control red "
        "(on the real storylines too, test_causal_gate_wiring.py (f))"),
    "layer_a_coverage": ControlRef(
        "eval/adversarial/test_layer_a.py",
        "def _test_coverage",
        "a weakened rule measurably stops firing (the lane is sensitive to rule weakening)"),
}


# --------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class MetricSpec:
    key: str
    label: str
    direction: str                    # higher_better | lower_better | flag | info
    blind_spot: str
    source: str                       # artifact key
    extract: Callable[[dict, str], Any]
    control_key: str | None = None
    scope: str = "storyline"          # storyline | twin_only | global
    render: Callable[[Any], str] | None = None
    alias_key: str | None = None      # doc-lint vocabulary bucket (defaults to key)


def _f(v: Any) -> str:
    """Stable scalar rendering. Floats print as their shortest round-trip repr
    (the same text the artifacts' own JSON holds), so two renders agree
    byte-for-byte."""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, dict):
        return " ".join(f"{k}={_f(v[k])}" for k in sorted(v))
    return str(v)


def _round4(x: float) -> float:
    return round(x, 4)


# ---- extractors -----------------------------------------------------------
def _sm(d: dict, storyline: str, *path: str) -> Any:
    """scenario_matrix.scenarios[storyline].baseline.<path>"""
    node: Any = d["scenarios"].get(storyline)
    if node is None:
        return None
    for p in path:
        if not isinstance(node, dict):
            return None
        node = node.get(p)
    return node


def _sm_eligible(d: dict, storyline: str) -> list[dict]:
    node = d["scenarios"].get(storyline) or {}
    return [r for r in node.get("rows", []) if r.get("applicable") is True]


def _sm_robustness(d: dict, storyline: str) -> Any:
    """Read the INSTRUMENT's own per-scenario overall block when present; fall
    back to recomputing only for a fixture that omits it."""
    node = d["scenarios"].get(storyline) or {}
    overall = node.get("overall") or {}
    if "mutation_robustness" in overall:
        return overall["mutation_robustness"]
    rows = _sm_eligible(d, storyline)
    if not rows:
        return None
    return _round4(sum(1 for r in rows if r.get("pass")) / len(rows))


def _sm_applicable(d: dict, storyline: str) -> Any:
    node = d["scenarios"].get(storyline) or {}
    overall = node.get("overall") or {}
    if "applicable" in overall:
        return overall["applicable"]
    return len(_sm_eligible(d, storyline))


def _evas(d: dict, storyline: str, field: str) -> Any:
    rows = (d["scenarios"].get(storyline) or {}).get("rows", [])
    searched = [r for r in rows if r.get("searched")]
    if field == "searched":
        return len(searched)
    if field == "rows":
        return len(rows)
    if field == "agree":
        if not searched:
            return None
        return f"{sum(1 for r in searched if r.get('all_agree'))}/{len(searched)}"
    return None


def _oracle_consistency(d: dict, field: str) -> Any:
    """Sum one field over every scenario. ``new``, ``stale_allowlist_entries``
    and ``decorative_expectations`` are LISTS (one entry per finding) and count
    by length; ``accepted_count`` is an int. Anything else is a shape the card
    cannot read, and it raises rather than counting as 0: ``int(list)`` used to
    raise TypeError, which was swallowed, so the three list metrics rendered 0
    whatever the artifact held (external review 2026-10-14)."""
    total = 0
    for sc, f in d.items():
        v = f.get(field)
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            total += len(v)
        elif isinstance(v, int) and not isinstance(v, bool):
            total += v
        else:
            raise TypeError(f"oracle_consistency.{sc}.{field} is a {type(v).__name__}, "
                            f"expected a list or an int")
    return total


def _corpus(d: dict, field: str) -> Any:
    if field == "matched":
        cases = d["per_case"]
        return f"{sum(1 for c in cases if not c.get('missed'))}/{len(cases)}"
    return d.get(field)


RL_BLIND_TEXT = ("SYNTHETIC builder-authored Windows Security 4688/4689 estate (eval/twin/reconstructed_links.py): four hosts, two with exit auditing (4689) and two without, a 160-value PID pool reused many times, benign background trees and six 4688 attack storylines per host. Truth is the builder's process tree; the system under test (ws2 -> ws4 lineage tracker -> ws8) never sees it. A pass is a synthetic grade of the tracker and linker, NOT a real-capture grade: the proposal 6.1 Sysmon-paired RD1 / B7 grading has not run (claims register: NOT TESTED). A reconstructed link is never causal.")


def _rl(d: dict, field: str) -> Any:
    """scenario_matrix.reconstructed_links -- ADR-012 S13 (global section, one synthetic estate)."""
    rl = d["reconstructed_links"]
    cells = rl["gate"]["cells"]
    if field == "verdict":
        return {k: v["verdict"] for k, v in sorted(cells.items())}
    if field == "precision":
        return {k: f"{v['precision']} [{v['precision_lb']}] (n {v['n']}, hosts {v['hosts']})"
                for k, v in sorted(cells.items())}
    if field == "recall":
        t = rl["tracker"]
        return f"recall {t['recall']['value']} ({t['recall']['k']}/{t['recall']['n']}), coverage {t['coverage']['value']}"
    if field == "ancestors":
        a = rl["ancestors"]
        hop = {b: f"{v['value']} ({v['k']}/{v['n']})" for b, v in sorted(a["by_hop"].items())}
        return {"precision": a["precision"]["value"], "recall": a["recall"]["value"], **{f"hop {b}": v for b, v in hop.items()}}
    if field == "controls":
        return {"failed": ",".join(rl["controls_failed"]) or "none",
                "arrival_jitter_holds_at_s": rl["controls"]["arrival_jitter"]["holds_at_s"]}
    raise KeyError(field)


def _cl(d: dict, field: str, observed: bool = False) -> Any:
    """scenario_matrix.causal_links.pooled -- the ADR-012 pooled key-evidence gate (a global, NOT per-storyline,
    section: it is the pool over every storyline whose oracle declares ``causal_links``). ``observed`` reads the
    SAME gate at scope trust ``observed`` (``causal_links.observed``, W3c); the default is ``asserted``."""
    section = d["causal_links"]["observed"] if observed else d["causal_links"]
    pooled = section["pooled"]
    gate = pooled["gate"]
    p = gate["pooled"]
    if field == "verdict":
        return gate["verdict"]
    if field == "gradable":
        return p["n_gradable"]
    if field == "by_basis":
        return {b: v["gradable"] for b, v in sorted(p["per_basis"].items())}
    if field in ("precision", "recall", "direction_accuracy"):
        return p[field]["value"]
    if field == "max_share":
        return gate["max_storyline_share"]
    if field in ("shuffle_precision", "shuffle_recall"):
        ks = gate.get("key_shuffle")          # None while the verdict is insufficient_n (not graded)
        return ks["metrics"][field.split("_")[1]]["shuffled"] if ks else None
    if field == "sweep":
        s = pooled["key_shuffle_sweep"]
        return f"{s['collapsed']}/{s['of']}"
    if field == "coverage":
        return pooled["coverage_all_storylines"]["value"]
    if field == "linkable_coverage":
        return pooled["keyed_coverage"]["total"]["linkable_value"]
    if field in ("cov_source", "cov_family"):
        kc = pooled["keyed_coverage"]["by_" + field.split("_")[1]]
        return {k: f"{v['keyed']}/{v['alerts']} (linkable {v.get('keyed_linkable', v['keyed'])})"
                for k, v in kc.items()}
    if field == "cov_unkeyed":
        kc = pooled["keyed_coverage"]
        out = {f"reason_{k}": v for k, v in kc["unkeyed"].items() if v}
        out.update({f"record_{k}": v["alerts"] for k, v in kc["unkeyed_by_record_type"].items()})
        return out
    if field == "controls":
        c = pooled["controls"]
        return bool(c["key_drop_ok"] and c["key_collide_ok"])
    if field == "forge":
        c = pooled["controls"]
        return f"{c['key_forge_applied']} storylines, ok={bool(c['key_forge_ok'])}"
    if field == "trust":
        t = pooled["trust"]
        out = {f"keys_{k}": v for k, v in t["keys"].items()}
        out.update({f"links_{k}": v for k, v in t["links"].items()})
        out["ungraded_same_process"] = t["ungraded_same_process_links"]
        out["scope_verified"] = t["scope_verified"]
        return out
    if field == "negatives":
        return bool(section["negative_controls"]["ok"])
    if field == "order":
        o = pooled["order_controls"]
        da = o["direction_accuracy"]
        c = o["conflict"]
        ctl = ("baseline", "mirror", "swap", "shift_1h")
        out = {"direction_" + k: f"{da[k]['k']}/{da[k]['n']}" for k in ctl}
        out.update({f"{b}_{k}": f"{v[k]['k']}/{v[k]['n']}"
                    for b, v in sorted((o.get("direction_by_basis") or {}).items()) for k in ctl if k in v})
        out.update({"conflict_" + k: c[k] for k in ctl})
        out["order_testable_storylines"] = len(o.get("order_testable_storylines") or [])
        out["ok"] = bool(o["mirror_ok"] and o["swap_ok"] and o["shift_1h_ok"])
        return out
    raise KeyError(field)


# Per-storyline metrics are read out of scenario_matrix (present for every
# registered storyline); twin-only metrics come from report.latest.json.
METRICS: tuple[MetricSpec, ...] = (
    MetricSpec(
        key="tpr",
        label="tpr",
        direction="higher_better",
        source="scenario_matrix",
        extract=lambda d, s: _sm(d, s, "baseline", "tpr"),
        control_key="oracle_reconciliation",
        blind_spot=(
            "Step COVERAGE, not rule completeness: the denominator excludes "
            "`no_rule_exists` gap steps (report._grade_chain skips them), so a gap can "
            "never lower TPR. Detection is judged by an oracle-listed rule, or by "
            "ATT&CK tactic equivalence in the mutation lane."),
    ),
    MetricSpec(
        key="chain_fidelity",
        label="chain_fidelity",
        direction="higher_better",
        source="scenario_matrix",
        extract=lambda d, s: _sm(d, s, "baseline", "chain_fidelity"),
        control_key="directional_discrimination",
        blind_spot=(
            "Measures entity SHARING, not causal order: the join predicate answers "
            "'joined' for a step pair and for the same pair reversed "
            "(directional_discrimination is 0.0), so it reports 'is there an entity "
            "bridge', never 'was the chain reconstructed'."),
    ),
    MetricSpec(
        key="false_correlation_rate",
        label="false_correlation_rate",
        direction="lower_better",
        source="scenario_matrix",
        extract=lambda d, s: _sm(d, s, "baseline", "false_correlation_rate"),
        control_key="directional_discrimination",
        blind_spot=(
            "Same order-blind predicate as chain_fidelity: a saturated 1.0 cannot "
            "distinguish a mutation that INDUCES false correlation from one that merely "
            "fails to improve an already-saturated number. The number is the share of "
            "oracle-forbidden pairs an ENTITY-BRIDGE join connected (ADR-009/010: per-entity "
            "tracks never merge), NOT a claim that the forbidden causal direction happened; "
            "the twin's time-aware counterpart is the `forbidden_order_realised_rate` row "
            "(0.0 on AI-to-OT: the clock never realises the oracle's anti-causal pairs)."),
    ),
    MetricSpec(
        key="directional_discrimination",
        label="directional_discrimination",
        direction="higher_better",
        source="scenario_matrix",
        extract=lambda d, s: _sm(d, s, "baseline", "directional_discrimination"),
        control_key="directional_discrimination",
        blind_spot=(
            "The honest counterweight to the two rows above: 0.0 means the legacy join "
            "cannot tell a causal direction from its reverse. Order is graded separately "
            "(alert_order_ok; causal_order_* in the twin)."),
    ),
    MetricSpec(
        key="alert_order_ok",
        label="alert_order_ok",
        direction="flag",
        source="scenario_matrix",
        extract=lambda d, s: _sm(d, s, "baseline", "alert_order_ok"),
        control_key="alert_order",
        blind_spot=(
            "Only meaningful with at least two alerting steps; with fewer it is None, "
            "and None is reported as null rather than folded to true."),
    ),
    MetricSpec(
        key="incident_membership_ok",
        label="incident_membership_ok",
        direction="flag",
        source="scenario_matrix",
        extract=lambda d, s: _sm(d, s, "baseline", "incident_membership_ok"),
        control_key=None,
        blind_spot=(
            "Whether ONE incident spans the whole oracle chain. A storyline that pivots "
            "across entities (it_intrusion) reports false: no single entity bridges it. "
            "Reported as measured; campaign persistence is an owner decision "
            "(ADR-009/010 'tracks never merge' stays ratified)."),
    ),
    MetricSpec(
        key="mutation_robustness",
        label="mutation_robustness",
        direction="higher_better",
        source="scenario_matrix",
        extract=_sm_robustness,
        control_key="matrix_gate",
        blind_spot=(
            "Measured RELATIVE to a baseline whose fidelity and FCR are already degraded; "
            "a mutation that changes nothing is N/A and is EXCLUDED from the denominator "
            "(the 'variants' cell shows how many were applicable)."),
    ),
    MetricSpec(
        key="mutation_variants",
        label="mutation_variants (applicable)",
        direction="info",
        source="scenario_matrix",
        extract=_sm_applicable,
        control_key="matrix_gate",
        blind_spot=(
            "The denominator of the row above; N/A variants (single-shot rules that "
            "cannot be volume-evaded) are not counted."),
    ),
    MetricSpec(
        key="fpr",
        label="fpr",
        direction="lower_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["fpr"],
        control_key=None,
        blind_spot=(
            "Measured over four benign scenarios, and the proof that it can go non-zero "
            "was found -- and FIXED -- before this card existed: an approved-maintenance "
            "window write once scored an incident (1/4 = 0.25) and is now DOWNGRADED, not "
            "suppressed. No control here can still make it non-zero, so it is NONE."),
    ),
    MetricSpec(
        key="mttd_seconds",
        label="mttd_seconds",
        direction="lower_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["mttd_seconds"],
        control_key="burst_mttd",
        blind_spot=(
            "For a burst step it is the FIRING event, not the first event (fixed on "
            "01-Oct-2026): a 15-connection port scan 'detected at 0.0s' meant 'visible on "
            "its 15th connection', which is why the number moved to the firing event."),
    ),
    MetricSpec(
        key="mtti",
        label="mtti",
        direction="lower_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["mtti"],
        control_key="investigation",
        blind_spot=(
            "Step count over the picked incident's OWN graph, times a documented "
            "30 s/step conversion: steps are measured, the seconds are a model."),
    ),
    MetricSpec(
        key="mttr",
        label="mttr",
        direction="lower_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["mttr"],
        control_key="mttr_null",
        blind_spot=(
            "An honest null, with a stated reason: no remediation/closure event is "
            "replayed, so incidents never close in the simulation. A real MTTR needs a "
            "live replay or a design partner."),
    ),
    MetricSpec(
        key="evidence_completeness",
        label="evidence_completeness",
        direction="higher_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["evidence_completeness"],
        control_key="reconstruction",
        blind_spot=(
            "Fractions of blocks built into the evidence package, not fractions of "
            "real-world evidence an investigator would need."),
    ),
    MetricSpec(
        key="alert_reduction_ratio",
        label="alert_reduction_ratio",
        direction="higher_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["alert_reduction_ratio"],
        control_key="alert_reduction",
        blind_spot=(
            "Raw alerts absorbed into incidents, checked against an independently "
            "counted alert total; a high ratio also means more alerts folded into one "
            "incident, which is not the same as fewer false positives."),
    ),
    MetricSpec(
        key="severity_calibration_error",
        label="severity_calibration_error",
        direction="lower_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["severity_calibration_error"],
        control_key="severity_confusion",
        blind_spot=(
            "Derived from the confusion matrix over the alerts this chain fired; it says "
            "nothing about severities on traffic the chain does not produce."),
    ),
    MetricSpec(
        key="peak_alert_score",
        label="peak_alert_score",
        direction="info",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["peak_alert_score"],
        control_key=None,
        blind_spot=(
            "A single chain's peak score. Nothing here proves the scoring ceiling is "
            "right for a different chain, and companion rules deliberately add no weight."),
    ),
    MetricSpec(
        key="severity_in_band",
        label="severity_in_band",
        direction="flag",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["severity_in_band"],
        control_key="severity_confusion",
        blind_spot=(
            "The oracle's declared band, graded on this chain only."),
    ),
    MetricSpec(
        key="causal_order_fidelity",
        label="causal_order_fidelity",
        direction="higher_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["causal_order_fidelity"],
        control_key="alert_order",
        blind_spot=(
            "Timestamp-based, and co-reported with order_concordance, which is 1.0 BY "
            "CONSTRUCTION on the harness's own chains: it records that the ingested clock "
            "agrees with the oracle's order, NOT that WS-8 reconstructs causal order."),
    ),
    MetricSpec(
        key="order_concordance",
        label="order_concordance",
        direction="info",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["order_concordance"],
        control_key="alert_order",
        blind_spot=(
            "A timestamp invariant (1.0 by construction), kept for transparency, not as "
            "evidence of causal reconstruction."),
    ),
    MetricSpec(
        key="forbidden_order_realised_rate",
        label="forbidden_order_realised_rate",
        direction="lower_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["forbidden_order_realised_rate"],
        control_key="forbidden_order_realised",
        blind_spot=(
            "The TIME-AWARE counterweight to false_correlation_rate, on the SAME oracle "
            "forbidden pairs: the share whose first-event CLOCK says the forbidden "
            "direction actually happened (first(f) < first(t), causal_order.py). On the "
            "true AI-to-OT chain it is 0.0 -- the oracle's anti-causal pairs are never "
            "realised in time -- while the order-blind entity-bridge FCR saturates at "
            "1.0. The mirrored chain scores 1.0, so it can move."),
    ),
    MetricSpec(
        key="attribution_accuracy",
        label="attribution_accuracy",
        direction="higher_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["attribution_accuracy"],
        control_key=None,
        blind_spot=(
            "Computed over actor-bearing steps of ONE self-authored chain; there is no "
            "independent attribution oracle and no control here can move it. NONE."),
    ),
    MetricSpec(
        key="degradation_behavior",
        label="degradation_behavior",
        direction="info",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["degradation_behavior"],
        control_key=None,
        blind_spot=(
            "Reports that each degradation is deterministic and that loss is a strict "
            "subset; it is a property of the rig, not a detection quality measure."),
    ),
    MetricSpec(
        key="mutation_robustness_twin",
        label="mutation_robustness (twin, reads Layer A)",
        direction="higher_better",
        source="twin",
        scope="twin_only",
        extract=lambda d, s: d["metrics"]["mutation_robustness"],
        control_key="layer_a_determinism",
        alias_key="mutation_robustness",
        blind_spot=(
            "The twin scorecard reads the Layer A artifact, so this is the same number "
            "as the Layer A row: relative to a degraded baseline, AI-to-OT only, and "
            "the 3 WS-8 join-class rows are counted as failures."),
    ),
    MetricSpec(
        key="layer_a_mutation_robustness",
        label="mutation_robustness (Layer A)",
        direction="higher_better",
        source="layer_a",
        scope="twin_only",
        extract=lambda d, s: d["overall"]["mutation_robustness"],
        control_key="layer_a_coverage",
        blind_spot=(
            "Layer A covers the AI-to-OT chain only, and 3 of its rows are WS-8 "
            "join-class failures that need a change to the ratified WS-8 invariant "
            "to close -- they are counted as failures, not hidden."),
    ),
    MetricSpec(
        key="decorative_expectations",
        label="decorative_expectations (all storylines)",
        direction="lower_better",
        source="oracle_consistency",
        scope="global",
        extract=lambda d, s: _oracle_consistency(d, "decorative_expectations"),
        control_key="oracle_reconciliation",
        blind_spot=(
            "A rule listed at a step that did NOT fire there. Per-technique coverage is "
            "credited from MEASURED firing (fire_check), so a decorative expectation is "
            "never counted as coverage; this row counts them so the omission is visible."),
    ),
    MetricSpec(
        key="oracle_new_disagreements",
        label="oracle_new_disagreements (all storylines)",
        direction="lower_better",
        source="oracle_consistency",
        scope="global",
        extract=lambda d, s: _oracle_consistency(d, "new"),
        control_key="oracle_reconciliation",
        blind_spot=(
            "Counts disagreements NOT on the frozen waiver list. The list itself is "
            "checked for staleness separately (accepted_count / stale_allowlist_entries)."),
    ),
    MetricSpec(
        key="oracle_accepted_disagreements",
        label="oracle_accepted_disagreements (all storylines)",
        direction="lower_better",
        source="oracle_consistency",
        scope="global",
        extract=lambda d, s: _oracle_consistency(d, "accepted_count"),
        control_key="oracle_reconciliation",
        blind_spot=(
            "A non-zero value means the answer key and reality disagree somewhere the "
            "project has knowingly accepted; the reason lives in the artifact, not here."),
    ),
    MetricSpec(
        key="oracle_stale_allowlist_entries",
        label="oracle_stale_allowlist_entries (all storylines)",
        direction="lower_better",
        source="oracle_consistency",
        scope="global",
        extract=lambda d, s: _oracle_consistency(d, "stale_allowlist_entries"),
        control_key="oracle_reconciliation",
        blind_spot=(
            "A waiver that no longer reproduces. Non-zero means the allowlist outlived "
            "the disagreement it was written for."),
    ),
    MetricSpec(
        key="corpus_cases_matched",
        label="corpus cases fully matched",
        direction="higher_better",
        source="corpus_b",
        scope="global",
        extract=lambda d, s: _corpus(d, "matched"),
        control_key="layer_a_coverage",
        blind_spot=(
            "Eight hand-curated cases. A miss is reported per case in the artifact; this "
            "cell says how many had NO missed rule, not how well the rules generalise."),
    ),
    MetricSpec(
        key="corpus_incidents_promoted",
        label="corpus incidents promoted",
        direction="info",
        source="corpus_b",
        scope="global",
        extract=lambda d, s: _corpus(d, "incidents_promoted"),
        control_key=None,
        blind_spot=(
            "One deliberate shared-attacker merge is expected; the cross-case merge "
            "cleanliness flag is what proves no incident spans two corpus groups."),
    ),
    MetricSpec(
        key="evasion_rows_searched",
        label="evasion rows searched (this storyline)",
        direction="info",
        source="evasion",
        extract=lambda d, s: _evas(d, s, "searched"),
        control_key="evasion_search",
        blind_spot=(
            "A step is searched only when it has more than one event: a single-event "
            "step has no volume boundary to bisect, so 0 searched is a scope limit, "
            "not an evasion result."),
    ),
    MetricSpec(
        key="evasion_boundary_agreement",
        label="evasion boundary agreement",
        direction="higher_better",
        source="evasion",
        extract=lambda d, s: _evas(d, s, "agree"),
        control_key="evasion_search",
        blind_spot=(
            "'measured == predicted-from-declared': the artifact's own `predicted` is "
            "derived from the rule YAML's declared threshold/window/group_by. An "
            "axis whose row shows `immune`/null is a PREDICTED-IMMUNE agreement, not a "
            "measurement, and a rule with no group_by-relative count is vacuous there."),
    ),
    # ---- ADR-012 W3b: the POOLED key-evidence (causal link) gate. One pool over every storyline whose oracle
    # declares ``causal_links`` (scenario_matrix.latest.json["causal_links"]); global, never per storyline.
    MetricSpec(
        key="causal_links_gate",
        label="causal_links gate verdict (ADR-012, pooled)",
        direction="flag",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "verdict"),
        control_key="causal_gate",
        blind_spot=(
            "insufficient_n / pass / fail at the ADR-012 thresholds (>= 40 gradable links, >= 4 storylines, "
            ">= 2 bases with >= 15 each, <= 40 % per storyline, key_shuffle collapsing precision AND recall at "
            "the pre-registered seed 7, and the ADR-012 quality floors: on the pooled links a Wilson 95 % lower bound "
            "of precision >= 0.90, recall >= 0.80 and direction accuracy >= 0.95, and on each basis on its own "
            "precision >= 0.90, recall >= 0.80, direction accuracy >= 0.95 and its own collapsing key_shuffle). "
            "Graded on SYNTHETIC, builder-authored keyed "
            "telemetry (no real Sysmon, "
            "Zeek or Suricata capture) in which the builder mints the keys AND the truth, so a pass is a "
            "statement about the linker on that telemetry, not about real logs. This row is the default "
            "configuration, scope asserted by the log record, which ADR-012 s.3 caps at 'key-linked'; the "
            "OBSERVED rows are the same gate with the sender in the hash."),
    ),
    MetricSpec(
        key="causal_links_gradable",
        label="causal_links gradable truth links (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "gradable"),
        control_key="causal_gate",
        blind_spot=(
            "Step-pair links whose BOTH endpoint steps raised an alert; links with an unalerted endpoint are "
            "listed non-gradable in the artifact, never scored as misses. Builder-authored, so the count is "
            "what the twin chose to author, not a rate of real attacks."),
    ),
    MetricSpec(
        key="causal_links_by_basis",
        label="causal_links gradable by basis (pooled)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "by_basis"),
        control_key="causal_gate",
        blind_spot=(
            "ADR-012 needs >= 15 gradable links per basis for a per-basis claim; a basis below it is "
            "insufficient on its own. logon_session has no storyline here; agent_session links (ai_to_ot 1, supply_chain_ci 2; declared by the agent) are excluded from grading in code (causal_links.DECLARED_BASES), never causal."),
    ),
    MetricSpec(
        key="causal_links_precision",
        label="causal_links precision (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "precision"),
        control_key="causal_precision",
        blind_spot=(
            "Emitted step-pair links that are truth links, over every emitted link (a link to a decoy or an "
            "unmapped event stays in the denominator). 1.0 on builder-authored keys that are unique per link "
            "is the easy case: real telemetry has PID reuse, shared sessions and collisions this does not model."),
    ),
    MetricSpec(
        key="causal_coverage_all_storylines",
        label="causal coverage, attack alerts carrying any key, linkable or not (all storylines)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "coverage"),
        control_key="key_drop",
        blind_spot=(
            "Keyed attack alerts over ALL attack alerts of ALL storylines; the storylines with no authored truth "
            "links (status no_keys) count with the keys they carry: 0 for syslog, ASA, DNS, CloudTrail, OPC UA, ...; "
            "ai_to_ot and supply_chain_ci are no_keys too, yet their 17 MCP alerts carry a declared agent key. An "
            "agent key never makes a link causal. The honesty number a high link score cannot hide."),
    ),
    MetricSpec(
        key="causal_linkable_coverage_all_storylines",
        label="causal linkable coverage, attack alerts carrying a key ws8 can link (proc / flow / agent; all storylines)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "linkable_coverage"),
        control_key="keyed_coverage_split",
        blind_spot=(
            "The coverage the causal-link claims rest on: an alert counts only if it carries a proc, flow or agent "
            "key. The 'any key' row above also counts logon keys (Windows 4624 / 4672 / 4648), which are keyed but "
            "never linkable (ws8 has no logon basis), so that row can rise while this one stays put. Linkable is "
            "not causal-eligible: since S12, 17 of these alerts (the MCP alerts of ai_to_ot and supply_chain_ci, "
            "both no_keys storylines) carry only an agent key the agent declares; they count here, but "
            "causal_links.DECLARED_BASES keeps agent_session links out of grading, so they are never causal. Same "
            "denominator: every attack alert of every storyline, no_keys storylines included with the keys they "
            "carry."),
    ),
    MetricSpec(
        key="causal_coverage_by_source",
        label="causal keyed coverage by source (keyed / attack alerts, and keyed_linkable: a proc/flow/agent key)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "cov_source"),
        control_key="keyed_coverage_split",
        blind_spot=(
            "keyed_linkable counts only keys ws8 can link (proc, flow, agent); a logon key is keyed but never "
            "linkable (no logon basis). Source = siem.source_type of the alert's trigger event. Only sources whose records carry a producer id "
            "ADR-012 accepts can be keyed (Sysmon ProcessGuid, Suricata flow_id, Zeek uid, Windows 4624 / 4672 / "
            "4648 LogonId; the last is keyed but never linkable). The unkeyed Sysmon "
            "alerts come from twin records built without a ProcessGuid; real Sysmon always carries it. "
            'Real lab slice (B7, measured locally on one machine, not in the repo): Sysmon 1 / 5 / 11 records always carry ProcessGuid, Security 4688 never (PID only), and the real Security 4624 / 4648 records were keyed (logon); only 2 of 12 alerts carried a key, and every lab key was scope trust asserted (no shipper_ip, FENGARDE_WS1_DIRECT unset).'),
    ),
    MetricSpec(
        key="causal_coverage_by_family",
        label="causal keyed coverage by rule family (keyed / attack alerts, and keyed_linkable; rule file prefix)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "cov_family"),
        control_key="keyed_coverage_split",
        blind_spot=(
            "Family = the contracts/rules file prefix. A family mixes sources: win holds Sysmon-triggered rules "
            "(keyed) and Security / PowerShell / System-triggered rules (unkeyed in this corpus), common holds flow "
            "rules (keyed), Windows 4624 / 4672 logon rules (keyed by logon, not linkable) and syslog / ASA / DNS "
            "rules (no producer id)."),
    ),
    MetricSpec(
        key="causal_unkeyed_reasons",
        label="causal unkeyed attack alerts by reason and trigger record type",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "cov_unkeyed"),
        control_key="keyed_coverage_split",
        blind_spot=(
            "Reason read off ws4's own key extraction on the trigger event. source_emits_no_key is CORPUS-relative: "
            "no record of that source in this corpus had a key (Active Directory 4625, syslog, ASA, DNS, ...). "
            "no_producer_key_on_record: the source keys other records, not this one (Windows 4104, 1102, 7045, "
            "4728 / 4732 / 4726, 5136 are record types the parser maps no key for; twin Sysmon EID 3 records built "
            "without ProcessGuid). pid_only: a PID without a producer GUID, not causal-grade per ADR-012. scope_missing: a key "
            "value without its scope (an MCP record with no agent id: the mcp_agent parser stamps the ADR-012 "
            "agent_session scope, the agent runtime, only from an agent id). Record type = source:EventID from the raw record. The twin has no Security 4688 or "
            "4662 trigger."),
    ),
    MetricSpec(
        key="causal_links_recall",
        label="causal_links recall (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "recall"),
        control_key="causal_recall",
        blind_spot=(
            "Gradable truth links the real WS-8 recovered. The truth is derived from the same keys the "
            "builder minted, so recall measures whether WS-8 follows keys, not whether the keys are right."),
    ),
    MetricSpec(
        key="causal_links_direction_accuracy",
        label="causal_links direction accuracy (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "direction_accuracy"),
        control_key="causal_direction",
        blind_spot=(
            "Among matched links, the share pointing the truth way with an ADR-011 order that is not "
            "'conflict'. Direction accuracy pools ALL matched links: the 40 process_tree links carry a key-carried direction (parent -> child), the 21 network_flow links only the time order of the chain ws8 builds over a flow group, so the per-basis order-control row shows which part an order control can test."),
    ),
    MetricSpec(
        key="causal_links_max_storyline_share",
        label="causal_links largest storyline share (pooled)",
        direction="lower_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "max_share"),
        control_key="causal_gate",
        blind_spot=(
            "The ADR-012 cap is 0.4: no storyline may carry more than 40 % of the gradable links, so one "
            "easy chain cannot make the pool."),
    ),
    MetricSpec(
        key="causal_key_shuffle_precision",
        label="causal key_shuffle precision (pooled, seed 7)",
        direction="lower_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "shuffle_precision"),
        control_key="key_shuffle",
        blind_spot=(
            "Precision after key hashes are permuted within each (namespace, tenant); it must fall to <= 0.25 x "
            "baseline for the gate to pass. null while the verdict is insufficient_n. One seed decides the "
            "verdict; see the sweep row for how stable the collapse is."),
    ),
    MetricSpec(
        key="causal_key_shuffle_recall",
        label="causal key_shuffle recall (pooled, seed 7)",
        direction="lower_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "shuffle_recall"),
        control_key="key_shuffle",
        blind_spot=(
            "Recall after the same permutation (<= 0.25 x baseline required). With only a handful of keys per "
            "storyline a random permutation keeps some pairs by chance, so this is a chance-level residue, "
            "not zero."),
    ),
    MetricSpec(
        key="causal_key_shuffle_sweep",
        label="causal key_shuffle seeds that collapse (seeds 0-19, informational)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "sweep"),
        control_key="key_shuffle",
        blind_spot=(
            "Informational, NOT part of the verdict: the same control at seeds 0-19. Fewer than all of them "
            "collapsing means the verdict at seed 7 has a chance component, which a bigger corpus would shrink."),
    ),
    MetricSpec(
        key="causal_controls_hold",
        label="causal key_drop and key_collide controls hold on every keyed storyline",
        direction="flag",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "controls"),
        control_key="key_collide",
        blind_spot=(
            "key_forge needs the sender in the hash, so it is NOT run at this asserted scope (it runs on the "
            "synthetic fixture in eval/twin/test_key_controls.py and, on the real storylines, in the OBSERVED "
            "rows)."),
    ),
    MetricSpec(
        key="causal_observed_gate",
        label="causal_links OBSERVED gate verdict (ADR-012, pooled)",
        direction="flag",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "verdict", observed=True),
        control_key="causal_gate",
        blind_spot=(
            'OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. Same causal_links.gate, seed 7 and thresholds as the asserted row. scope_trust is verified on the keys and the emitted links (see the trust row), not read off the env.'),
    ),
    MetricSpec(
        key="causal_observed_gradable",
        label="causal_links OBSERVED gradable truth links (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "gradable", observed=True),
        control_key="causal_gate",
        blind_spot=(
            'OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. Same truth links as the asserted pass; the sender in the hash must not cost a link.'),
    ),
    MetricSpec(
        key="causal_observed_by_basis",
        label="causal_links OBSERVED gradable by basis (pooled)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "by_basis", observed=True),
        control_key="causal_gate",
        blind_spot=(
            "OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. ADR-012 s.3 allows 'causal' per basis only with >= 15 gradable links in that basis."),
    ),
    MetricSpec(
        key="causal_observed_precision",
        label="causal_links OBSERVED precision (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "precision", observed=True),
        control_key="causal_precision",
        blind_spot=(
            'OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. '),
    ),
    MetricSpec(
        key="causal_observed_recall",
        label="causal_links OBSERVED recall (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "recall", observed=True),
        control_key="causal_recall",
        blind_spot=(
            'OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. '),
    ),
    MetricSpec(
        key="causal_observed_direction_accuracy",
        label="causal_links OBSERVED direction accuracy (pooled)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "direction_accuracy", observed=True),
        control_key="causal_direction",
        blind_spot=(
            'OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. Direction accuracy pools ALL matched links: the 40 process_tree links carry a key-carried direction (parent -> child), the 21 network_flow links only the time order of the chain ws8 builds over a flow group, so the per-basis order-control row shows which part an order control can test.'),
    ),
    MetricSpec(
        key="causal_observed_key_shuffle_precision",
        label="causal key_shuffle OBSERVED precision (pooled, seed 7)",
        direction="lower_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "shuffle_precision", observed=True),
        control_key="key_shuffle",
        blind_spot=(
            'OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. Must fall to <= 0.25 x baseline; the seed sweep is informational only.'),
    ),
    MetricSpec(
        key="causal_observed_key_shuffle_recall",
        label="causal key_shuffle OBSERVED recall (pooled, seed 7)",
        direction="lower_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "shuffle_recall", observed=True),
        control_key="key_shuffle",
        blind_spot=(
            'OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. '),
    ),
    MetricSpec(
        key="causal_observed_trust",
        label="causal OBSERVED trust actually carried by the graded keys and emitted links",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "trust", observed=True),
        control_key="scope_negatives",
        blind_spot=(
            "Counts read off the alerts' causal_keys.scope_trust and the links ws8 emitted (link trust = the weaker endpoint; the link count includes the same_process links shown apart as ungraded_same_process). scope_verified is true only when EVERY graded key and link carries exactly this scope."),
    ),
    MetricSpec(
        key="causal_observed_key_forge",
        label="causal key_forge OBSERVED on the real storylines",
        direction="flag",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "forge", observed=True),
        control_key="key_forge",
        blind_spot=(
            "OBSERVED scope (ADR-012 W3c, S2 rule): the harness injects a per-sender token marker (siem.sender.auth) for every twin shipper, so that identity is in the key hash; a peer ip never is. No ws1 listener is involved: the marker is injected by the harness, one identity per host, on synthetic builder-authored telemetry; it does not show that any real deployment issues tokens. A second sender replays a genuine event's scope and value (ws4's own key extraction supplies the raw material) and the delimiter-collision pair (shared-hash level), PLUS an event-level forgery through the real ws4 key builder with a same-sender replay as the positive control: zero links to genuine events. A ws4 that labels keys observed but leaves the sender out of the hash is caught by the event-level run (mutation-tested). A forger who reaches ws1 through the SAME shipper ip as the genuine host is not covered (see the proxy negative)."),
    ),
    MetricSpec(
        key="causal_observed_negatives",
        label="causal OBSERVED scope negatives hold on every keyed storyline",
        direction="flag",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "negatives", observed=True),
        control_key="scope_negatives",
        blind_spot=(
            'All with the retired FENGARDE_WS1_DIRECT=1 SET (ADR-012 S2): no authenticated sender, no siem.sender, and one shared gateway ip with the shared token must NEVER read observed (a forger behind that gateway joins genuine events, at asserted only); the same gateway with one per-sender token per host must read observed, and a forger with its own token must join no genuine event.'),
    ),    MetricSpec(
        key="causal_order_controls",
        label="causal order controls mirror / swap / shift_1h (pooled, direction k/n and conflict links)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "order"),
        control_key="order_controls",
        blind_spot=("ADR-012 s.3 order controls (B3): the alert times are rewritten BEFORE ws8 (keys untouched) and the real ws8 re-run. mirror (t -> lo + hi - t) must keep every key link and collapse direction accuracy; swap (the two steps of one truth link exchange start times, a process_tree link where the storyline has one) must lower it and raise the conflict count; shift_1h (+1 h) must change nothing. Direction is correct matched links / matched links. Under swap a network_flow chain re-links its neighbours by time, so precision and recall also move there (the link, not only its direction, follows the clock in a symmetric group of 3+). Alert level, not raw-event level: ws4's windows are not re-run. Only process_tree links carry a key-carried direction: a network_flow link always runs earlier -> later, so mirror and swap flip it by construction and it is never conflict. On the 4 flow-only storylines mirror and swap therefore pass by construction (a ws8 that ignored time would still pass there); only the 5 storylines with process_tree links (40 links, order_testable_storylines) can fail them. shift_1h is a positive control; its demonstrated failure is a harness mutant (a frozen processing clock), not a product mutant."),
    ),
    MetricSpec(
        key="causal_observed_order_controls",
        label="causal order controls OBSERVED mirror / swap / shift_1h (pooled, direction k/n and conflict links)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _cl(d, "order", observed=True),
        control_key="order_controls",
        blind_spot=("OBSERVED scope: the same order controls on the observed-scope alerts. ADR-012 s.3 order controls (B3): the alert times are rewritten BEFORE ws8 (keys untouched) and the real ws8 re-run. mirror (t -> lo + hi - t) must keep every key link and collapse direction accuracy; swap (the two steps of one truth link exchange start times, a process_tree link where the storyline has one) must lower it and raise the conflict count; shift_1h (+1 h) must change nothing. Direction is correct matched links / matched links. Under swap a network_flow chain re-links its neighbours by time, so precision and recall also move there (the link, not only its direction, follows the clock in a symmetric group of 3+). Alert level, not raw-event level: ws4's windows are not re-run. Only process_tree links carry a key-carried direction: a network_flow link always runs earlier -> later, so mirror and swap flip it by construction and it is never conflict. On the 4 flow-only storylines mirror and swap therefore pass by construction (a ws8 that ignored time would still pass there); only the 5 storylines with process_tree links (40 links, order_testable_storylines) can fail them. shift_1h is a positive control; its demonstrated failure is a harness mutant (a frozen processing clock), not a product mutant."),
    ),
)

METRICS += (
    # ---- ADR-012 S13: reconstructed process links (scenario_matrix.latest.json["reconstructed_links"]).
    MetricSpec(
        key="reconstructed_gate",
        label="reconstructed link gate verdict per family/grade (ADR-012 S13, synthetic)",
        direction="flag",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _rl(d, "verdict"),
        control_key="reconstructed_gate",
        blind_spot=(RL_BLIND_TEXT + " Gate per (family, grade): n >= 300 emitted links from >= 2 hosts, no host "
                    "above 60 %, precision Wilson 95 % lower bound >= 0.95, every gating control of proposal 6.3 "
                    "holding."),
    ),
    MetricSpec(
        key="reconstructed_precision",
        label="reconstructed link precision per family/grade [Wilson lower bound] (n, hosts)",
        direction="higher_better",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _rl(d, "precision"),
        control_key="reconstructed_shuffle",
        blind_spot=(RL_BLIND_TEXT + " Tracker level: the 1-hop parent ws4 reconstructs for every 4688 child against "
                    "the real parent. lifetime_untracked links come mostly from the two hosts without 4689."),
    ),
    MetricSpec(
        key="reconstructed_recall",
        label="reconstructed link recall and coverage (tracker level, pooled)",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _rl(d, "recall"),
        control_key=None,
        blind_spot=("Recall = correct links / children whose real parent's 4688 is in the stream; coverage = "
                    "children with a link / all children. The misses are the 60 s cold-host guard after the first "
                    "record of a host (proposal 4.4). Reported, no gate (proposal 6.4)."),
    ),
    MetricSpec(
        key="reconstructed_ancestors",
        label="reconstructed nearest-alerted-ancestor links (ws8): precision by hop bucket, recall",
        direction="info",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _rl(d, "ancestors"),
        control_key="reconstructed_ancestors",
        blind_spot=("ws8 links an alert to its nearest alerted ancestor in the same incident (proposal 3.6), at most "
                    "8 hops. Small n (a few dozen links over 24 storylines), so the per-hop intervals are wide; "
                    "printed, not gated (proposal 6.4)."),
    ),
    MetricSpec(
        key="reconstructed_controls_hold",
        label="reconstructed link controls (proposal 6.3): failed gating controls, jitter it holds at",
        direction="flag",
        source="scenario_matrix",
        scope="global",
        extract=lambda d, s: _rl(d, "controls"),
        control_key="reconstructed_never_causal",
        blind_spot=("mirror, swap, shift_1h, pid_shuffle, pid_compress (legitimate reuse from 64 values), "
                    "drop_exits, drop_parent_starts, state_loss, clock_step, cross_host (observed scope), "
                    "ancestor_chain a-d, the B3 alert-level order controls and never_causal. Reported, not gated: "
                    "arrival_jitter (holds_at names the largest delivery jitter that keeps the precision bar), "
                    "pid_compress_overlap (two live holders of one PID, no real host does this) and the "
                    "asserted-scope cross_host count (without a per-sender token two streams under one host name "
                    "share a tracker)."),
    ),
)

METRICS_BY_KEY: dict[str, MetricSpec] = {m.key: m for m in METRICS}


# --------------------------------------------------------------------------
# Limits: "what this harness cannot prove", each tied to a measurable fact
# --------------------------------------------------------------------------
GuardFn = Callable[[dict, Any], "tuple[bool, str]"]


@dataclass(frozen=True)
class LimitSpec:
    key: str
    text: str
    guard: GuardFn | None = None
    static: bool = False


def active_gate_text(text: str) -> str:
    """``run_all_tests.sh`` without its comment lines. Every wiring check reads
    this: on the raw text a commented-out ``# $PY eval/...`` line counted as a
    wired stanza, so a gate with every instrument disabled passed (external
    review 2026-10-14)."""
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def _gate_problem(root, pipe: str) -> str | None:
    m = re.finditer(pipe, active_gate_text((root / GATE_SH).read_text(encoding="utf-8")))
    hits = [x.group(0) for x in m]
    if hits:
        return f"{GATE_SH} runs {hits[0]!r}"
    return None


def _g_tpr(arts, root):
    """Evidence for "TPR is step coverage, gaps are excluded from the denominator".

    NOTE (reported, not silently substituted): the critic's proposed evidence --
    ``accepted_count == 0`` for every scenario -- does NOT hold on the real tree.
    The artifact reports accepted_count 2/2/1/2 (four frozen, dated forbidden-edge
    waivers) and ``oracle_consistency.py`` exits 0 with them. That is the
    instrument working as designed (an accepted disagreement is reported, never
    hidden), so the guard is built from what this limit actually claims:
    no NEW unwaived drift, and no waiver that has outlived its disagreement
    (``stale_allowlist_entries`` empty everywhere).
    """
    oc = arts.get("oracle_consistency")
    if not oc:
        return False, "no oracle_consistency artifact"
    bad_new, bad_stale, missing_sem = [], [], []
    for sc, f in sorted(oc.items()):
        if f.get("new"):
            bad_new.append(f"{sc}({len(f['new'])})")
        if f.get("stale_allowlist_entries"):
            bad_stale.append(f"{sc}({len(f['stale_allowlist_entries'])})")
        if not f.get("tpr_semantics"):
            missing_sem.append(sc)
    if bad_new:
        return False, ("NEW unwaived oracle/reality disagreement on: " + ", ".join(bad_new)
                       + " -- the answer key and reality now disagree; the TPR caveat "
                         "needs re-reading")
    if bad_stale:
        return False, ("a frozen waiver no longer reproduces on: " + ", ".join(bad_stale)
                       + " -- the allowlist outlived its disagreement")
    if missing_sem:
        return False, ("no tpr_semantics statement on: " + ", ".join(missing_sem))
    accepted = sum(int(f.get("accepted_count") or 0) for f in oc.values())
    sem = str(next(iter(oc.values())).get("tpr_semantics", ""))
    return True, (f"{len(oc)} scenario(s): 0 new disagreement, 0 stale waiver; "
                  f"{accepted} frozen dated waiver(s) reported; artifact states TPR is "
                  f"step coverage ({sem[:70]}...)")


def _g_entity_sharing(arts, root):
    sm = arts.get("scenario_matrix")
    if not sm:
        return False, "no scenario_matrix artifact"
    hi = []
    for sc, node in sorted(sm["scenarios"].items()):
        dd = (node.get("baseline") or {}).get("directional_discrimination")
        if dd is not None and float(dd) >= 0.5:
            hi.append(f"{sc}={dd}")
    if hi:
        return False, ("directional_discrimination has stopped being order-blind ("
                       + ", ".join(hi) + ") -- chain_fidelity/FCR now carry ORDER "
                       "information and this caveat must be rewritten")
    vals = ", ".join(f"{sc}={(sm['scenarios'][sc].get('baseline') or {}).get('directional_discrimination')}"
                     for sc in sorted(sm["scenarios"]))
    return True, f"directional_discrimination ({vals}) < 0.5 on every storyline"


def _g_alert_order(arts, root):
    """alert_order_ok is only meaningful with >=2 alerting (non-gap) steps."""
    sm = arts.get("scenario_matrix")
    if not sm:
        return False, "no scenario_matrix artifact"
    den = arts.get("__denominator__", {})
    ok = True
    ev = []
    for sc, node in sorted(sm["scenarios"].items()):
        non_gap, n_steps, n_gaps = den.get(sc, (0, 0, 0))
        val = (node.get("baseline") or {}).get("alert_order_ok")
        txt = f"{sc}: {non_gap} non-gap step(s) of {n_steps}, alert_order_ok={_f(val)}"
        if non_gap < 2 and val is not None:
            ok = False
            txt += " -- UNSUPPORTED: <2 steps but a truthy value"
        ev.append(txt)
    return ok, "; ".join(ev)


def _g_decision(arts, root):
    """Evidence for "null when no decoys; a measured value otherwise".

    The first version returned OK unconditionally (external review 2026-10-14).
    It now fails when no storyline measures decoys at all (the sentence would
    describe nothing) or when a measured value is not a fraction in [0, 1]. The
    pooling half of the sentence is the ``decoy_contamination`` CONTROL's job
    (a decoy on the attacker's own entity IS absorbed), not this guard's."""
    sm = arts.get("scenario_matrix")
    if not sm:
        return False, "no scenario_matrix artifact"
    with_decoys, bad = [], []
    for sc, node in sorted(sm["scenarios"].items()):
        vals = [r.get("decoy_contamination") for r in node.get("rows", [])
                if r.get("decoy_contamination") is not None]
        if vals:
            with_decoys.append(f"{sc}(max {max(vals)})")
            bad += [f"{sc}={v}" for v in vals
                    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v <= 1]
    if not with_decoys:
        return False, "no storyline measures decoy contamination -- the bullet describes nothing"
    if bad:
        return False, "decoy_contamination outside [0, 1]: " + ", ".join(bad)
    nulls = sorted(set(sm["scenarios"]) - {w.split("(")[0] for w in with_decoys})
    return True, ("measured on " + ", ".join(with_decoys) + "; null on "
                  + (", ".join(nulls) or "none"))


def _g_relative_baseline(arts, root):
    sm = arts.get("scenario_matrix")
    if sm:
        sound = [sc for sc, n in sorted(sm["scenarios"].items())
                 if (n.get("baseline_quality") or {}).get("sound_reference")]
        if sound:
            return False, ("baseline_quality.sound_reference is true for " + ", ".join(sound)
                           + " -- the baseline is no longer degraded, so this caveat expires")
    la = arts.get("layer_a")
    if la and (la.get("baseline_quality") or {}).get("sound_reference"):
        return False, "layer_a baseline_quality.sound_reference is true -- caveat expires"
    dds = []
    if sm:
        for sc, n in sorted(sm["scenarios"].items()):
            bq = n.get("baseline_quality") or {}
            dds.append(f"{sc}: fcr={bq.get('false_correlation_rate')} "
                       f"dd={bq.get('directional_discrimination')}")
    if la:
        dds.append(f"layer_a: fcr={(la.get('baseline_quality') or {}).get('false_correlation_rate')}")
    return True, "sound_reference=false everywhere; " + "; ".join(dds)


def _g_declared_boundary(arts, root):
    ev = arts.get("evasion")
    if not ev:
        return False, "no evasion artifact"
    bad = []
    n = 0
    for sc, node in sorted(ev["scenarios"].items()):
        for r in node.get("rows", []):
            if not r.get("searched"):
                continue
            n += 1
            if not r.get("all_agree"):
                bad.append(f"{sc}.{r.get('step')}")
    if bad:
        return False, ("measured != predicted-from-declared at: " + ", ".join(bad)
                       + " -- the boundary is no longer the declared one")
    return True, (f"{n} searched row(s): all_agree=true, so measured == "
                  f"predicted-from-declared at every searched boundary")


def _g_own_fixture(arts, root):
    fc = arts.get("fire_check")
    if not fc:
        return False, "no fire_check artifact"
    rows = len(fc)
    not_fired = [r["id"] for r in fc if not r.get("fired")]
    blocked = [r["id"] for r in fc if r.get("harness_blocked")]
    if not_fired or blocked:
        return False, (f"{len(not_fired)} rule(s) did not fire and {len(blocked)} "
                       f"harness-blocked -- the own-fixture reading must be re-checked")
    return True, f"{rows} tagged rule(s), every one fired on its own producer fixture"


def _g_no_third_party(arts, root):
    pipe = re.compile(r"\$PY\s+eval/detection_accuracy/(?:evtx|splunk)_eval\.py")
    prob = _gate_problem(root, pipe)
    if prob:
        return False, (prob + " -- a third-party-corpus lane is now in the blocking gate, "
                             "so this bullet is false")
    return True, (f"{GATE_SH}: 0 matches for the ANCHORED "
                  f"'$PY eval/detection_accuracy/(evtx OR splunk)_eval.py'; the H7 "
                  f"oracle-vs-engine test it does run (test_evtx_eval.py) uses no "
                  f"third-party corpus")


def _g_two_rule_steps(arts, root):
    """Evidence for "a step mapped to two techniques credits both"."""
    idx = arts.get("__oracle_index_rules__", {})
    if not idx:
        return False, "no oracle step index (oracles unreadable) -- cannot measure " \
                      "multi-rule steps"
    multi = {k: v["rule_ids"] for k, v in sorted(idx.items()) if len(v["rule_ids"]) > 1}
    if not multi:
        # the bullet is about multi-rule steps; with none it describes nothing
        return False, "no oracle step carries more than one expected rule -- rewrite the bullet"
    detail = ", ".join(f"{k} ({len(v)})" for k, v in list(multi.items())[:4])
    return True, (f"{len(multi)} oracle step(s) carry >1 expected rule and are credited "
                  f"to every one of them: {detail}")


def _g_ratchet_scope(arts, root):
    """Evidence for "the ratchet freezes atoms; these card metrics have none".

    Fails when the baseline is missing (then NOTHING is ratcheted and the
    sentence is wrong the other way), when a RATCHET_ATOMS prefix matches no
    committed atom (a stale "this is ratcheted" claim), and when every card
    metric is ratcheted (the sentence has expired)."""
    import json
    p = root / RATCHET_BASELINE_FILE
    if not p.exists():
        return False, f"{RATCHET_BASELINE_FILE} is missing -- no metric is ratcheted at all"
    atoms = (json.loads(p.read_text(encoding="utf-8")).get("atoms") or {})
    stale = []
    for key, prefix in sorted(RATCHET_ATOMS.items()):
        wanted = [prefix.format(s=s) for s in STORYLINES] if "{s}" in prefix else [prefix]
        if not any(a.startswith(w) for a in atoms for w in wanted):
            stale.append(f"{key}->{prefix}")
    if stale:
        return False, "RATCHET_ATOMS names prefixes with no committed atom: " + ", ".join(stale)
    loose = [m.key for m in METRICS if m.key not in RATCHET_ATOMS]
    if not loose:
        return False, "every card metric is ratcheted now -- rewrite the bullet"
    return True, (f"{len(atoms)} atoms in {RATCHET_BASELINE_FILE}; "
                  f"{len(METRICS) - len(loose)} of {len(METRICS)} card metrics ratcheted; "
                  f"not ratcheted: {', '.join(loose)}")


LIMITS: tuple[LimitSpec, ...] = (
    LimitSpec(
        "tpr_is_step_coverage",
        "TPR is step COVERAGE: a step counts when ANY oracle-listed rule fires there, "
        "and steps the oracle records as `no_rule_exists` are excluded from the "
        "denominator, so a declared gap can never lower TPR.",
        _g_tpr),
    LimitSpec(
        "mttd_is_firing_event",
        "For a burst step, mttd_seconds is measured to the FIRING event, not to the "
        "first event of the burst; it is a detection latency, not an exposure window.",
        static=True),
    LimitSpec(
        "fidelity_is_entity_sharing",
        "chain_fidelity and false_correlation_rate measure entity SHARING, not causal "
        "order: the legacy join predicate answers 'joined' for a pair and for that pair "
        "reversed, so both numbers describe 'is there an entity bridge', never 'was the "
        "causal chain reconstructed'. Order is graded in the twin by event time instead "
        "(forbidden_order_realised_rate, 0.0 on AI-to-OT).",
        _g_entity_sharing),
    LimitSpec(
        "alert_order_needs_two",
        "alert_order_ok is only meaningful with at least two alerting steps; where a "
        "storyline has fewer, it is reported as null rather than folded to true.",
        _g_alert_order),
    LimitSpec(
        "decoy_scope",
        "decoy_contamination is null when a storyline declares no decoys, and a benign "
        "scanner sitting on the attacker's own target is POOLED into the attack incident "
        "by design -- a documented trade-off, not an oversight.",
        _g_decision),
    LimitSpec(
        "relative_to_degraded_baseline",
        "mutation_robustness is measured RELATIVE to a baseline whose chain fidelity and "
        "false-correlation rate are already degraded, and variants that change nothing "
        "(N/A) are excluded from the denominator.",
        _g_relative_baseline),
    LimitSpec(
        "evasion_is_declared_boundary",
        "The evasion search finds the boundary the rule YAML DECLARES. It proves the "
        "engine honours the rules as written, not that the rules are the right ones.",
        _g_declared_boundary),
    LimitSpec(
        "fire_check_is_own_fixture",
        "fire_check proves declared-vs-fired on each rule's OWN producer fixture. It is "
        "not a real-world detection result and says nothing about traffic the fixture "
        "does not model.",
        _g_own_fixture),
    LimitSpec(
        "no_third_party_corpus_in_gate",
        "No third-party labelled corpus runs in the blocking lane: run_all_tests.sh never "
        "invokes evtx_eval.py or splunk_eval.py, which are dataset-gated and opt-in only.",
        _g_no_third_party),
    LimitSpec(
        "oracles_are_self_authored",
        "The oracles are self-authored: the answer key and the system under test were "
        "written by the same project. oracle_consistency reconciles them against an "
        "independently derived oracle, which bounds but does not remove that bias.",
        static=True),
    LimitSpec(
        "attribution_is_per_step",
        "Per-technique attribution is per STEP, not per event: a step mapped to two "
        "techniques credits both, and mutation attrition on a multi-rule step can "
        "overstate one technique.",
        _g_two_rule_steps),
    LimitSpec(
        "ratchet_scope",
        "`--check` proves the committed card matches a fresh render; it blocks nothing by "
        "itself. The atom ratchet (`eval/twin/ratchet.py check`, a gate stanza) blocks an "
        "unwaived drop of every atom it measures, but several card metrics have no atom "
        "behind them, and for those accepting a worse number is still a card regeneration "
        "plus a commit.",
        _g_ratchet_scope),
    LimitSpec(
        "causal_links_are_synthetic",
        "The pooled ADR-012 causal-link numbers are graded on SYNTHETIC, builder-authored telemetry: "
        "the storyline builder mints the Sysmon GUIDs and flow ids AND derives the truth links from "
        "them, and no real Sysmon, Zeek or Suricata capture exists in the repository. They show the "
        "linker follows keys; they do not show real logs carry usable keys. At the default configuration "
        "(no per-sender ingest token) sender scope is asserted by the record, which ADR-012 s.3 caps at "
        "'key-linked'. The OBSERVED rows rerun the same data with a per-sender token marker injected by the "
        "harness for every shipper (ADR-012 S2, no ws1 listener involved): a configuration of the harness, not "
        "evidence that any real deployment issues tokens, and key_forge is run only there.",
        static=True),
)


# --------------------------------------------------------------------------
# Doc lint vocabulary
# --------------------------------------------------------------------------
#: alias (lower-cased) -> canonical metric key. The scan requires an
#: alias-plus-number FORM (`metric=`, `metric:` or `metric <number>`), which
#: keeps prose out; a bare `attribution` is deliberately absent (it matches the
#: ATT&CK attribution column and dates).
ALIASES: dict[str, str] = {
    "tpr": "tpr",
    "fpr": "fpr",
    "mttd_seconds": "mttd_seconds",
    "mttd": "mttd_seconds",
    "mtti": "mtti",
    "mttr": "mttr",
    "chain_fidelity": "chain_fidelity",
    "false_correlation_rate": "false_correlation_rate",
    "fcr": "false_correlation_rate",
    "alert_reduction_ratio": "alert_reduction_ratio",
    "arr": "alert_reduction_ratio",
    "evidence_completeness": "evidence_completeness",
    "severity_calibration_error": "severity_calibration_error",
    "peak_alert_score": "peak_alert_score",
    "severity_in_band": "severity_in_band",
    "directional_discrimination": "directional_discrimination",
    "incident_membership_ok": "incident_membership_ok",
    "alert_order_ok": "alert_order_ok",
    "attribution_accuracy": "attribution_accuracy",
    "mutation_robustness": "mutation_robustness",
}

#: The marker that exempts a doc line from the lint.
HISTORICAL_TAG = "[historical numbers"
