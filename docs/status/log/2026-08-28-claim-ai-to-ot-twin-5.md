---
date: 2026-08-28
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: AI-to-OT twin: full scorecard runs and is honest about what it cannot measure

Moved verbatim from `SSOT.md` section 2 (old line 182) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| AI-to-OT twin: full scorecard runs and is honest about what it cannot measure | **Proven (zero-infra) — UPDATED 2026-08-28 code-review follow-up** | `eval/twin/report.py` + `make twin` + nightly lane. **Several metrics were originally hand-picked constants labeled `harness-measured` without being measured** (`chain_fidelity=0.0`, `mttd_seconds=60`, `alerts_total=7`, `degradation_behavior`, `peak_alert_score=100`) — the exact anti-pattern the WP-0.1-A guard exists to catch, found in a code review of this same package. Fixed: `mttd_seconds`/`alerts_total`/`peak_alert_score` now computed from the real detector run's timestamps and fired alerts; `degradation_behavior` actually invokes `degradation.py::selfcheck()`; `chain_fidelity`/`false_correlation_rate`/`alert_reduction_ratio` are honest `null` (no causal-edge graph or incident promotion exists to measure a fraction over — a fabricated `0.0` would misread as "measured and found zero"). Current real run (seed 7): **TPR=1.0, FPR=0.0** (see the negative-controls row above for why FPR changed), **chain_fidelity=0.6 (WP-3-C, 2026-09-02: graded against the REAL WS-8 v2 incident graph — chain alerts through a real Correlator + oracle causal-join grading; baseline.json stays frozen, delta `null`→0.6 traceable to the 2026-09-03 trend row)**, mttd_seconds=60.0, evidence_completeness 0.9375, attribution 1.0 (actor-bearing steps only), mtti=360.0/mttr=null/mutation_robustness=0.6111 honestly (mtti measured WP-3.5-A 2026-09-03; mttr stays null with a documented reason -- no remediation/closure event in the twin; mutation_robustness measured by Phase 4's deterministic Layer A matrix 2026-09-03 -- see the Phase 4 rows). Metrics byte-identical across same-seed runs (except the informational wall-clock reconstruction key — same carve-out `date` enjoys); every value labeled `harness-measured` (Phase 3.5 discipline). **[historical numbers - current: eval/SCORECARD.md]** |
