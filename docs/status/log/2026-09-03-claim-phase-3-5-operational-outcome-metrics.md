---
date: 2026-09-03
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: Phase 3.5 operational outcome metrics (WP-3.5-A) are harness-measured, not hand-picked

Moved verbatim from `SSOT.md` section 2 (old line 188) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Phase 3.5 operational outcome metrics (WP-3.5-A) are harness-measured, not hand-picked | **Proven (zero-infra), shipped 2026-09-03** | `eval/twin/report.py` + `eval/twin/test_phase3_5.py` (wired in `run_all_tests.sh`). Measured against the REAL WS-8 artifacts of the same seed-7 run chain-fidelity grades: **alert_reduction_ratio = 0.7143** (7 raw alerts → 2 incidents), **false_correlation_rate = 1.0** (2/2 oracle-declared forbidden pairs joined — honest: the entity-presence join cannot discriminate direction, reported raw with `forbidden_denominator` + per-pair breakdown; the rate the causal graph must improve), **incident_reconstruction_time_ms ≈ 0.8–5.9** (REAL wall-clock building the REAL WS-3 evidence package — 14 blocks, hash-chain `verified: true`, committed run **0.7687 ms as of the 2026-09-03 review-fix regeneration** (5.9224 ms at original ship — expected to differ run-to-run, informational); package_id/block_count deterministic, wall-clock machine-load-dependent + informational like `date`), **mtti = 360.0 s** (12-step scripted analyst walk over the picked incident's OWN graph × documented 30 s/step model — step counts measured, seconds is the documented conversion), **severity confusion matrix** (6 correct / 0 over / 0 under / 1 unexpected / 0 unrecognized-level). **MTTR = honest null** with `context.mttr_null_reason` (no remediation/closure event exists in the twin harness; roadmap's MTTR cell requires triage-API status transitions on real replays). WP-1-G baseline stays frozen; every previously-null Phase 3.5 key now carries a real number, delta reported `n/a` (the contract's honest encoding of "null before, real now"). Mutation-sound: neutering the forbidden-denominator → FCR disagrees with the independent reference; forcing the real verifier to fail → `verified` flips False; both restored → green. **Independent-review fix round (2026-09-03, 14 defects fixed — see the WP-3.5-A row above for the full list)**: none changed these seed-7 numbers (confirming they were latent/scoping bugs, not wrong prior output). |
