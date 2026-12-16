---
date: 2026-11-04
area: [correlation, eval-harness]
prs: []
migrated: true
---
# WP-4.1 false-correlation rate: measured, order-blind, and now time-aware (2026-11-04, branch wp/4.1-false-correlation)

Moved verbatim from `SSOT.md` section 1 (old line 64) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WP-4.1 false-correlation rate: measured, order-blind, and now time-aware (2026-11-04, branch `wp/4.1-false-correlation`)** | The AI-to-OT twin's `false_correlation_rate` 1.0 is REAL (measured seed 7; the WS-8 entity-bridge join connects both oracle-forbidden pairs, `process_anomaly->modbus_write` and `credential_use->agent_mcp_tool_call`; `oracle.yaml:89-97`; `report.py:28-38`; `oracle_consistency` prints the `[FORBIDDEN]` lines on the frozen 2026-10-02 `_ORDER_BLIND` waiver list). It is NOT a claim that the forbidden causal direction happened: the join predicate never reads a clock (`directional_discrimination` 0.0; time-mirrored chains score identically — `order_controls.py`, `step3_causal-order.json`), and the graph side is a ratified ADR-009/010 property, not a ws8 bug. The twin's time-aware answer on the SAME pairs is `forbidden_order_realised_rate` = 0.0 (`causal_order.py`: the clock never realises the oracle's anti-causal pairs). **Fix (this row):** `eval/twin/report.py` emits `forbidden_order_realised_rate` / `forbidden_timed` / `temporal_discrimination` as first-class metrics; `eval/SCORECARD.md` gains a twin-only `forbidden_order_realised_rate` row (lower-better, control: mirrored chain 1.0) and the FCR blind-spot text + the entity-sharing "cannot prove" bullet now name the time-aware counterpart (claim narrowed, scorecard row changed in the same commit). No ws8 change, no frozen baseline/ratchet change. Findings doc: `docs/reports/false-correlation-findings.md`. Gate: eval-twin/eval-layers/eval-matrix/eval-report/eval-gates + `ratchet.py check` green. |
