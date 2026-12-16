---
date: 2026-10-01
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: AI-to-OT twin: oracle is the grading target with real rule references

Moved verbatim from `SSOT.md` section 2 (old line 179) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| AI-to-OT twin: oracle is the grading target with real rule references | **Proven (zero-infra)** | `eval/twin/oracle.yaml` — `yaml.safe_load`s; all 6 referenced rule ids exist in `contracts/rules/*.yml` (verified by grep; was 8 until 2026-10-01 dropped two decorative expectations); 2 explicit `no_rule_exists` gaps (external_content, plc_state_change) recorded honestly (was 3 until `process_anomaly` was declared to `ot_modbus_unauthorized_write`, see the 2026-09-03 item in section 4, resolved). |
