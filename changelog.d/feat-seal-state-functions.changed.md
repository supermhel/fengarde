- **Evidence sealing: groundwork for a second copy of the signed tail record** (ADR-013 Amendment 4, step 1). New
  functions decide which of two records counts and whether one is an earlier state of the other. Nothing uses them yet:
  no new setting, and the sealer works as before. The record's module moved to `services/shared/tail_record.py`.
  Tests: `services/shared/test_seal_state.py`.
