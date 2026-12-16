---
date: 2026-08-28
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: AI-to-OT twin: pre-Phase-2 baseline captured and frozen

Moved verbatim from `SSOT.md` section 2 (old line 183) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| AI-to-OT twin: pre-Phase-2 baseline captured and frozen | **Proven (zero-infra, never-cut)** | `eval/twin/baseline.json` — committed 2026-08-28 from the first full twin run (seed 7), header marks it FROZEN (never regenerated); the only honest "before" for Phase 3.5's before/after numbers once Phase 2's entity plane exists. **Third review-fix round (2026-08-28): regenerated ONCE from a REAL post-fix seed-7 run** — the original capture (12:08:44) enshrined the pre-fix hand-picked constants (fpr 0.25, chain_fidelity/fcr/arr = 0.0) this table elsewhere labels "hand-picked constants labeled harness-measured"; the header now records that replacement honestly, and the frozen / never-regenerate discipline applies from the corrected capture forward. `report.py` emits `delta_vs_baseline` vs this file (WP-1-G delta contract). **[historical numbers - current: eval/SCORECARD.md]** |
