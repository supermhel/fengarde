---
date: 2026-09-04
area: [detection]
prs: []
migrated: true
---
# Proven vs. claim: Every MITRE-tagged rule's own condition/threshold logic fires (satisfiable ≠ fires)

Moved verbatim from `SSOT.md` section 2 (old line 204) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Every MITRE-tagged rule's own condition/threshold logic fires (satisfiable ≠ fires) | **Proven (28/28 as of 2026-09-04's gap-hunt re-run — was 27/27, one MITRE-tagged rule since added), at the `Rule.evaluate()` level only** | `eval/attack/fire_check.py` replays each tagged rule's own producer fixture through the real `Rule.evaluate()`. It uses `Detector` as a rule loader and calls `evaluate()` directly, so it does NOT exercise `Detector.process()`'s `class_uid` prefilter or per-tenant rule-disable — a rule mis-bucketed into a `class_uid` no event carries still shows FIRED here (demonstrated in review). That routing class is `engine.py`'s own concern, not covered by this gate. |
