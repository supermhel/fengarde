---
date: 2026-10-22
area: [detection]
prs: []
migrated: true
---
# Proven vs. claim: Rule engine agrees with each rule's DECLARED threshold/window (no off-by-one, no wider-than-declared window)

Moved verbatim from `SSOT.md` section 2 (old line 205) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Rule engine agrees with each rule's DECLARED threshold/window (no off-by-one, no wider-than-declared window) | **Proven for the 20 stateful rules** (re-measured 2026-10-22 with `python eval/attack/fire_check.py`; 12 when this row was first written [historical numbers - current: eval/SCORECARD.md]) | `fire_check.py`'s `under_threshold` + `window_overrun` probes, sensitivity-tested by `eval/attack/test_fire_check.py` (mutates rules until genuinely too loose and requires `main()` to exit 1 end-to-end). **Not a claim that any threshold is well CHOSEN**: the probes derive their event count from `rule.threshold`, the same declared value the engine compares against, so they prove engine-vs-declaration consistency and nothing about whether a declared threshold is too permissive for the real world — lowering a rule's declared threshold keeps this gate green. |
