---
date: 2026-11-04
area: [ai-triage]
prs: []
migrated: true
---
# AI triage honesty (WP-4.6, 2026-11-04, branch wp/4.6-triage-honesty)

Moved verbatim from `SSOT.md` section 1 (old line 54) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **AI triage honesty (WP-4.6, 2026-11-04, branch `wp/4.6-triage-honesty`)** | The engine that produced a verdict (labelled `stub` vs `ollama/<model>`) is now named on the console Alarms view and the generic per-alert incident report; the NIS2 template report (`nis2_template.build_report`) has NO AI section. The console Alarms view already rendered it; the per-alert incident report (`reporting.py` template) now carries an `AI triage` section that prints `by <engine> / <model>` when a verdict exists and states explicitly when none does — a report never implies a model ran, and an absent engine is never fabricated (tested in `test_reporting.py`). README + `eval/llm_triage/README.md` now state THE BAR a model must clear before AI triage may be called a feature: on the committed 54-case set measured `--direct` — accuracy strictly above the always-malicious baseline AND the score-driven stub, abstain < 20 %, error < 5 %, stub share 0 %. Until a model clears it, AI triage is documented as "a seam, not a feature" (measured quality remains poor: 3b 1/54, 7b 7/54). Model selection = owner decision. |
