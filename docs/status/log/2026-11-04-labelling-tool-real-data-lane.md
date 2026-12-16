---
date: 2026-11-04
area: [accuracy-corpora]
prs: []
migrated: true
---
# Labelling tool + real-data lane (WP-2.2, 2026-11-04, branch wp/2.2-labelling)

Moved verbatim from `SSOT.md` section 1 (old line 57) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Labelling tool + real-data lane (WP-2.2, 2026-11-04, branch `wp/2.2-labelling`)** | `tools/alert_labeller.py` (export → label → scrub → publish) + `eval/real/grade.py` (per-rule precision from owner-labelled alerts). Export joins the alert dump (make_alert shape) with the event dump by `siem.ingest_id` and carries contributing events into review records (unknown ids surfaced as `missing_event_ids`, never silent). Labels: `tp`/`fp`/`unknown` into a LOCAL git-ignored `labels.jsonl`, duplicates refused unless `--override`. Scrub: deterministic anonymization (10.0.0.0/8 pseudonyms, host-/user-hash8) with a `"scrubbed": true` + digest stamp; publish REFUSES any unstamped file — the lane cannot leak an unscrubbed leak. Grade: precision = tp/(tp+fp), unknown reported separately and never in the denominator, orphans surfaced, output explicitly marked **single-site, owner-labelled** and never merged into SCORECARD.md. The whole live-data lane is `.gitignore`d default; only code is committed. Tests (6 groups, fast tier) are synthetic; workflow doc `docs/guides/labelling.md`. |
