---
date: 2026-11-04
area: [accuracy-corpora]
prs: []
migrated: true
---
# Alert FP-tuning report (WP-2.3, 2026-11-04, branch wp/2.3-fp-report)

Moved verbatim from `SSOT.md` section 1 (old line 58) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Alert FP-tuning report (WP-2.3, 2026-11-04, branch `wp/2.3-fp-report`)** | `tools/alert_fp_report.py` replays alert documents (the exact `make_alert` shape WS-4 produces on `alerts` — `alert_id`, `time`, `rule_id`, `rule_title`, `level`, `score`, `src_endpoint`, `triage`) from a JSONL dump (OpenSearch `alerts-*` scroll or a bus replay) and reports alerts per rule per day (UTC), per-rule totals, and the top noisy `src_endpoint.ip`s — deterministic ordering (rules/days sorted; sources count-desc, ip-asc) so diffs are stable for threshold tuning. Read-only, zero-infra. Honesty contracts: malformed lines counted+skipped; undated alerts count toward rule totals and sources but never into a day; no-source alerts bucketed; `--since/--until` excluded alerts reported. Wired into the fast tier (`test_alert_fp_report.py`, 11 groups); sample output + input recipes in `docs/guides/fp-report.md` (sample is a labelled SYNTHETIC fixture, not real traffic). |
