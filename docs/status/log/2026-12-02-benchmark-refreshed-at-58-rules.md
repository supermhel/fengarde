---
date: 2026-12-02
area: [performance]
prs: [248]
migrated: true
---
# Benchmark refreshed at 58 rules (S5, 2026-12-02, branch wp/s5-benchmark-refresh; merged as PR #248)

Moved verbatim from `SSOT.md` section 1 (old line 39) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Benchmark refreshed at 58 rules (S5, 2026-12-02, branch `wp/s5-benchmark-refresh`; merged as PR #248)** | `benchmark/README.md` gets a dated current snapshot from the existing lanes, no corpus vendored: nightly 2026-12-01 (Nightly Eval run 46738677661 on `cdddafd`, `rules loaded : 58`, Q13 subset: 3,346 records, macro-F1 0.875, `priv_grant` TP=3, `after_hours_admin` TP=4, `bruteforce_sourceless` TP=2, FP=FN=0, parser coverage 43.2%) and the full corpus 2026-12-02 (workflow_dispatch run 46898645052 on `362e4c2`: splunk 1,034 files / 263,261 records + EVTX 278 / 2,082, 0 mismatches, 0 dead letters, FP=FN=0 on all 6 graded rules, true positives identical to the 46-rule runs; blind recall 15 of 331 fetched techniques with a hit, up from 6). Still 6 of 58 rules graded on real data; 13 ungraded rules fire unlabelled; `password_spray` fixture-only. The 2026-12-01 corpus and twin rows are synced into `eval/trend.jsonl` from the run's artifact and `benchmark/results.json` regenerated (equal to the run's own except `generated_at`); the 2026-10-22 46-rule table stays as an earlier, not-comparable snapshot. Claim row `eval-detection` cites the dated numbers. |
