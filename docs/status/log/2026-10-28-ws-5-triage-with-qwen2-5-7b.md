---
date: 2026-10-28
area: [ai-triage]
prs: []
migrated: true
---
# WS-5 triage with qwen2.5:7b (2026-10-28, same PR): somewhat higher, still unusable

Moved verbatim from `SSOT.md` section 1 (old line 75) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WS-5 triage with `qwen2.5:7b` (2026-10-28, same PR): somewhat higher, still unusable** | Pulled with the user's OK; Q4_K_M, 5.07 GB resident, CPU-only; Docker load tests shared the CPU (latency p50 37.8 s, p95 43.7 s on the full 54), indicative only. **Fallback and timeouts first: full 54, shipped prompt, production path: stub share 0%, adapter fallback counter 0, 0 errors; across the holdout runs exactly one case hit the 120 s timeout (shipped prompt, run 1).** Full 54: accuracy 7/54 = 13.0% (95% CI 6.4-24.4%), `suspicious` on 72%, every `malicious` call right but only 6.8% of attacks caught, versus 1.9% for the 3B. HOLDOUT (21 cases; prompts picked on the 3B DEV split, not re-tuned): shipped prompt 9.5% and 14.3% (2 runs); E 47.6% in both runs (TP recall 38.9%, FP recall 100%, calling 14 of 21 alerts `benign`), against 28.6-33.3% for the 3B under E and 85.7% for always-malicious. **7B is higher than 3B on both prompts, but the Wilson 95% intervals on 21 cases overlap (E: 28.3-67.6% against 17.2-54.6% at the 3B's best run), min-to-max over only 2 runs is a rough yardstick and not a significance test, so the data do not separate them.** Neither gets near the label ceiling of 81.5% or the baseline. Larger models and prompt work remain untested; nothing else was pulled. Detail: `RESULTS.md`, `results/variants_qwen2.5-7b.json`, `results/2026-10-28_qwen2.5-7b.json`. |
