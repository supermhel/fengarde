---
date: 2026-12-02
area: [ai-triage]
prs: []
migrated: true
---
# WS-5 triage with llama3.1:8b (2026-12-02, roadmap A1): FAIL against the bar

Moved verbatim from `SSOT.md` section 1 (old line 76) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WS-5 triage with `llama3.1:8b` (2026-12-02, roadmap A1): FAIL against the bar** | Ollama tag, 4.9 GB, Q4_K_M, CPU-only, no stack running, about 0.2-0.3 GB RAM free during the run (latency p50 46.9 s direct, 55.5 s production; indicative only). Full 54, shipped prompt, one run each: **0 timeouts, 0 errors, stub share 0 %, abstain 13.0 % (direct) / 22.2 % (production)**. Accuracy 9/54 = 16.7 % direct (95% CI 9.0-28.7 %) and 7/54 production: the model called 38 (direct) / 35 of the 44 real attacks `benign` and none `malicious`, the opposite failure from qwen's `suspicious`. Not above the stub (13/54); far below always-malicious (44/54). None is above the stub (Wilson intervals overlap). Next: a >=14B model (about a 9 GB download) measured `--direct` once the owner approves download and hardware; prompt work on the benign bias is separate. Detail: `eval/llm_triage/RESULTS.md`, `results/2026-12-02_llama3.1-8b.json`. |
