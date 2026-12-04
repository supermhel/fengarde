---
date: 2026-12-04
area: [ai-triage]
prs: [249, 254]
claims: [why-ai-quality, cap-ai-triage]
---
# Truth pass 2026-12-04: AI triage

State on main `f83662fd`. "CI run 47411476305" is the CI run on `063bc3d4`, the main just before #286 (a
README, docs and docstring pass); its `full-gate` job runs the whole `run_all_tests.sh`, and every job named here
passed in it.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #249 (A1) | `llama3.1:8b`, the largest model under the 5 GB cap, on the 54 labelled cases: accuracy 13.0% on the production path and 16.7% direct, against an 81.5% always-malicious baseline; FAIL against the bar in `eval/llm_triage/README.md`. CPU only, so latency is indicative only | recorded run 2026-12-02: `eval/llm_triage/results/2026-12-02_llama3.1-8b.json`, `eval/llm_triage/RESULTS.md`; `why-ai-quality` is FAIL | PROVEN (recorded run) |
| #254 | Every `eval/llm_triage/run_eval.py` result records `provenance`: git HEAD, a dirty flag for tracked files, and argv | `eval/llm_triage/test_llm_triage_eval.py` (gate, `full-gate`) | PROVEN |
