---
date: 2026-10-28
area: [ai-triage, eval-harness]
prs: [129]
migrated: true
---
# WS-5 verdict-quality harness and stub baseline (2026-10-28, PR #129, branch claude/ws5-llm-verdict-eval-27c1ef)

Moved verbatim from `SSOT.md` section 1 (old line 73) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WS-5 verdict-quality harness and stub baseline (2026-10-28, PR #129, branch `claude/ws5-llm-verdict-eval-27c1ef`)** | **Harness built and PROVEN zero-infra; tests wired.** `eval/llm_triage/`: 54 labelled alerts (44 true_positive from twin-storyline attack steps and the curated adversarial corpus, 10 false_positive from the storylines' decoy builders and the approved-maintenance negative control), each produced by the real WS-2 to WS-4 path, labels and provenance in-repo (`labelled_cases.json`, drift-checked by `build_labelled_set.py --check`). `run_eval.py` sends every case through the real `AiWorker.handle()` and reports accuracy with a Wilson interval, per-class precision/recall, confusion matrix, abstain/error rate, severity, latency and the stub share (how often the stub silently answered instead of the model); `--direct` bypasses the stub. All percentages in `RESULTS.md` are derived from the stored per-case rows at render time. **Stub baseline (n=54): accuracy 24.1% (95% CI 14.6-37.0%), abstain 57.4%; always answering malicious would score 81.5%.** The stub reads only `siem.score`, so it is a floor, not a quality claim. **Label ceiling (computed by `stats.py`, checked by the tests): 9 of 33 distinct (rule, source) signatures hold both labels; a verdict from (rule, source) alone is capped at 44/54 = 81.5%.** A signature is (rule titles that fired, event source type); a scanner decoy and an attacker's scan are the same firewall line from different private addresses, so telling them apart needs the event body or context WS-5 does not receive. The labelled set is a frozen snapshot of the nine storylines present when it was measured (`FROZEN_STORYLINES` in `build_labelled_set.py`); the two storylines merged later (`network_credential_abuse`, `win_credential_theft`) are not in it, and adding them means regenerating the set and rerunning every model. Limits: 54 synthetic alerts, classes lopsided, `needs_review` has no ground truth (scored only as an abstention), severity compared with rule-declared level. Detail: `eval/llm_triage/RESULTS.md` (generated). |
