- Proposal `docs/design/proposals/2026-12-ai-request-context.md` (more context in `ai.requests`) was tested and stopped by
  its own rule. On 60 made pairs of one attack and one false alarm, `qwen2.5:14b` got 4 pairs right without the context
  and 6 with it; 34 were needed (`eval/llm_triage/window_set/RESULTS.md`). The product is unchanged. README, guides, site
  and the claim notes now say it openly: the local models we tested (up to 14B) do not tell attacks from false alarms
  reliably, and AI triage writes a summary, not a verdict. The claim statuses stay FAIL.
