- Proposal `docs/design/proposals/2026-12-ai-request-context.md`: what `ai.requests` could carry in addition, how to
  test it honestly and when to stop. The owner decided to test first; the protocol is in
  `eval/llm_triage/window_set/`. The product is unchanged. A draft of the
  test set (60 scored and 20 development pairs) is there too. Word counting without AI solved 85 of 120 cases of its
  first version, so it was rewritten once; now all baselines are within their limits. It is not frozen and no model has
  seen it.
