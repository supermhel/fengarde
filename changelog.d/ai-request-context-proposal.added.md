- Proposal `docs/design/proposals/2026-12-ai-request-context.md`: what `ai.requests` could carry in addition, how to
  test it honestly and when to stop. The owner decided to test first; the protocol is in
  `eval/llm_triage/window_set/`. The product is unchanged. A first draft of
  the test set (60 scored and 20 development pairs) is there too; it is not frozen and no model has seen it, because
  word counting without AI solved 85 of 120 cases and the limit was fewer than 84.
