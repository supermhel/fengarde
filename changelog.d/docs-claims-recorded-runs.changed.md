- Claim register (`docs/claims.yml`): the last five manual rows without a recorded run (`why-ai-quality`,
  `cap-ai-triage`, `perf-zero-infra`, `perf-live`, `causal-real-capture`) now name it and say why it is not
  automated, so `RECORD_PENDING` in `tools/claims.py` is empty. The runs are the ones already in the repository;
  nothing was measured again and no claim status changed. `causal-real-capture`'s run does not count for its
  claim (capture made before 2026-12-23). `why-honest` stays INSUFFICIENT: eight rows are `manual`, three `none`.
