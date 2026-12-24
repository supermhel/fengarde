---
date: 2026-12-24
area: [ai-triage]
prs: []
claims: [why-ai-quality, cap-ai-triage]
---
# WS-5 triage with qwen2.5:14b (2026-12-24): FAIL against the bar

One run on a cloud VM (4 vCPUs, 15.7 GiB memory, no graphics card), with the plan and the bar committed before it.
`--direct`: 6 of 54 correct (95 % Wilson 5.2 % to 22.2 %), 46 of 54 abstentions, 0 errors, 0 % stub share. Production
path: 5 of 54, 47 abstentions. The model answered `suspicious` on 37 of the 44 attacks and called 2 benign.

Four models are measured now, from 3B to 14B, and all four miss the bar: none is above the stub (13 of 54), all are
far below always answering malicious (44 of 54). `why-ai-quality` and `cap-ai-triage` stay FAIL. The next step that
`why-ai-quality` named, a model of 14B or more, is done and did not clear the bar.

Corrected in the same change: the register said the Wilson intervals of all measured models overlap the stub's. That
of `qwen2.5:3b` (0.3 % to 9.8 %) lies below it (14.6 % to 37.0 %).

Not shown: the 54 cases are synthetic, public and known, so nothing here speaks for unseen alerts, and one run does
not show the spread between runs. Evidence: `eval/llm_triage/results/2026-12-24_qwen2.5-14b.json`,
`eval/llm_triage/PLAN_qwen2.5-14b.md`.
