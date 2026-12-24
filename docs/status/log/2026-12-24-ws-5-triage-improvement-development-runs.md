---
date: 2026-12-24
area: [ai-triage]
prs: []
claims: [why-ai-quality, cap-ai-triage]
---
# WS-5 triage improvement, development runs with qwen2.5:14b (2026-12-24): bar still missed

Development runs on the 54 known cases. They count for no claim: `why-ai-quality` and `cap-ai-triage` stay FAIL, the
bar, the WS-5 prompt and the default are unchanged. The plan was committed before the first call.

Why the model abstained on 46 of 54: none of it comes from our parsing or from a cut input. The shipped prompt defines
`suspicious` as "needs review". On 23 of the 46 the rule counted several events and the model sees only the last one.

| Step | Right of 54 | Abstained | Attacks found of 44 | False alarms recognised of 10 |
|---|---|---|---|---|
| Control, shipped prompt, temperature 0 | 3 | 49 | 3 | 0 |
| Verdict rules | 17 | 13 | 9 | 8 |
| plus what the rule already counted | 19 | 8 | 13 | 6 |
| plus evidence before the verdict | 29 | 19 | 29 | 0 |

The changes remove abstentions but show no better judgement: attacks and false alarms of the same rule and source are
told apart about as well as by a coin. Judgement from these runs, not a proof: a model of this size does not reach the
bar with one event and the rule title. Needed first are facts about hosts, accounts and change tickets in the request.
Evidence: `eval/llm_triage/improve/PLAN.md`, `eval/llm_triage/improve/RESULTS.md`.
