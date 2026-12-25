---
date: 2026-12-25
area: [ai-triage]
prs: []
claims: [why-ai-quality, cap-ai-triage]
---
# More context for WS-5 triage, one scored run with qwen2.5:14b (2026-12-25): no gain shown

60 made pairs, each one attack and one false alarm of the same rule, asked with and without the proposed `context`.
Set, prompt, runner and decision rule were committed before the run. Both parts of the rule fail.

| | Without `context` | With `context` | Needed |
|---|---|---|---|
| Pairs right of 60 | 4 | 6 | 34 |
| Cases right of 120 | 44 | 51 | - |
| Attacks found of 60 | 34 | 39 | - |
| False alarms recognised of 60 | 10 | 12 | - |
| (a) p, all 60 pairs | | 0.12 | < 0.05 |
| (b) p, 24 pairs without known faults | | 0.50 | < 0.05 |

Always answering malicious gets 60 of these 120 cases. The model fails most on false alarms, because it believes
the rule: on the seven rules that count failed logins or scans it answered `malicious` 84 of 84 times, with and
without `context`. On the other 13 rules it often answered `suspicious` or was wrong. The test finds only a large
gain, so a small one is not excluded. The cases are made up, by the same hand that proposed the context, and some
carry known faults (protocol, section 9).

Decision by the rule fixed before: the product change is not made. The way to a stronger label: facts FENGARDE does
not have today (analyst decisions on earlier alerts, approved work, what is normal for an account), or a larger
model, each as a new measurement. `why-ai-quality` and `cap-ai-triage` stay FAIL. The 112 unseen cases were not
used.

Evidence: `eval/llm_triage/window_set/RESULTS.md`, `PROTOCOL.md` and `results/` there.
