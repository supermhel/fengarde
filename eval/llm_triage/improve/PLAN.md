# Can AI triage get better with qwen2.5:14b? Causes, three changes, development runs

**Development work on the 54 known cases. Nothing in this directory counts for a claim.** The bar, the claims
`why-ai-quality` and `cap-ai-triage` (both FAIL), the WS-5 prompt and the production default stay as they are. The
sections before "Deviations" were written on 2026-12-24 and committed before the first model call.

## Step 1: why the model abstained on 46 of 54

From the committed result files only (`python eval/llm_triage/improve/analyse_abstentions.py`).

| Possible cause | 14B `--direct`, 46 abstentions | Finding |
|---|---|---|
| Our code turns an answer into an abstention | **0** | All 46 are the literal answer `suspicious`, all with level `medium`. No answer was unreadable or outside the allowed words. WS-5 has no confidence threshold and no citation check. |
| The input was cut | **0** | The longest event has 1164 characters, the limit is 4000. |
| The evidence is not in the input | **23** | The rule counted events in a window (15 ports, 5 hosts, 20 reads), and the model gets the last event only. The rule title says so in words; neither the threshold that was passed nor the word "already" reaches the model. Example: `twin-ransomware:lateral_spread:03` is one normal logon. |
| The evidence is in the input, the model still says `suspicious` | **23** | One event matched by itself. Example: `twin-supply_chain_ci:pipeline_sabotage:04`, a destructive agent command, rule level critical. |

**The prompt invites the abstention.** It defines `suspicious` as "needs review" and `malicious` as "clear true
positive". Every alert needs review, so `suspicious` is the literal reading. This applies to all 46 and overlaps the
last two rows. Earlier tests support it: with verdict definitions `qwen2.5:3b` fell from 97 % to 14 % abstentions.

**Whether the 14B really cannot decide is open.** The result files keep the verdict and not the model's words, so
step 1 cannot answer it. 53 of 54 answers were the same in both passes, so chance is not the reason.

| Verdicts on the 44 attacks | malicious | suspicious | benign |
|---|---|---|---|
| `qwen2.5:14b` `--direct` | 5 | 37 | 2 |
| `qwen2.5:7b` production | 3 | 33 | 8 |
| `llama3.1:8b` `--direct` | 0 | 6 | 38 |

- `qwen2.5:7b` abstains for the same reason, but leans to `benign` where it decides.
- `llama3.1:8b` hardly abstains and calls attacks benign, on count rules in 16 of 16 attacks. Fewer abstentions are
  therefore no progress by themselves.
- No model called one of the 10 false alarms `malicious`.

**A limit in the cases.** All 10 false alarms share rule and source with at least one attack. Only the event itself
(names, addresses, a ticket number) can tell them apart. Always answering `malicious` gives 44 of 54, so the bar
needs 45: nearly every attack found and at least one false alarm recognised.

## What was already tried and is not repeated

- Verdict definitions, a forced benign/malicious choice, temperature 0 and few-shot examples, on `qwen2.5:3b`; the
  shipped and the forced prompt on `qwen2.5:7b`. Abstentions went away, the models then called most attacks benign
  ([RESULTS.md](../RESULTS.md)).
- The other events of the rule's window, on `qwen2.5:3b` with the forced choice: 0 of 9 attacks found with and
  without them ([context/RESULTS.md](../context/RESULTS.md)).

## Step 2: three changes, by expected effect

| Step | Change | Reason | Difference from earlier tries |
|---|---|---|---|
| S1 | **Verdict rules with a burden of proof on both sides.** The rule match is a fact; `benign` needs a concrete sign of authorised work; `suspicious` only if the event contradicts the rule. | Removes the invitation to abstain (46 cases). | The earlier definitions let `benign` mean "consistent with routine", and the models used that. |
| S2 | S1 + **what the rule already established**: threshold, counted field, window, declared level, from `contracts/rules`. | Supplies the missing evidence (23 cases). | The earlier test added more events, not the count. |
| S3 | S2 + **signs for and against, written before the verdict.** | Today the verdict is the first word and the reason follows it. | Not tried before. |

S0 is the control: the shipped prompt with the same settings, which also records the model's words.

**S1 shifts the model towards `malicious` by design.** That alone can bring the accuracy close to 44 of 54 without
any better judgement, because 44 of the 54 cases are attacks. Accuracy therefore does not decide here.

## Step 3: how it is run and read

- `qwen2.5:14b`, already on this machine, once per step, in the order S0, S1, S2, S3. All 54 cases, directly against
  Ollama. The order holds whatever a step shows, and no text is changed after the first call.
- Temperature 0, seed 7, context 4096, at most 400 answer tokens, timeout 300 s, the same for all four. The recorded
  runs used Ollama's default sampling, so compare the steps with S0, not with the 6 of 54.
- No case text, answer or case-specific rule is in the prompt or the code. `test_improve.py` checks the prompt text
  against users, hosts, addresses, messages and step names of all cases. The wording was still written by someone who
  has read the cases and the earlier answers, which is one more reason why these runs cannot count.
- The unseen cases of `eval/llm-unseen-cases` were not opened and are not used.
- Every run is kept in `results/`, marked as a development run. A run that breaks off for a technical reason is kept
  and repeated once.

| Number | Meaning |
|---|---|
| J | share of attacks found + share of false alarms recognised - 1. It is 0 for always `malicious` and for guessing. |
| AUC | how often an attack gets a higher leaning to `malicious` than a false alarm, from the model's word probabilities. 0.5 is no signal. It does not depend on where the line between the verdicts is drawn. |
| Fisher p | one-sided: do the `malicious` answers fall on attacks more than chance would give? |

**Reading, fixed now**

| Outcome of the best step | Reading |
|---|---|
| at least 45 of 54, abstain under 20 %, errors under 5 %, Fisher p < 0.05 | the bar looks reachable; the unseen cases decide |
| the same without Fisher p < 0.05 | the number comes from the shift to `malicious`; judgement not shown |
| fewer than 45 | not reachable with these changes |

With 10 false alarms only large differences can show. Three changes were tried on known cases, so the best of them
looks better here than it is.

## Deviations

None yet.
