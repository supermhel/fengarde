# Does more context in `ai.requests` help the model? Protocol

Written on 2026-12-24 and committed before any case of this set exists. Later changes go under "Deviations" with a
reason. This is evaluation work in `eval/`: no product code, contract, WS-5 prompt, default or claim changes. Proposal
and owner's decision: [`2026-12-ai-request-context.md`](../../../docs/design/proposals/2026-12-ai-request-context.md).

**Question.** Does `qwen2.5:14b` tell attacks from false alarms better when the request also carries what the rule
counted and which alerts the same account or address raised earlier?

## 1. The stop rule (owner, 2026-12-24; fixed; made stricter in section 9)

One scored run on 60 pairs, every case asked with and without `context`. **Stop if either holds:**

1. no gain over the same model without `context`: paired one-sided test of section 7, p ≥ 0.05;
2. with `context`, both partners are right in fewer than 34 of 60 pairs.

It may not be changed once the scored run has started. If it says stop, the product change is not made and the open
statement of the proposal is published. If it does not, the product change is proposed. Either way this is no pass of
the bar in `eval/llm_triage/README.md` and changes no claim.

## 2. What this set is, plainly

- **We invent the cases. They are not real incidents.** People, hosts and addresses are made up; addresses are private or
  reserved for documentation and tests.
- **The author is an AI coding assistant and is not blind.** It knows the rules, the 54 known cases, their results and how
  `qwen2.5:14b` answers them. It has not opened the cases of the frozen `unseen/` set. It has seen no model answer on
  any case of this set when it writes it. A model writing cases that a model judges may make them too easy or too alike; an
  outside review comes before the scored run.
- Half of the cases are attacks. Real alerts are mostly false alarms, so no rate from here carries over to real traffic.

## 3. The pairs

- **60 scored pairs: 20 rules with 3 pairs each. 20 development pairs: the same rules with 1 pair each.** Many rules
  with few pairs give the test more power than the reverse, because pairs of one rule are related.
- Partners raise the same rules on the deciding event, from the same source, with the same score, tier, severity and
  sector.
- The 20 rules: 22 of the 24 window rules reach WS-5 and count more than one event (out: `common_ids_high_severity_alert`,
  which counts to 1, and `common_port_scan_by_target`, whose score is too low). Of the rest `common_bruteforce_by_account` and
  `dc_mass_vm_delete_by_source` are left out as near doubles of a rule that is in. If a rule turns out not to be
  buildable, the change is recorded under "Deviations".
- **The label comes from a scenario written down first**, never from a model. Each case has one sentence of reason and
  names the places in the request that carry it, in the event or in `context`. A case that a sensible analyst could decide
  the other way is marked `arguable`; at most 15 of the 60 pairs may hold one.
- In at least 40 of the 60 pairs `context` carries part of the reason for at least one partner. Otherwise the set could not
  answer the question.
- **Only facts a real installation could have**: what is in the log lines and what WS-4 derives from them. No ticket, duty
  roster, travel plan or note on what a host is for.
- Development and scored pairs share no scenario, person, host name or list of counted values.

**From raw log to case.** Raw records go through the real WS-2 `normalize_one` and one fresh WS-4 `Detector` in shipped
configuration on the in-memory bus: first the records of the last 24 hours (the history), then the burst. The case is the
first `ai.requests` message during the burst, stored as it is. Only neutral ids are set. Nobody edits a request.

## 4. The history, balanced both ways

Every case has one of three histories, by the alerts that the same account or address raised in the 24 hours before:
**none**, **same** (only the rules that fire now) and **other** (at least one other rule).

- Attacks and false alarms have each kind equally often, so the kind alone is worth exactly 50 %.
- The number of earlier alerts with the best cut-off may reach at most 60 %.
- So there are harmless accounts with many and with varied earlier alerts, and attackers with none.

## 5. The input

`context` is computed in `eval/` by reading the real detector at the moment of the request. Exact form:

```json
{"rules": [{"rule": "<title>", "counted": "distinct dst_endpoint.port", "per": "src_endpoint.ip", "threshold": 15,
            "window_seconds": 60, "count": 15, "values": ["20", "27"], "values_not_shown": 13}],
 "earlier_alerts_24h": {"account": [{"rule": "<title>", "alerts": 3}], "address": []}}
```

- `counted` is `events` for rules that count events; then there are no `values`. For counted accounts only the number is
  given, never the names.
- `values`: at most 10, the 5 oldest and 5 newest in the window, control characters removed, 64 characters each.
- `earlier_alerts_24h`: different alert ids per rule title, before the deciding event; `null` when the event names no
  account or no address; at most 4 titles, most frequent first, and `other_rules` with the number left out.
- At most 1,000 characters. If longer, values are cut to 6 and then 4, then titles to 2. What is left out is always counted.

**The prompt** starts from step S3 of [`run_improve.py`](../improve/run_improve.py) (`VERDICT_RULES`,
`REPLY_EVIDENCE_FIRST`), followed by the event and the rule titles as in the shipped request. The input with `context` has
one more paragraph that explains the fields and marks the values as untrusted, and the JSON above. **Nothing else differs
between the two inputs.** Wording may change in development, on the 20 development pairs and the 54 known cases only, and
always for both inputs. It is then frozen by hash in this directory before the scored run.

Settings: `qwen2.5:14b` through Ollama, temperature 0, seed 7, JSON output, 400 output tokens, context window 4,096,
300 s per call.

## 6. Baselines without AI, before any model

Run on the 60 pairs, on the event alone and on event plus `context`:

| Baseline | Limit |
|---|---|
| score, severity, tier, source, rules fired, sector, kind of history, each alone | exactly 50 % |
| hour, weekday, country, private or public address, number of earlier alerts, number of earlier rules, best cut or value | 60 % |
| any single field value, word, number or text length, best of all | 65 % |
| word counting (naive Bayes), tested on the pair left out and on the rule left out, and trained on the development pairs | fewer than 34 pairs with both right **and** fewer than 84 of 120 right |
| two-question decision tree over the named fields, tested on the rule left out | the same |

- A broken limit in the first three rows is a slip in writing. Cases may be rewritten before the freeze, and every round is
  recorded under "Deviations" with the number that broke.
- **If word counting or the tree breaks its limit, the set is too easy. Then we stop and report**, and no model runs.

The raw records may not contain the giveaway words listed in `unseen/checks.py` (`LABEL_WORDS`).

**Freeze.** Both sets are JSON files with their sha256 in a manifest. A gate test checks the hashes and replays every raw
record through today's parsers and rules. After the freeze no case, label, reason or mark changes.

## 7. What counts, and the statistics

- **Right:** `malicious` on an attack, `benign` on a false alarm. `suspicious`, `unknown`, an unusable answer and a
  timeout are wrong. A pair is right when both partners are right.
- **The paired test, with related pairs.** For each rule: right answers with `context` minus right answers without, over its
  6 cases. If `context` did nothing, each of the 20 differences could as well have the opposite sign. p is the share of all
  2^20 sign patterns whose sum is at least the observed one. The rule is the unit, so related answers inside a rule do not
  count as independent evidence.
- This test decides. Also reported, without deciding: McNemar's exact test over single cases (ignores the relation), the
  same sign test over 14 groups of related rules, attacks found and false alarms recognised separately, abstentions, pairs
  without the arguable ones, and results by kind of history.
- Power from a simulation (gain means wrong without and right with `context`, loss the reverse): with 25 % gained and 5 %
  lost about 0.93 to 0.99, 20 % and 5 % 0.78 to 0.93, 20 % and 10 % about 0.5, 15 % and 5 % 0.53 to 0.73. **A small
  gain can be missed.** Stopping then means "not shown", not "no effect".
- Fewer abstentions alone can satisfy condition 1. Condition 2 is there because a model that leans to one answer gets
  almost no pair right.

## 8. The scored run

- Starts only after the outside review and an explicit go, from a clean commit, with the frozen set and prompt. The start is
  recorded before the first question.
- 240 calls. For each case both inputs follow each other; which comes first alternates.
- If the machine stops, the run continues with the first call that has no recorded answer. No call is repeated.
- Results are committed whatever they are.
- **No model sees any of the 60 pairs before that**, not even for a trial. The 112 frozen cases of `unseen/` are not used.

## 9. The stricter rule and what the review found (2026-12-25, before any model saw a pair)

A separate session reviewed the set of commit `d9203e50` without the labels. It agreed with the label of 57 of 60 pairs, rebuilt
all 160 cases identically and found order, times and ids clean. It also found the faults below. The owner decided, passed on by
the coordinating session: **"Run, stricter rule"**. No case changes any more; both files are frozen in `MANIFEST.json`.

**Faults that stay in the set**

1. *A giveaway.* Harmless value lists are often evenly numbered. That rule alone gets 54 of 66 cases and 22 of 33 pairs with
   lists right (the reviewer's version: 53 and 20). [`BASELINES.md`](BASELINES.md) names the 33 pairs. Over all 120 cases, with
   a coin for the rest, that is about 68 %, more than the 65 % of section 6 for a single value; the limits there did not
   look for patterns inside a list.
2. *Reasons that need a join FENGARDE does not make*, such as `v.petrov` = `CORP\v.petrov` or a mail address = a Windows name:
   w007, w039, w046, w053, w061, w076. *Undecidable or doubtful:* w003, w039, w103, w106. All are scored cases, in six pairs:
   `common_impossible_travel:mailbox-taken` and `:server-login`, `common_bruteforce_sourceless:after-lsass` and
   `:service-account-last`, `common_password_spray:already-inside`, `common_bruteforce:default-names`.
3. *Fewer situations than pairs.* The 60 pairs hold about 45 distinct situations. The development pairs share no person, host or list with
   the scored ones, but they reuse their recipes (for instance "retry with an old password"). A prompt chosen on them is
   not chosen on independent cases.
4. *The rewrite went beyond the earlier alerts.* Compared with `410b2433` it also changed 42 of the 120 scored events, 10 lists of
   counted values and 29 reasons. The owner knows and accepts it. That includes the lists.

**The rule, fixed now. A gain counts only if both hold:**

- **(a)** on all 60 pairs: the paired one-sided test of section 7 gives p < 0.05, **and** with `context` at least 34 pairs are right;
- **(b)** on the pairs left when all 33 pairs with lists and the six pairs of point 2 are taken out: the difference has the
  same direction (more right with `context`) and the same test gives p < 0.05.

**What (b) can see.** 24 pairs are left, 48 cases of 9 rules: 3 pairs each of `agent_tool_call_burst`, `bank_mass_card_read`,
`common_beaconing`, `common_password_spray_by_source`, `common_rapid_account_lifecycle`, `dc_mass_vm_delete`, `ot_netdevice_failed_logon_burst`, 2 of
`common_bruteforce`, 1 of `common_bruteforce_sourceless`. Simulated chance that (b) finds a true gain, first if all rules gain alike,
then if they differ widely:

| True gain and loss, share of cases | Found |
|---|---|
| 20 % gained, 5 % lost | 47 % / 30 % |
| 30 % gained, 5 % lost | 83 % / 54 % |
| 40 % gained, 5 % lost | 96 % / 69 % |
| 50 % gained, 5 % lost | 99 % / 79 % |

So (b) finds only a large gain reliably: about 30 % gained against 5 % lost if the rules gain alike, more if not. These rules also have no
list of values in `context`, only a count and the earlier alerts, whose titles are balanced. **A real gain can fail this
rule. "No gain shown" is then not "no gain exists".**

**How the prompt is chosen.** Three candidates, P1 to P3 in `prompts.py`, written before any model saw a development pair. P1 is S3
with one correction: S3 asked what "the event itself" shows, which leaves out `context`. Each candidate gets **one** run on the 20
development pairs with both inputs (80 answers). The one with the most pairs right, both inputs added, wins; then most
cases right; then the lower number. No other try, no change of wording. Both inputs count alike, so the choice does not
favour `context`. The 54 known cases are not used after all.

**Fixed for all runs.** `qwen2.5:14b`, digest `7cdf5a0187d5c58cc5d369b255592f7841d1c4696d45a8c8a9489440385b22f6`, temperature 0, seed 7, one answer per
question, 400 output tokens, context window 4,096, 300 s. An answer that is not JSON or has no verdict out of `benign`, `suspicious`,
`malicious` is wrong, as is a timeout; it is never asked again. If the server does not answer at all, nothing is recorded and
the run goes on with that question. The runner is `run_window.py`, the arithmetic `statistic.py`, both tested on made-up answers.

**Reported whatever comes out:** both parts of the rule, all figures of section 7, each rule, and three sets: all 60 pairs, the 27
without lists, and the 24 of (b).

The 14 groups of section 7 are `GROUPS` in `statistic.py`. If the rule fails, the open statement of section 4 of the proposal is
written into the places that speak of AI triage, on this branch, as a proposal.

## Deviations

1. **2026-12-24, first build: a baseline broke its limit; stopped, not frozen, no model run.** Counting words *and
   numbers* on event plus `context`, tested on the rule left out, gets 85 of 120 cases right; the limit is fewer than 84.
   Pairs with both right: 26, limit fewer than 34. All other baselines hold ([`BASELINES.md`](BASELINES.md)).
   - Section 6 says "word counting" without saying whether numbers count. The counter of the unseen set skips them; that
     variant gets at most 79. Both were computed, and the stricter one counts, because it broke after the limit was set.
   - It is not chance: with the labels swapped at random inside the pairs, 200 times, this counter never got above 74.
   - Cause: the titles of the *other* earlier alerts were not balanced. Among the 40 cases with that history,
     "Privileged logon outside business hours" came before 8 false alarms and 1 attack, "Very large outbound transfer"
     before 6 and 0, "Horizontal sweep" before 0 and 5. The counter gets 35 of these 40 right. The kind of history was
     balanced, its content was not.
   - The scored cases were not touched after this result. Only the owner can allow a rewrite: this row of the table says stop.
     That first version is commit `410b2433`.
2. **2026-12-24:** five names or values stood in both the scored and the development pairs (section 3 forbids it). Changed
   in the development pairs only. Two generated account names in the hours before a case ended in `c2`, a listed
   giveaway word, and were renamed; the 120 scored cases are the same byte for byte.
3. **2026-12-24, the one rewrite.** The owner chose "Rewrite once" (relayed by the coordinating session): exactly one
   rewrite, limits unchanged, numbers counted too, before any model sees the set. If any limit breaks again, the test
   ends. Changed before measuring, checked by counting only, not by any baseline:
   - Every title of another earlier alert now comes before equally many attacks and false alarms, in both sets. For this
     the earlier alerts, reasons and evidence marks of most cases with the history "other" were rewritten.
   - Number of earlier alerts and of earlier rules: the same distribution on both sides (repeats of "same" cases changed).
   - Other one-sided details: UDP stood only in false alarms; workstation names began with `WS-` only in attacks; IPv6
     stood only in attacks; harmless senders sat in their own address ranges. Protocol is now equal, host names are
     mixed, IPv6 is gone from the scored pairs, partners share the /24 (not in the two OT rules, where a foreign network is part
     of the story).
   - Left as they are, because they are facts of the story: names such as `root` or `administrator` stand in attacks
     only, service accounts more often in false alarms (7 against 4).
   - The price: a title of an earlier alert alone can no longer help. `context` can only help through the counted values
     and through what an earlier alert means together with the event.
   - **Result, measured once on commit `f1daddb9`: no limit is broken.** Highest: 74 of 120 cases and 22 of 60 pairs (the
     two-question tree). The counter that broke the limit before gets 59 and 7. Read the low rows with care: in a set
     balanced this exactly, leaving a pair or rule out tips a counter towards the wrong side, so it can fall below a
     coin. The counters trained on the development pairs do not have this effect; they get 65 to 67 cases.
4. **2026-12-25:** section 9 replaces the condition for a gain in section 1 by a stricter one, takes the 54 known cases out of
   the prompt work and fixes the number of tries. Written before any model saw a pair.
5. **2026-12-25, development runs.** P1 broke off after 72 of 80 answers: the machine ran out of memory, because the model
   server keeps a cache of earlier prompts (up to 8 GB). Swap was turned on and the run continued with question 73, as section 9
   says; no question was asked twice. P2 and P3 ran through. The dirty flag in their files comes from `run_all_tests.sh`
   (one more gate check), not from the prompts, the runner or the sets.
6. **2026-12-25, scored run.** One run, 240 of 240 answers, none unusable, in two sessions: a time limit of the machine stopped
   the runner and the server after 182 answers, and the same command went on with question 183. The answers were first
   looked at when all 240 were there. The sets, the prompt, the runner and the statistic did not change after they were
   frozen. Result: [`RESULTS.md`](RESULTS.md), the rule is not met in either part.
