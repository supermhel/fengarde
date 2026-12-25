# Proposal: more context in `ai.requests`

**Result, 2026-12-25: stopped by the rule of section 4.** One scored run with `qwen2.5:14b`: 4 of 60 pairs right without
`context`, 6 with it (needed: 34), p = 0.12 (needed: below 0.05)
([`RESULTS.md`](../../../eval/llm_triage/window_set/RESULTS.md)). The product change is not made. On this branch the open
statement of section 4 is written into the README, the capability table, the MSSP guide, the WS-5 interface, the site and
the notes of the two claims, as a proposal; no claim status changes.

**Status, 2026-12-24: the owner chose option A, test first, with the stop rule of section 4 as written. No product code,
contract or claim has changed.** Protocol: [`window_set/PROTOCOL.md`](../../../eval/llm_triage/window_set/PROTOCOL.md).
The test set was rewritten once, because word counting solved too much of it; reviewed and frozen (Deviations there).
Code read at `50d9c41`. Numbers: `python eval/llm_triage/improve/window_facts.py` (known cases, no model) and
[`RESULTS.md`](../../../eval/llm_triage/improve/RESULTS.md).

**In short.** 23 of the 46 abstentions of `qwen2.5:14b` were on alerts where the rule counted several events and the
model saw only the last one. The gap is real, but **the count itself is worth little**: WS-4 asks the AI the moment a
rule reaches its threshold, so the count equalled the threshold in 25 of 25 known window alerts. Useful are the counted
values and the earlier alerts. **Recommendation: build the test first, change the product only if the test shows a gain.**

## 1. Fields

One new optional key `context` in `ai.requests`, one entry per matched rule. Without it WS-5 works as today.

| Field | Does WS-4 have it? | Cost | New personal data for the model? | Send it? |
|---|---|---|---|---|
| Threshold, window length, what is counted | yes, in the rule | none | no | **yes** |
| Actual count | yes | comes with the values | no | yes, but it equals the threshold on the first request |
| Distinct values (14 of 60 rules count them: hosts, ports, addresses, accounts, countries) | yes, in the window | one capped read; small addition to read the newest too | hosts and addresses: possibly. Accounts: yes, people not in today's request | **yes; for accounts only the number** |
| First and last time | the window stores times but has no read for them | small addition to `shared/window.py` | no | not now: the known port scans, attack and false alarm, both took 28 s |
| Earlier alerts of the same account or address: number per rule, 24 h | **no**, WS-4 forgets an alert once sent | a new capped window per account and address: one write per alert, one read per request | yes: a short history of a person | **yes, if the test shows a gain** |

**Contracts:** the `ai.requests` row in `contracts/bus-topics.md` and the WS-4 and WS-5 `INTERFACE.md`. The WS-5 prompt
must change too, which needs its own approval.

**Personal data.** FENGARDE sends to the address in `OLLAMA_URL`; nothing checks that it is local. The model's summary
may repeat names and is stored. The deployment guide must say both. The history is per tenant and expires after 24 h.

**Limits and hostile text.** Host names and account names can be chosen by an attacker.
- At most 10 values per rule (5 oldest, 5 newest, so early noise cannot push out the rest), 64 characters each, 1,000
  characters in total with a limit separate from the event's 4,000. The number left out is always stated.
- Control characters are removed. Values are passed as JSON strings inside the part marked as untrusted.
- Earlier alerts carry only our own rule titles and numbers, never log text.
- This lowers the risk of injected instructions, it does not remove it. An AI verdict never changes the WS-4 score and
  never hides an alert. Tests need hostile values in every new field.

## 2. What FENGARDE knows about hosts and accounts

| Known today | Limit |
|---|---|
| WS-6: host name, vendor, sector, type, IP history per MAC address | No role such as "scanner" or "jump host". Services do not call each other, so WS-4 would need a new bus message. |
| Operator lists (`contracts/allowlists/`): service accounts, shared addresses, allowed OT writers | Mostly shipped empty. Where a rule uses a list, a listed entry raises no alert, so the model never sees it. |
| WS-9: first and last time an account or address was seen | Only in alerts, not in normal traffic. |
| `behavioral_baseline.py`: usual hours, sources and targets of an account | Written and tested, not connected. |
| WS-3: earlier analyst decisions (`false_positive`, `true_positive`) | Not on the bus. |

**Not known:** whether a change ticket is valid, who is on duty or travelling, what a host is for. The test must not
contain such facts. The best later sources are analyst decisions and the account baseline: every installation builds
them up by itself.

## 3. An honest test

**The 54 known cases.** The fields can be derived: the real WS-4 rebuilt all 54 unchanged, with no label or hint added.
They still cannot judge the new fields. An earlier alert exists for 26 of 44 attacks and 0 of 10 false alarms, because
attacks were written as chains and false alarms as single events. "Earlier alert means attack" would look good here and
be wrong in practice, where scanners and patch accounts raise alerts all day. Use: development only.

**The frozen 112 cases stay as they are.** By their own README they leave out 15 rules because the request shows only the
last of many events, exactly the gap in question, and each case starts with an empty WS-4, so there is no history. Adding
fields would make it a new set. It can still check once, at the end, that alerts without context do not get worse.

**A new set is needed**, made like the frozen one (protocol first, raw logs through the real parsers and WS-4, then
frozen):
- **60 pairs** of attack and false alarm with the same rules and source, at least 12 of the 24 window rules, at most 5
  pairs per rule (the protocol uses 20 rules with 3 pairs each). 20 more pairs for development.
- **History balanced both ways:** harmless accounts with many earlier alerts, attackers with none.
- Every case is asked twice, with and without `context`.
- Baselines without AI, including word counting on the new fields. If they match the model, a rule is the better product.

**Why 60.** If the model gains 25 of 100 false alarms and loses 5, a paired test notices it with 10 cases in 6 % of tries,
with 30 in 52 % and with 60 in 88 %. Cases of one rule resemble each other, so the true figures are lower.

## 4. Expectation and stop rule

**I expect a small gain, not a pass.** Telling the 14B the rule's threshold and window already moved it only from 17 to 19 of
54 (S2). Ports, hosts, countries and earlier alerts should help to find attacks. False alarms remain the weak side:
the best step recognised none of 10, and what excuses them is mostly "not known". This is a judgement, not a measurement.

**Stop if, on the 60 pairs, either holds** (fixed before the run, one scored run):
1. no gain over the same model without `context` (paired one-sided test, p ≥ 0.05), or
2. both partners right in fewer than 34 of 60 pairs (the same share as the bar of the frozen set, 32 of 56).

We then state openly: "With the facts FENGARDE has, the local models we tested (up to 14B) do not tell attacks from
false alarms reliably. AI triage writes a summary, not a verdict." The product change is not made. The way back is more
facts (analyst decisions, account baseline) or a larger model, each as a new measurement.

## 5. The decision: A (owner, 2026-12-24, passed on by the coordinating session)

| | What happens | Effort and risk |
|---|---|---|
| **A (recommended)** | Test first: new set, fields computed in `eval/` by the real WS-4. Product change only after a gain. | No contract or privacy change until it is proven useful |
| B | Product first: thresholds and values, then the test. | Useful to a reader, may not help the model |
| C | Stop and use the open statement now. | Cheapest; the gap stays untested |
