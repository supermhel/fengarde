# Baselines without AI on the window set

Computed by `eval/llm_triage/window_set/baselines.py`; do not edit by hand. Limits: [`PROTOCOL.md`](PROTOCOL.md),
section 6. 120 cases, 60 pairs. A coin gets 50 % of the cases and a quarter of the pairs.

**Limits broken: 1.**

- TOO EASY: counting words and numbers, event and context, rule left out: 85 right, 26 pairs

## One field alone

| Looking only at | Best accuracy | Limit |
|---|---|---|
| score | 50.0 % | exactly 50 % |
| severity | 50.0 % | exactly 50 % |
| tier | 50.0 % | exactly 50 % |
| log source | 50.0 % | exactly 50 % |
| rules fired | 50.0 % | exactly 50 % |
| sector | 50.0 % | exactly 50 % |
| history | 50.0 % | exactly 50 % |
| outside Mon-Fri 08-18 | 50.0 % | 60.0 % |
| weekday | 50.0 % | 60.0 % |
| country | 50.0 % | 60.0 % |
| private or public source address | 50.0 % | 60.0 % |
| status | 50.0 % | 60.0 % |
| hour of day | 50.0 % | 60.0 % |
| earlier alerts of the account | 57.5 % | 60.0 % |
| earlier alerts of the address | 58.3 % | 60.0 % |
| earlier alerts, higher of the two | 59.2 % | 60.0 % |
| earlier rules | 52.5 % | 60.0 % |

"Best" means fitted with the answers in hand, so these are upper limits.

## One value, word, number or length

| Input | Rules tried | Best | Limit | Best rule |
|---|---|---|---|---|
| event alone | 1583 | 59.2 % | 65.0 % | word `2` |
| event and context | 2577 | 58.3 % | 65.0 % | length of src_endpoint.ip >= 11 |

## Rules that learn

Too easy from 84 cases or 34 pairs on.

| Rule | Cases right | Pairs with both right |
|---|---|---|
| counting words, event alone, pair left out | 74 of 120 | 19 of 60 |
| counting words, event alone, rule left out | 70 of 120 | 16 of 60 |
| counting words, event alone, trained on the development pairs | 69 of 120 | 11 of 60 |
| counting words and numbers, event alone, pair left out | 82 of 120 | 27 of 60 |
| counting words and numbers, event alone, rule left out | 77 of 120 | 21 of 60 |
| counting words and numbers, event alone, trained on the development pairs | 67 of 120 | 12 of 60 |
| counting words, event and context, pair left out | 79 of 120 | 21 of 60 |
| counting words, event and context, rule left out | 78 of 120 | 20 of 60 |
| counting words, event and context, trained on the development pairs | 72 of 120 | 13 of 60 |
| counting words and numbers, event and context, pair left out | 81 of 120 | 24 of 60 |
| counting words and numbers, event and context, rule left out | 85 of 120 | 26 of 60 |
| counting words and numbers, event and context, trained on the development pairs | 67 of 120 | 9 of 60 |
| two-question tree over the named fields, rule left out | 75 of 120 | 18 of 60 |

The same tree fitted on all cases with the answers in hand gets 79 cases and 21 pairs.

## History

| History | Attacks | False alarms |
|---|---|---|
| none | 20 | 20 |
| same | 20 | 20 |
| other | 20 | 20 |

5 pairs hold an arguable case (at most 15). In 58 pairs part of the reason is in
`context` (at least 40).

## The 20 development pairs, for comparison

Highest single field: 67.5 %. History: none 7 and 7, same 7 and 7, other 6 and 6 (attacks and false alarms).
