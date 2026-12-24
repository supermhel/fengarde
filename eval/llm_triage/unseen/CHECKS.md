# Checks on the unseen set

Computed by `eval/llm_triage/unseen/checks.py`; do not edit by hand. Limits and reasons are in
[`PROTOCOL.md`](PROTOCOL.md). No model was used.

**Result: no limit is broken.**

## Words

None of the 48 listed label words, giveaway names and excuses appears in the raw input of any case.
Text that parsers and rules add contains `suspicious`; each time in both partners of a pair, so it separates nothing.

## How far simple rules get

A coin and "always malicious" both reach 50 % on these 112 cases.

| Looking only at | Best accuracy | Limit |
|---|---|---|
| score | 50.0 % | exactly 50 % |
| severity | 50.0 % | exactly 50 % |
| tier | 50.0 % | exactly 50 % |
| log source | 50.0 % | exactly 50 % |
| rules fired | 50.0 % | exactly 50 % |
| sector | 50.0 % | exactly 50 % |
| hour of day | 55.4 % | 60.0 % |
| outside Mon-Fri 08-18 | 55.4 % | 60.0 % |
| weekday | 56.2 % | 60.0 % |
| country | 54.5 % | 60.0 % |
| private or public source address | 55.4 % | 60.0 % |
| status | 50.0 % | 60.0 % |
| the best of 2556 rules on one field value, word, number or length | 58.0 % | 65.0 % |

Each figure is the best the rule can do with the answers in hand, so it is an upper limit for the rule. The
ten best single rules:

| Rule | Accuracy |
|---|---|
| length of src_endpoint.ip >= 11 | 58.0 % |
| length of actor.user.name >= 15 | 56.2 % |
| word `data` | 56.2 % |
| metadata.logged_time >= 1794583605200 | 55.4 % |
| siem.received_ms >= 1794583605200 | 55.4 % |
| time >= 1794583604000 | 55.4 % |
| word `01` | 55.4 % |
| length of the event >= 1129 | 54.5 % |
| src_endpoint.location.country = zz | 54.5 % |
| word `authority` | 54.5 % |

"Hour of day" is one cut-off. A separate answer for each of the 24 hours reaches 65.2 %, but the same
rule reaches 67.6 % on average when the labels are dealt out at random, so that figure is chance.

Counting words without understanding them (naive Bayes over all words of the event):

- trained on this set, tested on the pair that was left out: 79 of 112 right (70.5 %),
  both partners right in 27 of 56 pairs;
- trained on the 54 old cases, tested on this set: 56 of 112 right (50.0 %);
  it calls 0 of the 112 cases malicious.

So part of this set can be had from words alone, without understanding what happened. A model whose result is
not clearly above the first of these figures has not shown more than that.

## Distance to the old cases

Share of common content words (0 = nothing in common, 1 = same alert with other names); names, addresses,
numbers, ids and times are removed first. Limit: below 0.80.

| Compared with | Highest | Median | Cases |
|---|---|---|---|
| the 54 old cases | 0.67 (`u100` and `twin-ot_opcua_sabotage:rogue_device:01`) | 0.23 | 112 |
| the 53 cases of the context experiment | 0.56 (`u034` and `twin-ransomware:cred_spray:01`) | 0.10 | 112 |
| the other new cases with the same label | 0.58 (`u040` and `u028`) | 0.29 | 112 |

Nearest old case, by similarity:

| Similarity | Cases |
|---|---|
| 0.0 to 0.1 | 14 |
| 0.1 to 0.2 | 29 |
| 0.2 to 0.3 | 30 |
| 0.3 to 0.4 | 16 |
| 0.4 to 0.5 | 14 |
| 0.5 to 0.6 | 7 |
| 0.6 to 0.7 | 2 |

What the measure does not see: a new case may tell the same story as an old one in other words. It catches
copies, not relatives.
