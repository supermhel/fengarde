# Window context for `qwen2.5:3b`: outcome

**No effect on DEV. The experiment stopped early on 2026-12-22, as [`PROTOCOL.md`](PROTOCOL.md) requires.**
The model answered `benign` in all 75 calls: 15 alerts (9 attacks, 6 false alarms), each with 5 inputs.

| Input | Attacks found | False alarms answered `benign` |
|---|---|---|
| A: event only | 0 of 9 | 6 of 6 |
| B: plus related events, as a list / as a digest | 0 of 9 / 0 of 9 | 6 of 6 / 6 of 6 |
| C: plus unrelated events, as a list / as a digest | 0 of 9 / 0 of 9 | 6 of 6 / 6 of 6 |

No call failed or timed out. The full table is in [`RESULTS.md`](RESULTS.md), every answer in
[`results/calls.jsonl`](results/calls.jsonl).

## What this shows

- Showing `qwen2.5:3b` the events from the rule's window did not change a single verdict on these 15 alerts,
  with this prompt and in either layout.
- The 6 of 6 false alarms are not a sign of judgement. A model that always answers `benign` gets the same
  score (J = 0 for every input).
- My prediction in the protocol was wrong. I expected context to make the model more suspicious of attacks and
  look-alikes alike. It did neither.

One observation outside the protocol: the model's one-line summaries do pick up the added events. For a password
spray it wrote "Multiple failed logon attempts from same IP, no suspicious pattern detected."

## What this does not show

- **Whether related events help in general.** A model that calls everything `benign` cannot show that, in either
  direction. This is one small model, one prompt and one kind of context.
- **That the effect is exactly zero.** With 0 of 9 attacks found, the 95 % interval still reaches 30 %.
- **Anything about real traffic.** All alerts are synthetic and come from the repository's own builders.
- **T1, T2 and T3.** They are defined on FRESH only, so they were not computed.

## What stays unused

HOLDOUT (7 attacks, 3 false alarms) and FRESH (21 attacks, 7 false alarms) were not run in this experiment. FRESH
has not been shown to any model in this evaluation, so it can still decide a later test. The noise check, the
shipped prompt and the 29 alerts without related events were not run either, so there is no new 54-case number.

## What follows

The protocol's table of recommendations applies to FRESH results, so it gives none here. My reading is that window
context alone does not fix this model's bias towards `benign`, and this result gives no reason to extend
`ai.requests` for it. Whether a larger model gets the same test is the owner's decision. The bar in
[`../README.md`](../README.md) is still not met.

## Run details

- 2026-12-22, 13:10 to 13:31 UTC, on the committed protocol, cases and runner (`749be17c`). Nothing deviated from the
  protocol during the run.
- A script outside the repository waited for free memory and the shared gate lock. It could also have paused the run
  between calls when memory ran low, but never did.
