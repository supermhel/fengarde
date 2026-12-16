---
date: 2026-12-15
area: [causal-keys]
prs: [325]
claims: [reconstructed-real-capture, reconstructed-synthetic]
---
# Held exits in the lineage tracker; all 12 controls run on the RD1 capture: still insufficient_n

Follow-up to the first RD1 grade (2026-12-15-rd1-real-capture-grade). Design note: ADR-012 S13 honest limit 1
("Held exits"). The capture stays local; the regenerated aggregate is `eval/real/rd1-grade-2026-12-10.json`. The
external review of PR #325 found a false-link path in the first version (a held exit from another clock epoch) and
an older one on main (an exit after `end_unknown`); both are fixed with NEGATIVE contract cases.

| Item | Evidence | Level |
|---|---|---|
| Tracker: an exit that arrives before its start is held 10 s (512 per host, counted against `MAX_LIFETIMES`, only applied within 10 s of the host's present) and closes the late start | `services/ws4-detection/test_lineage.py` `held_exit_cases` (12 cases; the 4 review NEGATIVE cases link on the tracker before the fix; mutants without the hold, wiping held exits on compaction or without the held-table redelivery check fail); twin seed 7: every ratchet atom and gating control unchanged | PROVEN (synthetic + contract tests) |
| `mirror` re-measured on a baseline the guard does not suppress | guard off: baseline 22 of 22 correct, mirror 3 links, all wrong; bar 5 % = 1.1; 9 with the tracker before held exits (measured locally). Guard on: 3 against 2 | FAILS (bar unchanged) |
| The 9 missing proposal 6.3 controls on the real records | all 12 run with the twin's bars (`controls`); a control with nothing to exercise is not ok. Hold: shift_1h, drop_exits, pid_shuffle, drop_parent_starts, state_loss, cross_host (observed); arrival_jitter reported; cannot be exercised on this capture: `swap` (no pair), `pid_compress` (no cell n >= 300), `clock_step` (no baseline link straddles the step), `ancestor_chain` (a and b hold only with the guard off; c and d not at all) | controls_ok false |
| Gates | reconstructed 2 of 2 correct, 22 gradable of 4060, one host; causal 1 of 1 | INSUFFICIENT (insufficient_n) |

Path to yes: the capture-kit change (churn under a parent started after the guard, a chain deeper than 8 hops, a
child with two alerted ancestors, a swappable pair, a link across the middle of the capture), a second machine and a
host without 4689; then `mirror` on that larger baseline (the residual 3: each mirrored exit closes the PID's
previous holder, so the wrong parent ends at the child's own second), and a tracker decision for that case only if
the twin shows it costs no recall.
