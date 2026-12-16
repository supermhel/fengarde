---
date: 2026-12-09
area: [causal-keys]
prs: [243, 311]
claims: [reconstructed-synthetic, reconstructed-real-capture]
---
# S13 reconstructed process links built and graded on synthetic data

ADR-012 amendment S13 (accepted in PR #243) is implemented: Windows Security 4688 / 4689 lineage fields in WS-2, a
lineage tracker in WS-4 that rebuilds parents from host + PID + start time, nearest-alerted-ancestor links with basis
`process_reconstructed` in WS-8, and the "reconstructed" label in the console edge view and the NIS2 draft. A
reconstructed link is never causal.

| Item | Evidence | Level |
|---|---|---|
| Synthetic gate per grade (`lifetime_tracked`, `lifetime_untracked`) | scenario matrix section `reconstructed_links`, seed 7: precision 1.0, Wilson LB 0.997, n 1453 / 1468, 2 hosts each; all gating controls hold; `eval/twin/test_reconstructed_links.py` | PROVEN (synthetic) |
| Never causal | `services/ws8-correlation/test_reconstructed_links.py` (tier_leak mutant), ws3 `test_nis2_timeline_kinds.py`, console `evidence.test.ts` | PROVEN |
| Real capture graded against Sysmon | none: the local B7 slices are 61 s long without 4689 | NOT TESTED |
| Multi-replica WS-4 | tracker is in-memory; off when `FENGARDE_WS4_REPLICAS` > 1 | NOT BUILT |

Limits and paths to yes are in ADR-012, "Amendment S13".
