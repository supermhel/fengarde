---
date: 2026-12-29
area: [ha]
prs: []
claims: [cap-ha]
---
# One Sentinel is later than the other two, so their votes do not split

CI run 51747111449 on `main` took 46.97 s for a failover (bound: 8 s): all three Sentinels stood for election at
once, each voted for itself, and the next try came 40 s later. Numbers and limits:
[the report](../../reports/sentinel-split-vote-2026-12-29.md).

| Item | Evidence | Level |
|---|---|---|
| Before: 1 slow failover in 427 in CI, and 1 in 237 on a cloud machine, that one on a disk slowed down on purpose; both split votes | CI logs; `tools/sentinel_split_vote_live.py` | MEASURED |
| Sentinel 3 waits 6.5 s instead of 5 s. All three up: 0 slow in 45. Sentinel 1 down: 0 split votes in 140, 2 took 8 s or more | same tool, recorded runs | MEASURED (recorded run) |
| 7 s, the first version, splits with Sentinel 1 down: 8 of 20 on the slowed disk, up to 89 s. Found by an outside review, not merged | same tool | MEASURED (recorded run) |
| The setting stays clear of both cases, and CI names a split vote instead of only "too slow" | `tools/check_ha_sentinel_timing.py`, `tools/test_ha_promotion.py` | PROVEN (gate) |
| "No acked message lost" is taken out of `cap-ha`: both replicas cut off 3 s before the kill lost every plain write of those seconds | `tools/ha_loss_writer.py`, 5 kills | MEASURED (recorded run) |
| The bus waits for one replica copy before it counts a write as sent (`WAIT 1`) | none, described in the report | NOT BUILT |
