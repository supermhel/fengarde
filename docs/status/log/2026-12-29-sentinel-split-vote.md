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
| Before: 2 slow failovers in 664 (1 of 427 in CI, 1 of 237 on a cloud machine), both split votes | CI logs; `tools/sentinel_split_vote_live.py` | MEASURED |
| Sentinel 3 waits 7 s instead of 5 s: 0 slow in 246; it stood for election in 0 kills instead of 91 of 237 | same tool, recorded run | MEASURED (recorded run) |
| The setting stays, and CI names a split vote instead of only "too slow" | `tools/check_ha_sentinel_timing.py`, `tools/test_ha_promotion.py` | PROVEN (gate) |
| With Sentinel 1 or 2 already down the failover starts after 7 s and may pass 8 s | reasoning | NOT PROVEN |
