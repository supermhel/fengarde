- HA profile: a Redis failover could take about 47 s instead of about 6 s when the three Sentinels stood for election at the same moment
  and split their votes (once in 427 CI failovers). Sentinel 3 now waits 7 s instead of 5 s and votes instead. **An existing
  installation needs one command**, see `docs/guides/running-the-stack.md`. New: `tools/sentinel_split_vote_live.py` (measures it),
  `tools/check_ha_sentinel_timing.py` (gate). CI's `ha-live` now says when a slow failover was a split vote; its 8 s bound is unchanged.
  Measured: `docs/reports/sentinel-split-vote-2026-12-29.md`. Not covered: a failover while one Sentinel is down.
