- HA profile: a Redis failover could take about 47 s instead of about 6 s when the three Sentinels stood for election at the same moment
  and split their votes (once in 427 CI failovers). Sentinel 3 now waits 6.5 s instead of 5 s and votes instead. **An existing
  installation needs one command**, see `docs/guides/running-the-stack.md`. New: `tools/sentinel_split_vote_live.py` (measures it),
  `tools/check_ha_sentinel_timing.py` (gate). CI's `ha-live` now says when a slow failover was a split vote; its 8 s bound is unchanged.
  Measured: `docs/reports/sentinel-split-vote-2026-12-29.md`. With one Sentinel already down a failover takes about 7.7 s after a
  killed master, sometimes just over 8 s, and about 8.1 s when the master hangs.
- The claim that the HA profile loses no acknowledged message is withdrawn: Redis copies to its replicas after it has acknowledged, so a
  killed master can lose its last writes, up to 10 s of them if both replicas were already cut off. The report above has the numbers and what would
  prevent it. Nothing changed in how the bus sends.
