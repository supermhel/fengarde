# Split votes in the Sentinel failover: how often, why, and the fix

Measured 2026-12-25 to 2026-12-29 with `tools/sentinel_split_vote_live.py`, one JSON line per kill, in
[the raw folder](../../benchmark/raw/sentinel-split-vote-2026-12-25-cloud/README.md). No kill was repeated or left out.

**In short.** CI run 51747111449 took 46.97 s for one failover, where the claim says under 8 s. The three Sentinels had split
their votes. Sentinel 3 now calls the master down after 7 s instead of 5 s; it then votes instead of standing for election itself.
With that, no failover was slow in 246 kills. That number alone does not prove the fix, because split votes were rare before
it too. What carries it is the cause: the split needs all three Sentinels as candidates, and Sentinel 3 was a candidate in 91 of 237
kills before and in 0 of 246 after.

## How often

Slow means 8 s or more. "Two or three candidates" is counted from `+try-failover` in the Sentinel logs, a split vote from
`-failover-abort-not-elected` before the first `+switch-master`.

| Where | Setting (Sentinels 1/2/3) | Failovers | Slow | Two or three candidates | Median | Slowest |
|---|---|---|---|---|---|---|
| CI job `ha-live`, 2026-12-15 to 2026-12-28 | 5/5/5 s | 427 | **1** (46.97 s, split vote) | not counted | 6.2 s | 46.97 s |
| Cloud machine, quiet | 5/5/5 s | 100 | 0 | 9 | 6.23 s | 6.46 s |
| same | 5/5/7 s | 100 | 0 | 0 | 6.28 s | 6.57 s |
| Cloud machine, 8 busy loops and 2 syncing writers on 4 CPUs | 5/5/5 s | 100 | 0 | 11 | 6.25 s | 6.49 s |
| same | 5/5/7 s | 100 | 0 | 0 | 6.27 s | 7.14 s |
| Every config sync of the Sentinels 30 ms longer (a slow disk) | 5/5/5 s | 37 | **1** (46.81 s, split vote) | 32 | 6.31 s | 46.81 s |
| same | 5/5/7 s | 36 | 0 | 1 (Sentinels 1 and 2) | 6.34 s | 6.58 s |
| Merged with PR 429 (one Redis user per service, Sentinels with a login) | 5/5/7 s | 10 | 0 | 0 | 6.27 s | 6.34 s |

Together: **before, 2 slow in 664 failovers; after, 0 in 246.** In CI alone it was 1 in 427 (95 % interval 0.006 to 1.3 %), so about one
red CI run in 200. The CI row leaves out one run whose slow failover was planted (`scratch/ci-canary-2`, 12.95 s) and five of the 222
jobs that have no log.

The old and the new setting took turns kill by kill. Planned were 100 + 100 for each of the first two series and 40 + 40 for the
slow disk; that one ended at 37 + 36 when the machine was stopped. The quiet series was interrupted twice by a restart of the
machine and continued to its planned number; a kill that was under way at an interruption has no line.

## Why

Read in the Sentinel source (7.0.15 and 8.0.2; the functions concerned are the same in both, apart from one log level; the image
runs 7.4.12, whose source could not be downloaded here) and seen in the logs:

1. When the master's container dies, all three Sentinels lose the connection in the same instant, reconnect on their next timer tick and
   count the 5 s from there. They call the master down within about 0.1 s of each other.
2. A Sentinel that stands for election votes for itself. In the same tick it syncs its config file, and only then do
   its requests go out. A slow disk therefore makes the dangerous moment longer.
3. With one or two candidates somebody always gets two of the three votes. Only if **all three** stand before one of them hears
   another do the votes split. Everyone gives up after about 10 s, and the next try comes after 2 x `failover-timeout` = 40 s.

A Sentinel that is clearly later never stands. It votes for whoever asks first, also when it does not see the master down itself.

## The fix, and what it costs

`infra/docker-compose.ha.yml` sets `REDIS_SENTINEL_DOWN_AFTER_MS` to 7000 for Sentinel 3. `tools/check_ha_sentinel_timing.py` (gate)
fails when the three get close again.

- **Normal failover: no later.** It starts when the second Sentinel notices, and the first two still have 5 s (median +0.02 to +0.05 s).
- **Once in a while one second later.** An early Sentinel can itself be a second late (2 of 1203 observations: its count
  started with a second reconnect). Before, the third covered for it. That was the 7.14 s, still under 8 s. It is also why the distance is
  2 s and not less.
- **One Sentinel already down:** if it is Sentinel 1 or 2, the failover can start only after 7 s, so it may take **more than 8 s**.
  If it is Sentinel 3, the other two can still split their votes. Neither was measured. The 8 s bound is for a cluster with all three.
- **False failovers:** not more likely. Two Sentinels must agree, as before, and none of the three became more impatient. By reasoning, not measured.
- **`failover-timeout` stays 20 s.** A shorter one would only make a split vote cheaper, and it also limits how long the
  replicas may take to follow the new master, which was not measured with much data.

## CI

The bound stays at 8 s and a split vote still fails. The message now says which case it is, read from the Sentinel logs
(`tools/ha_promotion.py`, `why_slow`): `SPLIT VOTE: 3 Sentinels stood for election ...`, or how late the Sentinels noticed. No workflow
file needs a change.

## Existing installations

A Sentinel keeps its settings in its saved file. Tried live: with 5000 in the file and the new compose file it stayed at 5000 after a
restart; after the command in [running-the-stack.md](../guides/running-the-stack.md) it was 7000, also after another restart.

## Not proven

- That split votes are gone, by counting: 0 of 246 still allows up to 1.5 %. CI adds two failovers per run.
- One Sentinel down, a master that hangs instead of dying, a network cut, Sentinels on separate hosts, other machines.
- The complete stack, beyond one run: the kills above ran on the Redis and Sentinel containers only. On 2026-12-30, merged with PR 429, all
  26 services started healthy, one kill was followed by a promotion after 5.67 s (not in the table), and after a full restart (`down` with the volumes kept, then
  `up`) the settings were still 5000, 5000 and 7000 and the new master kept its role. CI runs the whole stack on every HA change.
- The slow disk was imitated by a small library in the Sentinel containers, not by a slow device.
