# Split votes in the Sentinel failover: how often, why, and the fix

Measured 2026-12-25 to 2026-12-31 with `tools/sentinel_split_vote_live.py`, one JSON line per kill:
[first raw folder](../../benchmark/raw/sentinel-split-vote-2026-12-25-cloud/README.md) (5 s against 7 s),
[second raw folder](../../benchmark/raw/sentinel-split-vote-2026-12-31-cloud/README.md) (6.5, 7 and 7.5 s, with one Sentinel down, and
lost writes). No kill was repeated or left out.

**In short.** CI run 51747111449 took 46.97 s for one failover, where the claim says under 8 s: the three Sentinels had split
their votes. Sentinel 3 now calls the master down after **6.5 s** instead of 5 s, so it votes instead of standing for election.

- All three Sentinels up: 45 kills at 6.5 s, no split vote, slowest 6.41 s.
- Sentinel 1 already down: 140 kills at 6.5 s, no split vote, median 7.65 s, 2 took 8 s or more (slowest 8.08 s).
- A first version of this fix used 7 s. It is **worse than no fix** when Sentinel 1 or 2 is already down: 8 of 20 kills on a slow disk
  split, up to 89.4 s. An outside review found that before it was merged.
- A failover can lose writes that Redis had just acknowledged. This fix does not change that; see [Lost writes](#lost-writes).

## How often, all three Sentinels up

Slow means 8 s or more. A split vote is counted from `-failover-abort-not-elected` before the first `+switch-master` in the Sentinel logs.

| Where | Sentinels 1/2/3 | Failovers | Slow | Sentinel 3 stood | Median | Slowest |
|---|---|---|---|---|---|---|
| CI job `ha-live`, 2026-12-15 to 2026-12-28 | 5/5/5 s | 427 | **1** (46.97 s, split) | not counted | 6.2 s | 46.97 s |
| Cloud machine, quiet | 5/5/5 s | 100 | 0 | 36 | 6.23 s | 6.46 s |
| Cloud machine, 8 busy loops and 2 syncing writers on 4 CPUs | 5/5/5 s | 100 | 0 | 35 | 6.25 s | 6.49 s |
| Every config sync of the Sentinels 30 ms longer (simulated slow disk) | 5/5/5 s | 37 | **1** (46.81 s, split) | 20 | 6.31 s | 46.81 s |
| The same three, and 10 kills with Sentinel logins | 5/5/7 s | 246 | 0 | 0 | 6.27 to 6.34 s | 7.14 s |
| Cloud machine, normal disk | **5/5/6.5 s** | 30 | 0 | 0 | 6.28 s | 6.33 s |
| Simulated slow disk | **5/5/6.5 s** | 15 | 0 | 0 | 6.35 s | 6.41 s |
| Cloud machine, normal disk | 5/5/7.5 s | 30 | 0 | 0 | 6.25 s | 6.34 s |
| Simulated slow disk | 5/5/7.5 s | 15 | 0 | 0 | 6.33 s | 6.40 s |

Of the two slow failovers with equal settings, one happened in CI and **one on the disk that was slowed down on purpose**; the 200
ordinary kills on the cloud machine had none. In CI it was 1 in 427 (95 % interval 0.006 to 1.3 %). The CI row leaves out one run whose
slow failover was planted (`scratch/ci-canary-2`, 12.95 s) and five of the 222 jobs that have no log.

## How often, Sentinel 1 already down

| Disk | Sentinel 3 | Kills | Split votes | 8 s or more | Median | Slowest |
|---|---|---|---|---|---|---|
| normal | **6.5 s** | 120 | 0 | 1 | 7.63 s | 8.00 s |
| normal | 7.5 s | 40 | 0 | 35 | 8.57 s | 8.92 s |
| simulated slow | **6.5 s** | 20 | 0 | 1 | 7.75 s | 8.08 s |
| simulated slow | 7 s | 20 | **8** | 17 | 8.48 s | 89.45 s |
| simulated slow | 7.5 s | 20 | 0 | 20 | 8.65 s | 8.97 s |

The review also counted 7 s on a normal disk (5 split votes in 148 kills), 7.5 s (0 in 120, and 0 in 28 on a slowed disk) and equal values (none); its raw
files are not in this repository. So **"under 8 s" is claimed for three Sentinels only**, although 6.5 s nearly keeps it with two.

## Why votes split

Read in the Sentinel source (7.0.15 and 8.0.2; the functions concerned are the same in both, apart from one log level; the image
runs 7.4.12, whose source could not be downloaded here) and seen in the logs.

**Three ways, with equal values.** When the master's container dies, all three Sentinels lose the connection in the same instant,
reconnect on their next timer tick and count from there, so they call the master down within about 0.1 s of each other. A Sentinel that
stands for election votes for itself and syncs its config file before its requests go out. If all three stand before one hears another,
nobody gets two votes. Everyone gives up after about 10 s, and the next try comes after 2 x `failover-timeout` = 40 s. A Sentinel that is
later never stands: it votes for whoever asks first, also when it does not see the master down itself.

**Two ways, with one Sentinel down.** Sentinel 2 notices at about 5.05 s and asks Sentinel 3, which does not agree yet. It asks again
1.0 to 1.1 s after each answer (a fixed period of 1 s plus up to one timer tick): at about 6.1 and 7.2 s. When Sentinel 3 notices, it asks at once.
If Sentinel 2's own question falls into the same moment, **both** learn that the other agrees, both stand, both vote for themselves. With
7 s Sentinel 3 notices at about 7.1 s, right before the question at 7.2 s: in all 8 splits the two stood within 51 ms of each other.
With 6.5 s it notices at about 6.6 s, halfway between two questions, and Sentinel 2 has voted for it before it asks again.

## Why 6.5 s

The gap to the early two must lie between two questions: about 1.3 to 1.8 s or 2.4 to 2.8 s. Both were measured without a split vote. 6.5 s
gives the shorter failover when an early Sentinel is down (median 7.63 s against 8.57 s) and costs nothing when all are up, because the
failover starts when the second Sentinel notices. `tools/check_ha_sentinel_timing.py` (gate) fails for any other gap.

- An early Sentinel can itself be a second late (2 of 1203 observations: its count started with a second reconnect). It still notices
  before the third then. That case was seen with 7 s only (7.14 s).
- **Sentinel 3 already down:** the other two have equal values, as before this change. That is the case the review measured as "equal values, one
  Sentinel down", without a split vote.
- **False failovers:** two Sentinels must agree, as before, and none became more impatient. By reasoning, not measured.
- **`failover-timeout` stays 20 s.** A shorter one makes a split vote cheaper, but it also limits how long the replicas may take to follow
  the new master, which was not measured with much data.

## Lost writes

Redis acknowledges a write before a replica has it. During every kill of the second folder twelve connections wrote as fast as they could:
four with plain `XADD`, as `services/shared/bus.py` does, four that counted a write only after `WAIT 1`, four after `WAIT 2`.

| Before the kill | Kills | Plain `XADD`: lost of acknowledged | `WAIT 1` | `WAIT 2` |
|---|---|---|---|---|
| Both replicas connected | 310 | 0 of 1,273,808 | 0 of 900,959 | 0 of 896,236 |
| Both replicas cut off the network for 3 s | 5 | **44,004 of 64,957** | 0 of 14,821 | 0 of 13,906 |

- **Healthy replicas:** no loss was seen here. The review of this change counted 6 lost writes in 4 of 182 kills with 5 s and 2 in 2 of 182 with 7 s,
  and 2 in 76 more kills with 5 s and 6.5 s (each the last write acknowledged before the outage), so it happens. The window is the moment between the answer to the client and the copy to a replica.
- **Replicas cut off:** the master goes on acknowledging. `min-replicas-to-write 1` does not prevent that: it counts a replica as
  present until it has been silent for `min-replicas-max-lag` = 10 s. A master that dies in these 10 s takes everything it acknowledged in them along.
  Neither replica had any of the lost entries, so choosing the other one would not have helped.
- **What would prevent it:** `WAIT 1` after each write in the bus client, treating too few copies as "not sent" and sending again. No write
  counted that way was lost. Sentinel promotes the replica with the most data, so one copy is enough as long as that replica can be
  promoted. Redis does not promise it in every case (a network cut, a copy that is not on disk yet).
- **Its price:** a write took 1.0 ms (median) with plain `XADD` and 2.0 ms with `WAIT 1`, twelve writers on this machine, so about half the
  rate for a service that writes one after the other. A send that is repeated can arrive twice, which consumers must bear already.
- **A cheaper, partial step:** a lower `min-replicas-max-lag` (replicas report once a second) makes the 10 s shorter, at the price of refused
  writes whenever a replica stalls. Not measured.

Both change how every service sends or how the bus refuses, so they belong in a branch of their own. The claim now says that a killed master can lose
writes it just acknowledged. CI's kill test (`tools/chaos_failover_test.py`) writes once a second, so it can hardly see such a loss.

## CI

The bound stays at 8 s and a split vote still fails. The message now says which case it is, read from the Sentinel logs
(`tools/ha_promotion.py`, `why_slow`): `SPLIT VOTE: 3 Sentinels stood for election ...`, or how late the Sentinels noticed. No workflow
file needs a change.

## Existing installations

A Sentinel keeps its settings in its saved file. Tried live with 7 s: with 5000 in the file and the new compose file it stayed at 5000 after a
restart; after the command in [running-the-stack.md](../guides/running-the-stack.md) the new value held, also after another restart. A fresh
start of the final version gives 5000, 5000 and 6500, and the same after `down` and `up` with the volumes kept.

## Not proven

- That split votes are gone, by counting: 0 of 140 (Sentinel 1 down) still allows up to 2.1 %, 0 of 45 (all up) up to 6.4 %. For all three up the
  stronger reason is that Sentinel 3 never stood for election in any kill with a later value.
- A network cut with 6.5 s, Sentinels on separate hosts, other machines.
- Two cases were run by the separate AI session that reviewed this change, not by its author; the raw files are not in this repository.
  **Sentinel 2 down instead of 1:** no split vote with 6.5 s in 25 kills, nor in 32 with every sync 100 or 250 ms slower. **A master that
  hangs instead of dying:** none in 25 with all three up, none in 145 with an early Sentinel down. With one down and a hanging master the
  failover is slower than after a kill: median about 8.1 s, 80 of 125 took 8 s or more. At 250 ms per sync almost no room is left between
  a question and Sentinel 3's own request (0.09 s in one case, without a split).
- The complete stack with 6.5 s. With 7 s, merged with PR 429, all 26 services started healthy, one kill was promoted after 5.67 s, and the settings and the
  new master survived a full restart. CI runs the whole stack on every HA change.
- The slow disk was imitated by a small library in the Sentinel containers, not by a slow device.
