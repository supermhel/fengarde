# A full Redis gets going again by itself (cloud, 2026-12-25, 2026-12-29 and 2027-01-01)

**Question:** Redis filled up during a long OpenSearch outage. Does the pipeline recover alone when OpenSearch is back?
Before this change it did not, or only by luck ([report](live-claims-2026-12-25-cloud.md#getting-out-of-a-full-redis)).
Design: [`2026-12-25-redis-full-recovery.md`](../design/proposals/2026-12-25-redis-full-recovery.md).

**Answer: yes, in all seven runs that count, with nobody helping:** five with OpenSearch down, one with WS-4, one with WS-10.

**Machine:** a shared cloud machine (4 CPUs, 16 GB), homelab profile, 768 MB for Redis. The two fast runs were made on
2026-12-25 while the slow ones of that day ran beside them (a restart cut those off; they are not used); the slow ones on
2026-12-29 side by side. Between the two days only the Sentinel path and tests changed. The host's load is in
`host-fast.txt` and `host-slow.txt`.

**Run:** `benchmark/raw/cloud-2026-12-25-outage-buffer/run.sh` with `REMEDY=none`: 60 s of normal traffic, OpenSearch stopped,
lines until the intake is refused (slow) or until ws1's spool is full as well and lines are lost (fast), OpenSearch started
again, then only watching. Afterwards every line is read back by its number, and for every stored event the receipt of its
seal is looked up by the event's hash. Raw files: `benchmark/raw/cloud-2026-12-25-redis-full-recovery/`.

| Run | Rate, size | Intake refused after | Before the change | Caught up after, no help | Before the change, no help |
|---|---|---|---|---|---|
| `fast-1700` | 900/s, 1.7 KB, spool full | 422 s | 415 s | **7.9 min** | about 1,500 events, then nothing |
| `fast-4000` | 450/s, 4 KB, spool full | 366 s | 201 s | **3.9 min** | not run without help |
| `slow50-1700` | 50/s, 1.7 KB | 2.17 h | 2.35 h | **6.7 min** | 3 % after 16 min |
| `slow50-4000` | 50/s, 4 KB | 54.8 min | 57.9 min | **4.7 min** | 11 min |

| Run | Sent | Counted as dropped by ws1 | Missing in OpenSearch | Stored twice | Stored without a receipt |
|---|---|---|---|---|---|
| `fast-1700` | 599,037 | 27,958 | 27,958 | 0 | 0 |
| `fast-4000` | 250,516 | 14,090 | 14,090 | 0 | 0 |
| `slow50-1700` | 395,977 | 0 | 0 | 0 | 0 |
| `slow50-4000` | 169,582 | 0 | 0 | 0 | 0 |

- Redis itself never refused a write (`oom_errors` 0 in every sample) and was never killed. No dead letters.
- Redis stopped at 707 to 716 MiB of 768: the 8 % are kept free for the way out.
- "Caught up" means that nothing waits in any stream and the spool is empty.
- `fast-4000` holds out longer than before because the raw lines are now cleaned up early when Redis is nearly full; they were
  almost half of it before.

**The guide's table.** An event needs as much memory as before (1,890 and 4,492 bytes, `SHARE=0.92 model.py`), and raw lines no
longer count at the end. So `hours = (0.92 x 768 MiB - 1.9 MB) / (rate x bytes) / 3600`: 391,000 events of 1.7 KB or 164,500 of
4 KB; the slow runs took 390,936 and 164,542. The rows for 1 and 5 per second are calculated from that.

## With one Redis user per service, on a later version (2027-01-01)

After merging main at `fd92e5c5` (one Redis user per service, a changed sealer), on the same kind of cloud machine, alone on it:
each service logged in to Redis as its own user (`redis client list` is in each `.txt`), 900 lines per second of 1.7 KB until the
spool was full as well, and nobody helping. Raw files: `benchmark/raw/cloud-2027-01-01-redis-users-recovery/`.

| Run | Down | Intake refused after | Caught up after | Sent | Dropped by ws1 = missing | Stored twice | Without a receipt |
|---|---|---|---|---|---|---|---|
| `users-fast-1700` | OpenSearch | 412 s | **11.6 min** | 589,823 | 27,708 | 0 | 0 |
| `users-ws4-down` | `ws4-detection` | 873 s, started again after 17.6 min | **13.3 min** | 1,000,195 | 27,945 | 0 | 0 |
| `users-ws10-down` | `ws10-sealer` | 1,247 s, started again after 28.8 min | **15.3 min** | 1,602,117 | 27,611 | 0 | 0 |

`users-ws10-down-cut-off` is a first try of the last row: the machine was restarted when nothing waited any more, but before the stored
lines were read back. It proves nothing and does not count; the run above was made again from the start.

**Where lines were lost, and why:** only at `ws1-collectors`, and only after its syslog spool had reached its 64 MiB. That is on
purpose: these runs go on sending for about 30 seconds after the first lost line, to see that the loss is counted. The number missing in
OpenSearch is the number ws1 counted, and the missing lines are the last ones sent. Until the spool is full nothing is lost: Redis is full
first (the time in the table of the guide), then the spool takes another 128,000 to 155,000 short lines. The guide says the same:
"Lines that no longer fit there are lost and counted for syslog".

Redis refused nothing itself, no dead letters, and no service said that it may not run `INFO`.

**Slower than the first time:** `users-fast-1700` took 11.6 minutes, `fast-1700` 7.9. Both have a first phase of about three to
four minutes in which Redis stays full while the spool empties into it; after that the indexer did about 830 events per second instead
of 1,350. Whether that is the machine or the newer version was not looked into.

**The shares against what main changed since:** the sealer writes at most 500 small checkpoints per tenant and tick, and one receipt
message for up to 1,000 leaves, both before it releases leaves, so they stay at 100 %. `incident.members` is in the clean-up's list. WS-3
ends sessions by deleting keys, which a full Redis allows, and new sessions profit from the room kept free. The one-shot
`seal.catchup` is a bulk nobody waits for, and the clean-up does not touch it: it may fill Redis only to 92 % now.

## Tests

`services/ws3-indexer/test_full_redis.py` runs the same chain in virtual time on the real bus and runner code, with the store,
WS-2, WS-4, each indexer topic or WS-10 down until the intake is refused. It gets stuck again when the shares are taken out
(a test of its own checks that), when all shares are equal, or when the early clean-up is off. It also checks that no message
is acknowledged without its leaf, and an update while Redis is completely full (there the limit has to be raised once, to
900 MB).

## Not proven

- On a running stack: a long stop of WS-2 (only in the test above), events that raise alerts, the HTTP ingest and
  its spool, the high-availability profile, and an update while Redis is completely full.
- Dead letters have no share and no clean-up. When the sealer gives up on the log of one tenant, every waiting leaf becomes a larger
  dead letter; enough of them fill Redis to the end, and then somebody has to requeue or remove them.
- One run per case.
