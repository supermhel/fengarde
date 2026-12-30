# A full Redis gets going again by itself (cloud, 2026-12-25 and 2026-12-29)

**Question:** Redis filled up during a long OpenSearch outage. Does the pipeline recover alone when OpenSearch is back?
Before this change it did not, or only by luck ([report](live-claims-2026-12-25-cloud.md#getting-out-of-a-full-redis)).
Design: [`2026-12-25-redis-full-recovery.md`](../design/proposals/2026-12-25-redis-full-recovery.md).

**Answer: yes, in all four cases, with nobody helping.**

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

## Tests

`services/ws3-indexer/test_full_redis.py` runs the same chain in virtual time on the real bus and runner code, with the store,
WS-2, WS-4, each indexer topic or WS-10 down until the intake is refused. It gets stuck again when the shares are taken out
(a test of its own checks that), when all shares are equal, or when the early clean-up is off. It also checks that no message
is acknowledged without its leaf, and an update while Redis is completely full (there the limit has to be raised once, to
900 MB).

## Not proven

- On a running stack: a long stop of WS-2, WS-4 or WS-10 (only in the test above), events that raise alerts, the HTTP ingest and
  its spool, the high-availability profile, and an update while Redis is completely full.
- One run per case.
