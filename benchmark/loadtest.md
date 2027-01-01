# FENGARDE load test: throughput, latency, saturation

Measured 2026-10-28 on one laptop: "before" at commit `dd6f7d0` (harness on top
of `33e340f`), "after" with the bulk-write change that follows it. Raw outputs: [`raw/`](raw/). Everything below is a measured number for
**this machine only**; nothing here is a statement about SIEM-scale capacity.

**Headline (updated after the second round).** Three live-stack states, same
laptop, isolated compose project:

| | Held for 12 min | Started falling behind |
|---|---|---|
| Original (one PUT per document in ws3, `dd6f7d0`) | 20 events/s | ~25 events/s |
| + ws3 bulk writes (`f734d3a`), 1 WS-4 replica | 60 events/s (alert backlog drifted up) | ~100 events/s |
| + ws3 batched alert writes, **3 WS-4 replicas** | **100 events/s, alert backlog flat** | not found: 200 events/s still kept pace; 300-400 inconclusive (neighbour contention) |
| + single-EVALSHA window ops and capped alert evidence (round three), **1 WS-4 replica** | 150 events/s for 12 min, no loss, lag flat only for the first 6 min (see 5c) | ~170-215 events/s; with 3 replicas ~300 events/s kept pace, then WS-2/Redis saturate near 190-255 (contended host) |

What moved: first the `ws3-indexer` one-request-per-document writes, then the
alert read-modify-write path, and WS-4 turned out to be bound by Redis round
trips of its window counter (4.4 of ~5.7 ms per event), which scale-out
(`--scale ws4-detection=3`, the replica design the global window counter exists
for) removes. The zero-infra CPU ceiling (~900-1,500 events/s end to end) is
still far above the live number. Laptop-scale result only; see the limits at the
end. Sections: 1 zero-infra, 2 original live runs, 3 bulk writes, 4 WS-4
profile, alert batching and replicas, 5 window-op round trips and alert evidence,
6 per-event window batching and WS-2 vs Redis, 7 the 300-800 events/s run and
500 events/s soak (contended host), 8 the CI runner envelope (GitHub-hosted
runner, not server hardware), 9 the WS-4 realistic-stage regression from 46 to 58
rules, its cause and fix (contended host, a finding, not the claim result), 10 the
zero-infra harness with 60 rules on a shared cloud machine (not the laptop, not a server), 11 the
live stack with 60 rules and evidence sealing (the same kind of machine).

## Machine

| | |
|---|---|
| CPU / RAM | Intel Core i5-8365U (4 cores / 8 threads, 1.6 GHz base), 15.3 GB, Windows 11 Pro |
| Docker Desktop | 8 vCPU, 7.9 GB for the VM; OpenSearch heap `-Xms512m -Xmx512m` (compose default) |
| Python | 3.13.3 |
| Neighbours | Not an idle reference host: another compose project (`infra`, plus a small `ws8proof` one) and other editor sessions ran concurrently. Zero-infra run-to-run spread below is partly that. |

## 1. Zero-infra (no Docker): `tools/fengarde_loadtest.py`

```sh
python tools/fengarde_loadtest.py --repeat 3 --max-events 20000 --out benchmark/raw/zero-infra-2026-10-28.json
```

46 rules loaded (the full set). Each scenario is its own process (clean peak
RSS). Values are the median of 3 repeats, spread in brackets. Latency for the
stage rows is per-event service time; for the paced `e2e` rows it is
completion minus scheduled arrival, so queueing shows once offered > capacity.
In-memory sink instead of a bus; `MemoryStore` instead of OpenSearch.

Profiles: **realistic** = ~60% syslog / 20% ssh / 20% ASA from mostly unique
sources plus one 10-line brute-force burst per 500 events (the zero-infra run
emits 250 alert *messages* per 20,000 events, 1.25%; the live harness stamps every
event "now", so its windows fill much faster and alert messages were ~25% of
events, see section 4d. Alert messages are not alerts: one burst re-emits the
same `alert_id` for every event past the threshold, and 17,940 messages in the
100 events/s soak were only 358 distinct alert documents). **alert-heavy** = the older `fengarde_bench.py` mix where every ssh
line trips a rule (~1.3 alerts per event), a worst-case stress, not a
realistic ratio.

Per stage, closed loop, 20,000 events:

| Profile | Stage | events/s | p50 ms | p95 ms | peak RSS |
|---|---|---|---|---|---|
| realistic | WS-2 normalize | 2,098 (2,008-2,161) | 0.34 | 1.1 (0.9-1.2) | 43 MB |
| realistic | WS-4 detect+emit | 4,553 (3,986-5,190) | 0.075 | 0.6 (0.5-0.7) | 89 MB |
| alert-heavy | WS-2 normalize | 2,420 (2,340-2,452) | 0.30 | 0.86 | 41 MB |
| alert-heavy | WS-4 detect+emit | 311 (303-387) | 0.40 | 12.5 (9.5-12.9) | 88 MB |

End to end (WS-2 -> WS-4 -> WS-3 `MemoryStore`), paced open loop, one thread:

| Profile | Offered events/s | Achieved | Sustained (>=95%) | p50 ms | p95 ms | peak RSS |
|---|---|---|---|---|---|---|
| realistic | 100 | 100 | yes | 1.3 | 6.4 | 33 MB |
| realistic | 250 | 250 | yes | 2.3 | 16 | 38 MB |
| realistic | 500 | 499 | yes | 3.5 | 22 | 46 MB |
| realistic | 1,000 | 880-933 | **no** | 28-425 | 625-1,281 | 63 MB |
| realistic | 2,000 | 862-1,220 | **no** | 2,800-5,970 | 6,200-12,300 | 96 MB |
| realistic | unpaced max | 1,161 (871-1,460) | n/a | 0.6 | 1.9 | 96 MB |
| alert-heavy | 100 | 100 | yes | 3.3 | 14 | 33 MB |
| alert-heavy | 250 | 229-240 | **no** | 29-74 | 320-818 | 38 MB |
| alert-heavy | unpaced max | 255 (206-331) | n/a | 0.95 | 13 | 94 MB |

Reading it: single-process saturation is ~900-1,200 events/s for the realistic
mix and ~250 events/s when nearly every event is an alert (alert construction
and window bookkeeping dominate WS-4). Peak RSS stays under ~100 MB at 20,000
events; the earlier 425 MB README figure was measured with Docker Desktop and
other work running on the host and is not reproduced here.

Limits: only three log sources are generated, so the `class_uid` prefilter
skips most of the 46 rules for most events; a mix heavy in Windows/Sysmon
events would exercise more rules. Wall-clock timing on a shared laptop is noisy
(the brackets above are real run-to-run spread).

These numbers are for the 46-rule build. With 58 rules, WS-4 realistic first
regressed and was then partly recovered. Section 9 gives the cause, the fix and
the per-rule cost. It is a contended-host finding, not a re-measure of this table.
Section 10 has this whole harness with 60 rules, on a different machine.

## 2. Live stack (Redis streams + OpenSearch): `tools/fengarde_loadtest_live.py`

Sections 2a-2c below are the **before** measurement (per-document writes, `dd6f7d0`). The **after** measurement is section 3.

Isolated compose project `fgloadtest` (overlay
[`infra/docker-compose.loadtest.yml`](../infra/docker-compose.loadtest.yml):
no fixed container names, ports 16379/19200) with redis, opensearch,
provision, ws2, ws3, ws4, ws5 (stub LLM), ws8, ws9. Torn down with
`down -v` afterwards. WS-1 is bypassed (events are `XADD`ed straight onto
`raw.events`, as `devkit-feeder` does). Same realistic mix as above, unique
`ingest_id` per event. Sampled every 3 s: `XINFO GROUPS` (read/lag/pending),
OpenSearch `_nodes/stats`, `docker stats`.

```sh
export COMPOSE_PROJECT_NAME=fgloadtest LT_REDIS_PORT=16379 LT_OS_PORT=19200
docker compose -f infra/docker-compose.yml -f infra/docker-compose.loadtest.yml up -d --build \
  redis opensearch provision ws2-normalization ws3-indexer ws4-detection ws5-ai ws8-correlation ws9-resolver
python tools/fengarde_loadtest_live.py --rates 25 50 75 100 150 200 --step-s 60 --drain-timeout-s 1500 --out benchmark/raw/live-ramp-2026-10-28
python tools/fengarde_loadtest_live.py --rates --soak-rate 20 --soak-min 12 --out benchmark/raw/live-soak-2026-10-28
python tools/fengarde_os_probe.py          # OpenSearch ceiling probe
docker compose -f infra/docker-compose.yml -f infra/docker-compose.loadtest.yml down -v
```

### Ramp (60 s per step, no drain between steps)

`ws3 msgs/s` counts every message the indexer consumed (each event produces a
`normalized.events` and a `scored.events` message, plus alerts), so ~2.1
messages per input event. "Total lag" is the sum of consumer-group lag +
pending across all streams at the end of the step.

| Offered ev/s | WS-2 read/s | WS-4 read/s | ws3 msgs/s | Total lag at step end | Max container CPU (mean %) |
|---|---|---|---|---|---|
| 25 | 25 | 25 | 48 | 1,318 | opensearch 97, ws4 54 |
| 50 | 50 | 50 | 64 | 5,488 | opensearch 110 |
| 75 | 75 | 75 | 75 | 13,147 | opensearch 94, ws4 51 |
| 100 | 100 | 93 | 47 | 26,299 | opensearch 104, ws4 74 |
| 150 | 150 | 105 | 74 | 43,091 | opensearch 186, ws4 70 |
| 200 | 200 | 88 | 64 | 67,519 | opensearch 112, ws4 73 |

WS-2 kept up with every offered rate (its input stream lag was 0 throughout).
WS-4 held up to ~75 events/s and lagged beyond (a consequence of
back-pressure/CPU on a shared host; not isolated further). `ws3-indexer` was
behind from the first step: its throughput of 47-75 messages/s means roughly
**22-35 events/s** end to end. After stopping the producer, the 67,519-message
backlog drained in **1,103 s at ~70 ws3 messages/s**, the clearest
single capacity number: the indexer, working flat out, clears ~70 messages/s
(~30 events/s). OpenSearch heap peaked at 75-77% of 512 MB; the node stats
did not expose a write-queue rejection count.

### Bottleneck before the fix: `ws3-indexer` single-document writes

`tools/fengarde_os_probe.py`, run against the idle stack:

| OpenSearch write pattern | docs/s |
|---|---|
| serial `PUT /_doc`, fresh connection each (what the ws3 daemon does) | 48 |
| serial `PUT /_doc`, one keep-alive connection | 58 |
| `_bulk`, 500 docs per request | 4,745 |

The daemon's observed 47-75 messages/s matches the single-PUT ceiling, while
OpenSearch has ~80x headroom via bulk. In the ramp, `ws3-indexer` itself used
only 10-17% CPU (it is waiting on round trips), and OpenSearch used 95-185% of a
core. The module docstring in `services/ws3-indexer/storage/opensearch.py`
said at the time that the daemon path was deliberately not batched (the batch
path, `run()`, used by tests and `demo_e2e`, was). Why each PUT costs ~17-20 ms on
this host (request-level translog fsync on Docker Desktop's disk is the
likely cause) was **not** investigated.

### Soak: 20 events/s for 12 minutes

| | |
|---|---|
| Offered / produced | 20.0 events/s, 14,402 events |
| WS-2 and WS-4 | 20.0 events/s each, steady every minute |
| OpenSearch `events-*` growth | 19.9 docs/s mean (19.5-20.6 per minute) |
| Total lag | 0-240 messages, bounded (peaks 90 in minutes 7-8); backlog cleared in 4-6 s after stop |
| OpenSearch heap | 69-78% of 512 MB (401 MB max), no upward trend |
| Redis memory | max 19 MB |
| CPU (mean) | opensearch 44%, ws3 22%, ws4 16%, ws2 12%, redis 20% |
| `index_failed` counter | 183 by end of run; shown to be create-only 409s, see section 3c |

20 events/s is the highest rate **tested and held** for >=10 minutes. Rates
between 20 and 25 events/s were not run; 25 events/s showed lag growth in a
60 s window, not a long soak.

## 3. After: batched daemon writes (`/_bulk`)

Change: `ws3-indexer`'s daemon now gathers each read pass (up to `WS3_BULK_MAX`
= 500 messages) and writes it with ONE `/_bulk` request
(`BatchIndexHandler` in `services/ws3-indexer/main.py`, `OpenSearchStore.bulk_write`,
batch path in `services/shared/runner.py`). Semantics kept: `normalized.events`
use bulk `create` (a per-item 409 is success), other topics bulk `index` (idempotent
upsert on the deterministic id); alerts stay on the per-document CAS path so analyst
`triage` is preserved (*superseded by section 4b: alerts are now read and written in bulk*); messages are acked only after the bulk response is known,
per item (failed items stay unacked for redelivery, 429/5xx items are retried
in-process up to `WS3_BULK_RETRIES`=3, a whole-request failure acks nothing);
`WS3_BULK=0` switches the bulk batching off (per-document writes again), but it is not byte-for-byte the old path: the per-document handler now runs `index_doc(..., strict=True)`, so an alert whose CAS retries are exhausted raises `AlertCasExhausted` (left unacked, redelivered, dead-lettered at the cap) where the original code logged and acked it. Contract test:
`services/ws3-indexer/test_bulk_handler.py`.

Same procedure and same isolated project as section 2 (rebuilt images, fresh
volumes). Neighbours during these runs: the `infra` compose project (all services
idle, 0-5% CPU each) and no other active Docker project at the start of the
runs (`docker ps`); other editor sessions may have been running. The "before"
runs had the same neighbours, so the comparison is like for like to the extent a
shared laptop allows.

### 3a. Ramp (45 s per step, then drain)

```sh
python tools/fengarde_loadtest_live.py --rates 25 50 100 150 200 300 400 --step-s 45 --drain-timeout-s 1800 --out benchmark/raw/live-ramp-bulk-2026-10-28
```

| Offered ev/s | WS-2 read/s | WS-4 read/s | ws3 msgs/s | OpenSearch `events-*` docs/s | Total lag at step end |
|---|---|---|---|---|---|
| 25 | 25 | 25 | 68 | 25 | 4 |
| 50 | 50 | 50 | 135 | 50 | 17 |
| 100 | 100 | 98.5 | 260 | 100 | 705 |
| 150 | 150 | 90 | 293 | 151 | 3,904 |
| 200 | 203 | 78 | 334 | 204 | 9,496 |
| 300 | 274 | 82 | 397 | 275 | 18,163 |
| 400 | 341 | 94 | 498 | 345 | 32,718 |

Reading it: up to 50 events/s everything keeps pace; at 100 it is at the edge
(WS-4 98.5/s, lag 705); beyond that WS-4 reads only ~78-94 events/s while WS-2
and the indexer keep going, so `normalized.events` backs up (lag 26,573 of the
32,718 at 400/s). `ws3-indexer` is no longer the limiter: at 400 events/s it
handled ~500 messages/s using 45% CPU, versus a hard ceiling of ~55-75
messages/s before. WS-2 itself starts to trail at 300-400 events/s (274, 341).
After the producer stopped, the 32,718-message backlog drained in 431 s, with
WS-4 draining at ~74 events/s using ~62% CPU and Redis ~31%: WS-4 looks
latency-bound on its per-message bus round trips here rather than CPU-bound
(zero-infra WS-4 does ~4,500 events/s); this was not profiled further.

| | Before (per-doc, section 2) | After (bulk) |
|---|---|---|
| ws3 messages/s achieved | 47-75 (ceiling ~70) | 68 at 25 ev/s up to 498 at 400 ev/s (not saturated) |
| Highest offered rate with near-zero lag growth | below 25 events/s (lag already 1,318 at the end of the 25/s step; 20/s was the soak rate) | 50 events/s (lag 17); 100 borderline (lag 705, WS-4 98.5/s) |
| Backlog drain | ~70 ws3 messages/s (~30 events/s): 67,519 msgs in 1,103 s | ~74 events/s (WS-4-bound): 32,718 msgs in 431 s |
| Limiting stage | ws3-indexer (single PUT per doc) | WS-4 consume path, ~75-100 events/s |

### 3b. Soak: 60 events/s for 12 minutes

```sh
python tools/fengarde_loadtest_live.py --rates --soak-rate 60 --soak-min 12 --out benchmark/raw/live-soak-bulk-2026-10-28
```

| | |
|---|---|
| Offered / produced | 60.0 events/s, 43,206 events |
| WS-2 and WS-4 | 60.0 events/s each (WS-4 54.4 in one minute, 59.9-61.3 otherwise) |
| OpenSearch `events-*` growth | 60.0 docs/s mean (57.9-60.9 per minute) |
| Total lag | rose from ~230 to ~1,600 in the first 7 minutes, then ~1,550-1,650 for the remaining 5; cleared 86 s after the producer stopped |
| Where the lag sits | `alerts` stream, `cg-index` group (1,361 mid-run, 1,779 near the end): alerts still use the per-document CAS path (GET + conditional PUT); event streams stayed at 0-60 |
| OpenSearch heap | 71-77% of 512 MB (398 MB max) |
| Redis memory | max 52 MB |
| CPU (mean) | opensearch 87%, ws4 54%, redis 52%, ws2 31%, ws3 30% |
| Bulk counters (ws3 `/metrics`, whole session) | 0 failed items, 0 retried items |

So 60 events/s was held for 12 minutes with stage rates equal to the offered rate
and OpenSearch growth equal to the offered rate (no loss), but with a small
backlog in the alert path that grew from ~1,361 to ~1,779 across the second half
of the run, so a flat lag is only shown for the event path. Rates between 60 and
100 events/s were not soaked. The claim is 3x the "before" soak rate (20 -> 60
events/s), not more.

### 3c. `index_failed` = 183 (before) explained

The OpenSearch node stat `indexing.index_failed` was 183 after the first soak with
no errors in service logs. Evidence it is create-only 409s, not real failures:

1. `tools/fengarde_os_conflict_probe.py` against the live node
   (`raw/os-conflict-probe-2026-10-28.json`): `op_type=create` on a new id: HTTP
   201, counter +0; the same create again: HTTP 409
   `version_conflict_engine_exception`, counter **+1**; a plain index of an
   existing id: 200, +0; a `_bulk` create of [existing id, new id]: statuses
   [409, 201], counter **+1**. (A mapping-violating write returned 400
   `mapper_parsing_exception` and did NOT move the counter, so this counter does
   not reflect that kind of failure at all.)
2. In the bulk build ws3 counts per-item 409s itself. After the soak the
   `normalized.events` `conflicts_409` was 12,083 for the soak while the node's
   `index_failed` ended at 12,085 (+2 from the probe's own two deliberate
   conflicts; the ramp's 845 conflicts were already in the counter at the start of
   the soak). `failed_items` = 0 and `retried_items` = 0.
3. Why 409s happen: `normalized.events` and `scored.events` are written by
   independent threads to the same document id; when the scored copy lands
   first, the normalized create-only write conflicts and is (by design) dropped.
   In the soak that was 12,083 of 43,206 events (28%).

So the 183 were conflicts of the intended kind: noise in an OpenSearch counter,
not lost writes. A dashboard alerting on `index_failed` would false-alarm.

## 4. Round two: WS-4 profile, batched alert writes, WS-4 replicas

### 4a. Why WS-4 stops near 75-100 events/s

`tools/fengarde_ws4_profile.py` runs the real `Detector` one event at a time
against a real Redis (window counter on Redis, as the daemon wires it), from
inside the compose network (`raw/ws4-profile-2026-10-28.txt`):

| WS-4 per-event path | events/s (under cProfile) | ms/event | Redis round trips/event |
|---|---|---|---|
| window counter on Redis (as deployed) | 177 | 5.65 | 1.67 (window ops only) |
| window counter in-process (deque) | 788 | 1.27 | 0 |

So ~4.4 of 5.65 ms per event (78%) is the stateful rules' window-counter calls:
`_evaluate_stateful` is 89% of the profile, mostly `hit_distinct` (1.2 calls per
event: the password-spray / credential-stuffing rules evaluate on every auth
event) and `hit`. Each call is a separate Redis `MULTI` pipeline round trip. The
Redis round trip itself is slow on this host (`tools/fengarde_redis_rtt.py`,
`raw/redis-rtt-2026-10-28.txt`): PING 0.48 ms, the current 4-command `MULTI`
pipeline 1.42 ms, the same four steps as one `EVALSHA` 0.76 ms (the no-`MULTI`
pipeline did not help: 1.42 ms). ws4's container CPU stayed at 55-75% while its
throughput was capped: it waits on Redis; it is not computing.

What I did NOT change: moving the window ops to a Lua script would cut each call
~45% on this host, but `RedisWindowCounter` is shared with ws8 and has five test
fakes built around the pipeline call shape, and other branches are editing it
(`ws8-*`), so it is a separate, riskier change; per-event batching of all rules'
window ops into one pipeline needs an engine restructure. Both are listed under
open items. Instead I measured the supported scale-out: the window counter is
global in Redis precisely so that several WS-4 replicas share one count
(`main.py`, T6 comment), and the work is round-trip-bound, so replicas overlap it.

### 4b. Batched alert writes in ws3

Alert messages used to take the per-document read-modify-write path (GET, then a
conditional PUT, plus a cross-index search for unknown ids), and one burst
re-emits the same `alert_id` for every event past the threshold, so they were the
lagging stream at 60 events/s (lag 1,361 -> 1,779 in the earlier soak). Now a
batch is collapsed to the last payload per `alert_id`, read with one `_mget`,
and the known ids are written as one conditional bulk (`if_seq_no` /
`if_primary_term`) with the analyst's `triage` carried over; a stale version
(someone triaged in between) comes back as a per-item 409 and re-runs the old
per-document CAS path; unknown ids still use the old path (which also does the
routing-drift check). Tests: `test_bulk_handler.py` (triage survives, repeats
collapse to one mget and one conditional item, a triage written during the race
survives, a failed read leaves the alert unacked).

### 4c. Ramps (40 s steps). Neighbour state matters here

A different session's HA proof stack was running during these runs
(`siem-store-ha-*` OpenSearch nodes at 30-99% CPU, `ws8haproof-*`), listed per
run in `raw/neighbours-*.txt`. Treat single steps as noisy.

| Offered ev/s | 1 WS-4 replica: WS-4 read/s, total lag | 3 WS-4 replicas: WS-4 read/s, total lag |
|---|---|---|
| 50 | 49.9, 17 | |
| 75 | 74.8, 47 (alerts lag 0) | |
| 100 | 63.3, 1,180 | 100.1, 10 |
| 150 | 115.5, 2,583 | 151.3, 30 |
| 200 | 78.5, 6,710 | 199.8, 180 |
| 300 | | 105.0, 7,005 (WS-2 itself fell to 119/s) |
| 400 | | 51.1, 20,261 (WS-2 at 58/s) |

One replica again tops out at ~65-115 events/s depending on neighbour load.
Three replicas keep pace through 200 events/s. At 300 and 400 even WS-2, which
the replica count does not touch, fell to 119 and 58 events/s while the
neighbour's OpenSearch nodes were at 60-99% CPU, so those two steps measure the
contended laptop, not the pipeline, and are not a capacity number. After the
400/s step, the backlog drained with WS-4 at ~140 events/s and ws3 at ~380
messages/s.

### 4d. Soak: 100 events/s for 12 minutes, 3 WS-4 replicas

```sh
COMPOSE_PROJECT_NAME=fgloadtest LT_REDIS_PORT=16379 LT_OS_PORT=19200 docker compose -f infra/docker-compose.yml -f infra/docker-compose.loadtest.yml up -d --no-recreate --scale ws4-detection=3 ws4-detection
python tools/fengarde_loadtest_live.py --rates --soak-rate 100 --soak-min 12 --out benchmark/raw/live-soak-alerts-ws4x3-2026-10-28
```

| | 60 events/s soak, bulk only (section 3b) | 100 events/s soak, + alert batching, 3 WS-4 replicas |
|---|---|---|
| Events produced | 43,206 | 72,010 |
| WS-2 / WS-4 rate | 60.0 / 60.0 | 99.7 / 99.6 |
| OpenSearch `events-*` growth | 60.0 docs/s | 99.6 docs/s (99.3-108 per minute) |
| `alerts` stream lag (cg-index) | 1,361 mid-run, 1,779 near end | 0-3 throughout |
| Total lag | ~230 -> ~1,600 plateau, ~2,100 at the end | 52 at start, 19-402 per minute, 424 at the end (event path, transient), cleared 10 s after stop |
| Alert path counters (ws3 `bulk` counters, whole session incl. the ramps, covering the bulk path only) | n/a (per-document) | `bulk_docs` 18,166 in 15,617 bulk requests (~1.16 docs per request); `bulk_docs` counts items AFTER the per-`alert_id` collapse; 0 CAS conflicts, 0 failed, 0 retried (bulk path only, see the note below) |
| Alert messages consumed over the same session | n/a | ~34.5k: the `alerts`/`cg-index` read counter was 16,514 at the start of the soak window and 34,454 at the end (+17,940 in the soak), against 18,166 documents written, i.e. the within-batch collapse removed roughly half of all alert messages before they hit OpenSearch |
| Alert messages in the soak window | n/a | 17,940 messages = 25.1% of the 71,338 events, but only 358 distinct alert documents |
| OpenSearch heap | 71-77% | 66-77% (398 MB max) |
| CPU (mean) | opensearch 87%, ws4 54%, redis 52% | opensearch 64%, ws4 73% (3 replicas summed), redis 43%, ws3 34% |
| `index_failed` vs `conflicts_409` | 12,085 vs 12,083 (+2 probe) | 16,416 vs 16,430 for the whole session (within 14: the two reads were taken a few events apart) |

What the alert-batching numbers do and do not show:

* The collapse of repeated `alert_id`s inside a batch was exercised heavily: about
  34.5k alert messages became 18.2k bulk documents (roughly 1.9 messages per
  document). The ~1.16 documents per bulk *request* is a separate, small number:
  each read pass carries few distinct alert ids, so requests stay small.
* The ws3 counters (`cas_conflicts`, `failed_items`, `retried_items`, `bulk_docs`)
  only count the bulk path. Fresh alert ids and stale-CAS fallbacks go through the
  per-document `_index_alert_preserving_triage` (`get_versioned` + `find_alert_versioned`
  + `index_cas`, one alert at a time, after the bulk), and nothing counts them. So
  "0 CAS conflicts / 0 failed" does not cover those paths; whether the stale-version
  fallback was hit live is unknown. That path, the coalescing of same-id versions,
  the no-resurrection of a cleared triage and the exhausted-CAS no-ack are covered by
  unit tests only (`test_bulk_handler.py`).
* Performance note: because fresh alert ids are written one at a time, a burst of
  *new* alert ids gets no bulk benefit; the batching helps repeats of known ids.

So: 100 events/s held for 12 minutes with no loss, the alert backlog stays flat,
and the node's `index_failed` counter again equals ws3's own 409 count.
Neighbour state during the soak: the other session's HA OpenSearch nodes were at
45-70% CPU at the start and a Sentinel proof at 5-9% per container at the end
(`raw/neighbours-soak.txt`), so these are not idle-host numbers either.

## 5. Round three (stacked on #128): single-EVALSHA window ops, capped alert evidence, 300-600 events/s

Two WS-4 changes, found by profiling WS-4 against the real Redis **bus** (the
section 4a profile used the in-memory bus for produce/ack by mistake:
`fengarde_bench` forces `BUS_BACKEND=memory` at import, so it had missed the
alert path; fixed in `tools/fengarde_ws4_profile.py`):

1. `RedisWindowCounter.hit` / `hit_distinct` run as ONE `EVALSHA` instead of a
   4-command `MULTI` pipeline (same four steps in the same order, atomic like
   `MULTI/EXEC`; pipelines kept for fakes, `use_lua=False`, and Redis < 6.2).
2. `make_alert` read the ENTIRE window zset (`ZRANGE 0 -1`) per alert to cite at most
   50 ids; a 24 h credential-stuffing window holds thousands of values, and on a
   stream where a quarter of the messages are alerts that read was 64% of WS-4's
   per-event time (22.8 of 35.5 s in the profile, 750 `distinct_members` calls).
   `members_capped` does `ZRANGE 0..cap-1` + `ZCARD` in one round trip and returns the
   same ids and the same `omitted` count.

Equivalence evidence: `services/ws4-detection/test_window_lua_live.py` (runs in CI's
redis-integration job; output in `raw/window-lua-parity-2026-10-29.txt`) drives the
original pipelines and the new path side by side on a real Redis: 2,000 randomized
`hit`/`hit_distinct` calls (stale and out-of-order timestamps, repeated members,
short windows so entries age out) must return equal counts and leave identical zsets
and TTLs, the capped read must equal the slice of the full read, and the real
`Detector` over a 549-event stream (bursts, many-source stuffing, many-account
spray, shuffled arrival, then a redelivery pass) must emit identical `alert_id`
sequences (203 alert messages in the first pass, 298 on replay, identical under
both). `test_window_lua.py` (zero-infra, in the gate) pins the call shapes and the
fallbacks. The existing `test_window*.py` suites are unchanged and pass.

### 5a. WS-4 per event (real Redis bus, in-container, 3,000 events, under cProfile)

| Variant | events/s | ms/event |
|---|---|---|
| before: MULTI pipelines + full-window evidence read | 98 | 10.2 |
| + single EVALSHA | 131 | 7.6 |
| + capped evidence read (this change) | 197 | 5.1 |
| window state in-process (no Redis window I/O), for reference | 701 | 1.4 |

Single runs on a shared host; an earlier run of the last configuration gave 294
events/s, so treat the absolute numbers as +-50%, the ordering as solid. EVALSHA
vs the MULTI pipeline on this host (`raw/redis-rtt-2026-10-29.txt`): 0.40 vs 1.27 ms.

### 5b. Live ramps (isolated project, 40 s steps)

Host state, from `raw/neighbours-lua-*.txt`: **not an idle host.** Docker neighbours
were only the idle `infra` dev stack (all services 0-17% CPU, `siem-bus` /
`siem-store` 1-8%), no other compose project, but the Windows host itself ran at
27-65% CPU with 1.1-1.6 GB free RAM (other applications), so these are contended
numbers.

| Offered ev/s | 1 WS-4 replica: WS-4 read/s, lag at step end | 3 WS-4 replicas: WS-4 read/s, lag at step end |
|---|---|---|
| 100 | 100.2, 30 | |
| 150 | 150.3, 49 | |
| 200 | 167.7, 1,352 | |
| 300 | 208.1, 4,682 | 302.4, 279 |
| 400 | 216.0, 12,159 | 255.7, 5,720 (WS-2 at 254.7, raw lag 5,450) |
| 500 | | 190.6, 18,038 (WS-2 at 191.2, raw lag 17,800) |
| 600 | | 252.3, 32,466 (WS-2 at 254.5, raw lag 32,220) |

- **Loss:** none observed. After each step the producer was stopped and the whole
  backlog drained (12,159 messages in 48 s at 259 WS-4 events/s for one replica;
  32,466 in 114 s at 286 events/s for three); the OpenSearch event-doc growth rate
  tracked what WS-2/WS-4 processed, not more.
- **One replica** now keeps pace through 150 events/s (was 60-100) and saturates
  around 170-215 events/s (WS-4 CPU ~55-58%, Redis 55-72%).
- **Three replicas** keep pace at 300 events/s (lag 279) and then saturate at about
  190-255 events/s of *WS-2* throughput: from 400 events/s the lag sits in
  `raw.events` (WS-2's input), not `normalized.events`. At that point WS-2 used
  45-68% CPU, Redis 70-85% and `ws3-indexer` ~47%; WS-2 is one consumer thread and
  Redis is a single thread, and I did not isolate which of the two is the limit.
  The 400-600 steps overlap in time with host CPU rising from 27% to 42%, so the
  decline from 255 to 191 events/s between the 400 and 500 steps is as likely host
  contention as pipeline behaviour; no clean capacity number is claimed above
  ~300 events/s with three WS-4 replicas.

### 5c. Soak: one WS-4 replica, 150 events/s, 12 minutes

| | |
|---|---|
| Produced / WS-2 / OpenSearch event docs | 150.0 / 150.0 / 150.1 per s (108,015 events) |
| WS-4 | 143.4 events/s mean over the window |
| Total lag | 35 at start; **first 6 minutes: 29-616**; second 6 minutes: 542-2,701, 4,852 at the end (all in `normalized.events`/`cg-detect`; `raw.events` and `alerts` ~0); cleared 32 s after the producer stopped |
| Neighbours at the end of the run | host CPU 65%, `infra-ws9-resolver` 42%, `siem-store` 37%: the idle dev stack woke up during the second half |
| `index_failed` vs ws3 `conflicts_409` | 11,018 vs 11,018 (exact), `failed_items` 0, `cas_conflicts` 0 |
| CPU (mean) | opensearch 80%, redis 60%, ws4 55%, ws3 46%, ws9 48%, ws2 34% |

So 150 events/s sustained with no loss for 12 minutes, but **not a flat-lag hold**:
one replica is at its edge there (lag flat for six minutes, then growing while the
host got busier). The earlier 100 events/s soak needed three replicas; one replica
now holds 100 (ramp) comfortably and 150 marginally.

## 6. Round four (stacked on #132): one Redis round trip per event for all window ops; what limits above ~250 events/s

### 6a. Per-event batching of window ops

`Detector.process` used to call each stateful rule's `evaluate()` in turn, one Redis
round trip per rule. It now plans every count/distinct stateful rule's window op first
(`Rule.begin_evaluate`), sends them all with `RedisWindowCounter.hit_many` (one
non-transactional pipeline of the same `EVALSHA`s, in rule order), then finishes each
rule (`finish_evaluate`). Window keys include the rule id, so the ops are independent and
the batch leaves the same state and verdicts as the sequential loop. Periodic (beacon)
rules, a different counter object, stateless rules and any rule whose `evaluate` was
replaced on the instance keep the plain path; `FENGARDE_WINDOW_PIPELINE=0` switches the
batching off.

Equivalence evidence: `test_window_pipeline.py` (zero-infra, in the gate): per-event
matched rule ids and final window state equal between sequential and batched evaluation,
one `hit_many` per event, same total number of window ops. `test_window_lua_live.py`
(CI redis-integration; `raw/window-pipeline-parity-2026-10-29.txt`) on a real Redis:
549 events twice (shuffled, bursts, many-source stuffing, many-account spray): identical
per-event matched rules, identical `alert_id` sequence (298 alert messages), and 2,175
identical window zsets (members, scores, TTLs within 2 s) between `seq` and `pipe`.

Per event, real Redis bus, in-container, 3,000 events, alternating A/B on the same
stack (`raw/ws4-profile-pipeline-ab-2026-10-29.txt`):

| `FENGARDE_WINDOW_PIPELINE` | events/s (cProfile) | ms/event | Redis round trips/event |
|---|---|---|---|
| 0 (sequential) | 447, 486 | 2.24, 2.06 | 2.68 |
| 1 (batched) | 517, 572 | 1.93, 1.75 | 1.83 |

So about +16% events/s and -32% round trips. (The absolute numbers are higher than the
section 5a profile because the host was quieter this time; compare only within this
table.)

### 6b. Is WS-2 or Redis the limit above ~250 events/s? Controlled experiments

Host during these runs: Windows host CPU 20-37% (was 27-65% before), 1.0-1.6 GB free
RAM; Docker neighbours only the idle `infra` stack (`raw/neighbours-*.txt`). Still not a
verified-idle host.

**E1, WS-2 alone** (`tools/fengarde_ws2_isolate.py`, `raw/ws2-isolate-2026-10-29.json`):
ws3/ws4/ws5/ws8/ws9 stopped, a 30,000-event backlog prefilled on `raw.events`, K WS-2
replicas drain it:

| WS-2 replicas | drain rate (events/s) | WS-2 CPU (per replica) | Redis CPU mean / max | Redis ops/s mean / max |
|---|---|---|---|---|
| 1 | 1,346 (second run 1,144) | 60% / 65% | 21% / 30% | 2,584 / 3,870 |
| 2 | 1,707 | 63% | 28% / 38% | 3,231 / 5,885 |
| 3 | 1,740 | 49% | 33% / 52% | 4,051 / 6,691 |

One WS-2 process normalizes ~1,150-1,350 events/s when nothing else competes (5x the
~250 it showed inside the full ramp), and going from 2 to 3 replicas adds almost
nothing (1,707 -> 1,740) while Redis sat at 33% CPU and no slowlog entry appeared:
neither WS-2's own code nor Redis was the limit at 250 events/s. (`redis-benchmark`
inside the container: 69,500 XADD/s with 8 clients, 222,800/s pipelined by 16; PING 48,000/s.)

**E2, full pipeline, WS-4 x3, WS-2 x1 vs x2** (40 s steps, `raw/live-ramp-pipeline-ws2x{1,2}-*`):

| Offered ev/s | WS-2 x1: WS-2 / WS-4 read/s, raw lag | WS-2 x2: WS-2 / WS-4 read/s, raw lag |
|---|---|---|
| 300 | 289 / 288, 360 | 300 / 300, 0 |
| 400 | 400 / 400, 39 | 400 / 401, 0 |
| 500 | 394 / 395, **3,850** | 500 / 500, 49 |

Redis in these runs: 7,300-10,800 ops/s mean (peaks 13-14k) at 300-500 events/s,
CPU 49-88% of a core, slowlog (commands over 10 ms) 31-45 entries cumulative. After the
x1 run stopped, the 4,036-message backlog drained in 12 s.

What the evidence says, in order of how firmly:

* **Measured:** a single WS-2 replica holds 400 events/s and falls behind at 500
  (394/s processed, raw lag 3,850); two replicas hold 500 events/s with WS-4 x3
  (lag 49). Nothing was lost in either run (every backlog drained). The previous
  round's ~190-255 events/s ceiling with three WS-4 replicas did not reproduce on the
  quieter host with batched window ops: 300 and 400 events/s are now held with one WS-2.
* **Measured:** WS-2 is not intrinsically slow (E1: 1,150-1,350 events/s alone). Its
  ~400 events/s ceiling inside the full pipeline is a contention effect: the same process
  slows ~3x when ws3, 3 WS-4 replicas, OpenSearch and Redis share the CPUs.
* **Measured, not conclusive:** Redis is not saturated by operation count (13-14k ops/s peak
  vs a 69.5k XADD/s ceiling) but ran at 78-88% of a core at 500 events/s with 10-67 ms
  stalls in the slowlog, and its heaviest commands by total time were `EVALSHA`
  (245k calls, 50 us each, 12.3 s), `XREADGROUP` (120k calls, 80 us, 9.7 s) and `XADD`
  (1.04M calls, 9 us, 9.1 s; `raw/redis-commandstats-2026-10-29.txt`). So Redis is the
  next resource to saturate but I did not push it to saturation: no run above 500 events/s
  was made.
* **Not shown:** which resource saturates first above 500 events/s; whether the ~3x
  slowdown of WS-2 under load is CPU contention in the Docker VM or Redis queueing (no
  per-core accounting inside the VM).

## 7. 300-800 events/s run (CONTENDED host: not idle)

Run 2026-10-29 15:44-16:09 UTC after the owner confirmed no other session was running
anything. **The host was not idle and this is a contended run.** Pre-run check:
`docker ps` showed only this project plus the owner's `infra` dev stack (all services
under 5% CPU); the Windows host was at 62% CPU with 1.7 GB free RAM, top processes
Explorer, a mouse-mover utility, two old Python processes (started 15 Oct), Chrome, the
Claude desktop app, Hermes and Docker Desktop. I closed nothing that was not mine. A
5-second host log across the whole run (`raw/hostcpu-idle-run-2026-10-29.txt`, 243
samples): mean 78% CPU, min 14%, max 100%, free RAM 0.6-1.7 GB; around the individual
runs the instantaneous readings were 10-28% (`raw/neighbours-idle-*.txt`). Treat all
numbers below as lower bounds of what an idle machine would do.

Config: WS-2 x2, WS-4 x1 then x3, ws3/5/8/9 x1, OpenSearch 512 MB heap, 40 s steps.

| Offered ev/s | WS-4 x1: WS-4 read/s, `normalized` lag at step end | WS-4 x3: WS-2 / WS-4 read/s, total lag at step end |
|---|---|---|
| 300 | 286, 440 | 299 / 300, 50 |
| 400 | 353, 2,398 | 400 / 401, 124 |
| 500 | 347, 7,559 | 499 / 497, 756 |
| 600 | 329, 18,250 | 557 / 431, 9,386 (raw lag 2,780, normalized 4,220) |
| 800 | 282, 37,859 | 707 / 555, 21,100 (raw lag 6,060, normalized 10,628) |

* **No loss at any rate:** every backlog drained after the producer stopped (38,191
  messages in 102 s for x1; 21,100 in 42 s for x3).
* **One WS-4 replica** saturates around 330-350 events/s (WS-4 CPU 48-58%: it waits on
  Redis, as in section 5); **three** keep pace through 500 events/s and saturate between
  500 and 600.
* **Which resource saturates first:** at 500 events/s Redis is at 66-89% of a core (13.7k
  ops/s) and at 600-800 events/s it is at 78-87% while WS-2 (2 replicas, 84-90% summed)
  and WS-4 (3 replicas, 98-119% summed) both start to fall behind together. That
  pattern (neither consumer pegged, Redis highest and stalled commands in the
  slowlog) points to the single-threaded Redis as the shared limit above ~500
  events/s, but with this contended host I cannot separate it from CPU shortage in
  the Docker VM, and I did not run `redis-benchmark` while the full load was on.

### 7a. Soak: 500 events/s for 12 minutes (WS-2 x2, WS-4 x3)

```sh
python tools/fengarde_loadtest_live.py --rates --soak-rate 500 --soak-min 12 --out benchmark/raw/live-soak-idle-500-2026-10-29
```

| | |
|---|---|
| Produced / WS-2 / WS-4 / OpenSearch event docs | 500.0 / 500.0 / 500.0 / 500.1 per s (360,050 events): no loss |
| Event path lag (`raw`, `normalized`, `scored`) | 0-60 throughout |
| **Total lag** | 185 at start -> **14,251 at the end, growing ~1,150 messages per minute**; cleared 54 s after the producer stopped |
| Where the lag sits | the `alerts` stream, consumer group **`cg-correlate` = WS-8 correlation** (2,549 -> 5,809 -> 13,985 across the run); every other group stayed at 0-30 |
| Redis | 94% of a core mean, 13,451 ops/s mean (17,496 max), 441 MB (streams held back by the lagging WS-8 group), 92 slowlog entries |
| Other CPU (mean) | WS-4 x3 120% summed, opensearch 87%, WS-2 x2 63% summed, ws3 55%, ws9 60%, ws8 49% |
| `index_failed` vs `conflicts_409` | 67,365 vs 67,398 (within 33; the two reads were taken seconds apart) |
| ws3 bulk counters | `failed_items` 0, `retried_items` 0, `cas_conflicts` 0 on every topic |

So **500 events/s is held on the event path for 12 minutes without loss, but not as a
steady state:** WS-8 (one replica, ~49% CPU) falls behind on alert messages (about a
quarter of events at this mix, ~125/s) and its backlog grows linearly. It is the first
consumer to fall behind in this configuration, and Redis, at 94% of a core, is the
other resource close to its limit. WS-8 was not scaled or profiled here.

## 8. CI runner envelope (GitHub-hosted runner, roadmap S4)

The same harness (`tools/fengarde_loadtest_live.py`) run by the workflow
[`.github/workflows/capacity-envelope.yml`](../.github/workflows/capacity-envelope.yml)
on a standard GitHub-hosted `ubuntu-latest` runner. The two runs below were
triggered by a push to the S4 branch, on earlier versions of that workflow
(commits `ff31238c` and `d53877d2`, which carried a temporary `push` trigger
because a new `workflow_dispatch` workflow cannot be started before it is on
`main`); the steps and the harness command are the ones the merged manual
workflow runs, except that run 1 used the older default ramp (100-800). Setup: the whole stack (Redis, one
OpenSearch node with a 512 MB heap, WS-2 x2, WS-4 x3, ws3, ws5 with the stub LLM,
ws8, ws9) and the load generator share the runner's 4 vCPU. The runner's specs
are read from the runner itself before the stack starts
(`tools/capacity_envelope.py specs`). Ramp: 60 s per rate, no drain between
steps; then a 12-minute soak at 500 events/s. Raw outputs:
`raw/ci-envelope-2026-12-03-run{1,2}.*` (summary, 3-second samples, runner specs,
envelope verdict). A step counts as **held** when OpenSearch indexed at least 95%
of the offered events/s and the `raw` plus `normalized` backlog at step end was
under one second of input. These are **CI runner numbers, not a server envelope**:
a GitHub-hosted runner is a shared virtual machine, and the two runs below landed
on different CPUs.

### CI runner envelope (GitHub-hosted runner, 4 vCPU, 15.6 GiB RAM, AMD EPYC 7763 64-Core Processor, Ubuntu 26.04.1 LTS), not server hardware

Run 1, 2026-12-03 03:10Z, commit `ff31238c` (workflow run 47021925131), runner
image ubuntu26 20261122.9.1, load average 0.89 before the run.

| Offered ev/s | WS-2 read/s | WS-4 read/s | OpenSearch event docs/s | Backlog at step end (all groups) | Redis CPU | Held |
|---|---|---|---|---|---|---|
| 100 | 100 | 100 | 101 | 22 | 12% | yes |
| 200 | 200 | 200 | 200 | 28 | 19% | yes |
| 300 | 300 | 300 | 300 | 57 | 24% | yes |
| 400 | 400 | 400 | 400 | 63 | 30% | yes |
| 500 | 500 | 500 | 499 | 84 | 47% | yes |
| 600 | 600 | 600 | 602 | 86 | 50% | yes |
| 800 | 800 | 800 | 802 | 450 | 55% | yes |

Backlog at the end of the ramp 450 messages, drained in 6 s. Every step held, so
this run did not find the ceiling; run 2 extends the ramp.

### CI runner envelope (GitHub-hosted runner, 4 vCPU, 15.3 GiB RAM, Intel(R) Xeon(R) 6975P-C, Ubuntu 26.04.1 LTS), not server hardware

Run 2, 2026-12-03 04:02Z, commit `d53877d2` (workflow run 47028314574), runner
image ubuntu26 20261122.9.1, load average 0.97 before the run.

| Offered ev/s | WS-2 read/s | WS-4 read/s | OpenSearch event docs/s | Backlog at step end (all groups) | Redis CPU | Held |
|---|---|---|---|---|---|---|
| 100 | 100 | 100 | 100 | 19 | 7% | yes |
| 200 | 200 | 200 | 199 | 53 | 10% | yes |
| 400 | 400 | 400 | 400 | 57 | 27% | yes |
| 600 | 600 | 600 | 602 | 89 | 25% | yes |
| 800 | 800 | 800 | 803 | 112 | 36% | yes |
| 1,000 | 1,000 | 1,000 | 1,008 | 136 | 58% | yes |
| 1,200 | 1,200 | 1,201 | 1,195 | 223 | 55% | yes |
| 1,600 | 1,600 | 1,539 | 1,610 | 10,528 | 56% | no |
| 2,000 | 1,947 | 1,474 | 1,980 | 48,920 | 62% | no |

* **Ceiling on this runner: held through 1,200 events/s, not at 1,600.** At 1,600
  WS-4 (three replicas) falls behind first: it reads 1,539/s and the `normalized`
  backlog reaches 3,111 at step end while WS-2 still keeps pace. At 2,000 WS-2 starts
  to lag too (`raw` backlog 2,700) and WS-4 drops to 1,474/s. OpenSearch event docs
  keep pace in both steps because ws3 indexes `normalized.events` directly; the lag
  is in detection. Nothing was lost: the 48,920-message backlog drained in 40 s.
* **What saturates:** the harness sums the CPU of a scaled service's replicas, so
  WS-4 at 83-89% from 1,200 events/s up is all three replicas together (roughly
  30% of a core each), not one replica near a core. Redis stayed at 55-62% of a
  core. The limit is the runner's total CPU: all containers together averaged 351%
  of the 400% at 1,200 events/s and 371% at 1,600 (max 403%), with the load
  generator running on the same 4 vCPU on top. No single service or Redis is
  pegged; the machine is full.

### CI runner envelope (GitHub-hosted runner, 4 vCPU each: run 1 AMD EPYC 7763 64-Core Processor / 15.6 GiB RAM, run 2 Intel(R) Xeon(R) 6975P-C / 15.3 GiB RAM, Ubuntu 26.04.1 LTS), not server hardware: 500 events/s soak, 12 minutes

| | Run 1 (AMD EPYC 7763) | Run 2 (Xeon 6975P-C) |
|---|---|---|
| Events / OpenSearch event docs per s | 360,050 / 499.9 | 360,050 / 500.2 |
| WS-4 read/s | 500.0 | 500.0 |
| Total backlog, soak start -> end | 85 -> 0 | 97 -> 0 |
| **WS-8 (`alerts` / `cg-correlate`) backlog** | 0 -> max 39 -> 0, slope 0.0 messages/min | 0 -> max 5 -> 0, slope -0.1 messages/min |
| WS-8 alert messages read | 120.1/s | 120.1/s |
| Post-soak drain | 2 s | 2 s |
| Redis (one thread) | 47% of a core mean, 15,778 ops/s mean, 475 MB max | 26% of a core mean, 16,062 ops/s mean, 993 MB max (streams still held the 2,000 events/s ramp) |
| WS-8 CPU (one replica) | 28% mean | 20% mean |

**WS-8 kept up at 500 events/s on both runners:** its backlog stayed flat (the
verdict rule in `tools/capacity_envelope.py` is a least-squares slope under 60
messages/min over the second half of the soak plus a finished drain; the laptop
soak in section 7a failed it at ~1,150 messages/min). This does not contradict 7a:
7a ran on a contended laptop (host CPU mean 78%) where WS-8 had about half a core;
here the runner's load average was below 1 before each run and no other job ran on it
(assumed from GitHub-hosted runners being single-job VMs, not measured during the run). It shows WS-8 is not intrinsically too slow
for 500 events/s at this mix (about 120 alert messages/s), not that it keeps up on
any host.

Limits of this section: two runs, one per runner CPU type, so no run-to-run spread
on the same hardware; the same synthetic three-source mix as sections 1-7; one
OpenSearch node; the load generator runs on the same 4 vCPU; `os_index_failed`
counts rose during the soak (93,723 in run 1, 112,661 in run 2), which section 7a found to track
the 409 conflicts of idempotent alert re-writes, not checked again here. **No
statement about server hardware follows from this section;** the server envelope
(no claim in `docs/claims.yml` covers it) stays open.

## 9. WS-4 realistic-stage regression, 46 -> 58 rules: cause and fix (2026-12-08, CONTENDED host: a finding, not the claim result)

**Not the `perf-zero-infra` claim measure.** Every number below comes from a
busy laptop (host CPU 57-100% during the runs) and the build comparisons ran the WS-4 stage only.
Section 1's 46-rule table stays the recorded result for this laptop, and
`perf-zero-infra` rests on section 10, not on this one. Other test
gates were running on the same host. The result is therefore given in relative
terms: work counts, each rule's share of WS-4 time, and throughput ratios
between builds run alternately in the same round. Absolute events/s appear
only as context, each next to the host load it was measured under.

**Result in relative terms.**

* Before the fix, `common_large_outbound_flow` took 48% of WS-4 rule-evaluation
  time (7.5 of 15.5 s per 20,000 events, per-rule timing). The eight Windows
  process-launch rules took another 22%. After the fix, `common_large_outbound_flow`
  takes about 1% (32 of 2,783 ms) and the eight rules take 24% (674 of 2,783 ms).
* `Path.resolve()` calls in the stage loop fell from 7,841 to 1 (15,682 to
  2 `GetFinalPathNameByHandle` syscalls on Windows). Selection matches
  fell from 823,680 to 408,160. These counts come from the table below and do
  not depend on host load.
* Stage throughput, fixed build against `main` in the same alternated round:
  3.7x, 4.1x and 4.1x at 57-87% host CPU, and 4.5-9.1x at 99-100%. Against the
  46-rule build: 0.43x, 0.66x and 0.65x at 57-87%, and 0.61-0.67x at 99-100%.
  The 57-87% range is four CPU samples, one before the first round and one
  after each round. The same range is given for the throughput table below.

**What was seen.** A contended full run on `main` (`bb2e5223`, 58 rules)
showed WS-4 realistic at 779 / 828 / 921 events/s, against section 1's 4,553.
WS-2 got faster in the same run, so host contention alone does not explain it.

**Cause, found with cProfile and per-rule timing** (`stage-ws4` code path,
realistic mix, 20,000 events, of which 11,760 are generic syslog, 3,920 ASA
and 4,320 ssh):

1. **A filesystem call per `not_in` check (a defect).**
   `shared.allowlist.load_allowlist` built its cache key with
   `Path(allowlists_dir).resolve()` on every call, so every cache hit cost one
   `realpath` / `GetFinalPathNameByHandle` syscall. `load_allowlist` runs on every
   `not_in` evaluation. `common_large_outbound_flow` (added 2026-11-20) has two
   `not_in` selections, and every ASA network event reached them because all
   selections were matched before the condition was looked at (cause 2). It
   cost 1.9 ms per call against 5-150 µs for every other rule, which is about
   half of the stage time on this host. Syscall cost grows with host load,
   which is why the slowdown varied so much between runs. Fix: the resolved
   form of an absolute directory is memoised (`_resolved_dir`). A relative
   directory is still resolved on every call, because its meaning depends on
   the working directory.
2. **Eager selections plus a per-event re-parse (an inefficiency that the
   new rules made expensive).** `Rule._eval_condition` matched every selection,
   then re-walked the condition tokens with the recursive-descent parser on
   every event. Generic syslog normalizes to class 1002 / activity 1, the same
   class and activity the eight Windows process-launch rules key on (added
   2026-11-21, 8-10 selections and 15-25 tokens each). So all eight are
   candidates for 60% of this mix, at 25-60 µs each per syslog line. Fix: the
   condition is compiled once at load time into a closure tree with the same
   grammar (`_compile_condition`). It short-circuits, and selections are
   matched lazily, at most once per event. Selections hold no state that
   affects a verdict, so the verdicts do not change. A condition that does not
   compile keeps the parser path, with the same warn-once and fail-closed
   behaviour. Two side effects of a skipped selection no longer happen:

   * An exception it would have raised.
   * The one-time log of a broken allowlist. That log now appears only once a
     `not_in` selection on that allowlist is actually reached.

   A `RecursionError` raised while a compiled condition is evaluated now fails
   closed with the same warning.

Work counts per 20,000 realistic events. These come from cProfile call counts
and a counting wrapper around `Path.resolve`, so host load does not affect
them:

| Build | Rules | Rule evaluations | Selection matches | `Path.resolve()` calls in the stage loop |
|---|---|---|---|---|
| 46-rule baseline (`d473c3d9`) | 46 | 145,520 | 153,360 | 1 |
| `main` before the fix (`429965cf`) | 58 | 251,360 | 823,680 | 7,841: one per `load_allowlist` call (7,840), each making two `nt._getfinalpathname` syscalls (cProfile counted 15,682) |
| this fix | 58 | 251,360 | 408,160 | 1 (once, then memoised) |

**Stage throughput before and after.** The three builds ran alternately, three
rounds, `python tools/fengarde_loadtest.py --worker stage-ws4 --n 20000 --profile realistic`.
Host CPU was 57-87%:

| Build | events/s | p50 ms | p95 ms | alerts |
|---|---|---|---|---|
| 46-rule baseline (`d473c3d9`) | 6,641-10,101 | 0.045-0.060 | 0.27-0.42 | 250 |
| `main` before the fix | 1,055-1,195 | 0.30-0.32 | 3.5-3.8 | 250 |
| this fix | 4,342-4,418 | 0.14 | 0.52-0.54 | 250 |

In an earlier alternated set at 99-100% host CPU, the three builds measured
4,493-5,535, 338-688 and 3,013-3,377 events/s. On alert-heavy, one round at a
host mean of about 66%, they measured 327, 227 and 615 events/s, with 26,537
alert messages in each build. The alert counts are identical across builds
in every run.

**What remains is the cost of the new rules, not a defect.** After the fix,
the stage is about 0.65x the 46-rule build on the same host. The 12 rules added
since then take 765 of 2,783 ms of rule evaluation per 20,000 events (median of
3 passes, host CPU about 61%):

| Rule (added since the baseline) | Class bucket | Candidate evaluations / 20,000 | µs per evaluation |
|---|---|---|---|
| win_lsass_dump_cmdline | 1002 | 11,760 | 10.6 |
| win_event_log_cleared_cmdline | 1002 | 11,760 | 9.9 |
| win_shadow_copy_deleted | 1002 | 11,760 | 8.8 |
| win_local_account_created | 1002 | 11,760 | 6.8 |
| win_powershell_encoded_command | 1002 | 11,760 | 6.5 |
| win_certutil_download | 1002 | 11,760 | 5.3 |
| win_service_created_cmdline | 1002 | 11,760 | 4.8 |
| win_scheduled_task_created | 1002 | 11,760 | 4.6 |
| common_refused_connection_scan | 4001 | 3,920 | 10.4 |
| common_large_outbound_flow | 4001 | 3,920 | 8.1 (1,918 before the fix) |
| common_ids_high_severity_alert | 4001 | 3,920 | 4.8 |
| ot_write_unlisted_source | 4001 | 0 (`default_enabled: false`, nobody opted in) | n/a |

The stateful rules that were already there (brute force, spray, port scan,
39-55 µs per evaluation) still take most of the rule time. They also carry
window features added after 2026-10-28, for example the S11 keyed evidence
window. The window pipeline (`FENGARDE_WINDOW_PIPELINE`) makes no material
difference in zero-infra: three alternated pairs gave 5,417-6,475 events/s with
it on and 4,799-6,316 with it off.

**Path to a higher number (not done here).** The prefilter buckets rules by
`class_uid` only. A second key, for example "the rule requires
`unmapped.process_launch`", would drop the eight process-launch rules from
every generic-syslog line. The full harness has since been run again, on
another machine: section 10.

**Guards.** `services/ws4-detection/test_detect_hot_path.py` counts work, not
time:

* Every shipped rule must compile.
* The compiled closure must give the parser's verdict on every truth
  assignment of the rule's selections.
* A false first conjunct must stop evaluation.
* 200 `not_in` evaluations must call `Path.resolve()` zero times.

`services/shared/test_allowlist.py` checks that a cache hit does not resolve.
Run against `main` before the fix, the resolve guards fail
(`resolved ... 200 times in 200 evaluations`, `called resolve() 100 times`).
With compilation disabled, the short-circuit guards fail (4 selections matched
where 1 is expected).

## 10. Zero-infra with 60 rules on a shared cloud machine (2026-12-24)

The full harness of section 1, run twice on the current rule set. **A shared cloud
virtual machine, not a server and not the laptop of section 1.** Section 1 stays the
recorded result for the laptop; the tables below repeat its medians only so that both can
be read side by side.

**Result.** No throughput figure is lower than in section 1; 12 of the 16 medians are higher and
4 are equal.

* **Higher:** all six unpaced figures (WS-2, WS-4 and end to end, both mixes), and the paced
  rates the laptop did not hold in every repeat: 1,000 and 2,000 events/s realistic; 250, 500,
  1,000 and 2,000 alert-heavy.
* **Equal (within 0.2%):** the paced rates both machines held in every repeat: 100, 250 and 500
  events/s realistic, 100 alert-heavy. There the offered rate is the limit, not the machine.

Peak memory is about the same (98 MB against 97 MB). **This does not show that FENGARDE became
faster:** the processor, the operating system, the Python build and the load on the machine all
differ from the laptop, and the 46-rule build was not run here. What the 14 additional rules
cost is therefore not known from these numbers.

### Machine and command

| | |
|---|---|
| Machine | Claude Code cloud container on a KVM virtual machine; the physical host is shared and cannot be seen from inside |
| Processor | `Intel(R) Xeon(R) Processor @ 2.10GHz` (family 6, model 207), 4 vCPU |
| Memory | 15.7 GiB, no swap |
| System | Ubuntu 24.04.5 LTS, kernel 6.18.44-fc-v5705 |
| Python | 3.13.18, PyYAML 6.0.2 and redis 8.1.0 from `services/ws4-detection/requirements.txt` |
| Commit, rules | `d44b158`, clean checkout, 60 rules loaded |

```sh
python tools/fengarde_loadtest.py --repeat 3 --max-events 20000 --out benchmark/raw/zero-infra-2026-12-24-cloud.json
python tools/fengarde_loadtest.py --repeat 3 --max-events 20000 --out benchmark/raw/zero-infra-2026-12-24-cloud-run2.json
```

Run 1 started at 07:31 UTC and run 2 at 08:31 UTC, on the same virtual machine without a
restart in between. Nothing else was started during either run.

### Was the machine idle?

Sampled from `/proc` every 5 s, from 60 s before each run to 60 s after it
(`raw/zero-infra-2026-12-24-cloud.host.jsonl`, `raw/zero-infra-2026-12-24-cloud-run2.host.jsonl`).
Percentages are of all 4 vCPU.

| Run | Phase | Load average (1 min) | CPU busy, mean (max) | CPU steal, mean (max) | Lowest free memory |
|---|---|---|---|---|---|
| 1 | before | 0.07-0.14 | 0.3% (2.7%) | 0.01% (0.05%) | 15,053 MB |
| 1 | during | 0.13-0.71 | 12.6% (25.1%) | 0.31% (0.96%) | 14,970 MB |
| 1 | after | 0.29-0.60, falling | 0.1% (0.2%) | 0.00% (0.05%) | 15,071 MB |
| 2 | before | 0.00 | 0.1% (0.3%) | 0.01% (0.05%) | 15,561 MB |
| 2 | during | 0.05-0.78 | 12.8% (25.2%) | 0.38% (1.31%) | 15,449 MB |
| 2 | after | 0.24-0.60, falling | 0.1% (0.3%) | 0.01% (0.05%) | 15,560 MB |

* **Inside the virtual machine: idle.** The harness is one process at a time and used 222 s
  and 230 s of CPU. Of the other processes still alive at the end, the eight busiest together
  used 1.5 s and 1.8 s in the 415 s and 425 s the runs took; the sampler used 0.2 s.
* **Outside it: not known.** Steal is the only sign of neighbours that a guest can see. It
  added up to 5.1 s and 6.4 s per run. The highest 5-second sample, 1.31% of 4 vCPU, is about
  5% of one core. A busy neighbour that shares a cache or lowers the clock would not show up.
* **Do not read "CPU busy" and load average as exact during a run.** This kernel counts busy
  time by sampling 250 times a second, which miscounts work that comes in short timed bursts,
  as the paced steps do. A test worker that used 0.26 cores showed up as 0.01, and one that
  used 0.13 as 0.46. The raw field `other_cores` (busy time minus harness time) has the same
  error: its peaks of 0.66 and 0.57 are not another process. Run 2 also recorded, for each
  sample, every process outside the harness above 0.03 cores: there was none. Run 1 has no
  samples per process, only the totals at its end.

### Per stage and unpaced, 20,000 events

Median of 3 repeats, range in brackets, events/s:

| Profile | Stage | Section 1: laptop, 46 rules | Cloud, run 1 | Cloud, run 2 | Run 2 against run 1 | p50 / p95 ms, run 1 | p50 / p95 ms, run 2 |
|---|---|---|---|---|---|---|---|
| realistic | WS-2 normalize | 2,098 (2,008-2,161) | 13,315 (13,106-16,256) | 12,816 (12,207-13,030) | -3.8% | 0.07 / 0.10 | 0.07 / 0.11 |
| realistic | WS-4 detect+emit | 4,553 (3,986-5,190) | 12,891 (12,753-23,121) | 14,243 (13,552-14,349) | +10.5% | 0.04 / 0.13 | 0.04 / 0.13 |
| realistic | end to end, unpaced | 1,161 (871-1,460) | 5,241 (5,086-6,266) | 4,744 (4,481-4,823) | -9.5% | 0.15 / 0.29 | 0.18 / 0.33 |
| alert-heavy | WS-2 normalize | 2,420 (2,340-2,452) | 14,218 (14,070-16,463) | 14,040 (13,257-14,256) | -1.3% | 0.07 / 0.10 | 0.07 / 0.10 |
| alert-heavy | WS-4 detect+emit | 311 (303-387) | 2,501 (2,471-2,536) | 2,355 (2,080-2,444) | -5.8% | 0.14 / 1.29 | 0.14 / 1.31 |
| alert-heavy | end to end, unpaced | 255 (206-331) | 1,645 (1,579-1,778) | 1,600 (1,558-1,998) | -2.7% | 0.31 / 1.61 | 0.31 / 1.66 |

### End to end, paced (10 s per rate)

| Profile | Offered events/s | Section 1: laptop, 46 rules | Cloud, run 1 | Cloud, run 2 | Sustained on the cloud machine (>=95%) | p50 / p95 ms, run 1 | p50 / p95 ms, run 2 |
|---|---|---|---|---|---|---|---|
| realistic | 100 | 100; sustained 3 of 3 | 100 | 100 | 6 of 6 | 0.70 / 0.97 | 0.73 / 1.15 |
| realistic | 250 | 250; sustained 3 of 3 | 250 | 250 | 6 of 6 | 0.56 / 0.81 | 0.55 / 0.93 |
| realistic | 500 | 500 (499-500); sustained 3 of 3 | 500 | 500 | 6 of 6 | 0.53 / 0.79 | 0.51 / 0.88 |
| realistic | 1,000 | 880 (863-933); sustained 0 of 3 | 1,000 | 1,000 | 6 of 6 | 0.51 / 0.89 | 0.49 / 0.89 |
| realistic | 2,000 | 941 (862-1,220); sustained 0 of 3 | 2,000 | 2,000 | 6 of 6 | 0.41 / 1.15 | 0.43 / 1.47 |
| alert-heavy | 100 | 100; sustained 3 of 3 | 100 | 100 | 6 of 6 | 0.85 / 1.94 | 0.84 / 2.11 |
| alert-heavy | 250 | 233 (229-240); sustained 1 of 3 | 250 | 250 | 6 of 6 | 0.64 / 1.98 | 0.67 / 2.26 |
| alert-heavy | 500 | 257 (243-304); sustained 0 of 3 | 500 | 500 | 6 of 6 | 0.60 / 1.89 | 0.61 / 2.12 |
| alert-heavy | 1,000 | 238 (233-332); sustained 0 of 3 | 1,000 | 1,000 | 6 of 6 | 0.81 / 2.01 | 1.06 / 3.06 |
| alert-heavy | 2,000 | 215 (207-310); sustained 0 of 3 | 1,602 (1,531-1,825) | 1,627 (1,558-1,645) | 0 of 6 | 1,249 / 2,323 | 1,375 / 2,141 |

The laptop column is read from its raw file, which is why the range at 1,000 events/s starts
at 863 and not at 880 as printed in section 1.

* **Realistic mix:** 2,000 events/s, the highest rate offered, was sustained in all 6 repeats,
  so the paced steps did not find the limit. Unpaced, it is about 4,500-6,300 events/s.
* **Alert-heavy mix:** 1,000 events/s was sustained in all 6 repeats, 2,000 in none
  (about 1,500-1,800 reached).
* **Same work as in section 1:** no event was dropped, and every scenario emitted the same number of
  alert messages as on the 46-rule build (250 and 26,537 per 20,000 events).
* **Peak memory:** at most 98.0 MB (run 1) and 97.8 MB (run 2) per process at 20,000 events.

**Spread between the two runs.** The medians differ by -9.5% to +10.5%. In three of the six
unpaced rows the ranges do not overlap: WS-2 realistic, WS-4 alert-heavy and end to end
realistic. In each of them all three repeats of run 2 were slower than every repeat of run 1. One
WS-4 repeat in run 1 reached 23,121 events/s, 1.8 times the other two; the WS-2 repeat just
before it was the fastest realistic one as well. The cause is not known: steal is far too
small to explain it, and the clock speed cannot be seen from inside. Read these medians as
good to about 10%, and single repeats as worse than that.

**Not shown here.** Server hardware; Redis, OpenSearch or a network (one Python process with
an in-memory store); evidence sealing (the harness does not start it); more than 10 s at a
paced rate; Windows, Sysmon or real logs (three synthetic sources, so most rules are skipped
by the `class_uid` prefilter); the laptop with 60 rules.

**Claim.** The row `perf-zero-infra` in `docs/claims.yml` rested on this section from 2026-12-24 to 2026-12-29, then on 10b, on 2026-12-30 on 10c, since 2026-12-31 on 10d.
Its exit had asked for an idle host. The owner accepted "idle inside the guest" for it that day;
the claim names the shared cloud machine and says that the physical host is unknown.

### 10b. The same on the code of 2026-12-29

Measured before pull request 430 reached `main` (WS-2 reads the date in a line, also in the sshd lines of this mix); section 10c has the
code after it. Pull requests 429 and 432 change Redis and sealer code, which this run does not use.

Two full runs of the same command on commit `46840886` (60 rules, clean checkout apart from the recorder itself), because the code
had changed since `d44b158`. The virtual machine was **another one**: `Intel(R) Xeon(R) Processor @ 2.30GHz`, 4 vCPU, 15.7 GiB, kernel
6.18.44-fc-v5796, Python 3.13.18; the physical host is unknown again. So that the machine and the code can be told apart, both
builds then ran in turn on it: eight processes each per row, the harness's own workers with 20,000 events.

| Realistic mix | 2026-12-24, `d44b158`, run 1 / run 2 | 2026-12-29, `46840886`, run 1 / run 2 | In turn on the new machine: `d44b158` | `46840886` | Difference in turn |
|---|---|---|---|---|---|
| WS-2 normalize, events/s | 13,315 / 12,816 | 19,829 / 19,094 | 16,998 | 15,351 | -10% |
| WS-4 detect, events/s | 12,891 / 14,243 | 22,813 / 23,585 | 18,183 | 20,524 | +13% |
| End to end, unpaced, events/s | 5,241 / 4,744 | 6,342 / 6,292 | 6,367 | 6,177 | -3% |
| Peak memory, MB | 98.0 / 97.8 | 100.9 / 100.8 | 98.2 | 101.1 | +2.9 MB |

* **The machine is faster, not the code.** The old build does better here as well. In turn, the new one normalizes about 10% slower. The
  other two differences are no finding: the ranges overlap almost whole, and one build's eight values spread by a factor of 1.5.
* **Memory: the old limit of 100 MB no longer holds.** The peak rose by about 3 MB. Almost all of it is loaded at the start: WS-3 now
  loads its OpenSearch module, and with it Python's HTTP and TLS libraries, also when the store is in memory. In a throwaway copy
  without that import the peak was 99.1 to 99.2 MB (tried out, output not kept; not part of the code).
* **Slower parsing:** mostly SSH lines, where the parser now checks which program wrote a line (seen with a scratch script, output not kept).
* **Paced:** the realistic mix held 2,000 events/s in all 6 repeats; the alert-heavy mix in 4 of 6 (in none of 6 on 2026-12-24).
* **Idle inside the guest** in the minute before and after each run: at most 0.2% busy. During the runs steal was at most 0.25% of the 4 vCPU
  in a 5-second sample, and no other process used more than 0.03 cores.
* The medians of one day differ by up to a quarter (normalize: 19,829, 19,094 and 15,351). The claim takes the lowest.

Raw files: `raw/cloud-2026-12-29-zero-infra/` (`run1.json`, `run2.json`, their `.host.jsonl` from `record.py`, `compare.txt` from
`compare.sh`). The runs wrote to a temporary directory, as the first line of each host file shows, and were copied unchanged.

### 10c. The same after pull request 430 (2026-12-30)

The recorded command in full, twice on each of three commits, one run after the other in the order `46840886`, `8cf63c17`, `8cf63c17`,
`46840886`, `affe4f26`, `affe4f26`. `46840886` is the code of 10b. `8cf63c17` is `main` with pull request 430; `affe4f26` is the branch with
the joined claims, which differs from it in nothing that this mix runs through, so its runs count as runs of the same code. The virtual
machine was another one than in 10b: `Intel(R) Xeon(R) Processor @ 2.10GHz`, 4 vCPU, 16 GB, kernel 6.18.44-fc-v5796, Python 3.13.18; the
physical host is unknown. Before the runs, eight single processes per row and commit ran in turn.

| Realistic mix | Full runs, median of 3 each: `46840886` | `8cf63c17` | `affe4f26` | Median of eight single processes in turn: `46840886` | `8cf63c17` | `affe4f26` | Difference in turn |
|---|---|---|---|---|---|---|---|
| WS-2 normalize, events/s | 16,036 / 16,554 | 11,016 / 15,551 | 16,052 / 15,628 | 16,713 | 15,514 | 15,523 | -7% / -7% |
| WS-4 detect, events/s | 18,423 / 19,602 | 15,297 / 19,892 | 19,702 / 20,808 | 20,051 | 19,601 | 19,421 | -2% / -3% |
| End to end, unpaced, events/s | 6,597 / 6,687 | 5,272 / 6,406 | 6,482 / 6,700 | 6,803 | 6,444 | 6,332 | -5% / -7% |
| Peak memory, MB | 101.2 / 101.1 | 101.3 / 101.3 | 101.0 / 101.0 | 101.1 | 101.3 | 101.3 | +0.2 MB / +0.2 MB |

* **Normalize is about 7% slower since pull request 430**, in all eight rounds, and end to end 5 to 7%, in seven of eight. Only sshd lines cost
  more (section 11l has the cause). Detect did not move by the rule written down before the runs (section 11l).
* **Paced:** the realistic mix held 2,000 events/s in all 12 repeats on the new code, the alert-heavy mix in 9 of 12.
* **One run was slow:** the first on `8cf63c17` was about 30% below the others in normalize, and nothing inside the guest explains it: no other
  process above 0.03 cores, steal at most 0.26%. The claim therefore names the lowest and the highest median, this run included.
* **Idle inside the guest** in the minute before and after each run on the new code: at most 0.9% busy. During them steal was at most 0.35% of
  the 4 vCPU in a 5-second sample, and no other process used more than 0.03 cores.

**Claim.** The row `perf-zero-infra` rested on the four runs of `8cf63c17` and `affe4f26` in this section until 2026-12-31. Raw files:
`raw/cloud-2026-12-30-after-429-430-432/` (`full-*.json`, their `.host.jsonl`, `zero_infra.txt`).

### 10d. The same with each date text read once (2026-12-31)

WS-2 changed again (`e7e251eb`, section 11m), so its figures were measured again, by a rule committed before the runs: the claim gets
the range of two full runs and of the single processes on the new code, whichever way they go. Order of the full runs: `be24e6e3` (`main` before
the change), `e7e251eb`, `e7e251eb`, `be24e6e3`. Same kind of machine as in 10c: 4 vCPU of an Intel Xeon at 2.10 GHz, 16 GB, physical host unknown.

| Realistic mix | Full runs, median of 3 each: `be24e6e3` | `e7e251eb` | Median of eight single processes in turn: `be24e6e3` | `e7e251eb` | Difference in turn |
|---|---|---|---|---|---|
| WS-2 normalize, events/s | 10,294 / 13,627 | 13,240 / 14,558 | 13,668 | 14,212 | +4% |
| WS-4 detect, events/s | 17,888 / 18,372 | 15,618 / 18,688 | 18,357 | 18,369 | +0% |
| End to end, unpaced, events/s | 4,623 / 5,912 | 5,797 / 5,961 | 5,762 | 5,816 | +1% |
| Peak memory, MB | 101.0 / 100.9 | 101.1 / 101.1 | 101.2 | 101.2 | +0.0 MB |

* **Normalize is 4% faster than before the change**, in all eight rounds in turn. Detect and end to end did not move.
* **The day was slower than the one before:** `be24e6e3` normalizes as `affe4f26` does, and reached 13,668 in turn where that one had 15,523 on
  2026-12-30. The new range is therefore lower at the top than the old one although the code is faster. It is the range of these runs, not a trend.
* **One run was slow again:** the first on `be24e6e3`, with single repeats down to 7,901 events/s, and one repeat of three in the first run on `e7e251eb`
  (10,863; end to end 3,162). Nothing inside the guest explains it.
* **Paced:** the realistic mix held 2,000 events/s in all 6 repeats on the new code, the alert-heavy mix in 4 of 6.
* **Idle inside the guest** in the minute before and after each run on the new code: at most 0.8% busy. During them steal was at most 0.14%
  of the 4 vCPU in a 5-second sample, and no other process used more than 0.03 cores.

**Claim.** The row `perf-zero-infra` rests on the two runs of `e7e251eb`. Raw files: `raw/cloud-2026-12-31-ws2-line-dates/` (`full-*.json`,
their `.host.jsonl`, `zero_infra.txt`; the rule in `README.md`).

## 11. Live stack with 60 rules and evidence sealing, on a shared cloud machine (2026-12-24)

The runs of sections 11a to 11k came before pull requests 429 (one Redis user per service, Lua scripts by EVALSHA), 430 (the date in the line) and
432 (the sealer's memory). What the three cost without Docker is in section 11l; **the live stack was measured again with them on 2026-12-31: section 11n.**

The harness of section 2 against the current stack: 60 rules, and evidence sealing on in WS-3, which is the
default since 2026-12-15. **A shared cloud virtual machine, not a server and not the laptop of sections 1-7.** The
older sections stay as they are; the comparison at the end only puts their numbers next to these.
Sections 11d and 11g are the evidence behind the claim `perf-live` (`docs/claims.yml`).

**Result.**

* **100 events/s for 12 minutes with three WS-4 replicas: held,** in both runs, with every backlog back at 0 (11a, 11d).
* **500 events/s for 12 minutes: held only without the sealer (WS-10),** which the older service list leaves out. With
  it, as the shipped stack runs, WS-3 falls behind and its backlog keeps growing (11c, 11d). WS-8 kept up in both.
* **Ramp, highest step held:** 400 events/s with the sealer, 600 without it, 800 with sealing switched off altogether. WS-3
  is the first stage to fall behind whenever sealing is on.
* **No message was lost** in any run: every backlog drained after the producer stopped, with 0 failed items, no
  dead-letter stream and no restart.

Sections 11a-11d and 11f are one run per row, on the morning of 2026-12-24. **Section 11g repeats the two holds with the
sealer on newer code the same evening, and is the newer evidence for `perf-live`:** 100 events/s held again; 500 did not hold in
any of four runs, which stored 409 to 467 events a second.

### Machine and setup

| | |
|---|---|
| Machine | Claude Code cloud container on a KVM virtual machine; the physical host is shared and cannot be seen from inside |
| Processor | `Intel(R) Xeon(R) Processor @ 2.10GHz`, 4 vCPU, 260 MiB L3 reported |
| Memory | 15.7 GiB, no swap |
| System | Ubuntu 24.04.5 LTS, kernel 6.18.44-fc-v5705, Docker 29.10.2, Compose v5.8.1 |
| Commit | code of `a53149d1` (`main`), 60 rule files |
| Stack | the service list of section 2, all in one project with the load generator on the same 4 vCPU; WS-4 x3; OpenSearch one node, 512 MB heap |

**Two differences from the shipped stack.** OpenSearch ran without its memory lock
(`raw/cloud-2026-12-24/no-memlock.yml`), because this environment does not let a container raise that limit and
OpenSearch does not start otherwise. There is no swap here, so its memory could not be paged out anyway. And the
images were built on the same base images plus this network's certificate; the Dockerfiles are unchanged.

Every run started on fresh volumes, after the load average had dropped below 0.6. Before the first run the machine was
idle: 0.5% CPU busy, 0.01% steal. Nothing else was started during a run.

### 11a. Hold: 100 events/s for 12 minutes, WS-2 x1, WS-4 x3

The run of section 4d, repeated (11:18Z):

```sh
python tools/fengarde_loadtest_live.py --rates --soak-rate 100 --soak-min 12 --out benchmark/raw/cloud-2026-12-24/live-hold100-ws2x1-ws4x3
```

| | |
|---|---|
| Produced / WS-2 / WS-4 / OpenSearch event docs | 100.0 / 100.0 / 100.0 / 99.9 per s (72,010 events; every one acknowledged by WS-3) |
| Total backlog | 2 at the start, 0-30 at each full minute, 0 at the end; empty 2 s after the producer stopped |
| Failures | 0 failed items, 0 retries, no dead-letter stream, no container restart |
| CPU (mean, one core = 100%) | opensearch 42%, ws3 33%, ws4 19% (3 replicas summed), redis 18%, ws9 9%, ws2 8%, ws8 6% |
| OpenSearch heap | 78% at most (401 MB) |
| `index_failed` vs `conflicts_409` | 17,093 vs 17,115 (the two reads were taken seconds apart) |

Backlog of every stage (unread plus unacknowledged messages):

| Stage | Stream / group | Read/s | Start | Max | End | Trend, second half (messages/min) |
|---|---|---|---|---|---|---|
| WS-2 | `raw.events` / `cg-normalize` | 100.0 | 0 | 10 | 0 | -0.1 |
| WS-4 | `normalized.events` / `cg-detect` | 100.0 | 0 | 8 | 0 | -0.1 |
| WS-3 | `normalized.events` / `cg-index` | 100.0 | 0 | 53 | 0 | -0.5 |
| WS-3 | `scored.events` / `cg-index` | 100.0 | 0 | 54 | 0 | -0.5 |
| WS-3 | `alerts` / `cg-index` | 25.1 | 0 | 19 | 0 | -0.3 |
| WS-3 | `entity.updates` / `cg-index` | 49.7 | 0 | 23 | 0 | -0.4 |
| WS-3 | `ai.results` / `cg-index` | 0.3 | 0 | 0 | 0 | 0.0 |
| **WS-8** | `alerts` / `cg-correlate` | 25.1 | 0 | 26 | 0 | 0.2 |
| WS-9 | `alerts` / `cg-entity` | 25.1 | 0 | 17 | 0 | -0.2 |
| WS-9 | `entity.updates` / `cg-entity-self` | 49.7 | 0 | 6 | 0 | 0.0 |
| WS-5 (stub LLM) | `ai.requests` / `cg-ai` | 0.3 | 0 | 0 | 0 | 0.0 |

### 11b. Ramp: 100 to 2,000 events/s, WS-2 x2, WS-4 x3

60 s per step, no pause between steps (11:34Z):

```sh
python tools/fengarde_loadtest_live.py --rates 100 200 400 600 800 1000 1200 1600 2000 --step-s 60 --out benchmark/raw/cloud-2026-12-24/live-ramp-ws2x2-ws4x3
```

"Held" as in section 8: OpenSearch indexed at least 95% of the offered events, and the `raw` plus `normalized` backlog
of WS-2 and WS-4 was under one second of input.

| Offered ev/s | WS-2 read/s | WS-4 read/s | OpenSearch event docs/s | WS-2 / WS-4 backlog at step end | WS-3 backlog | WS-8 backlog | Redis CPU | Machine busy | Held |
|---|---|---|---|---|---|---|---|---|---|
| 100 | 100 | 100 | 99 | 8 / 2 | 7 | 1 | 14% | 45% | yes |
| 200 | 200 | 200 | 202 | 18 / 3 | 13 | 1 | 21% | 49% | yes |
| 400 | 401 | 400 | 400 | 38 / 3 | 9 | 1 | 35% | 68% | yes |
| 600 | 600 | 600 | 601 | 58 / 15 | 163 | 0 | 48% | 78% | yes |
| 800 | 801 | 800 | 518 | 78 / 1 | 33,121 | 234 | 57% | 83% | **no** |
| 1,000 | 1,000 | 999 | 422 | 371 / 735 | 104,030 | 2,664 | 56% | 88% | **no** |
| 1,200 | 1,199 | 964 | 368 | 220 / 14,401 | 189,926 | 7,083 | 80% | 88% | **no** |
| 1,600 | 1,320 | 963 | 374 | 16,040 / 35,940 | 283,563 | 11,506 | 74% | 86% | **no** |
| 2,000 | 1,426 | 1,004 | 380 | 51,000 / 60,058 | 383,842 | 16,440 | 78% | 85% | **no** |

Held through 600 events/s, not at 800. **WS-3 falls behind first:** at 800 it writes 518 docs/s while WS-2, WS-4 and WS-8
still keep pace. At 1,200 WS-4 follows, at 1,600 WS-2. The backlog of 502,945 messages drained in 340 s without a
loss (474,790 events sent, 474,790 stored). This run is without WS-10; section 11d has the ramp with it.

### 11c. Hold: 500 events/s for 12 minutes, WS-2 x2, WS-4 x3

The ramp held 600 events/s, so the run of section 7a was repeated (11:52Z), with the service list of section 2:

```sh
python tools/fengarde_loadtest_live.py --rates --soak-rate 500 --soak-min 12 --out benchmark/raw/cloud-2026-12-24/live-hold500-ws2x2-ws4x3
```

| | |
|---|---|
| Produced / WS-2 / WS-4 / OpenSearch event docs | 500.0 / 500.0 / 500.0 / 499.8 per s (360,050 events; every one acknowledged by WS-3) |
| Total backlog | 27 at the start, 1,054 at the end, empty 4 s after the producer stopped |
| Failures | 0 failed items, 0 retries, no dead-letter stream, no container restart |
| CPU (mean, one core = 100%) | ws3 60%, redis 59%, ws4 56% (3 replicas summed), opensearch 50%, ws2 25% (2 replicas), ws9 24%, ws8 24% |
| Redis | 20,649 ops/s mean, 24,970 max; 626 MB at the end and growing, see 11d |
| OpenSearch heap | 78% at most (402 MB) |
| `index_failed` vs `conflicts_409` | 131,319 vs 131,319 |

| Stage | Stream / group | Read/s | Start | Max | End | Trend, second half (messages/min) |
|---|---|---|---|---|---|---|
| WS-2 | `raw.events` / `cg-normalize` | 500.0 | 0 | 149 | 0 | -2.9 |
| WS-4 | `normalized.events` / `cg-detect` | 500.0 | 0 | 229 | 41 | 1.6 |
| **WS-3** | `normalized.events` / `cg-index` | 499.6 | 200 | 2,133 | 480 | -200.7 |
| **WS-3** | `scored.events` / `cg-index` | 499.6 | 200 | 2,144 | 477 | -208.5 |
| WS-3 | `alerts` / `cg-index` | 120.0 | 0 | 22 | 9 | 0.6 |
| WS-3 | `entity.updates` / `cg-index` | 237.9 | 0 | 38 | 15 | 0.6 |
| WS-3 | `ai.results` / `cg-index` | 1.1 | 0 | 1 | 0 | 0.0 |
| **WS-8** | `alerts` / `cg-correlate` | 120.0 | 0 | 120 | 20 | -0.3 |
| WS-9 | `alerts` / `cg-entity` | 120.0 | 0 | 18 | 12 | 0.7 |
| WS-9 | `entity.updates` / `cg-entity-self` | 237.9 | 0 | 8 | 0 | 0.2 |
| WS-5 (stub LLM) | `ai.requests` / `cg-ai` | 1.1 | 0 | 1 | 0 | 0.0 |

* **WS-8 kept up:** at most 120 waiting messages and no trend. On the laptop (section 7a) it fell behind by about
  1,150 messages a minute.
* **WS-3 kept up, but with little to spare.** Its backlog rose from minute 6 to 4,303 messages in minute 9, which is
  about 3 s of its work, and went down again by itself in minute 10.

### 11d. The same with the sealer (WS-10), which the shipped stack runs

The service list of section 2 is older than WS-10 and leaves it out. With evidence sealing on, WS-3 publishes one
message per stored event or alert version to `seal.leaves`. Without WS-10 nobody reads them: in 11c the stream grew by
1,049 entries a second to 750,716, and Redis from 13 to 626 MB, with no `maxmemory` set. **Without WS-10 the runs above
therefore leave out part of the shipped stack's work,** so they were repeated with `ws10-sealer` added to the service
list, on fresh volumes.

**Hold, 100 events/s, 12 minutes, WS-2 x1, WS-4 x3 (12:26Z): held.** 72,010 events, OpenSearch 100.0 docs/s, total backlog
0-31 at each full minute and 0 at the end, empty 2 s after the producer stopped, 0 failed items, no restart. CPU: opensearch 44%,
ws3 40%, ws10 22%, redis 21%, ws4 19%.

**Hold, 500 events/s, 12 minutes, WS-2 x2, WS-4 x3 (12:10Z): not held. WS-3 falls behind.** OpenSearch took 467 docs/s of
500. The total backlog grew to 47,656 messages by the end, almost all of it WS-3's. Nothing was lost: it was empty 36 s after the
producer stopped, with every message acknowledged, 0 failed items and no restart. CPU: ws3 60%, redis 55%, opensearch 53%, ws4 52%,
ws10 36%, ws2 25%, ws8 22%, ws9 22%.

| Stage | Stream / group | 100 events/s: read/s | max / end | 500 events/s: read/s | max / end | Trend, second half (messages/min) |
|---|---|---|---|---|---|---|
| WS-2 | `raw.events` / `cg-normalize` | 100.0 | 10 / 0 | 500.0 | 150 / 48 | -0.7 |
| WS-4 | `normalized.events` / `cg-detect` | 100.0 | 9 / 0 | 500.0 | 281 / 20 | 0.9 |
| **WS-3** | `normalized.events` / `cg-index` | 100.0 | 9 / 0 | **467.0** | **23,756 / 23,756** | **2,022.7** |
| **WS-3** | `scored.events` / `cg-index` | 100.0 | 9 / 0 | **467.4** | **23,766 / 23,766** | **2,048.7** |
| WS-3 | `alerts` / `cg-index` | 25.1 | 26 / 0 | 120.0 | 25 / 17 | 0.6 |
| WS-3 | `entity.updates` / `cg-index` | 49.7 | 25 / 0 | 237.9 | 26 / 14 | 0.9 |
| WS-3 | `seal.receipts` / `cg-index` | 86.0 | 2 / 1 | 137.9 | 21 / 1 | 0.0 |
| **WS-8** | `alerts` / `cg-correlate` | 25.1 | 26 / 0 | 120.0 | 150 / 18 | -2.6 |
| WS-9 | `alerts` / `cg-entity` | 25.1 | 20 / 0 | 120.0 | 17 / 15 | 0.4 |
| WS-9 | `entity.updates` / `cg-entity-self` | 49.7 | 7 / 0 | 237.9 | 9 / 2 | 0.0 |
| WS-10 | `seal.leaves` / `cg-seal` | 221.8 | 67 / 1 | 979.2 | 684 / 8 | -6.7 |
| WS-5 (stub LLM) | `ai.requests` / `cg-ai` | 0.3 | 1 / 0 | 1.1 | 0 / 0 | 0.0 |

`ai.results` and `seal.checkpoints` (both WS-3, at most 1 waiting) are left out of the table.

**Ramp with the sealer (12:42Z): held through 400 events/s, not at 500.**

| Offered ev/s | WS-2 read/s | WS-4 read/s | OpenSearch event docs/s | WS-2 / WS-4 backlog at step end | WS-3 backlog | WS-8 backlog | WS-10 backlog | Redis CPU | Machine busy | Held |
|---|---|---|---|---|---|---|---|---|---|---|
| 100 | 100 | 100 | 100 | 8 / 2 | 7 | 1 | 2 | 16% | 54% | yes |
| 200 | 200 | 200 | 200 | 18 / 4 | 14 | 1 | 3 | 26% | 58% | yes |
| 300 | 300 | 300 | 300 | 28 / 3 | 13 | 0 | 10 | 36% | 70% | yes |
| 400 | 400 | 400 | 399 | 38 / 2 | 98 | 0 | 6 | 42% | 80% | yes |
| 500 | 500 | 500 | 432 | 48 / 14 | 7,909 | 23 | 0 | 51% | 84% | **no** |
| 600 | 600 | 600 | 309 | 58 / 1 | 40,873 | 261 | 6 | 50% | 88% | **no** |
| 800 | 802 | 803 | 332 | 78 / 3 | 95,702 | 1,207 | 12 | 64% | 88% | **no** |

The backlog of 96,992 messages drained in 60 s, without a loss. WS-2 and WS-4 kept pace in every step, and WS-8 up to 600
(1,207 waiting at 800); what falls behind first is writing to OpenSearch.

**Cause: sealing in WS-3.** The ramp of 11b once more with `WS3_SEAL_LEAVES=0` and without WS-10 (12:53Z). **This is not the
shipped setting;** it only shows where the limit comes from:

| Offered ev/s | OpenSearch event docs/s, sealing off | WS-3 only publishes (11b) | complete, with WS-10 | WS-3 backlog at step end, sealing off / 11b / with WS-10 | WS-3 CPU, sealing off / 11b / with WS-10 |
|---|---|---|---|---|---|
| 400 | 396 | 400 | 399 | 18 / 9 / 98 | 41% / 57% / 64% |
| 600 | 603 | 601 | **309** | 38 / 163 / 40,873 | 44% / 66% / 47% |
| 800 | 801 | **518** | **332** | 100 / 33,121 / 95,702 | 42% / 55% / 46% |
| 1,000 | 1,002 | **422** | not run | 403 / 104,030 / not run | 42% / 54% / not run |

Without sealing WS-3 kept its backlog at 403 messages or less in every step up to 2,000 events/s, and that ramp held through 800. At 1,000 WS-4 and
WS-8 fell behind instead (2,344 and 5,522 waiting messages); WS-8 already had 1,013 waiting at 800. With sealing, WS-3
publishes about two messages per event, each with its own Redis call (`LeafPublisher.publish` in
`services/ws3-indexer/seal.py`), and with WS-10 running it also stores one receipt document per sealed one, which doubles the writes to
OpenSearch (1,975 against 1,012 index operations a second in the two 500 events/s holds). How the cost splits between hashing,
the Redis calls and the receipts was not profiled. Sending those messages in batches, as WS-3's OpenSearch writes
already are, is the first thing to try.

**Seen, not explained: the sealer's memory.** Its own memory, without mapped files, grew from 27 to 77 MB during the 100 events/s hold (159,692
leaves) and, after a fresh start, from 27 to 122 MB during the ramp and its drain, still rising at the end (`raw/cloud-2026-12-24/ws10-memory.tsv`). `services/ws10-sealer/INTERFACE.md`
gives about 19 MiB per tenant for its duplicate check and says memory does not grow with the log. Section 11h has what holds it. (`docker stats`
shows more, 457 MB at the end of the 500 events/s hold, because it also counts cached files.)

### 11e. Next to the older numbers

| | Laptop, busy (4d, 5b, 6b, 7) | CI runners (8) | This machine, without WS-10 | **This machine, with WS-10** |
|---|---|---|---|---|
| Rules / evidence sealing | before the 58-rule set / not on yet | 58 / not on yet | 60 / WS-3 only | 60 / complete |
| 100 events/s, 12 min | held | not run | held | **held** |
| Highest ramp step held | 500 | run 1: 800 (last offered), run 2: 1,200 | 600 | **400** |
| First stage to fall behind in the ramp | WS-2 and WS-4 | run 2: WS-4 | WS-3 | **WS-3** |
| 500 events/s, 12 min | event path held, WS-8 fell behind by ~1,150 messages/min | held, WS-8 included | held, WS-8 included, WS-3 close to its limit | **not held: WS-3 fell behind by ~4,100 messages/min; WS-8 kept up** |

These are four different machines, so a difference between two columns is not the effect of one change. Only the last two columns
share a machine.

### 11f. The machine during the runs

| Run | CPU busy, mean (max) | Steal, mean (max) | Load average, mean (max) | Lowest free memory |
|---|---|---|---|---|
| 11a, 100 events/s | 37% (76%) | 0.64% (2.7%) | 2.66 (4.93) | 13,866 MB |
| 11b, ramp | 75% (97%) | 0.81% (4.0%) | 6.16 (9.02) | 12,905 MB |
| 11c, 500 events/s | 77% (96%) | 0.72% (1.9%) | 7.08 (8.71) | 13,027 MB |
| 11d, 100 events/s with WS-10 | 46% (73%) | 0.82% (2.2%) | 3.75 (6.30) | 13,710 MB |
| 11d, 500 events/s with WS-10 | 83% (97%) | 0.55% (2.3%) | 8.67 (10.84) | 12,996 MB |
| 11d, ramp with WS-10 | 75% (97%) | 0.97% (2.8%) | 6.88 (12.39) | 13,132 MB |
| 11d, ramp with sealing off | 77% (97%) | 1.10% (4.8%) | 7.10 (9.84) | 12,928 MB |

Samples every 2 s from `/proc` (`raw/cloud-2026-12-24/host-load.jsonl`), without a gap. The load generator runs on the same 4 vCPU and is part of these
numbers. This kernel counts busy time by sampling, so the percentages are approximate.

### 11g. The two holds again, on newer code (2026-12-24, evening)

The holds of 11d once more on the code of `d5206c32`, with a control run of the older code (`a53149d1`) the same evening. Same kind of
machine, same tool, mix, services and replicas: WS-4 x3, evidence sealing on, `ws10-sealer` running, fresh volumes. Report:
[`docs/reports/demo-and-speed-2026-12-24-cloud.md`](../docs/reports/demo-and-speed-2026-12-24-cloud.md); raw files:
`raw/cloud-2026-12-24-d5206c32/`.

| Run (12 minutes) | Commit | Stored/s | Backlog at the end | Empty after | Sealer memory, start / end |
|---|---|---|---|---|---|
| **100 events/s, WS-2 x1** | `d5206c32` | **100.0, held** | 0 | 2 s | 46 / 96 MB |
| 100 events/s, WS-2 x1 (11d) | `a53149d1` | 100.0, held | 0 | 2 s | 46 / 96 MB |
| **500 events/s, WS-2 x2** | `d5206c32` | **408.8, not held** | 133,447 | 102 s | 46 / 346 MB |
| **500 events/s, WS-2 x2, again** | `d5206c32` | **439.1, not held** | 89,158 | 64 s | 46 / 268 MB |
| 500 events/s, WS-2 x2, control | `a53149d1` | 430.0, not held | 101,794 | 72 s | 46 / 303 MB |
| 500 events/s, WS-2 x2 (11d) | `a53149d1` | 467.0, not held | 47,656 | 36 s | not recorded |

* **Run-to-run spread:** at 100 events/s none in two runs. At 500 the four runs stored 409 to 467 a second (409 and 439 on the
  newer code, 430 and 467 on the older), so the two versions cannot be told apart. That is four runs on one day, not a
  distribution.
* The backlog is WS-3's in every run. No message was lost, nothing went to the dead letters, no container restarted.
* **60 rules, and how they were counted.** WS-4 does not report its rule count. Its own `Detector` was started once more inside
  each of the three running WS-4 containers and asked how many rules it had loaded: 60 in each, 2 of them off by default. The
  number therefore comes from the same files and settings, but not from the working process. It is stored in each raw file
  (`context.start.ws4[].rules_loaded`).
* **What the recorded command leaves out.** `python tools/fengarde_loadtest_live.py --rates --soak-rate 100 --soak-min 12 ...` is
  only the load generator. The stack it ran against was started before it by `raw/cloud-2026-12-24-d5206c32/hold.sh`, which adds
  `ws10-sealer` to the service list of section 2 and `raw/cloud-2026-12-24/no-memlock.yml` to the Compose files, so OpenSearch
  ran without its memory lock (`mlockall: false` in the raw files).
* **How idle the machine was.** Before each evening run the script waited for a one-minute load average below 0.6 (0.52 to 0.59 at
  the start). Its host samples begin only about 4 seconds before the load, two samples of 2 seconds per run, with 85 to 96% CPU
  idle. That is all the evidence there is for "idle inside the guest" in these runs; section 11i has a full idle minute.
* **What the morning's raw files (11d) lack.** They carry neither the commit nor the rule count. Both are known only from the notes
  taken then: the code of `a53149d1` and its 60 rule files.
* `main` has moved on since `d5206c32`: among others the shared bus runner, WS-2 parsers and WS-3's evidence package changed.
  Section 11i repeats the 100 events/s hold on the newer code, section 11k both holds.

### 11h. What holds the sealer's memory

**Fixed afterwards: pull request 432 (2026-12-29) frees a finished checkpoint's data at once.** All figures, causes and line numbers in this
section, and the sealer's memory in 11d, 11g and 11k, are from before it and stay as history. Before and after it without Docker: section 11l. In the
live stack since: section 11n. Still open then: the memory for one checkpoint had
no limit. It has one since (10,000 leaves, `services/ws10-sealer/INTERFACE.md`, Capacity).

**The duplicate check is bounded; old checkpoint data is what grows.** Each checkpoint builds the new records of the per-document
map in a list (`services/ws10-sealer/seal_index.py:126`, filled at `:134`). The functions that fill it call each other
(`build`, `upd`, `seal_index.py:138` and `:152`), so they and the list form a reference cycle; `DiskTree.checked_leaves`
(`tile_store.py:278`) does the same with the leaf hashes it read. Python does not free such data when the checkpoint is done, only
when its cyclic garbage collector makes a full pass. That pass starts by the number of container objects, and a checkpoint leaves few
of those behind, however many megabytes of records hang on them. The duplicate check itself is a fixed window of 100,000 leaves
(`service.py:106`, trimmed in `_remember`), about 20 MB per tenant.

Measured without Docker, by feeding leaves to the real `SealerService` in one process (`raw/sealer-memory-2026-12-25/mem.py`, one
tenant, two leaves per document, 860 leaves/s of simulated time unless stated, one run each, not on an idle machine).
The values are read after a checkpoint. **During** a checkpoint the process is larger, because the per-document index `map.bin` is mapped
into memory; the peak column is the highest total the kernel recorded:

| Variant | Python | Leaves | Process memory after a checkpoint | Peak |
|---|---|---|---|---|
| as shipped | 3.12, the image's version | 3,000,000 | 324 MB at 300,000 leaves, 1,438 MB at 1,200,000, 383 MB after a full pass, 1,405 MB at 2,400,000, 332 MB after the next | 3,442 MB |
| as shipped | 3.13 | 4,000,000 | rises evenly to 1,384 MB at 3,000,000, 298 MB after a full pass | not recorded |
| duplicate window of 1,000 instead of 100,000 | 3.13 | 800,000 | still rises, to 308 MB (339 MB as shipped) | not recorded |
| a full pass forced after each checkpoint | 3.12 | 600,000 | 72 to 90 MB from 180,000 leaves on (670 MB without it) | 445 MB |
| 20 leaves/s (about 10 events/s) | 3.12 | 600,000 | 83 to 86 MB from 300,000 leaves on | 460 MB |

What the peak consists of was checked in a further run (`--split`, 20 leaves/s, 1,000,000 leaves): highest total 240 MB, of which 162 MB
were mapped file pages and 77 MB the process's own (anonymous) memory. The kernel can take mapped file pages back when memory is
short; anonymous memory it cannot, as there is no swap. The anonymous part is therefore what counts against a limit.

**Under the 256 MB limit of the home profile** (`infra/docker-compose.homelab.yml`), the same test in the shipped image with
`docker run --memory 256m`, one run each:

| Rate | Result |
|---|---|
| 20 leaves/s (about 10 events/s) | not killed in 1,000,000 leaves, about 14 hours of simulated time; anonymous memory at most 81 MB |
| 222 leaves/s (about 100 events/s) | **killed by the kernel** between 200,000 and 300,000 leaves, 15 to 23 minutes of simulated time |
| 980 leaves/s (about 500 events/s) | **killed by the kernel** between 200,000 and 300,000 leaves, 3 to 5 minutes of simulated time |

**The live stack with the same limit** on `ws10-sealer` only (code of `dfacdb69` plus texts, WS-2 x1, WS-4 x3; other work ran on the machine, so these
are not speed measurements):

* **300 events/s for 25 minutes: not killed, but close.** Anonymous memory rose from 27 to 242 MB of the 256, with one stretch of about 6
  minutes without growth, and was still rising when the load ended. No restart.
* **100 events/s, planned for 60 minutes: cut off** after about 51 minutes, when the cloud machine was restarted. Until then
  anonymous memory had risen from 27 to 174 MB, without a kill.

So one tenant can nearly fill the limit within 25 minutes at 300 events/s, more slowly than in the test above. That the kernel kills the
live service, and what happens to its log and its backlog then, was not seen.

**Does it level off?** Not at a steady value: it is a saw-tooth. It falls back when a full pass runs, so it is not a leak that
grows for ever, but no setting or design limit caps the peak: 1.4 GB after a
checkpoint and 3.4 GB in total during one, in this test. In the live runs of 11g it was still
rising after 12 minutes (346 MB at most), more slowly per leaf than in this test, so where the peak lies in the running
service is not known. A memory limit below the peak gets the sealer killed before the pass comes. Nothing was changed in the
code at the time (see the note at the top of this section).

### 11i. 100 events/s once more, on `main` with the changed bus (2026-12-25)

The hold of 11g on commit `dfacdb69`, whose services are those of `main` `311db01e`. That includes three changes to
the shared bus code (`fc1ede3a`, `f794b820`, `4f7e1752`) that neither `d5206c32` nor `a53149d1` has. WS-2 x1, WS-4 x3, evidence sealing
on, `ws10-sealer` running, OpenSearch without its memory lock, fresh volumes, same kind of machine. Script, raw file and samples:
`raw/cloud-2026-12-25-dfacdb69/`.

**Held.** 72,010 events offered and stored, 100.0 a second at every stage, at most 29 messages waiting at each full minute and 0 at the
end, empty 2 s after the producer stopped. No failed item, no dead letter, no restart. 60 rules in each of the three WS-4 containers,
2 of them off by default, counted as in 11g. Sealer memory 46 to 92 MB.

**Idle before the run:** 29 samples over the minute before the load, with the stack up: 96% CPU idle on average, 0.01% steal, load
average at most 0.56. During the run steal was 0.4% on average and 4.0% at most; lowest free memory 13,664 MB.

That makes three runs at 100 events/s, on three versions of the code, within one day; all three held. 500 events/s and the ramp were not
repeated on this code; section 11k has them on the code after it. `main` has since changed WS-2's log parsers (pull request 410); the change costs WS-2 no
CPU time that would matter at these rates (57 to 100 us per event before, 67 to 130 after, without Docker:
`raw/cloud-2026-12-25-ws2-cost/`); section 11k ran the live stack on it.

### 11j. One WS-4 replica at 150 events/s, and the 300 events/s step (2026-12-25)

Sections 5b and 5c (busy laptop, 46-rule build, before evidence sealing) once more on the current stack: the same rates and durations,
60 rules, evidence sealing on, `ws10-sealer` running, WS-2 x1, OpenSearch without its memory lock, fresh volumes for each run, the
shared 4-vCPU cloud machine of section 11. Commit `711db02d`: `main` `311db01e` plus the claim-table checks, which also changed the
`mcp_agent` parser in WS-2 and WS-1 (WS-1 is not part of a load run). Script and raw files: `raw/cloud-2026-12-25-capacity/`.

**150 events/s for 12 minutes, one WS-4 replica, two runs: held, with a flat backlog.**

| | Run 1 | Run 2 |
|---|---|---|
| Events offered and stored | 108,015 | 108,015 |
| WS-4 / OpenSearch, per second | 150.0 / 150.0 | 150.0 / 150.0 |
| Messages waiting at the full minutes | 0 to 40 | 0 to 43 |
| Empty after the producer stopped | 2 s | 4 s |
| Sealer memory, start / end | 46 / 115 MB | 46 / 115 MB |

**Ramp 300, 400, 500, 600 events/s, 40 s each, three WS-4 replicas, two runs: 300 and 400 held, 500 and 600 did not.** These are
steps of 40 seconds, not soaks.

| Offered ev/s | WS-4 read/s, run 1 / 2 | OpenSearch event docs/s, run 1 / 2 | All messages waiting at step end, run 1 / 2 | Held |
|---|---|---|---|---|
| 300 | 300 / 300 | 299 / 300 | 30 / 66 | yes |
| 400 | 400 / 400 | 404 / 399 | 73 / 72 | yes |
| 500 | 500 / 500 | 457 / 429 | 3,272 / 6,264 | **no** |
| 600 | 600 / 600 | 411 / 428 | 19,008 / 20,212 | **no** |

WS-2 and WS-4 kept pace in every step; WS-3 is what falls behind, as in 11d. The backlog drained in 16 and 14 s.

In all four runs: no failed item, no dead letter, no restart. 60 rules in every WS-4 container, 2 of them off by default, counted as in
11g. **Idle before each run:** 29 samples over the minute before the load, with the stack up: 96 to 97% CPU idle, steal at most 0.04% on
average, load average at most 0.76. During the runs steal was 0.4 to 0.9% on average and 3.8% at most.

Pull request 410 changed WS-2's log parsers on `main` after these runs; section 11k has the same runs on that code.

Not known: whether one WS-4 replica holds more than 150 events/s, whether 300 holds for longer than 40 seconds, other days or machines.

### 11k. All four rates again, with the member records of incidents (2026-12-25)

The runs of 11g, 11i and 11j once more on commit `a27545ff`: the code of `main` on that day with pull request 416, which makes WS-8 send
one record per member of an incident (stream `incident.members`) and WS-3 write them, and with this branch's changes to the `mcp_agent`
parser. Same scripts, rates, durations and kind of machine; 60 rules, evidence sealing on, `ws10-sealer` running, OpenSearch without its
memory lock, fresh volumes for each run. Script and raw files: `raw/cloud-2026-12-25-a27545ff/`.

**100 and 150 events/s held for 12 minutes, 500 did not.**

| Run (12 minutes) | Commit | Stored/s | Backlog at the end | Empty after | Sealer memory, start / end |
|---|---|---|---|---|---|
| **100 events/s, WS-2 x1** | `a27545ff` | **100.0, held** | 0 | 2 s | 46 / 96 MB |
| **500 events/s, WS-2 x2** | `a27545ff` | **484.2, not held** | 24,561 | 18 s | 46 / 288 MB |
| **500 events/s, WS-2 x2, again** | `a27545ff` | **369.9, not held** | 189,557 | 118 s | 45 / 171 MB |

The two 500 events/s runs stored 370 and 484 a second: one less and one more than all four before them (409 to 467). 484 is 97% of
what was offered, more than the 95% that a ramp step needs. A 12-minute hold also needs a backlog that does not grow, as in 11c and 11d, and WS-3's
did in both: from 2,283 to 27,049 messages over the last five minutes of the faster run, from the first minute on in the slower. Same images, same machine type, no other work of this session: the spread at this rate
is larger than sections 11d and 11g showed, and what causes it is not known.

**150 events/s, one WS-4 replica:**

| | Run 1 | Run 2 |
|---|---|---|
| Events offered and stored | 108,015 | 108,015 |
| WS-4 / OpenSearch, per second | 150.0 / 150.1 | 150.0 / 150.0 |
| Messages waiting at the full minutes | 0 to 54 | 0 to 41 |
| Empty after the producer stopped | 2 s | 2 s |
| Sealer memory, start / end | 46 / 108 MB | 45 / 107 MB |

**Ramp 300, 400, 500, 600 events/s, 40 s each, three WS-4 replicas, two runs: 300, 400 and 500 held, 600 did not.** In 11j 500 did not
hold in either of its two runs. These are steps of 40 seconds: over 12 minutes 500 did not hold.

| Offered ev/s | WS-4 read/s, run 1 / 2 | OpenSearch event docs/s, run 1 / 2 | All messages waiting at step end, run 1 / 2 | Held |
|---|---|---|---|---|
| 300 | 300 / 300 | 301 / 302 | 55 / 33 | yes |
| 400 | 400 / 400 | 398 / 402 | 40 / 40 | yes |
| 500 | 500 / 500 | 502 / 497 | 480 / 122 | yes |
| 600 | 600 / 600 | 439 / 387 | 13,964 / 16,351 | **no** |

The backlog drained in 14 and 14 s.

In all seven runs: no failed item, no dead letter, no restart. 60 rules in every WS-4 container, 2 of them off by default, counted as in
11g. **Idle before each run:** 29 samples over the minute before the load, with the stack up: 95 to 96% CPU idle on average, steal at most
0.07% on average, load average at most 0.86. During the runs steal was 0.3 to 0.7% on average and 2.9% at most; lowest free
memory 12,760 MB.

* **The sealer's memory fell back once, in the second 500 events/s run:** it rose from 45 to 320 MB, one sample during a checkpoint read 538, and
  the next, half a minute later, 139. That is the full pass of section 11h, seen in the live stack for the first time.
* **The new records are few in this mix:** none at 100 events/s and in the ramps, 34 in each run
  at 150 and 538 in each at 500. The harness's backlog
  count leaves this stream out; in the `.streams.jsonl` samples (every 2 s) it was never above 1. The cost of many large incidents was
  not measured.
* **Interrupted:** after the fourth run the cloud machine stood still and was restarted, with the same CPU model. The ramp that was
  running was cut off; its files are not kept (`starts.txt` lists its first start) and it was run again from the start, then the last two runs followed.
* **One raw file names changed files:** during the first 150 events/s run two source files of `ws10-sealer` in the working copy got new
  comments, and one test file was new. The images had been built from the clean commit before.
* **During the 100 events/s run** this session searched files a few times on the same machine, at the lowest priority.

`main` has since changed two of WS-2's parsers and the selection of seven failed-logon rules (pull request 420). Without Docker the harness's
events cost WS-2 and WS-4 the same CPU time before and after, with the same rule matches (`raw/cloud-2026-12-28-rule-cost/`, fastest pass of
each process: WS-2 60 to 67 us per event before and 61 to 68 after, WS-4 123 to 136 and 122 to 132). Pull request 425 then rewrote the Cisco ASA parser, and about a fifth of the events are ASA lines. The same
check on 2026-12-29 with `main` at `c055a3c3`: WS-2 46 to 52 us before and 47 to 57 after, WS-4 92 to 117 and 91 to 114, same rule matches.
Section 11n is the first live run with both changes.

Not known: why 500 events/s varies that much; whether one WS-4 replica holds more than 150 events/s, whether 300 to 500 hold for longer than
40 seconds with one WS-2, runs longer than 12 minutes, other machines.

### 11l. What pull requests 429, 430 and 432 cost, without Docker (2026-12-30)

`main` changed on this path after the runs above: 429 (Lua scripts by EVALSHA, one Redis user per service), 430 (the date in the line) and 432
(the sealer frees a checkpoint's data at once). Old and new code ran in turn on one shared cloud machine (4 vCPU of an Intel Xeon at 2.10 GHz, idle
inside the guest), with the harness's own events. `a27545ff` is the code of 11k, `c055a3c3` the sealer before 432, `4f155379` the `main` that 430 was
merged into. **The rule was written down before the runs:** a cost moved when the medians differ by more than 5% and at least three quarters of the
rounds point the same way.

| CPU time, median (lowest to highest) | Before | After, `8cf63c17` | Difference | Rounds that agree | Moved |
|---|---|---|---|---|---|
| WS-2, us per event, whole mix | 55 (52 to 59), `a27545ff` | 59.5 (56 to 63) | +8.2% | 8 of 8 | **yes** |
| WS-2, us per sshd line | 63.95 (62.5 to 65.7), `4f155379` | 79.85 (75.4 to 81.5) | +24.9% | 8 of 8 | **yes** |
| WS-2, us per Cisco ASA line | 46.2 (41.5 to 47.9), `4f155379` | 46.05 (43.5 to 48.9) | -0.3% | 4 of 8 | no |
| WS-2, us per other syslog line | 48.25 (45.1 to 49.6), `4f155379` | 49.15 (43.9 to 50.9) | +1.9% | 5 of 8 | no |
| WS-4, us per event, whole mix | 111 (105 to 115), `a27545ff` | 107.5 (106 to 117) | -3.2% | 5 of 8 | no |
| WS-4, us per event, sshd lines with today's date | 114.7 (108.5 to 119.2), `4f155379` | 120.8 (110.8 to 129.5) | +5.3% | 7 of 8 | **yes** |
| WS-4 with Redis, us per event | 188.9 (186.6 to 209.7), `a27545ff` | 192.7 (185 to 200.7) | +2.0% | 4 of 6 | no |
| Redis for WS-4, us per event | 67.5 (66 to 81.5), `a27545ff` | 70.85 (67.7 to 74.5) | +5.0% | 3 of 6 | no |
| WS-8 with Redis, us per alert | 410.3 (393.9 to 437.8), `a27545ff` | 423 (406.1 to 427.2) | +3.1% | 4 of 6 | no |
| Redis for WS-8, us per alert | 145.1 (141.3 to 156.2), `a27545ff` | 144.8 (143.8 to 146.9) | -0.1% | 3 of 6 | no |
| WS-10, sealing 200,000 leaves, s | 14.36 (13.56 to 16.03), `c055a3c3` | 14.71 (13.57 to 16.22) | +2.4% | 4 of 8 | no |
| WS-10, verify 100,000 leaves, 10,000 per checkpoint, s | 4.02 (3.79 to 5.2), `c055a3c3` | 4.02 (3.83 to 5.1) | +0.0% | 4 of 8 | no |
| WS-10, full open of the same, s | 3.97 (3.9 to 5.72), `c055a3c3` | 4.02 (3.87 to 4.19) | +1.3% | 6 of 8 | no |
| WS-10, verify 100,000 leaves, 1,200 per checkpoint, s | 3.34 (3.24 to 3.91), `c055a3c3` | 3.29 (3.12 to 4.06) | -1.5% | 6 of 8 | no |
| WS-10, full open of the same, s | 3.27 (3.21 to 4.38), `c055a3c3` | 3.515 (3.18 to 4.21) | +7.5% | 5 of 8 | no |
| WS-10, verify 100,000 leaves, 1,000 per checkpoint, s | 5.875 (5.42 to 6.37), `c055a3c3` | 5.545 (5.18 to 6.13) | -5.6% | 6 of 8 | **yes** |
| WS-10, full open of the same, s | 6.155 (5.46 to 8.43), `c055a3c3` | 5.505 (5.12 to 7.77) | -10.6% | 5 of 8 | no |

| Sealer, the process's own memory | Before, `c055a3c3` | After, `8cf63c17` |
|---|---|---|
| Sign 100,000 leaves in one checkpoint, 1 per document | 97 MB | 93 MB |
| Sign 1,000,000 leaves in one checkpoint, 1 per document | 818 MB | 795 MB |
| Check 100,000 leaves in one checkpoint, 1 per document | 143 MB | 138 MB |
| Check 100,000 leaves in one checkpoint, 2 per document | 70 MB | 71 MB |
| Check 1,000,000 leaves in one checkpoint, 1 per document | 1,330 MB | 1,332 MB |
| Check 1,000,000 leaves in one checkpoint, 2 per document | 654 MB | 661 MB |
| Check 3,000,000 leaves in 218 checkpoints, of 1,050 to 100,000 leaves, 1 per document | 2,625 MB | 346 MB |
| Check 3,000,000 leaves in 218 checkpoints, of 1,050 to 100,000 leaves, 2 per document | 1,316 MB | 196 MB |
| Check 3,000,000 leaves in 218 checkpoints, equal, 2 per document | 616 MB | 46 MB |
| The service after 1,000,000 leaves in 100 checkpoints | 412 MB | 78 MB |

* **WS-2 got dearer, and the cause is known.** Since 430 it reads the date of every sshd line, also when the date is then not used. With that
  reading skipped (a patch in the measuring process only) such a line cost 64.85 us, as before; with every date looked up in a table 67.25.
  So a cheaper reading, for example each distinct date text only once, could save most of it. Built on 2026-12-31: it saves a third to a half (11m).
* **Small against the rate:** about 5 us per event is 0.05% of one core at 100 events/s and 0.25% at 500, and at 500 WS-3 was the limit, not WS-2. That
  makes another result of the live runs unlikely; it does not measure it. The register therefore keeps `perf-live` and
  `perf-measured-capacity` at INSUFFICIENT until a live run on the new code (made on 2026-12-31, section 11n).
* **The harness does not show one part of 430.** Its sshd lines all say 10 June, too far from the time of receipt to be used. With today's date in
  them, as real lines have, WS-4 cost about 5% more per event, just past the rule.
* **Redis scripts:** WS-4 sent its script by EVALSHA before as well. WS-8 now sends all by EVALSHA, before half of them; no move in either
  direction. No alert of this mix became an incident, so WS-8's promotion was not run through.
* **The sealer's memory:** the fix holds in every shape of log. What one checkpoint needs is as before, and had no limit in these runs (it has since: 10,000 leaves).

Not measured: the login per service (these runs have no Redis password), a second copy of the seal, the live stack. Raw files, scripts and
the rule: `raw/cloud-2026-12-30-after-429-430-432/` (`README.md`; `evaluate.py --tables` prints both tables).

### 11m. Each date text read once (2026-12-31)

`e7e251eb` changes how WS-2 reads the date of a line: what a text says is remembered (1,024 short texts at most), and the year of a date without one is
worked out for every line, with integers. `4f155379` is `main` before pull request 430, `be24e6e3` before this change. Three builds in turn, 16 rounds,
one shared cloud machine (4 vCPU of an Intel Xeon at 2.10 GHz, idle inside the guest). "Moved" is the rule of 11l, committed again before the runs.

| CPU time, median, us per event | `4f155379` | `be24e6e3` | `e7e251eb` | Against `be24e6e3`, rounds that agree | Against `4f155379`, rounds that agree |
|---|---|---|---|---|---|
| WS-2, whole mix | 64.0 | 69.0 | 66.0 | -4.3%, 12 of 16 | +3.1%, 11 of 16 |
| sshd, as the harness writes them | 74.0 | 91.5 | 85.7 | -6.4%, 13 of 16, **moved** | +15.8%, 13 of 16, **moved** |
| sshd, 20 a second | 72.9 | 93.8 | 83.0 | -11.4%, 13 of 16, **moved** | +13.9%, 14 of 16, **moved** |
| sshd, every line another date | 75.2 | 94.1 | 94.2 | +0.1%, 6 of 16 | +25.3%, 14 of 16, **moved** |
| sshd, ISO 8601, every line another date | 76.2 | 88.8 | 90.6 | +2.0%, 11 of 16 | +18.9%, 12 of 16, **moved** |
| sshd without a date | 69.3 | 73.8 | 73.7 | -0.2%, 7 of 16 | +6.3%, 13 of 16, **moved** |
| CEF, every line another `rt` | 53.9 | 73.8 | 75.6 | +2.5%, 12 of 16 | +40.3%, 14 of 16, **moved** |
| Cisco ASA | 52.1 | 54.0 | 54.3 | +0.6%, 7 of 16 | +4.1%, 12 of 16 |
| other syslog | 59.0 | 60.1 | 57.5 | -4.4%, 12 of 16 | -2.7%, 9 of 16 |

* **The answers are the same.** Old and new code gave the same event time and marks in 57.4 million cases: every day and month, 30 February and
  hour 24 too, received on every day of 40 years and around New Year and the end of February of others; dates on, just inside and just outside every
  distance the rules name; broken texts; whole events; and 14.5 million random texts (`same_dates.py`). With a fault planted, the comparison reports it.
* **An sshd line is 6% cheaper, 11% with 20 lines a second.** That is a third to a half of what 430 had added, less than section 11l expected.
  The rest, 10 to 12 us, has no single large part: the date itself, one more field to check, the time of receipt read twice.
* **Nothing else moved up.** Where every line has another date, remembering saves nothing; it may cost up to 2 us there, below what the rule calls moved.
* **The whole mix is about 3% above the time before 430**, which the rule does not call moved; 11 of 16 rounds point that way.

Raw files, scripts and the rule: `raw/cloud-2026-12-31-ws2-line-dates/`.

### 11n. The live stack on that code (2026-12-31)

The rates of 11k once more, one run at 500 events/s instead of two, on commit `7dadc7e4`: the services of `main` at `be24e6e3` with the change of 11m. It
has pull requests 429, 430 and 432, which no live run had before. Same kind of machine (4 vCPU of an Intel Xeon at 2.10 GHz, idle inside
the guest, physical host unknown), same harness, 60 rules, evidence sealing on, `ws10-sealer` running, OpenSearch without its memory lock, fresh volumes
for each run. **The rule for pass and fail was committed on its own before the first run** (`f6af3e96`): a 12-minute run held when 95% was
stored, less than two seconds of input waited at every full minute, all consumers were done within 10 seconds, and OpenSearch counted exactly the
events sent. Six runs in the planned order, none cut off and none repeated.

**100 and 150 events/s held for 12 minutes, 500 did not.** By the rule `perf-live` and `perf-measured-capacity` passed; pull request 434, merged later, is in 11o.

| Run (12 minutes) | Commit | Stored/s | Backlog at the end | Empty after | Sealer memory, start / end |
|---|---|---|---|---|---|
| **100 events/s, WS-2 x1** | `7dadc7e4` | **100.0, held** | 0 | 2 s | 46 / 74 MB |
| **500 events/s, WS-2 x2** | `7dadc7e4` | **497.9, not held** | 5,484 | 8 s | 46 / 102 MB |

500 events/s came closer than in any of the six runs before (370 to 484 a second). In the first six minutes at most 1,052 messages waited; then WS-3 fell
behind, up to 13,334 at the last full minute, against 1,000 that the rule allows. One run does not say why: the spread at this rate was large before.

**150 events/s, one WS-4 replica:**

| | Run 1 | Run 2 |
|---|---|---|
| Events offered and stored | 108,015 | 108,015 |
| WS-4 / OpenSearch, per second | 150.0 / 150.0 | 150.0 / 150.1 |
| Messages waiting at the full minutes | 7 to 35 | 0 to 45 |
| Empty after the producer stopped | 4 s | 2 s |
| Sealer memory, start / end | 46 / 89 MB | 46 / 88 MB |

**Ramp 300, 400, 500, 600 events/s, 40 s each, three WS-4 replicas, two runs: 300, 400 and 500 held in both, 600 in the first only.** 600 had not held
in any of the four ramps before. These are steps of 40 seconds: over 12 minutes 500 did not hold.

| Offered ev/s | WS-4 read/s, run 1 / 2 | OpenSearch event docs/s, run 1 / 2 | All messages waiting at step end, run 1 / 2 | Held |
|---|---|---|---|---|
| 300 | 300 / 300 | 295 / 298 | 30 / 35 | yes |
| 400 | 400 / 400 | 404 / 396 | 42 / 122 | yes |
| 500 | 500 / 500 | 510 / 480 | 85 / 1,948 | yes |
| 600 | 600 / 600 | 602 / 429 | 229 / 15,790 | run 1 only |

The backlog drained in 6 and 14 s.

In all six runs: no failed item, no dead letter, no restart, and exactly the events sent in OpenSearch. **Idle before each run:** 29 samples over the
minute before the load, with the stack up: 96 to 97% CPU idle on average, load average at most 0.68. During the runs steal was 0.03 to 0.34% on average
and 1.6% at most; lowest free memory 12,965 MB. During the first run this session read files and computed the tables of 10d, at the lowest priority.

* **The sealer needs less memory in the live stack as well** since pull request 432: 74 MB instead of 96 at the end of the run at 100 events/s, 102 instead of
  171 to 346 at 500.

**Not covered:**

* The login per service: these runs set no Redis password.
* The date in the sshd lines: the harness writes 10 June into all of them, too far from the time of receipt to be used. With today's date WS-4 cost about 5% more
  per event, which counts as moved by the rule of section 11l.

Not known: why 500 events/s varies that much, runs longer than 12 minutes, other machines.
Raw files, scripts and the rule: `raw/cloud-2026-12-31-live/` (`verdict.py` applies the rule).

### 11o. What pull request 434 costs the sealer, without Docker (2027-01-01)

Pull request 434 (a damaged or unreadable log stops its own tenant only) reached `main` after the live runs of 11n. `be24e6e3` is `main` before it, with the
WS-10 of those runs; `c50832da` is `main` with it. In turn, eight rounds (memory: three), on a machine of the same kind (idle before, steal at most 0.35%). The
rule is that of 11l and was committed before the runs, with what follows from it: a cost moved when the medians differ by more than 5% and three
quarters of the rounds agree.

**Sealing small batches got dearer, nothing else moved.** By that rule `perf-live` and `perf-measured-capacity` are INSUFFICIENT until the live stack
has run with it (what that series has to contain: `docs/claims.yml`, the exit of `perf-live`); `sealer-verify-time-linux` keeps its figures.

| Median (lowest to highest) | Before, `be24e6e3` | After, `c50832da` | Difference | Rounds that agree | Moved |
|---|---|---|---|---|---|
| Sealing 200,000 leaves, 200 a batch, CPU s | 13.93 (13.67 to 14.39) | 14.13 (14.01 to 14.77) | +1.5% | 8 of 8 | no |
| Sealing 60,000 leaves, 20 a batch, CPU s | 5.01 (4.75 to 5.51) | 5.45 (5.32 to 6.29) | +8.8% | 7 of 8 | **yes** |
| Verify 100,000 leaves, 10,000 per checkpoint, CPU s | 4 (3.95 to 5.45) | 3.965 (3.89 to 4) | -0.9% | 5 of 8 | no |
| Full open of the same, 10,000 per checkpoint, CPU s | 3.985 (3.92 to 4.43) | 3.93 (3.87 to 4.2) | -1.4% | 7 of 8 | no |
| Verify 100,000 leaves, 1,200 per checkpoint, CPU s | 3.28 (3.16 to 3.43) | 3.215 (3.19 to 3.65) | -2.0% | 5 of 8 | no |
| Full open of the same, 1,200 per checkpoint, CPU s | 3.25 (3.18 to 3.49) | 3.235 (3.21 to 3.42) | -0.5% | 4 of 8 | no |
| Verify 100,000 leaves, 1,000 per checkpoint, CPU s | 5.535 (5.41 to 5.69) | 5.44 (5.38 to 6.02) | -1.7% | 6 of 8 | no |
| Full open of the same, 1,000 per checkpoint, CPU s | 5.515 (5.42 to 5.71) | 5.5 (5.48 to 5.8) | -0.3% | 6 of 8 | no |
| Own memory to sign 100,000 leaves, peak, MB | 52 (51 to 58) | 58 (51 to 58) | +11.5% | 1 of 3 | no |

**Cause, looked for afterwards:** before every append and every sync WS-10 now asks for the type of 13 files of the log, 26 calls per batch whatever its size
(`log_store.py`, `check_files`). Eight more rounds with 20 a batch: 4.94 s before, 5.63 with 434, 5.19 with 434 and this check switched
off, so the check is about two thirds of it. The rest was not looked for. Per batch it is 0.15 to 0.23 ms in all.

**Pull request 436** limits one checkpoint to 10,000 leaves. Second series, same rule, `c50832da` and `82f3cfd4` in turn. That commit of its branch was not on
`main` yet; WS-10's code on `main` at `3439658a` is the same but for one comment:

| Median (lowest to highest) | Before, `c50832da` | After, `82f3cfd4` | Difference | Rounds that agree | Moved |
|---|---|---|---|---|---|
| Sealing 200,000 leaves, 200 a batch, CPU s | 14.75 (14.31 to 17.95) | 14.84 (14.48 to 15.39) | +0.6% | 4 of 8 | no |
| Sealing 60,000 leaves, 20 a batch, CPU s | 5.675 (5.27 to 6.83) | 5.835 (5.58 to 6.19) | +2.8% | 5 of 8 | no |
| Verify 100,000 leaves, 10,000 per checkpoint, CPU s | 4.08 (3.95 to 4.27) | 4.03 (3.95 to 4.4) | -1.2% | 4 of 8 | no |
| Full open of the same, 10,000 per checkpoint, CPU s | 4.015 (3.92 to 4.73) | 4.065 (3.99 to 4.56) | +1.2% | 7 of 8 | no |
| Verify 100,000 leaves, 1,200 per checkpoint, CPU s | 3.34 (3.24 to 3.53) | 3.355 (3.24 to 4.14) | +0.4% | 5 of 8 | no |
| Full open of the same, 1,200 per checkpoint, CPU s | 3.29 (3.25 to 3.51) | 3.335 (3.24 to 3.74) | +1.4% | 5 of 8 | no |
| Verify 100,000 leaves, 1,000 per checkpoint, CPU s | 5.57 (5.43 to 6.06) | 5.855 (5.47 to 7.05) | +5.1% | 5 of 8 | no |
| Full open of the same, 1,000 per checkpoint, CPU s | 5.77 (5.53 to 6.18) | 5.625 (5.56 to 5.83) | -2.5% | 6 of 8 | no |
| Own memory to sign 100,000 leaves, peak, MB | 53 (51 to 58) | 19 (18 to 19) | -64.2% | 3 of 3 | **yes** |

Only the memory moved, for the better, but not for the same work: with the limit that one checkpoint covers 10,000 of the 100,000 leaves. What the limit
costs when more than 10,000 leaves wait is not in this series.

**The cheaper file check** (`55f327d9`) joins the 13 paths as plain strings instead of building 13 path objects, which had cost more than asking. The files, the moments
and the verdicts are the same, in 337 cases of damage word for word (`verdicts_*.txt`). Third series, three trees in turn, same rule. Against `main` without it:

| Median (lowest to highest) | Before, `3439658a` | After, `55f327d9` | Difference | Rounds that agree | Moved |
|---|---|---|---|---|---|
| Sealing 200,000 leaves, 200 a batch, CPU s | 14.29 (14.06 to 19.69) | 14.36 (13.94 to 16.12) | +0.5% | 4 of 8 | no |
| Sealing 60,000 leaves, 20 a batch, CPU s | 5.605 (5.38 to 8.45) | 5.235 (4.84 to 5.76) | -6.6% | 7 of 8 | **yes** |
| Verify 100,000 leaves, 10,000 per checkpoint, CPU s | 3.99 (3.89 to 4.74) | 4.035 (3.93 to 4.77) | +1.1% | 5 of 8 | no |
| Full open of the same, 10,000 per checkpoint, CPU s | 3.98 (3.94 to 4.45) | 3.965 (3.91 to 4.72) | -0.4% | 6 of 8 | no |
| Verify 100,000 leaves, 1,200 per checkpoint, CPU s | 3.35 (3.21 to 3.6) | 3.285 (3.2 to 3.51) | -1.9% | 5 of 8 | no |
| Full open of the same, 1,200 per checkpoint, CPU s | 3.325 (3.17 to 4.9) | 3.265 (3.23 to 3.67) | -1.8% | 5 of 8 | no |
| Verify 100,000 leaves, 1,000 per checkpoint, CPU s | 5.625 (5.5 to 6.16) | 5.58 (5.43 to 5.81) | -0.8% | 6 of 8 | no |
| Full open of the same, 1,000 per checkpoint, CPU s | 5.73 (5.48 to 6.17) | 5.635 (5.38 to 5.72) | -1.7% | 5 of 8 | no |
| Own memory to sign 100,000 leaves, peak, MB | 18 (18 to 19) | 19 (19 to 19) | +5.6% | 2 of 3 | no |

Against the code before 434 (the same runs of `55f327d9`):

| Median (lowest to highest) | Before, `be24e6e3` | After, `55f327d9` | Difference | Rounds that agree | Moved |
|---|---|---|---|---|---|
| Sealing 200,000 leaves, 200 a batch, CPU s | 14.2 (13.69 to 14.63) | 14.36 (13.94 to 16.12) | +1.1% | 6 of 8 | no |
| Sealing 60,000 leaves, 20 a batch, CPU s | 5.02 (4.79 to 5.43) | 5.235 (4.84 to 5.76) | +4.3% | 6 of 8 | no |
| Verify 100,000 leaves, 10,000 per checkpoint, CPU s | 3.955 (3.77 to 5.53) | 4.035 (3.93 to 4.77) | +2.0% | 5 of 8 | no |
| Full open of the same, 10,000 per checkpoint, CPU s | 3.95 (3.85 to 5.4) | 3.965 (3.91 to 4.72) | +0.4% | 4 of 8 | no |
| Verify 100,000 leaves, 1,200 per checkpoint, CPU s | 3.235 (3.18 to 4.27) | 3.285 (3.2 to 3.51) | +1.5% | 5 of 8 | no |
| Full open of the same, 1,200 per checkpoint, CPU s | 3.245 (3.16 to 4.05) | 3.265 (3.23 to 3.67) | +0.6% | 4 of 8 | no |
| Verify 100,000 leaves, 1,000 per checkpoint, CPU s | 5.55 (5.38 to 7.7) | 5.58 (5.43 to 5.81) | +0.5% | 5 of 8 | no |
| Full open of the same, 1,000 per checkpoint, CPU s | 5.53 (5.29 to 6.65) | 5.635 (5.38 to 5.72) | +1.9% | 7 of 8 | no |
| Own memory to sign 100,000 leaves, peak, MB | 51 (51 to 58) | 19 (19 to 19) | -62.7% | 3 of 3 | **yes** |

So sealing small batches got cheaper, and by the rule the cost of 434 is taken back: the +4.3% that are left are below its 5%, though 6 of 8 rounds still
point up. What they are was not looked for. In the first round all three trees were slow; it stays in. Without it the gain is 6.4% (6 of 7 rounds, moved), and 5.4%
of the cost of 434 are left (5 of 7 rounds, not moved).

Not known: how many leaves a batch has in the live stack at 100 events/s, and what 434 and 436 change there. Raw files, scripts and the rule:
`raw/cloud-2027-01-01-sealer-434/`.

## What this does and does not show

* **Measured on a CI runner (section 8).** A GitHub-hosted runner, a shared
  virtual machine, whose 4 vCPU carry both the stack (WS-2 x2, WS-4 x3) and the
  load generator. Load average was below 1 before each run; that nothing else
  ran meanwhile is assumed, not measured. Two runs, one per CPU type. In
  60-second steps, run 1 held its whole 100-800 events/s ramp; run 2 held
  through 1,200 events/s and not at 1,600, where the runner's total CPU was the
  limit. A 12-minute soak at 500 events/s held on both, WS-8 included. These are
  runner numbers, not a server envelope.
* **Measured on a busy host (sections 1-7 and 9).** The laptop was shared with
  other work and never verified idle. Section 1 is an older measurement and no
  longer behind a claim; sections 2-7 were the evidence behind `perf-live`
  until 2026-12-24; section 9 is a finding, not a claim.
  * Zero-infra CPU ceilings per stage and end to end, on the 46-rule build
    (section 1). The 58-rule numbers in section 9 are contended too and do not
    replace that table.
  * Live-stack saturation after each change, from short ramp steps: ~25, ~100,
    and 200+ events/s with 3 WS-4 replicas (sections 2-4). Section 5b: ~170-215
    with one WS-4 replica; with three, 300 kept pace and from 400 WS-2 managed
    only about 190-255. Section 6b, WS-4 x3: one WS-2 held 400 and fell behind
    at 500, two held 500. Section 7 (WS-2 x2, host mean 78% CPU): ~330-350 with
    one WS-4 replica, between 500 and 600 with three.
  * 12-minute holds at 20, 60 (the alert backlog drifted up), 100 (3 WS-4
    replicas) and 150 events/s (one replica; lag flat only for the first 6
    minutes), and at 500 events/s (WS-2 x2, WS-4 x3) on the event path only.
  * Consumer-group lag, OpenSearch heap and indexing, and where the bottleneck
    moved each time.
  * Next bottlenecks, not fixed here: in the 500 events/s soak (section 7a) WS-8
    correlation fell behind on the `alerts` stream (single consumer, lag growing
    ~1,150 messages/min) and Redis (one thread) was at 94% of a core. WS-2 vs
    Redis above 500 events/s is not separated.
* **Measured on a shared cloud machine (section 10).** Without Docker only: one
  Python process on a 4-vCPU virtual machine, with 60 rules, run twice. Idle inside
  the guest before and after each run; the physical host cannot be seen. Not a
  server, and it says nothing about the live stack. Repeated 2026-12-29 on newer code
  and another such machine (10b), 2026-12-30 after pull request 430 (10c) and
  2026-12-31 with each date text read once (10d): the evidence behind the claim `perf-zero-infra`.
* **Measured on a shared cloud machine, live stack (section 11).** 4 vCPU for the stack and the
  load generator, 60 rules, evidence sealing on. With the sealer (WS-10), and
  OpenSearch without its memory lock, 100 events/s held for 12 minutes and 500 did not: WS-3 stored 467 a second and
  fell behind. In 60-second steps 400 events/s was the highest held. Repeated the same evening on newer code
  (11g): 100 held again, 500 stored 409, 430 and 439 a second. On the code of 2026-12-25 (11i, 11k) 100 held twice more, 150 with
  one WS-4 replica in four runs (11j, 11k), and 500 stored 370 and 484 a second, not held. On the code of 2026-12-31 (11n) 100 held in one run, 150 in
  two, and 500 stored 498 a second, not held.
  Sections 11d, 11g, 11i, 11k and 11n are the evidence behind the claim `perf-live`, 11j, 11k and 11n behind `perf-measured-capacity`.
* **Never measured:** server hardware; a reference host known to be idle as a whole
  (those of sections 10 and 11 were idle inside the guest only); a soak above 500
  events/s or longer than 12 minutes; a laptop live run offered more than 800
  events/s or made with 58 rules or more; a multi-node OpenSearch; more than 2
  WS-2 or 3 WS-4 replicas in the full pipeline, or more than one of WS-3, WS-5,
  WS-8 or WS-9; real WS-1 ingest, UDP or other (the harness writes straight onto
  `raw.events`); a real LLM (WS-5 ran a stub); a Windows/Sysmon-heavy mix or
  real logs (all load was synthetic). Of the live-stack runs only section 11 used today's
  60 rules (the CI runner runs used 58) and evidence sealing (on by default since
  2026-12-15); the zero-infra runs never have sealing on.
* Scale-out caveat: with several WS-4 replicas the same consumer group is shared,
  so events of one source are no longer processed strictly in order. The global
  Redis window counter makes the threshold count correct, and alert ids are
  deterministic (idempotent), but strict per-source ordering is not preserved.

**This is not evidence of SIEM-scale (thousands of events/s) capacity; the live
stack as shipped does not reach it on this host.**
