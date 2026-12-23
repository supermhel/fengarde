# Sizing and retention guide

Operator guidance for picking a deployment size and for how long events stay.
Every capacity number here is a **measured** number from
[`benchmark/loadtest.md`](../../benchmark/loadtest.md) — running a live Docker
stack on ONE contended laptop (Intel i5-8365U, 8 vCPU / 7.9 GB Docker VM,
OpenSearch 512 MB heap), except the CI runner envelope below, which is labelled
as such (loadtest section 8). **Nothing here is extrapolated to other hardware or
to SIEM scale.** If a number for your situation is not in this file, it has
not been measured; assume nothing between the rows.

## Measured capacity (headline numbers)

| Configuration | Rate (measured) | Evidence |
|---|---|---|
| 1 WS-4 replica, current engine (bulk ws3 writes, batched alert writes, single-EVALSHA window ops, capped evidence) | **~150 events/s** for 12 min, no loss — but not a flat-lag hold at the edge (event-path lag grew in the second half while the host got busier) | loadtest §5c (108,015 events) |
| 3 WS-4 replicas (full pipeline) | **100 events/s sustained** for 12 min, no loss, alert backlog flat (one WS-2; the highest laptop soak with three WS-4 replicas where the whole pipeline kept up) | loadtest §4d (72,010 events) |
| 3 WS-4 replicas (full pipeline) | **300 events/s held in a 40-second ramp step only — not a soak.** Contended host; step-end lag 279 (lag at step start 353). The 400/500/600 steps of the same ramp fell to 190-255 events/s (host CPU was rising during it) | loadtest §5b, `raw/live-ramp-lua-cap-ws4x3-2026-10-29.json` |

Supporting measured points (same contended laptop, use with the caveats):

- 100 events/s, 12-min soak: held with **no loss** (72,010 events; §4d).
  This soak ran **three WS-4 replicas**, not one. One replica holds 100 in a
  40-second ramp step (§5b), which is not a soak.
- 60 events/s, 12-min soak: held, small alert-path backlog (§3b).
- 500 events/s for 12 min (§7a, CONTENDED host): event path no loss, but
  **not steady state** — WS-8 correlation (1 replica) fell behind on the
  alerts stream (lag growing ~1,150 messages/min) and Redis ran at 94% of a
  core. This is the highest rate soaks were run at; section 7's whole run is
  explicitly treated as lower bounds on a shared machine.

The numbers above are NOT a sizing table for arbitrary rates. On the contended
laptop, by pipeline part:

- **1 WS-4 replica:** 150 events/s for 12 min without loss, lag flat only for the
  first 6 min (loadtest §5c).
- **Whole pipeline, 3 WS-4 replicas, one WS-2:** 100 events/s for 12 min with
  the alert backlog flat (§4d).
- **Event path only, WS-2 ×2, WS-4 ×3:** 500 events/s for 12 min without loss
  (§7a). Not a steady state for the whole pipeline: the single WS-8 correlation
  consumer's backlog grew ~1,150 messages/min.
- **40-second ramp steps, not soaks, all with WS-4 ×3:** with one WS-2,
  300 events/s (§5b) and 400 events/s (§6b); with WS-2 ×2, 500 events/s (step-end
  lag 49 in §6b, 756 in the §7 run).

The component limiting the full pipeline moved between runs (WS-2 count, Redis,
host contention; §6b), so "number of WS-4 replicas" alone does not predict
capacity. What sits between or beyond (e.g. "what do I
need for 250 events/s on an idle 8-core server?") is **not measured** — size
from the nearest measured point and leave headroom, or measure it yourself
with `tools/fengarde_loadtest_live.py` on your host.

### CI runner envelope (not server hardware)

On standard GitHub-hosted runners (4 vCPU, ~15 GiB; loadtest section 8), WS-2 x2 +
WS-4 x3: run 1 (AMD EPYC 7763) held its whole 100-800 events/s ramp; run 2 (Xeon
6975P-C) held through 1,200 events/s and fell behind at 1,600 (WS-4 first, the
runner's CPU full). A 12-minute soak at 500 events/s held on both, with the WS-8
correlation backlog flat. These are CI runner numbers,
not a server envelope; re-run them on your own host with the workflow
`.github/workflows/capacity-envelope.yml` or the commands in loadtest section 2.

### What was measured about the machine

From loadtest.md's own limits section — everything below applies to the rows
above and nothing more:

- **Not measured:** a verified-idle host (every run had neighbours at 27-78%
  host CPU), runs longer than 12 minutes, a clean rate above ~500-800
  events/s, multi-node OpenSearch, real WS-1 UDP ingest, a
  Windows/Sysmon-heavy log mix, more than two replicas of WS-2 in the full
  pipeline (three ran only in §6b's isolated WS-2 drain test) or more than one of
  WS-8. loadtest's closing section still lists soaks above
  100 events/s and more than one replica per service as not measured; its own
  sections 4-7a report such runs. "This is
  not evidence of SIEM-scale (thousands of events/s) capacity; the live stack
  as shipped does not reach it on this host."
- **Scale-out caveat:** with several WS-4 replicas the shared consumer group
  means per-source ordering is no longer strict; alert ids stay deterministic
  and the global window counter keeps threshold counts correct.
- **Bottleneck order observed:** ws3-indexer single-doc writes (fixed by bulk,
  §3), then WS-4's Redis window round trips (fixed by EVALSHA + per-event
  batching, §5/§6), then WS-2/Redis contention near ~250-300+ events/s (§6b,
  §7), then WS-8 correlation at 500 events/s (§7a).

### Memory observations (measured, this host)

- OpenSearch heap: 512 MB default; peaks 66-78% of it across the soaks
  (§2 69-78%, §3b 71-77%, §4d 66-77%). No upward trend inside a run; growth comes from more data,
  which the ISM policies below bound.
- Redis: max ~52 MB in the 60/s soak, 441 MB in the 500/s soak (§3b/§7a —
  the second is inflated by the lagging WS-8 consumer group holding streams
  back).
- Pipeline services: peak RSS stays under ~100 MB per process at 20,000
  events in the zero-infra runs (loadtest §1).

## Performance summary

This section was the README's Performance section until 2026-12-16, when the README was
shortened; the wording is unchanged except the laptop-scale paragraph, corrected
2026-12-23. The figures in it are the ones register rows `perf-zero-infra`,
`perf-live` and `perf-ci-envelope` in [CLAIMS.md](../CLAIMS.md) quote from here.

Measured 2026-10-28 on one laptop (Intel i5-8365U, 4C/8T, 15 GB, Windows 11,
Docker Desktop 8 vCPU / 7.9 GB), shared with other running Docker projects.
Full method, tables, raw outputs and limits: **[`benchmark/loadtest.md`](../../benchmark/loadtest.md)**.

```sh
python tools/fengarde_loadtest.py --repeat 3 --max-events 20000   # zero-infra, no Docker
python tools/fengarde_bench.py --events 20000 --mixed             # older one-shot batch baseline
```

| Zero-infra (measured 2026-10-28 on the 46-rule build, in-memory bus, realistic mix, median of 3; not re-measured on the 60-rule set) | Value |
|---|---|
| WS-2 normalize, events/s (p50 / p95 per event) | ~2,100 (0.34 ms / 1.1 ms) |
| WS-4 detect, events/s (p50 / p95 per event) | ~4,500 (0.08 ms / 0.6 ms) |
| End to end, paced: highest rate sustained | 500 events/s (p50 3.5 ms, p95 22 ms); 1,000 events/s was not sustained |
| End to end, unpaced ceiling | ~1,160 events/s (range 870-1,460) |
| Alert-heavy stress mix (~1.3 alerts per event), unpaced ceiling | ~250 events/s |
| Peak resident memory, 20,000 events | <100 MB |

These are CPU-bound single-process ceilings for this host (no Redis or OpenSearch
I/O). The previous rows (~985 / ~2,500 events/s, ~114 MB) did not reproduce and
are retired.

```sh
# live stack: isolated compose project, procedure in benchmark/loadtest.md
python tools/fengarde_loadtest_live.py --rates 25 50 75 100 150 200 --step-s 60 --out benchmark/raw/live-ramp
```

| Live stack (Redis streams + OpenSearch) | Held for 12 min | Falls behind | Limiting stage |
|---|---|---|---|
| Original: ws3 writes one document per HTTP request | 20 events/s | ~25 events/s | `ws3-indexer` (~50 docs/s per OpenSearch single PUT vs ~4,700 via `_bulk`) |
| + ws3 bulk writes, 1 WS-4 replica | 60 events/s (alert backlog drifted up) | ~100 events/s | WS-4 consume path: Redis window-counter round trips (~78% of its per-event time) |
| + batched alert writes, **3 WS-4 replicas** | **100 events/s, alert backlog flat** | not found; 200 events/s kept pace, 300-400 inconclusive (neighbour load) | not reached |
| + single-EVALSHA window ops, capped alert evidence, **1 WS-4 replica** | 150 events/s (lag flat 6 of 12 min, then grew on a busier host) | ~170-215 events/s; 3 replicas kept pace at 300 | WS-2 / Redis near 190-255 events/s with 3 replicas (contended host) |
| + one pipelined Redis call per event for all window ops, WS-4 x3, WS-2 x1 / x2 | (ramps only) | 1 WS-2 replica: keeps pace at 400, behind at 500 (394/s); 2 WS-2 replicas: keeps pace at 500 | Redis (78-88% of a core at 500 events/s), not run above 500; host not verified idle |
| same, 300-800 events/s run (host CPU mean 78%: **contended**), WS-2 x2, WS-4 x3 | **500 events/s for 12 min on the event path, no loss; WS-8 falls behind (lag +1,150/min)** | WS-4 x1: ~330-350 events/s; x3: between 500 and 600 | Redis (94% of a core at 500), WS-8 on `alerts` |

`index_failed` on the OpenSearch node counted create-only 409 conflicts (by
design, not failures); evidence in `benchmark/loadtest.md` section 3c. Scaling
WS-4 is `docker compose up -d --scale ws4-detection=3` (the window counter is
global in Redis for exactly this); it trades strict per-source event order for
throughput.

**CI runner envelope (not server hardware).** The same live harness on a GitHub-hosted
4-vCPU runner (`.github/workflows/capacity-envelope.yml`, started by hand; two runs on
2026-12-03, [`benchmark/loadtest.md`](../../benchmark/loadtest.md) section 8): one run held its
whole 100-800 events/s ramp, the other held through 1,200 events/s and fell behind at
1,600 (WS-4 x3 first). A 12-minute soak at 500 events/s held on both, with the WS-8
backlog flat. A shared virtual machine, so these are runner numbers, not a server envelope.

**This is a laptop-scale result, not SIEM-scale.** One laptop shared with other
Docker projects, 512 MB OpenSearch heap (loadtest sections 2-7a). With three
WS-4 replicas and one WS-2 the live stack held 100 events/s for 12 minutes with
a flat alert backlog (section 4d): on the order of 100 events/s, not thousands.
With two WS-2 replicas the event path held 500 events/s for 12 minutes without
loss, but WS-8 correlation fell behind (section 7a). The highest rate offered to
the live stack on this laptop was 800 events/s, in a 40-second ramp step that did
not keep pace
(section 7). No multi-node OpenSearch, and nothing longer than 12 minutes was
tested. The older `tools/fengarde_bench_live.py` (~43.9 events/s,
5,000-event drain, pre-bulk) remains a manual one-shot.

**Next:** re-measure the live stack on an idle host with the current rule set,
with this table and the prose above in agreement (the exit of register row
`perf-live` in [CLAIMS.md](../CLAIMS.md)), then record a run on server hardware.

## Retention (ISM policies)

Retention is enforced by OpenSearch Index State Management policies in
[`contracts/opensearch-mappings/`](../../contracts/opensearch-mappings/), applied
by `infra/provision.sh` via `ism_template` index patterns (auto-attach to
new daily indices). All policies are **age-based** — WS-3 writes daily
date-suffixed indices directly (no write alias), so ES-style rollover does
not apply.

| Index pattern | Policy file | Lifecycle |
|---|---|---|
| `events-common-*` | `ism-events-common-90d.json` | hot → **delete at 90d** |
| `events-dc-*` (data-center events) | `ism-events-90d.json` | hot 7d → warm (`force_merge` 1 segment) → **delete at 90d** |
| `events-bank-*` (banking, PCI-DSS) | `ism-events-400d-pci.json` | hot 30d → warm (`force_merge` 1 segment + `read_only`) → **delete at 400d** (PCI-DSS minimum 1 year) |
| `alerts-*` (incl. tenant-scoped `alerts-<tenant>-*`) | `ism-alerts-365d.json` | hot → **delete at 365d** |
| `incidents-*` | `ism-incidents-365d.json` | hot → **delete at 365d** (matches the alerts lifetime: an incident is only as substantiable as the member alerts it cites) |
| `reports-*` | `ism-reports-365d.json` | hot → **delete at 365d** (matches alerts; a NIS2/compliance report must not outlive the alert it cites) |
| `entities-*.*.*` (WS-9 entity records, incl. `entities-<tenant>-*`) | `ism-entities-365d.json` | hot → **delete at 365d**; records still updated are moved first (below) |
| `incident-graphs-*.*.*` (incident graphs, incl. tenant ones) | `ism-incident-graphs-365d.json` | hot → **delete at 365d**; same rule |
| `seal-checkpoints-*`, `seal-receipts-*` (ADR-013 sealing records, incl. tenant ones) | `ism-seal-400d.json` | hot → **delete at 400d** (the longest document retention, `events-bank-*`, so a document's leaf and checkpoint outlive it). One receipt per sealed version: two per event (normalized and scored copies) and one per alert write. They are kept 400 days while `events-common-*` goes at 90, so a steady-state cluster holds about 2 × 400 / 90 ≈ 9 receipts per live `events-common` document, each about 300 bytes **[estimate]** |

`force_merge` + `read_only` (warm state) shrink storage and stop writes to
aged indices; deletion is a hard delete of the whole index at the stated age.
Indices not matched by any pattern keep no ISM policy — retention does not
apply to them and they grow without bound. `tools/test_ism_coverage.py` (in the
gate) fails if WS-3 starts writing an index without a policy. `assets*` is not
covered: WS-3 never writes an `assets` index (WS-6 keeps the inventory in
SQLite), so the `assets` index template in `infra/provision.sh` is currently
unused. Experiment and development indices also keep no policy.

**Sealing (ADR-013 WP-3).** Three costs, two of them growing with event volume.
- **Sealer memory: flat.** `ws10-sealer` keeps its tree and checkpoints on disk (`services/ws10-sealer/INTERFACE.md`, Capacity). It holds about 20 MiB per active tenant for its dedupe window (`SEAL_DEDUPE_WINDOW`) and a few KiB per tenant beside it, however many leaves the log has; `test_tile_store.py` measures that. Only tenants on the allow-list get a log (`services/ws10-sealer/INTERFACE.md`); about 10 active tenants fill a 256 MiB limit.
- **Sealer disk: grows.** 64 bytes per leaf (`leaves.bin` and `nodes.bin` on the `seal-log` volume), with about 2 leaves per event plus one per alert write: about 130 bytes per event. At 10 events/s that is about 110 MB a day; at 100 events/s, about 1.1 GB a day **[estimate]**. Nothing is pruned.
- **Sealer time to vouch: grows.** The sealer takes leaves right after it starts, but signs no checkpoint until a background verify has re-read every leaf: the fast open took 8 to 28 ms and the verify 3.5 to 5.3 s per million leaves on a development laptop (three runs, 2026-12-15, `python services/ws10-sealer/test_tile_store.py --bench 1000000`, one checkpoint per 10,000 leaves; at 10 events/s the 60 s policy writes about 525,000 checkpoints a year, about 300 MB that both read once **[estimate]**, not measured). At about 2 leaves per event that is up to about 14 s per day of history at 10 events/s and 140 s per day at 100 events/s, so after a year about 85 minutes or 14 hours **[estimate]** without new checkpoints after a restart; the same re-check runs once a day at low priority. Reopening a poisoned tenant log (a failed write) re-reads that log the same way and holds up every tenant's leaves meanwhile.
  - Watch `leaves_total` on the sealer's `/metrics`. `WS3_SEAL_LEAVES=0` turns leaves off in any profile.
- **Shards.** Each `seal-checkpoints-*` and `seal-receipts-*` index is one day per tenant (1 primary + 1 replica) kept 400 days. That makes about 800 shard copies per family per tenant, even though a checkpoint index holds only a handful of documents. Count them on a small cluster.

### Entities and incident graphs (day-bucketed since S7b)

These two are **one document per id, updated in place** (incidents follow the same
rule, by `first_seen`), so they need a rule on top of the policy:

- A new id goes into the day bucket of its first-seen time (`first_seen_ms` of
  the entity; the oldest edge of the graph), or into today's if that time is
  missing or more than 7 days old (`WS3_INDEX_PAST_DAYS`, below).
- Later versions are written where the record already is (`canonical.py` looks
  the id up), even if the producer now reports another first-seen time.
- Because ISM deletes a whole index, a record updated while its bucket is more
  than 330 days old is written into **today's** bucket, and so is a new id whose
  first-seen bucket is already that old (a backfill). Reads prefer the newest
  bucket; the old copy disappears with its index. A record that gets no update
  in the last 35 days before its bucket expires is deleted with it.

**Late and backfilled records.** The bucket name comes from the source's
first-seen time, but ISM counts the 365 days from the day the bucket index was
*created*. So how long a record that arrives late is kept depends on its age (the
last two rows apply inside the `WS3_INDEX_PAST_DAYS` window; with the default of 7
days everything older goes into today's bucket):

| First-seen when WS-3 first writes the id | Bucket | Kept until (if never updated again) |
|---|---|---|
| before the window, or more than 330 days ago (a backfill) | today's | 365 days after it arrived |
| 330 days ago or less, its day's bucket already exists | that day's | that bucket's delete, 365 days after the bucket was created (its day, or later if it was first created late): as little as 35 days after it arrived |
| 330 days ago or less, no bucket for that day yet | that day's, created now | 365 days after it arrived; an update after day 330 moves it to today's |

An update keeps a record alive in every case: it is moved before its bucket is
deleted (the rule above).

**One limit on source dates for every family (S7b follow-up F6, C17).** Events,
alerts, incidents, graphs and entities are day-bucketed by the source's own date,
but only from 7 days before to 1 day after the time the log was received; anything
else goes into the bucket of the day it arrived, with its own date unchanged and
still searchable. So whatever dates a source sends, it opens at most 9 buckets per
family and tenant on its first day and one more per further day: at most 63 on the
first day over the 7 families, each one primary shard and one replica (the index
templates below). The rule, its reasons and its limits are in
`services/ws3-indexer/INTERFACE.md`, "Which day".

To import older logs into a bucket per day, raise `WS3_INDEX_PAST_DAYS` (1 to 400)
on `ws3-indexer` for the import, plan for one bucket per day, family and tenant,
and watch the shard count (`GET _cat/shards?v`). With the default, the whole import
goes into one bucket per family, that of the day it arrives. Keep the default for
bank events: `events-bank-*` indices become read-only 30 days after they were
created, so with a raised window events dated to such an existing index are refused
and end in the dead-letter stream. OpenSearch refuses new
indices at 1,000 shards per data node by default; FENGARDE does not change that
setting, and normal daily buckets count towards it over the retention period too.

**Index templates (S7b follow-up F5).** `contracts/opensearch-mappings/entities.json`
(`entities-*.*.*`) and `incident-graphs.json` (`incident-graphs-*.*.*`) give every new
day bucket one shard, one replica and the same mapping (`dynamic: false`: the ids,
tenant and times are mapped, the record body stays in `_source`), so buckets
cannot drift apart. The patterns are the ISM ones, so a flat pre-S7b index
(`entities`, `entities-{tenant}`) re-created later, by a rollback or a restore,
does not take the template. The CI `opensearch-integration` lane proves this on
a real cluster with the security plugin off. `infra/provision.sh` and `tools/migrate_opensearch.py`
install them. A template applies only to indices created after it is installed:
buckets made before keep the mapping OpenSearch guessed for them, and
Dashboards may show a field as conflicting across old and new buckets.

**Placement lookups (S7b follow-up F2).** WS-3 looks up where each id already
lives once per batch: one `terms` search on `_id` over `entities*` (or
`incident-graphs*`) per 500 ids that its 300-second cache does not know. That
replaced one search per id. A 429 or 5xx answer is retried once in place; a
second failure fails every uncached message of that family in the batch, so two
versions of one id still fail together. Each search still fans out to every
bucket's shards, so its cost grows with retention and tenants. It has not been
measured under load.

Limits: if you shorten the delete age below 330 days, lower
`canonical.REHOME_AFTER_DAYS` too, or live records are deleted with their bucket
and only come back with their next update. Until the old index is gone,
OpenSearch Dashboards can show both copies of a moved record. One bucket per day
and tenant adds shards; count them on a small cluster. The live OpenSearch CI
lane (`storage/test_opensearch_live.py`, 2.13.0) tests that the policy patterns
(`entities-*.*.*`, `incident-graphs-*.*.*`) attach to day buckets and not to
flat indices, and that entity lookups work across buckets. The 365-day delete
itself is not exercised; a short-age test policy attached the same way
(`ism_template`) deleted its index by age on a live cluster on 2026-12-08
(`docs/reports/live-checks-2026-12-08.md` section 2c). On your cluster, check
`GET _plugins/_ism/explain/entities-*` after provisioning.

### Migrating the older flat indices

Installations that ran before S7b have flat `entities`, `entities-<tenant>`,
`incident-graphs` and `incident-graphs-<tenant>` indices. Nothing is moved
automatically: records already there are still read and updated there, only ids
seen for the first time go into day buckets, and **no policy matches the flat
indices**, so they stay until you act. Options (option 2 was rehearsed for
`entities` on a live hardened cluster on 2026-12-08, `docs/reports/live-checks-2026-12-08.md`
section 2c, and in full, lookup step included, for `entities` and
`incident-graphs` on 2026-12-11, `docs/reports/live-checks-2026-12-11.md` section 3; take a
snapshot first):

1. **Leave them.** Nothing breaks; their disk use stops growing with new ids,
   not with updates.
2. **Move them under retention:** stop `ws3-indexer`. First look the flat
   index's ids up in every day bucket (`POST entities-*.*.*/_search` with a
   `terms` query on `_id`, in batches): WS-3 keeps updating a flat record where
   it is, so normally there is no hit, but an id written into a bucket by hand
   (or by an earlier, partial migration) would otherwise end up in two places.
   For each hit the bucket copy is the live one: delete that id from the flat
   index. Then `POST _reindex` with `{"conflicts": "proceed", "source": {"index":
   "entities"}, "dest": {"index": "entities-<today as YYYY.MM.DD>", "op_type":
   "create"}}` (same for the other three names, keeping the tenant part), and
   check that `created` equals the flat index's document count, with
   `version_conflicts` 0 and `failures` empty. `op_type: create` is the safe
   default either way: in the rehearsal a plain `_reindex` overwrote a record
   already in today's bucket (seeded by hand there) with the older flat copy;
   with `create` the bucket's record was kept and counted as a version conflict.
   Delete the flat index, start `ws3-indexer`. The policy counts from the
   bucket's creation, so the copied records get a full year from then. In the
   2026-12-11 rehearsal the lookup found the one id seeded into today's bucket,
   and after deleting it from the flat index the reindex created every record
   with no version conflict, as the count check expects. Tenant-scoped flat
   indices were not rehearsed.
3. **Delete them.** An entity is stored again at its next update, with only the
   history WS-9 still holds. A graph of an incident that gets no further update
   is gone for good.

## Storage estimate (events/sec to bytes — measured anchor only)

OpenSearch disk use for events was not measured as a bytes-per-event number
in any loadtest table. Size storage from the daily index growth you observe
(`events-*` grew at exactly the offered rate in every soak) and the retention
window above: `bytes ≈ daily_docs × avg_doc_bytes × retention_days`. The
average document size is deployment-shaped (raw payload + OCSF fields +
detection metadata) — measure it from your own indices; no number is
invented here.
