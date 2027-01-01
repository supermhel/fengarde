# Sizing and retention guide

Operator guidance for picking a deployment size and for how long events stay.
Every capacity number here is a **measured** number from
[`benchmark/loadtest.md`](../../benchmark/loadtest.md) — running a live Docker
stack on ONE contended laptop (Intel i5-8365U, 8 vCPU / 7.9 GB Docker VM,
OpenSearch 512 MB heap), except the CI runner envelope below (loadtest section 8)
and what was measured on a shared cloud machine: today's live stack
(loadtest section 11) and the zero-infra table, without Docker (section 10). All are labelled as such. **Nothing here is extrapolated to other hardware or
to SIEM scale.** If a number for your situation is not in this file, it has
not been measured; assume nothing between the rows.

## Measured capacity (headline numbers)

All four rows are the current stack: 60 rules, evidence sealing on, on a **shared cloud machine** (4 vCPU, idle inside
the guest, physical host unknown), with OpenSearch without its memory lock (`no-memlock.yml`, so not exactly as shipped). **"Current" means these commits:**
the newest runs, of 2026-12-31, are on `7dadc7e4`, whose services are the `main` of that day plus the cheaper date reading. What is merged later is not in them.
Pull requests 434 (a damaged log stops its own tenant only) and 436 (at most 10,000 leaves a checkpoint) came after them; 434 made sealing small batches
dearer without Docker, most of which a cheaper file check took back (loadtest section 11o). The register has these rows as INSUFFICIENT until the live stack has run with all three.
Pull request 430 made WS-2 about 8% dearer per event (loadtest section 11l); since each date text is read only once, about 3% are left (loadtest section 11m).
Measured on 2026-12-24, 25 and 31 with synthetic events on commits `7dadc7e4`, `a27545ff`, `dfacdb69`, `d5206c32`, `a53149d1` and `711db02d`; loadtest section 11 says
which run had which. The older figures of the busy laptop, on a 46-rule build and before evidence sealing, are below the table;
do not compare the two groups.

| Configuration | Rate (measured) | Evidence |
|---|---|---|
| **Current stack**, 3 WS-4 replicas, one WS-2 (cloud machine) | **100 events/s** for 12 min, every backlog back at 0, in all five runs | loadtest §11n, §11k, §11i, §11g, §11d |
| **Current stack**, **1 WS-4 replica**, one WS-2 (cloud machine) | **150 events/s** for 12 min, backlog flat (at most 54 messages at a full minute), no loss, in all six runs | loadtest §11n, §11k, §11j |
| **Current stack**, 3 WS-4 replicas, one WS-2 (cloud machine), **40-second steps, not a soak** | **300 events/s held**, 400 too, in all six runs; 500 in the four on `7dadc7e4` and `a27545ff`, not in the two on `711db02d`; 600 in one of six, in the others WS-3 fell behind (387 to 439/s stored) | loadtest §11n, §11k, §11j |
| **Current stack**, 3 WS-4 replicas, two WS-2 (cloud machine) | **500 events/s not held** for 12 min in any of seven runs: WS-3 stored 370 to 498/s and fell behind; no loss. Highest 60-second step held: 400 (one ramp) | loadtest §11n, §11k, §11g, §11d |

Supporting measured points (the contended laptop, use with the caveats):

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

On the shared cloud machine with today's stack WS-3 is the limit, and evidence sealing is why: in the same
ramp 400 events/s held with the sealer, 600 without the sealer (WS-10) and 800 with sealing off
(`WS3_SEAL_LEAVES=0`), one run each (§11d). Between 100 and 500 events/s the only 12-minute runs are
those at 150 with one WS-4 replica (§11j, §11k, §11n).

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

- **Not measured:** server hardware, a host known to be idle as a whole (the laptop was never
  idle; section 8's CI runners had a load average below 1 before each run, not
  checked during it; the cloud machine was idle inside the guest only), runs longer than 12 minutes, a soak above 500 events/s,
  today's 60 rules or evidence sealing under load on anything but the shared cloud machine
  (loadtest section 11), multi-node OpenSearch, real WS-1 UDP ingest, a
  Windows/Sysmon-heavy log mix, more than two replicas of WS-2 in the full
  pipeline (three ran only in §6b's isolated WS-2 drain test) or more than one of
  WS-8. "This is
  not evidence of SIEM-scale (thousands of events/s) capacity; the live stack
  as shipped does not reach it on this host."
- **Scale-out caveat:** with several WS-4 replicas the shared consumer group
  means per-source ordering is no longer strict; alert ids stay deterministic
  and the global window counter keeps threshold counts correct.
- **Bottleneck order observed:** ws3-indexer single-doc writes (fixed by bulk,
  §3), then WS-4's Redis window round trips (fixed by EVALSHA + per-event
  batching, §5/§6), then WS-2/Redis contention near ~250-300+ events/s (§6b,
  §7), then WS-8 correlation at 500 events/s (§7a; on the CI runners and the cloud
  machine it kept up at that rate, §8, §11), and since evidence sealing is on by default WS-3
  again, which sends each sealing message to Redis on its own (§11).

### Memory observations (measured, this host)

- OpenSearch heap: 512 MB default; peaks 66-78% of it across the soaks
  (§2 69-78%, §3b 71-77%, §4d 66-77%). No upward trend inside a run; growth comes from more data,
  which the ISM policies below bound.
- Redis: max ~52 MB in the 60/s soak, 441 MB in the 500/s soak (§3b/§7a —
  the second is inflated by the lagging WS-8 consumer group holding streams
  back). Where WS-3 seals and no sealer (WS-10) reads, `seal.leaves` is kept: 626 MB after
  12 min at 500/s (§11).
- Pipeline services: one process with all stages in memory peaked at about 101 MB at 20,000
  events in the zero-infra runs of 2026-12-29 to 31 (loadtest §10b to §10d); 98 MB on 2026-12-24.

## Performance summary

This section was the README's Performance section until 2026-12-16, when the README was
shortened; the wording is unchanged except the laptop-scale paragraph, corrected
2026-12-23, and what was measured on shared cloud machines with the current 60 rules: the
zero-infra table (2026-12-31, replaced) and the live stack (2026-12-24, 25 and 31, first row and prose below). The figures in it are the ones register rows `perf-zero-infra`,
`perf-live` and `perf-ci-envelope` in [CLAIMS.md](../CLAIMS.md) quote from here.

Three machines. The zero-infra table: a shared cloud machine (virtual, Intel Xeon 2.10 GHz,
4 vCPU, 16 GB, Linux), 2026-12-31. The live-stack table: its first row is from shared cloud
machines with 4 vCPU of an Intel Xeon at 2.10 GHz, 2026-12-24, 25 and 31; all others from one laptop (Intel i5-8365U,
4C/8T, 15 GB, Windows 11, Docker Desktop 8 vCPU / 7.9 GB), shared with other running
Docker projects, from 2026-10-28 on. Do not compare one table with the other.
Full method, tables, raw outputs and limits: **[`benchmark/loadtest.md`](../../benchmark/loadtest.md)**.

```sh
python tools/fengarde_loadtest.py --repeat 3 --max-events 20000   # zero-infra, no Docker
python tools/fengarde_bench.py --events 20000 --mixed             # older one-shot batch baseline
```

| Zero-infra (measured 2026-12-31 with 60 rules on one shared 4-vCPU cloud machine, idle inside the guest, physical host unknown; without Docker, Redis or OpenSearch, evidence sealing off; in memory, synthetic realistic mix, median of 3, two runs) | Runs 1 and 2, then the median of eight single processes |
|---|---|
| WS-2 normalize, events/s (p50 / p95 per event) | ~13,200 to ~14,500 (lowest and highest median): 13,240 / 14,558, then 14,212 (0.06-0.07 ms / 0.10-0.12 ms) |
| WS-4 detect, events/s (p50 / p95 per event) | ~15,600 to ~18,600 (lowest and highest median): 15,618 / 18,688, then 18,369 (0.03-0.05 ms / 0.09-0.12 ms) |
| End to end, paced: highest rate sustained | 2,000 events/s for 10 s in both runs, the highest rate offered (p50 0.3-0.4 ms, p95 0.57-1.00 ms) |
| End to end, unpaced ceiling | 5,797 / 5,961 events/s (range of all six repeats 3,162-6,049), then 5,816 |
| Alert-heavy stress mix (~1.3 alerts per event), unpaced ceiling | 1,833 / 2,287 events/s |
| Peak resident memory, 20,000 events | about 101 MB: 101.1 / 101.1 MB, then 101.2 MB |

Both runs are on commit `e7e251eb` (loadtest section 10d). The ~ figures are the lowest and the highest median of each stage, rounded down.
**Other figures stood here before:** ~11,000 to ~16,000 normalize and ~15,200 to ~20,800 detect on 2026-12-30, on the same kind of
machine; ~15,300 and ~20,500 on 2026-12-29, on a faster one (2.30 GHz); ~12,800 for both on 2026-12-24. Days and machines differ by more
than the code does, so do not read a trend from them. Side by side on one machine, normalize became about 10% slower from 2026-12-24
to 29 (section 10b) and 7% with pull request 430, which reads the date of every sshd line (10c); reading each date text only
once won back 4% (10d).
These are CPU-bound single-process ceilings for this shared cloud machine (no Docker, Redis or
OpenSearch), not a server figure and not a live-stack rate. Evidence sealing was off: the
harness does not start it, while the stack has it on by default since 2026-12-15, and its cost
was not measured here. "Idle inside the guest" is all that can be checked there: how busy the
physical host was is unknown.

The figures of the time before (~2,100 normalize, ~4,500 detect, 500 events/s sustained)
were measured 2026-10-28 on the laptop with 46 rules. They stay in loadtest section 1 as an
older measurement. The difference between the two is not a speed-up of FENGARDE: the machine,
the operating system, the Python build and the load differ, and so does the rule set. The
rows before those (~985 / ~2,500 events/s, ~114 MB) did not reproduce and are retired.

```sh
# live stack: isolated compose project, procedure in benchmark/loadtest.md
python tools/fengarde_loadtest_live.py --rates 25 50 75 100 150 200 --step-s 60 --out benchmark/raw/live-ramp
```

| Live stack (Redis streams + OpenSearch) | Held for 12 min | Falls behind | Limiting stage |
|---|---|---|---|
| **Current stack, 2026-12-24 to 31: 60 rules, evidence sealing on, shared 4-vCPU cloud machine, WS-4 x3** | **100 events/s, every backlog back at 0** (WS-2 x1, five runs) | 500 events/s (WS-2 x2, 12 min, seven runs): 370 to 498/s stored; highest 60 s step held: 400 | `ws3-indexer`, because of evidence sealing |
| Laptop, 2026-10-28 and later, before sealing. Original: ws3 writes one document per HTTP request | 20 events/s | ~25 events/s | `ws3-indexer` (~50 docs/s per OpenSearch single PUT vs ~4,700 via `_bulk`) |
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

**This is a laptop-scale result, not SIEM-scale.** That holds for the laptop rows and for the cloud
machine alike: on the order of 100 events/s, not thousands.

- **Current stack, shared 4-vCPU cloud machine** (first row; loadtest sections 11n, 11k, 11i, 11g and 11d): with 60 rules, evidence
  sealing on and three WS-4 replicas it held 100 events/s for 12 minutes, in all five runs (`7dadc7e4`, the newest, of 2026-12-31, then
  `a27545ff`, `dfacdb69`, `d5206c32` and `a53149d1`). The machine was idle inside
  the guest; the physical host is unknown. 500 events/s for 12 minutes, with two WS-2, did not hold there with sealing on:
  WS-3 stored 370 to 498 events a second in seven runs and fell behind; nothing was lost. The newest of them came close: it stored almost
  everything that was offered, but its backlog grew in the second half. OpenSearch ran without its memory lock,
  which that machine does not allow.
- **Older builds, one laptop shared with other Docker projects**, 512 MB OpenSearch heap (sections 2-7a), before
  sealing: with three WS-4 replicas and one WS-2 it held 100 events/s for 12 minutes with a flat alert backlog
  (section 4d). With two WS-2 replicas the event path held 500 events/s for 12 minutes without loss, but WS-8
  correlation fell behind (section 7a). The highest rate offered there was 800 events/s, in a 40-second ramp
  step that did not keep pace (section 7).

No multi-node OpenSearch, and nothing longer than 12 minutes was tested on either machine. The older
`tools/fengarde_bench_live.py` (~43.9 events/s, 5,000-event drain, pre-bulk) remains a manual one-shot.

**Next:** find the
highest rate that holds for 12 minutes with sealing on (between 100 and 500 events/s); make WS-3's sealing
messages cheaper; then record a run on server hardware.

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
| `incident-members-*` (alerts that left an incident's list, incl. tenant ones) | `ism-incident-members-365d.json` | hot → **delete at 365d**. One record of about 155 bytes (JSON, before indexing) per alert and entity track (at most three) that goes past the 200 newest or past 24 hours, also for tracks that never become an incident: with steady traffic up to three small documents per alert |
| `reports-*` | `ism-reports-365d.json` | hot → **delete at 365d** (matches alerts; a NIS2/compliance report must not outlive the alert it cites) |
| `entities-*.*.*` (WS-9 entity records, incl. `entities-<tenant>-*`) | `ism-entities-365d.json` | hot → **delete at 365d**; records still updated go on in today's bucket (below) |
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

**Installs first started with v0.13.0 or older on the base or the HA compose.** A policy
attaches when an index is created. There `ws3-indexer` did not wait for `provision` and
could create its first indices before the policies were installed: seen in 9 of 10 base
starts on 2026-12-24 (`docs/reports/live-checks-2026-12-24-correlation-cloud.md`
section 3a). Those indices (the first start's only) are never deleted, also after an
upgrade. Since then `ws3-indexer` waits in every profile; the homelab profile always
did. Look for indices whose `policy_id` is `null` and add the policy from the table
above, one call per index:

```sh
curl -s 'localhost:9200/_plugins/_ism/explain/*?pretty'
curl -X POST 'localhost:9200/_plugins/_ism/add/<index>' \
     -H 'Content-Type: application/json' -d '{"policy_id":"<policy>"}'
```

`<policy>` is the file name without `ism-` and `.json`, for example `reports-365d`.

**Sealing (ADR-013 WP-3).** Three costs, two of them growing with event volume.
- **Sealer memory: does not grow with the log any more, and one checkpoint covers at most 10,000 leaves.** Until pull request 432 (2026-12-29) the data of finished checkpoints stayed in memory until Python's full garbage collection, so the process grew under load. It is freed at once now: a check of 3 million leaves in 218 checkpoints took 46 to 346 MB of its own memory, depending on the largest checkpoint, and 616 to 2,625 MB on the same logs before the fix (one run each, without Docker, loadtest section 11l). The memory for one checkpoint grows with the leaves it covers, hence the limit: without it and with a new document per leaf, 100,000 leaves took 93 MB to sign and 138 MB to check again, 1 million 795 and 1,332 MB. With it, and two leaves per document, 1 million waiting leaves took 84 MB to sign and 68 MB to check again (one run without Docker, `benchmark/raw/sealer-checkpoint-limit-2026-12-30`). Only a log that already holds a much larger checkpoint from an older version still needs far more at every start. What it keeps on purpose is bounded: about 20 MiB per active tenant for its dedupe window (`SEAL_DEDUPE_WINDOW`) and a few KiB per tenant beside it, however many leaves the log has (`test_tile_store.py` measures that); the tree and checkpoints are on disk. Only tenants on the allow-list get a log; about 10 active tenants fill a 256 MiB limit. A total shown by the system can be much higher than the process's own memory: it includes pages of `map.bin`, which the system can drop when memory is short.
- **Sealer memory in the live stack since that fix.** In the 12-minute runs of 2026-12-31 the process of `ws10-sealer` grew from 46 to 74 MB at 100 events/s and from 46 to 102 MB at 500 (one run each, loadtest section 11n). Both runs had no limit for a checkpoint yet, and a longer run of the whole stack was not made since, so leave room above that.
- **Sealer memory before that fix, kept as history.** In the 12-minute runs on the cloud machine the process of `ws10-sealer` grew from 46 to 96 MB at 100 events/s and from 46 to 268-346 MB at 500, and was still rising at the end (loadtest section 11g and the first run of 11k); in one more run at 500 it fell from 320 MB, or 538 during a checkpoint, to 139. What is bounded is described above; the rest was data of finished checkpoints. In a test without Docker it rose to 1.4 GB between checkpoints before that happened, more than once, with a peak of 3.4 GB during a checkpoint, when the per-document index is mapped as well. At about 10 events/s it stayed at 86 MB between checkpoints, with a peak of 460 MB; most of such a peak is mapped file pages, which the kernel can take back. With a limit of 256 MB, as in the homelab profile, that test survived at about 10 events/s and was killed at about 100 (after 15 to 23 minutes of simulated time) and at about 500 (3 to 5 minutes). The live service with that limit was not killed in 25 minutes at 300 events/s, but had filled 242 of the 256 MB (loadtest section 11h). The full check after a large backlog needed far more: up to 3.2 GiB were seen ([homelab.md](homelab.md), Redis memory cap).
- **Sealer disk: grows.** With about 2 leaves per event plus one per alert write, a leaf took 544 bytes on the `seal-log` volume at 100,000 leaves (two leaves per document, 1,200 per checkpoint: what the 60 s policy cuts at 10 events/s), and 894 when every leaf was a new document (1,000 per checkpoint). `leaves.bin` and `nodes.bin` are 64 of those bytes; the rest is mostly the per-document index (`map.bin`, `inputs.log`), and `map.bin` grows faster than the log. At 10 events/s that is about 1 GB a day or more, at 100 events/s about 9 to 15 GB a day or more **[estimate]**. Nothing is pruned.
- **Sealer time to vouch: grows, and it is long.** The sealer takes leaves right after it starts, but signs no checkpoint until a background verify has re-read every leaf and recomputed the per-document map. Measured on one Windows development laptop (CPU seconds, 2026-12-24, `python services/ws10-sealer/test_tile_store.py --bench-docs N`; two runs unless stated):

  | Leaves | Per checkpoint | Leaves per document | Verify, CPU time | Per million leaves, CPU time |
  |---|---|---|---|---|
  | 10,000 | 10,000 | 1 | 0.9 to 1.1 s | about 100 s |
  | 25,000 | 10,000 | 1 | 2.9 to 3.5 s | about 130 s |
  | 50,000 | 10,000 | 1 | 6.0 to 8.3 s | about 140 s |
  | 100,000 | 10,000 | 1 | 16.9 to 18.3 s | about 180 s |
  | 100,000 | 1,200 | 2 | 23.7 s | about 240 s |
  | 100,000 | 1,000 | 1 | 38 s (one run) | about 380 s |

  The same command on Linux, **measured on a shared cloud machine on 2026-12-30, after pull request 432, which changed this check so that it frees each checkpoint's data at once** (4 virtual CPUs of an Intel Xeon at 2.10 GHz, 16 GB, Linux 6.18, ext4, Python 3.13; six runs per row, one for the last; raw output in [`benchmark/raw/cloud-2026-12-30-after-429-430-432/verify_affe4f26.txt`](../../benchmark/raw/cloud-2026-12-30-after-429-430-432/verify_affe4f26.txt)). Both tables give **processor time** (CPU seconds); on Linux the clock time was the same to within 0.1 s. The verify and the full open use one CPU and little disk, so the two tables can be compared as a scale. They are not the same test: the Windows runs were fewer (two or one per row) and on an earlier commit without the signed tail record. (The `cryptography` version plays no part: this benchmark uses a test signer.) **All files were in the page cache on Linux** for this table:

  | Leaves | Per checkpoint | Leaves per document | Verify, CPU time | Full open, CPU time | Verify per million leaves, CPU time |
  |---|---|---|---|---|---|
  | 1,000 | 10,000 | 1 | 0.02 to 0.03 s | 0.02 s | 20 to 30 s |
  | 10,000 | 10,000 | 1 | 0.22 to 0.36 s | 0.21 to 0.36 s | 22 to 36 s |
  | 100,000 | 10,000 | 1 | 3.9 to 4.3 s | 3.8 to 4.0 s | 39 to 43 s |
  | 100,000 | 1,200 | 2 | 3.1 to 3.8 s | 3.1 to 3.9 s | 31 to 38 s |
  | 100,000 | 1,000 | 1 | 5.2 to 6.8 s | 5.2 to 5.9 s | 52 to 68 s |
  | 1,000,000 | 10,000 | 1 | 57.9 s (one run) | 61.1 s (one run) | about 58 s |

  **With the files read from disk: 3.8 to 4.0 s** at 100,000 leaves (10,000 per checkpoint, three runs with `--cold`, which drops the log's files from the page cache first; 63 MB read, at most 0.03 s of it waiting). So a start after a reboot costs about the same on that machine at that size; a cold cache with a larger log, and a slower disk, were not measured. **Plan with the slower series before it:** on 2026-12-24 another machine with the same processor name, partly busy with our own tests, needed 4.3 to 11.7 s at 100,000 leaves and 97.9 s at a million ([raw output](../../benchmark/raw/sealer-verify-2026-12-24-cloud.txt)). The difference is the machine, not the code: old and new code in turn cost about the same on the machine of 2026-12-30, except at 1,000 leaves per checkpoint, where the new one was 6% faster (loadtest section 11l), and the old one also took 57.7 s there at a million.

  The fast open took 0.7 to 2.0 ms of clock time at 1,000, 10,000 and 100,000 leaves alike (7 opens each on logs built the same way with 10,000 per checkpoint, a scratch script that is not in the repository, because the benchmark prints only hundredths of a second). **That figure does not hold for a server:** every file was still in the page cache, and a 4 KiB write with `fsync` on that machine took 0.03 to 0.06 ms because it never asks the disk to empty its write cache (ADR-013, "Cost on Linux, measured later on a shared cloud machine"). The estimates below stay on the laptop's slower figures.

  The cost per leaf **grows with the size of the log** (the map gets deeper), and with the number of checkpoints. At 10 events/s (about 1.7 million leaves a day, one checkpoint a minute), at the 240 s per million measured at 100,000 leaves, no new checkpoint is signed after a restart for about **7 minutes with a day of history, 3.5 hours with a month, and at least 1.75 days with a year** **[estimate]**. The month and year figures are more likely low than high: nothing above 100,000 leaves was measured on the laptop. On the Linux machine the one run at a million leaves took 58 s, 1.3 to 1.5 times as much per leaf as 100,000 did; nothing above a million was measured anywhere. At 100 events/s they are very roughly ten times as long. A restart during the verify starts it again from the beginning.
  - **The daily re-check** reads and recomputes the same things, plus a short pause per MiB, while signing goes on. One thread verifies one log at a time, and a log's next re-check is due one day after its last one **finished**: a re-check longer than a day does not overlap, queue or get skipped, it just comes round less often (and later for every other tenant's log). At 10 events/s it passes one day at about 360 million leaves, about seven months of history, or earlier **[estimate]**; at 100 events/s within about three weeks **[estimate]**.
  - **Reopening a poisoned tenant log** (a failed write) re-reads and recomputes that log the same way, holding the service lock: no tenant's leaves are taken for that whole time.
  - Watch `leaves_total` on the sealer's `/metrics`. `WS3_SEAL_LEAVES=0` turns leaves off in any profile.
- **Shards.** Each `seal-checkpoints-*` and `seal-receipts-*` index is one day per tenant (1 primary + 1 replica) kept 400 days. That makes about 800 shard copies per family per tenant, even though a checkpoint index holds only a handful of documents. Count them on a small cluster.

### Entities and incident graphs (day-bucketed since S7b)

These two are **one document per id, updated in place** (incidents follow the same
rule), so they need a rule on top of the policy:

- A new entity goes into the day bucket of its first-seen time (`first_seen_ms`), or
  into today's if that time is missing or more than 7 days old (`WS3_INDEX_PAST_DAYS`, below).
- A new incident and its graph go into the bucket of `incident_day`, the day in the
  incident id. That is about the day the alerts arrived, also when the events are older
  (`contracts/bus-topics.md`, "One document per incident"). Without it (an older WS-8) the
  first-seen time counts, for a graph its oldest edge, with the same limit as for entities.
- Later versions are written where the record already is (`canonical.py` looks
  the id up), even if the producer now reports another first-seen time.
- Because ISM deletes a whole index, a record updated while its bucket is more
  than 330 days old is written into **today's** bucket, and so is a new id whose
  first-seen bucket is already that old (a backfill). Reads by id prefer the newest
  bucket. **The old copy is not moved or updated: it stays until its index is deleted,
  for up to about 35 days**, and a list shows both, the incident list of the console
  too. WS-3 does not delete it: if the write of the new copy were lost, the record would
  be gone. This concerns only records that still change 330 days after their day. A record that gets no update
  in the last 35 days before its bucket expires is deleted with it.

**Late and backfilled entities.** The bucket name comes from the source's
first-seen time, but ISM counts the 365 days from the day the bucket index was
*created*. So how long a record that arrives late is kept depends on its age (the
last two rows apply inside the `WS3_INDEX_PAST_DAYS` window; with the default of 7
days everything older goes into today's bucket):

| First-seen when WS-3 first writes the id | Bucket | Kept until (if never updated again) |
|---|---|---|
| before the window, or more than 330 days ago (a backfill) | today's | 365 days after it arrived |
| 330 days ago or less, its day's bucket already exists | that day's | that bucket's delete, 365 days after the bucket was created (its day, or later if it was first created late): as little as 35 days after it arrived |
| 330 days ago or less, no bucket for that day yet | that day's, created now | 365 days after it arrived; an update after day 330 goes into today's |

An update keeps a record alive in every case: it goes on in today's bucket before its
own is deleted (the rule above).

**One limit on source dates for every family (S7b follow-up F6, C17).** Events,
alerts and entities (and incidents and graphs without an `incident_day`, see above)
are day-bucketed by the source's own date, but only from 7 days before to 1 day after the time the log was received; anything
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
`incident-graphs*`, `incidents*`) per 500 ids that its 300-second cache does not know. That
replaced one search per id. A 429 or 5xx answer is retried once in place; a
second failure fails every uncached message of that family in the batch, so two
versions of one id still fail together. Each search still fans out to every
bucket's shards, so its cost grows with retention and tenants. It has not been
measured under load.

Limits: if you shorten the delete age below 330 days, lower
`canonical.REHOME_AFTER_DAYS` too, or live records are deleted with their bucket
and only come back with their next update. Until the old index is gone,
OpenSearch Dashboards can show both copies of such a record. With several ws3 replicas
an entity can be stored twice, if two messages with different first-seen days are written
within about a second. One bucket per day
and tenant adds shards; count them on a small cluster. The live OpenSearch CI
lane (`storage/test_opensearch_live.py`, 2.13.0) tests that the policy patterns
(`entities-*.*.*`, `incident-graphs-*.*.*`) attach to day buckets and not to
flat indices, and that entity lookups work across buckets. The 365 days
themselves are not exercised. What was: a short-age test policy attached the same
way (`ism_template`) deleted its index by age on a live cluster on 2026-12-08
(`docs/reports/live-checks-2026-12-08.md` section 2c), and on 2026-12-24 the shipped
policies of all ten families did, with their ages edited to 5 minutes
(`docs/reports/live-checks-2026-12-24-correlation-cloud.md` section 3). On your
cluster, check `GET _plugins/_ism/explain/entities-*` after provisioning.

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
