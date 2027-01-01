# Demo start and full-stack speed on commit d5206c32, 2026-12-24

Both measured on a **shared cloud virtual machine** (4 vCPU Intel Xeon 2.10 GHz, 15.7 GiB, no swap), with the code of
`d5206c323986245a536f2c796ca9ec5fac19fd49`. How busy the physical host was is unknown. Times are UTC. Raw files and scripts:
`benchmark/raw/cloud-2026-12-24-d5206c32/`.

## What is worse than before

- **500 events/s with evidence sealing: fewer events stored.** 409 and 439 a second in two runs; the run of the same morning on
  `a53149d1` had 467. It was not held then either. **The old code run again this evening stored 430,** between the two new
  runs, so this does not show that the new code is slower. The spread between runs is about as large as the difference.
- **One of 38 first starts took 30 s longer** (alarm after 51 s). Docker was waiting, not FENGARDE; why is not known (below).
- **The sealer's memory keeps growing** under load, in the old and the new code: 46 to 268-346 MB in 12 minutes at 500 events/s.

100 events/s for 12 minutes was held as before, and no alert was lost.

## Demo: from the demo command to the alarm in the console

The demo command was run as its two parts, `make preflight` and `docker compose up -d`; `make demo` as typed cannot start here,
because OpenSearch may not lock its memory on this machine (`no-memlock.yml` drops the lock). Every start had fresh volumes. Images
were built beforehand, on the pinned base images plus this network's certificate. Seconds, preflight included in the last two columns:

| Start | Preflight | Alert in OpenSearch, after `up` | **Alarm in the console** | Page opened early (14-16 s), never reloaded |
|---|---|---|---|---|
| clone1 | 0.3 | 19.0 | **20.1** | 19.7 |
| clone2 | 0.3 | 20.0 | **20.7** | 29.7 |
| cold01 | 0.5 | 20.1 | **21.1** | 21.7 |
| cold02 | 0.4 | 20.1 | **20.7** | 29.4 |
| cold03 | 0.5 | 20.0 | **21.3** | 21.1 |
| cold04 | 0.5 | 20.1 | **21.1** | 20.6 |
| cold05 | 0.5 | 20.0 | **20.8** | 21.1 |
| cold06 | 0.5 | 20.0 | **20.6** | 29.4 |
| cold07 | 0.5 | 20.0 | **21.1** | 30.0 |
| cold08 | 0.5 | 20.1 | **21.1** | 30.1 |
| cold09 | 0.5 | 20.0 | **21.1** | 21.1 |
| cold10 | 0.5 | 20.1 | **21.0** | 29.5 |
| warm1 | 0.3 | 20.1 | **20.8** | 30.1 |
| warm2 | 0.3 | 50.1 | **51.0** | 50.4 |
| warm3 | 0.3 | 20.0 | **20.4** | 29.8 |
| warm4 | 0.3 | 21.0 | **21.3** | 30.6 |
| warm5 | 0.3 | 20.0 | **21.1** | 21.1 |
| warm6 | 0.3 | 20.1 | **21.7** | 20.9 |

"cold": the host's file cache was dropped before the start. "warm": not dropped, as in the runs of
`first-alert-2026-12-24-cloud.md`. "Alarm in the console": an alarm row in a real browser on a page opened once the alert is there.

| | Median | Slowest |
|---|---|---|
| 10 cold starts | **21.1** | **21.3** |
| The same, page opened early and never reloaded | 25.5 | 30.1 |
| 6 warm starts | 21.2 | 51.0 |

**The alarm arrived in all 18 starts,** and in 20 further first starts the alert was in OpenSearch after 19.0-20.3 s
(`more-first-starts.tsv`, no browser): 38 of 38. In the earlier report the console took 19.9-20.6 s without the preflight; here
the cold starts took 20.1-20.8 s without it.

**From `git clone`, nothing built** (every image, volume and build cache removed):

| | Clone 1 | Clone 2 |
|---|---|---|
| Clone, pulls, build | 50.2 s (clone 4.3) | 57.2 s (clone 11.4) |
| Demo command to the alarm | 20.1 s | 20.7 s |
| **Together** | **70.2 s** | **77.9 s** |

That is a data-centre network, not a home connection.

**The slow start (warm2).** Docker created the first container at 22:01:00 and joined it to its network 30.1 s later. The machine was
idle in between and no FENGARDE container had run yet; from then on the start took its usual 20 s. The 20 further starts were
run to catch it again, with a trap that makes Docker write down what it waits for. It did not come back, so the cause inside Docker is open.

## Speed with evidence sealing

The holds of `live-checks-2026-12-24-cloud.md` (branch `bench/live-stack-cloud`), same tool, mix, services and replicas: 12
minutes, WS-4 x3, sealer (WS-10) on, fresh volumes each time.

| Run | Commit | Stored/s | Backlog at the end | Empty after | Sealer memory, start / end |
|---|---|---|---|---|---|
| **100 events/s, WS-2 x1** (22:09) | `d5206c32` | **100.0, held** | 0 | 2 s | 45.9 / 96.3 MB |
| 100 events/s, this morning | `a53149d1` | 100.0, held | 0 | 2 s | 46 / 96 MB (corrected 2026-12-28: 27 / 77 was without mapped files) |
| **500 events/s, WS-2 x2** (22:24) | `d5206c32` | **408.8, not held** | 133,447 | 102 s | 45.5 / 345.8 MB |
| **500 events/s, again** (22:55) | `d5206c32` | **439.1, not held** | 89,158 | 64 s | 45.8 / 268.4 MB |
| 500 events/s, control (23:12) | `a53149d1` | 430.0, not held | 101,794 | 72 s | 45.9 / 303.1 MB |
| 500 events/s, this morning | `a53149d1` | 467.0, not held | 47,656 | 36 s | not recorded |

- The backlog is WS-3's in every run. WS-2 and WS-4 kept pace; WS-8 had at most 513 messages waiting.
- No message was lost, nothing went to the dead letters, no container restarted.
- CPU steal during the 500 events/s runs of this evening: 0.7-1.0 % on average, 11.7 % at most (in the slowest run); this morning 0.55 % and 2.3 %.
  CPU-busy and load figures are approximate, because this kernel samples them.

**Recorded in the raw files themselves** (`context` in each `hold*.json`): the commit; the rules, 60 in each of the three WS-4
containers, 2 of them off by default; the sealer's process memory at start and end; `mlockall: false` as OpenSearch itself reports it.
WS-4 does not report its rule count. Its own `Detector` was therefore started once more inside each running container and asked,
so the number comes from the same files and settings, but not from the working process.

## Not known

- Why the first container waited 30 s, and whether that happens on other machines.
- How large the run-to-run spread is beyond these runs, and the highest rate that holds for 12 minutes (between 100 and 500).
- Where the sealer's memory levels off. `services/ws10-sealer/INTERFACE.md` gives about 19 MiB per tenant for its duplicate
  check, measured with `tracemalloc`; the process grows far beyond that. What holds it was looked up
  afterwards: `benchmark/loadtest.md` section 11h.
- Server hardware, a laptop, a home connection, `make demo` exactly as typed.

## Repeating it

```sh
bash demo_chain.sh <empty dir> <dir with the certificate overlay> <branch> <full commit>
bash hold.sh hold100-ws2x1-ws4x3-sealer 100 1 <python with redis> <dir>
bash hold.sh hold500-ws2x2-ws4x3-sealer 500 2 <python with redis> <dir>
sha256sum -c timeseries.tar.xz.sha256 && tar -xJf timeseries.tar.xz   # samples every 2-5 s; tested, then python compare.py ...
```
