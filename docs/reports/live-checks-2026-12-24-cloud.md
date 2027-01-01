# Live checks on a cloud machine, 2026-12-24

The Compose stack on a **shared cloud virtual machine**, for two rows of `docs/claims.yml`: `try-make-demo` (how long a
first demo start takes, measured up to the console) and `perf-live` (load). It is neither the owner's laptop nor a
server. All times UTC. The raw files and the scripts that wrote them are in `benchmark/raw/cloud-2026-12-24/`.

## Verdict

| Check | Result | Claim row |
|---|---|---|
| Demo start, images built, 3 runs | Alert in OpenSearch after 21-25 s. **Never visible in the console** | `try-make-demo` stays FAIL |
| Demo start, fresh clone with nothing built, 2 runs | Run 2: 77.8 s from `git clone` to the alert in OpenSearch, never in the console. **Run 1: the alert was lost** | `try-make-demo` stays FAIL |
| 100 events/s for 12 minutes, WS-4 x3, 60 rules | **Held**, with and without the sealer (WS-10); every backlog back at 0 | `perf-live`: the claim's number holds here; the row was changed later the same day, by the owner's decision |
| Ramp, WS-2 x2, WS-4 x3 | Held through 400 events/s with the sealer, 600 without it. WS-3 falls behind first | |
| 500 events/s for 12 minutes, WS-2 x2, WS-4 x3 | Without the sealer held, WS-8 included. **With the sealer, as shipped, not held:** WS-3 falls behind by about 4,100 messages a minute; nothing lost | |

## Not as shipped

**`make demo` as typed does not start on this machine.** OpenSearch asks for an unlimited memory lock
(`ulimits: memlock: -1`), and this environment does not allow a container to raise that limit (`error setting rlimit
type 8: operation not permitted`). `make preflight` does not notice: it says "PRE-FLIGHT PASSED". Every run below
therefore used a small extra Compose file, `no-memlock.yml`, that drops the limit and turns the lock off. There is no
swap on this machine, so OpenSearch's memory could not be paged out either way. The limit comes from this cloud
environment; the laptop and the CI runners start OpenSearch as shipped.

Three more differences:

- `vm.max_map_count` was 65530 and had to be set to 262144, as the README says.
- The session's network replaces TLS certificates. The images were built on the same pinned base images plus that
  network's certificate; the Dockerfiles are unchanged.
- `make demo` was run as its parts (`make preflight`, then `docker compose up -d` with the extra file), so that each
  part could be timed.

## Machine

| | Part 1, demo start | Part 2, load |
|---|---|---|
| Processor | Intel Xeon @ 2.60GHz, 4 vCPU, 54 MiB L3 | Intel Xeon @ 2.10GHz, 4 vCPU, 260 MiB L3 |
| Memory | 15.7 GiB, no swap | the same |
| System | Ubuntu 24.04.5 LTS, kernel 6.18.44-fc-v5705, Docker 29.10.2, Compose v5.8.1 | the same |
| Idle before the runs | 0.1% busy, 0.02% steal | 0.5% busy, 0.01% steal |
| Code | `main` at `d44b158`, `4788bb82` and `a53149d1`, see the table | `main` at `a53149d1` |

**The processor changed between the parts.** The session was interrupted at 08:23Z and came back at 11:12Z on a
restarted machine with another processor. A first 100 events/s hold was running and broke off after 4.4 of 12
minutes. It is not used anywhere here; the hold was repeated from the start. All load runs are from the second machine.

`main` moved twice during part 1. The changes in between touch licence files in the images, one parser, documents and
console texts, nothing on the path that was timed.

**CPU-busy and load-average figures are approximate,** in every table of this report. This kernel counts busy time
by sampling it 250 times a second, so work in short bursts, such as a paced load, is miscounted in both directions. CPU
steal and free memory are not affected.

Inside the virtual machine nothing else ran. What else ran on the physical host cannot be seen; CPU steal is the only
hint, and it is reported per run.

## 1. Demo start (`try-make-demo`)

Method as in `docs/reports/live-checks-2026-12-11.md` section 4: fresh volumes, `docker compose up -d`, then a poller
reads `alerts-*` in OpenSearch. New here: a real browser watches the console at the same time
(`console_watch.mjs`, built on the library of `tools/console_e2e/check.mjs`). It keeps opening the console at the
default time range and records the first time an alarm row is there. Seconds from `compose up -d`:

| Run | Commit | OpenSearch healthy | `up -d` returned | Alert in OpenSearch | **Alarm row in the console** |
|---|---|---|---|---|---|
| Images built, 1 (07:38:23Z) | `d44b158` | 22.4 | 22.4 | 25.1 | **never** (watched for 86.6 s) |
| Images built, 2 (07:40:15Z) | `d44b158` | 22.4 | 22.4 | 25.0 | **never** (86.6 s) |
| Images built, 3 (07:42:07Z) | `d44b158` | 18.3 | 18.2 | 21.1 | **never** (82.6 s) |
| Fresh clone, nothing built, 1 (07:50:45Z) | `4788bb82` | not recorded | 18.0 | **never, the alert was lost** (section 1.2) | **never** |
| Fresh clone, nothing built, 2 (08:01:58Z) | `a53149d1` | 17.4 | 17.6 | 21.0 | **never** (82.6 s) |

The fresh clones, step by step. Before each one every Docker image, container, volume and build cache was removed and
the file cache dropped:

| Step | Clone 1 | Clone 2 |
|---|---|---|
| `git clone` | 3.2 s | 3.3 s |
| `make preflight` | 0.4 s | 0.6 s |
| Pull of the third-party images (OpenSearch, Dashboards, Redis, helpers) | 19.8 s | 22.3 s |
| Pull of the Python and Node base images, plus the session's certificate | 8.1 s | 8.3 s |
| Build of all service images | 20.6 s | 22.0 s |
| `make preflight` again (`make demo` runs it) | 0.2 s | 0.3 s |
| `compose up -d` to the alert in OpenSearch | alert lost | 21.0 s |
| **Clone to the alert in OpenSearch** | alert lost | **77.8 s** |

The pulls and the build are fast because this is a data centre network. They say nothing about a home connection:
the fresh clone of 2026-12-02 took 534 s on the laptop.

### 1.1 The demo alert never shows in the console

The time is good, the promise is not kept. `devkit-feeder` stamps its events with a fixed time, 1750000000
(2025-06-15, `services/devkit-feeder/feed.py`, `FEEDER_BASE_S`). The console offers the ranges 1h, 24h, 7d and 30d and
opens with 24h. The alert is in `alerts-2025.06.15`, and the console's own API returns it when asked without a lower
time limit, but no range on the page reaches back that far. All four were tried by hand in the browser: 0 rows (no raw file). The claim says "a real brute-force alert appears
in the console within about a minute". On this code it does not appear at all.

A check that this is the only cause: three more starts with one change, `FEEDER_BASE_S` set to the current time
(`feeder-now.yml`). **This is not the shipped demo.**

| Run, feeder on the current time | `up -d` returned | Alert in OpenSearch | Alarm row in the console |
|---|---|---|---|
| 1 (07:44:04Z) | 22.9 | 26.1 | 26.2 |
| 2 (07:45:19Z) | 18.1 | 20.0 | 20.9 |
| 3 (07:46:29Z) | 17.8 | 20.1 | 20.5 |

So on a machine like this one the claim's time would hold with room to spare once the demo's events carry a current
time.

### 1.2 In 5 of 21 starts the alert was lost

Fresh clone 1 never got an alert, not in OpenSearch either. To see how often that happens, the same start was repeated
12 times without a browser (`boot-series.tsv`): the alert was missing in 4 of them. Over all starts of the day, the
ones above and one trial start included, it is 5 of 21.

The logs show the cause. ws3-indexer starts its clean-up of finished stream entries immediately
(`start_stream_reaper` in `services/shared/runner.py`). It removes what every *registered* reader has finished. On a
first start ws8 and ws9 have already read the four alert messages, but ws3's own reader group `cg-index` is not
registered on `alerts` yet. If the clean-up comes first, it deletes the messages before ws3 has read them: in all four
lost starts ws3 logged that it trimmed 4 entries of `alerts`, and then read none. In one more start it trimmed them after reading them, which is harmless. This
needs an empty Redis and alerts that are older than ws3's start, so it hits a first demo start, not a running system.

### 1.3 A page opened early stays on a sign-in form

The console answers 14-16 s after `up -d`, several seconds before ws3 does. A page opened in that window shows a
sign-in form, although the demo has no login, and stays there until it is reloaded. That was so in every watched run.

### 1.4 `check.mjs`, the check of the CI job `container-smoke`

| Stack | Result | Time |
|---|---|---|
| Images built, after the lab attack that CI runs first | 95 of 95 | 81 s |
| Fresh clone 2 as shipped | **91 of 93, exit 1**: "no alarm row to open", "no incident to open" | 79 s |
| Fresh clone 2, after the lab attack | 95 of 95 | 82 s |

The CI job is green because its lab attack produces a current alarm. It does not show that the demo's own alert is
visible.

### 1.5 Machine load during the starts

| Run | CPU busy, mean (max) | Steal, mean (max) | Load average, mean (max) | Lowest free memory |
|---|---|---|---|---|
| Images built, 1 | 46% (97%) | 0.38% (0.9%) | 0.82 (1.05) | 13,453 MB |
| Images built, 2 | 43% (97%) | 0.42% (1.0%) | 2.56 (3.45) | 13,422 MB |
| Images built, 3 | 43% (95%) | 0.39% (0.8%) | 2.22 (3.16) | 13,435 MB |
| Fresh clone 1, first 60 s | 38% (97%) | 0.35% (0.9%) | 4.24 (5.16) | 13,277 MB |
| Fresh clone 2 | 47% (93%) | 0.37% (0.8%) | 4.20 (5.26) | 12,921 MB |

The higher load averages at the start of a run are the tail of the build or of the run before it.

## 2. Load (`perf-live`)

Method, commands and all tables: `benchmark/loadtest.md` section 11. In short, each run on fresh volumes:

| Run | OpenSearch event docs/s | Backlog at the end, WS-3 / WS-8 / all stages | CPU busy, mean | Steal, mean (max) | Lowest free memory |
|---|---|---|---|---|---|
| 100 events/s, 12 min, WS-2 x1, WS-4 x3 | 99.9 | 0 / 0 / 0 | 37% | 0.64% (2.7%) | 13,866 MB |
| the same with WS-10 | 100.0 | 0 / 0 / 0 | 46% | 0.82% (2.2%) | 13,710 MB |
| 500 events/s, 12 min, WS-2 x2, WS-4 x3 | 499.8 | 981 / 20 / 1,054 | 77% | 0.72% (1.9%) | 13,027 MB |
| **the same with WS-10** | **467.0** | **47,553 / 18 / 47,656** | 83% | 0.55% (2.3%) | 12,996 MB |

The backlogs are the harness's seven streams; the sealing streams had at most 8 more messages waiting at the end.

- **The documented load test leaves out part of the shipped stack.** Its service list is older than the sealer (WS-10).
  WS-3 still publishes the sealing messages, nobody reads them, and Redis grew to 626 MB in 12 minutes. The runs with
  WS-10 are the ones that describe the shipped stack.
- **Sealing is what limits this machine.** With sealing on, WS-3 is the first stage to fall behind; with it switched off, WS-3 kept pace
  in the same ramp and 800 events/s held. WS-3 sends each sealing message to Redis on its own.
- **WS-8 kept up at 500 events/s,** as on the CI runners and unlike on the busy laptop.
- **Nothing was lost** in any run: 0 failed items, no dead-letter stream, no container restart, every backlog drained.

## What is slower or worse than the public text says

- The demo's alert is not visible in the console at all (README: "appears in the console within about a minute").
- On a first demo start the alert can be lost entirely: 5 of 21 starts here.
- 500 events/s for 12 minutes, held on the CI runners before sealing was on by default, is not held here with the shipped sealing.
  The machines differ, so this is not a measured regression; the ramp without sealing on this same machine points to sealing as the cause.

## Path to a yes

| Goal | Work |
|---|---|
| The demo alert shows up in the console | Let `devkit-feeder` stamp its events with the current time by default. With that one change the alarm row was there after 20.5-26.2 s |
| No lost alert on a first start | Let WS-3 register its reader groups before the clean-up thread runs, or let that thread wait one interval before its first pass |
| CI notices both | Run `check.mjs` once before the lab attack in `container-smoke`, and require the feeder's own alarm row |
| A page opened early recovers | Let the console retry when the API is not up yet, instead of staying on the sign-in form |
| 500 events/s with sealing on | Send WS-3's sealing messages in batches, then repeat section 11d of `benchmark/loadtest.md` |
| The load test covers the shipped stack | Add `ws10-sealer` to its service list and to the capacity workflow |

None of these was built or tested here, apart from the feeder's time. The first two and the fourth were built
afterwards, on a branch of their own that starts from `main`.

## Not done or not proven here

- `make demo` exactly as typed: this machine needs the extra Compose file (see "Not as shipped").
- More than two starts from a cold build. One of the two lost its alert, so there is one full cold timing.
- A home connection, a laptop or a server; an idle physical host (only the virtual machine is known to be idle).
- Run-to-run spread of the load numbers: one run each.
- Loads above 500 events/s for longer than a minute, runs longer than 12 minutes, more replicas, more than one OpenSearch node.
- The highest rate that holds for 12 minutes with the sealer: 100 held and 500 did not; 400 held only as a 60-second step.
- How the cost of sealing splits up in WS-3, and whether the sealer's process memory levels off (it grew during both runs that watched it).
- That the alert loss of section 1.2 has only this one cause in all five starts. The four of the series and fresh clone 1 show the same
  log line; no fix was tried.
- Real log sources: the load is synthetic and enters at `raw.events`, past WS-1. WS-5 used the stub model.
