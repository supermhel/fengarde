# The demo's first alert, fixed and measured again, 2026-12-24

What `docs/claims.yml` row `try-make-demo` needed, after `live-checks-2026-12-24-cloud.md` (branch
`bench/live-stack-cloud`) had found the demo's alert lost in 5 of 21 first starts and never visible in the console.
All times UTC. Raw files and scripts: `benchmark/raw/cloud-2026-12-24-first-alert/`.

## Verdict

| Question | Result |
|---|---|
| Is the alert still lost on a first start? | No: 46 of 46 first starts with the shipped settings had it. Forced step by step, `main` loses it 2 of 2 times, the fix 0 of 3 |
| Is it visible in the console? | Yes, in all 18 starts of the final code: 19.9-20.6 s after `docker compose up -d` in 8 of them, 20.1-29.0 s in the other 10 |
| And for somebody who opens the page too early and never reloads it? | Yes, at the latest 29.3 s after `up` |
| From `git clone`, nothing built | 69.8 s and 69.1 s (first round 76.8 s and 85.7 s), in a data centre network |

## What was wrong

1. **The clean-up deleted unread alerts.** WS-3 regularly deletes what every reader has finished with, but looked only
   at readers that were already registered. On a first start WS-8 and WS-9 had read the alert and WS-3 itself had not
   registered yet. Now nothing is deleted from a topic until every group that `contracts/bus-topics.md` expects there
   is registered. That holds for every topic and on both buses.
2. **The demo's events were dated June 2025.** The console shows at most the last 30 days. The feeder now uses the last
   complete minute; `FEEDER_BASE_S` still fixes the date for a replay.
3. **A page opened too early stayed on a sign-in form**, although the demo has no sign-in. Found in the first round of
   this measurement: opened the moment `up` returned, that happened in 2 of 5 starts. The page now asks again every
   2 seconds.

**The price of the first fix:** a service that is switched off keeps its topics, and Redis grows. WS-3 warns about it
and names topic and group (for a group left behind by an earlier run: after an hour without a read); `BUS_GROUPS_OFF`
declares a group as off on purpose, and what it has not read is then deleted. In the shipped Compose files every
service is on. The documented load test (`benchmark/loadtest.md`) leaves out WS-10:
`seal.leaves` was kept there before too, now with a warning.

## Machine, and what is not as shipped

Shared cloud virtual machine, 4 vCPU Intel Xeon @ 2.10 GHz, 15.7 GiB, no swap; CPU steal 0.3 % mean, 2.8 % at most;
at least 13.2 GB free. What else runs on the physical host is unknown. Two things differ from the shipped files, both
because of this environment:

- OpenSearch cannot lock its memory here, so `make demo` as typed does not start. A small extra Compose file
  (`no-memlock.yml`) drops the lock. `make demo` was run as its parts: `make preflight`, then `docker compose up -d`.
- The network replaces TLS certificates; the images were built on the same pinned base images plus that certificate.

Running `docker compose up -d` again with the base file probably adds a fresh demo alert each time the feeder runs
again: the burst carries the current minute, so a run in a later minute has new event ids and a new alert id (from the
code, not measured). With `FEEDER_BASE_S` set it is the same alert.

## Lost alerts

Every start on empty volumes. "Lost" means no alert in OpenSearch.

| Series | Code | Starts | Lost |
|---|---|---|---|
| Watched in a browser, first round | fix `5f8e5bb6` | 8 | 0 |
| First starts, no browser (`first-starts-fix.tsv`) | fix `5f8e5bb6` | 20 | 0 |
| Watched in a browser, final code | fix `9e26cb89` | 8 | 0 |
| Page opened when `up` returns, final code | fix `9e26cb89` | 10 | 0 |
| Control, same machine and day (`first-starts-main.tsv`) | `main` `49ab596b` | 12 | **1** |
| Clean-up 50 times a second, not shipped (`fast-cleanup-*.tsv`) | `main` / fix | 8 / 8 | **1** / 0 |

Five more starts of the first round, with a page opened when `up` returned (`page-at-return.tsv`), are not counted: in
two of them the page stayed on the sign-in form and OpenSearch was not read.

`main` loses the alert less often here than in the morning (5 of 21, on another processor), so clean starts alone
prove little: at 1 in 12, 46 clean starts in a row would still happen about 2 times in 100. The proof is the forced
sequence on the real images (`forced_race.sh`): everything but WS-3 starts and reads the alert, one clean-up runs, then
WS-3 starts.

| | Entries deleted by the clean-up | Alert in OpenSearch afterwards |
|---|---|---|
| `main`, 2 runs | 4, 4 | none, none |
| fix, 3 runs | 0, 0, 0 | yes, yes, yes |

`services/shared/test_bus_trim_acked.py` checks the same without Docker, for every topic with every expected group as
the late one.

## Time until the alarm is visible

Seconds from `docker compose up -d`, final code `9e26cb89`. "Visible" is an alarm row on the page in a real browser.
The first page is opened when the console's API has the alert; the second as soon as port 8080 answers, and is never
reloaded.

| Start | `up` returned | In OpenSearch | **Visible, page opened then** | Visible, page left open |
|---|---|---|---|---|
| Fresh clone, nothing built, 1 | 18.2 | 20.0 | **20.5** | 29.3 |
| Fresh clone, nothing built, 2 | 17.8 | 20.0 | **20.0** | 19.8 |
| Images built, 1 | 17.6 | 20.1 | **20.6** | 19.9 |
| Images built, 2 | 17.6 | 20.0 | **19.9** | 28.8 |
| Images built, 3 | 17.3 | 20.0 | **20.0** | 28.7 |
| Images built, 4 | 18.0 | 20.0 | **20.4** | 29.3 |
| Images built, 5 | 17.6 | 20.0 | **20.4** | 29.2 |
| Images built, 6 | 17.6 | 20.0 | **20.5** | 19.9 |

A page opened the moment `up` returned, 10 more starts (`final-page-at-return.tsv`): the alarm was there after
20.1-29.0 s, every time. The page reads new alarms every 10 seconds, which explains the two groups around 20 and 29 s.

From `git clone`, with every image, volume and build cache removed before:

| Step | Clone 1 | Clone 2 |
|---|---|---|
| Clone, preflight, pulls, build, preflight again | 49.3 s | 49.1 s |
| `up -d` to the visible alarm | 20.5 s | 20.0 s |
| **Clone to the visible alarm** | **69.8 s** | **69.1 s** |

In the first round, before the console fix, it was 76.8 s and 85.7 s; one clone alone took 17.4 s there.

`check.mjs`, the check of the CI job `container-smoke`: 92 of 93 on the demo as shipped (91 of 93 before). What is
left is "no incident to open": a single brute force makes no incident. After the lab attack that CI runs first,
95 of 95.

## Not proven

- **The laptop.** Its last times are 45-54 s to OpenSearch on a quiet host and 180-188 s on a busy one
  (2026-12-08, 2026-12-11), before these fixes and without the console.
- **A home connection.** The first `make demo` also pulls and builds; on the laptop a fresh clone took 534 s on
  2026-12-02.
- `make demo` as typed, on a machine that lets OpenSearch lock its memory (see above).
