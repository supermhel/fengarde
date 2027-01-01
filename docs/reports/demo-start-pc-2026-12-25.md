# `make demo` timed on a Windows laptop, up to the alarm in the console, 2026-12-25

For `docs/claims.yml` row `try-make-demo`. Raw files: `benchmark/raw/pc-2026-12-25-demo/`.

## Result

On a quiet PC with the images already built, the pre-check plus the start took 42.1-60.5 s until the alarm row was in a
freshly opened console (5 starts, 5 of 5 arrived). Four were under 50 s, the first one was 60.5 s. On the same PC while
busy (one trial), it took 453.7 s.

## Runs

Seconds. "Pre-check" is `sh infra/preflight.sh`, timed on its own. The next four columns count from
`docker compose up -d`. "Sum" adds the pre-check to the freshly opened page; the script's own gap between the two
commands is not in it.

| Start (UTC) | CPU % / free GB before | Pre-check | `up` returned | Services ready | Alert in OpenSearch | Alarm, page opened then | **Sum** | Alarm, page left open |
|---|---|---|---|---|---|---|---|---|
| 12-25 04:42, run 1 | 27 / 5.7 | 3.8 | 49.8 | 58.2 | 55.2 | 56.7 | **60.5** | 64.1 |
| 12-25 04:43, run 2 | 20 / 4.1 | 3.4 | 39.0 | 46.7 | 43.1 | 44.9 | **48.3** | 44.2 |
| 12-25 04:45, run 3 | 17 / 4.1 | 3.1 | 32.7 | 41.3 | 38.1 | 39.0 | **42.1** | 46.6 |
| 12-25 04:46, run 4 | 20 / 4.2 | 3.2 | 33.5 | 43.5 | 40.0 | 40.9 | **44.1** | 48.1 |
| 12-25 04:47, run 5 | 19 / 4.0 | 3.2 | 37.6 | 45.1 | 42.5 | 44.3 | **47.5** | 44.1 |
| 12-24 22:05, trial, **busy PC** | 100 / 2.1 | 263.3 | 158.5 | 210.8 | 187.8 | 190.4 | **453.7** | 194.6 |

The five runs of 12-25 are one series, one after another. Only run 1 can be called a cold start, and even that is not
proven: nothing emptied the operating system's caches.

The containers used 1.5-1.8 GiB after each start of 12-25 and 1.9 GiB in the trial, OpenSearch the most.

## What is timed

- **Pre-check** and **start**, as two commands. `make` does not exist on this Windows, so `make demo` cannot be typed;
  its two parts were run (`sh infra/preflight.sh`, then `docker compose up -d` where the Makefile runs `up` attached).
- **Page opened then:** a real browser (headless Chrome) opens `#/alarms` once the console's API returns the alert, and
  the time is when the first alarm row is on the page.
- **Page left open:** the same browser opens the page as soon as port 8080 answers and never reloads it. It showed a
  sign-in form first and the console later; in every start the alarm row followed.
- **Services ready:** healthy, or finished with exit 0. Dashboards has no healthcheck and is left out.

## What is not timed

- **No build and no pull.** All images were already on the PC: the FENGARDE images built on 2026-12-24 (546 s, base
  images already present, few build steps from the cache), the other images pulled earlier.
- **No `git clone`** and no fresh clone on this PC.
- One laptop (Intel i5-8365U, 4 cores / 8 threads, 15.3 GB RAM, Windows 11, Docker 29.6.1 with 8 CPUs and 7.4 GiB).
  Other machines are not covered.

## What was kept of the other figures

- The 546 s of the build: `build-time.txt`. The build log itself is not in the raw files.
- The pre-check run alone on the busy PC: the runs of 95, 66 and 56 s are in `preflight-alone-runs.txt`. The other runs,
  down to 20 s, were read off the screen and not kept.
- The hardware and the Docker version above were read off the screen and not kept.

## What exactly ran

- **Commit `d5206c323986245a536f2c796ca9ec5fac19fd49`** (branch `fix/demo-first-alert`): the images, and the Compose
  and contract files of every run. It is not an ancestor of `main` under that hash, and code added to `main` since was
  not measured.
- **The old `infra/preflight.sh`**, the one of that commit, ran in all six rows, not the faster one of the change that
  brings this report. On the quiet PC it took 3.1-3.8 s, in the trial 263.3 s, and 20-95 s in later runs of it alone
  on the busy PC. So the sums above do not show what the new script gains.
- The old pre-check does not find a busy port on this PC (German `netstat`); the timing script checked the ports itself
  before every start.
- Fresh volumes for every start, Compose project `fengarde-pcdemo`, no Compose overlay.
- Scripts: `run_series.py` (in the raw files) calls `demo_timing.py` and `console_watch.mjs` of
  `benchmark/raw/cloud-2026-12-24-first-alert/`, so "alarm in the console" means what it means in
  [first-alert-2026-12-24-cloud.md](first-alert-2026-12-24-cloud.md). The one change: `console_watch.mjs` imported a
  copy of `tools/console_e2e/lib.mjs` lying beside it. The trial ran `run_series.py` before a one-line change that leaves
  Dashboards out of "services ready", so its JSON line has no such time; the 210.8 s is from its `run1.json`. The committed
  `run_series.py` has two lint-only edits (imports split, a lambda made a function).
