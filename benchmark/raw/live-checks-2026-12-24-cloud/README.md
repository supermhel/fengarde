# Raw files: live checks and correlation cost, 2026-12-24, cloud machine

The numbers behind `docs/reports/live-checks-2026-12-24-correlation-cloud.md`.
Shared cloud machine: 4 vCPU Intel Xeon 2.10 GHz (KVM), 15.7 GiB RAM, no swap,
kernel 6.18.44, Docker 29.10.2, Compose 5.8.1. Code: `main` at `d44b158`; the
rollback test also ran the tag `v0.13.0`. All times are UTC.

| Path | What it holds |
|---|---|
| `host.csv` | one line every 5 s for the whole session: load, CPU busy, steal, I/O wait, available and free memory |
| `ws8/alone-3000.txt`, `ws8/alone-own-actor-20000.txt` | output of `tools/ws8_hot_track_cost.py` on the proof stack, two WS-8 replicas |
| `ws8/full-stack-drain.jsonl` | one line per run: 3,000 alerts (or 2,762 recorded ones) put on the bus of the running stack |
| `ws8/stages-*.jsonl`, `ws8/plain-*.jsonl`, `ws8/profile-*.txt` | time per step of one alert, one process against one Redis |
| `console/` | 13 fresh starts (runs 1 to 5 with a browser on the page), 15 bursts, one run of the workaround |
| `console-provision-first/` | 5 fresh starts with `ws3-indexer` waiting for `provision` |
| `ism/` | index deletion with shortened ages |
| `ism-first-start/` | which indices have a deletion policy after a fresh start, and adding one by hand |
| `slow-start/` | `compose up` with OpenSearch delayed on purpose; `round1-fgsb` and `round2-fgsb` are the controls without `start_period`, `retry-fgsd` is a third control with a second `up -d` |
| `rollback/` | the upgrade guide run step by step, in order; `12` to `14` are checks after an outside review (volume names, leftover containers, a rollback with `down` before the checkout) |
| `scripts/`, `overlays/` | what was run. `$WORK` is a scratch directory, `$REPO` the checkout |

How to read them:

- **`cpu_busy_pct` and the load averages in `host.csv` are only rough.** This kernel
  counts busy time by sampling 250 times a second (`CONFIG_TICK_CPU_ACCOUNTING`),
  which miscounts work done in short bursts. Steal, memory and the per-container CPU
  shares in the drain file do not depend on it.
- `host.csv` stops at 08:38:00Z, after the runs of the morning. The machine was restarted
  later; no run was cut off by that. `host-later.csv` covers the runs of 11:28-11:36Z
  (`ism-first-start/` and `slow-start/retry-fgsd.txt`).
- Left out: image build logs, `up` progress output, most screenshots, the 2,762
  recorded alerts (3.6 MB; `scripts/ws8_record_alerts.py` made them), the overlay that
  made image builds trust this session's network proxy, and the backlog series that each
  drain run also recorded. No number in the kept files was changed.
- `run1` of the drain (all modes) was slightly disturbed by read-only queries made
  while it ran. It is counted.
- In the drain file, `incident_msgs` of the hot run 4 is negative because the stream
  was trimmed between the two readings.
