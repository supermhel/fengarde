# Live checks, 2026-12-11

Real compose stacks on the laptop of `docs/reports/live-checks-2026-12-08.md`: Docker Desktop with engine 29.6.1
(WSL2 backend, about 7 GiB for Docker according to preflight), Windows 11, Git Bash. Code at `origin/main` =
`5004f333`. All times UTC. Everything below is copied from real command output, trimmed to the decisive lines; no
secret value was printed or recorded.

**Later merges.** #311, #317 and #308 merged after the run. #317 changes a lab README only, and #308 moves
documentation files only. #311 adds WS-4 process lineage: ws4 `main.py` and a ws4 environment entry in
`infra/docker-compose.yml`, the Windows 4689 mapping in ws2, ws3 evidence kinds and graph links, ws8 links, the
console's evidence views, and an INFO line (`security-md-13`, lineage state is shared) in
`tools/check_open_surfaces.py`. It does not touch the hardened or TLS overrides, the rotation and env tools, the
sender-token renderer, ws3's bucket placement, or the OpenSearch healthcheck; its INFO line is not OPEN, so the
strict check of step 0 would still pass, and the console was not timed. WS-4 is on the demo's alert path, so the
demo timings were taken on `5004f333` and not repeated on the newer main.

**The host was quiet for this run**, unlike on 2026-12-08: the run waited until no test gate was running and at
least 6 GB of the 15.3 GB RAM was free on two checks 45 s apart, then held the shared gate lock for the whole run,
so no test tier ran beside the stacks. Free RAM, read every 30 s during the run: 6033 MB at most, 2542 MB at
least (98 readings). A guard would have stopped the run below 1.5 GB; it never did.

`make` is not installed on this host, so each Makefile recipe was run directly: `sh infra/preflight.sh` for
`make preflight`, `python tools/rotate_hardened.py` for `make rotate-hardened`, `docker compose ... up -d` plus a
poller for `make demo`. Every stack used its own compose project on fresh volumes and was stopped with
`docker compose ... down`, without `-v`.

## Verdict

| Step | Result | Claim row |
|---|---|---|
| 0 `make preflight`, strict open-surface check | PASS ("PRE-FLIGHT PASSED"; 0 OPEN on the fresh hardened env file) | |
| 1 hardened boot | PASS: all 23 services ready after 141 s, `tools/hardened_live_check.py` all OK | hardened-profile-live |
| 2 `--rotate-sender`, then `--finish-sender`, on the running stack | **PASS**: old and new token both 200 during the overlap; after finish the new token 200, the old one 401 | hardened-sender-tokens |
| 3 flat-to-bucketed migration with the bucket lookup, `entities` and `incident-graphs` | **PASS**: the lookup found exactly the id already in a bucket; created = flat count, 0 conflicts, 0 failures | ops-s7b-buckets |
| 4 `make demo` with the `start_period` fix, 3 runs | **first alert at 50.9 s, 44.6 s and 54.2 s** (images built beforehand, not timed) | try-make-demo stays FAIL (owner decision) |

## 1. Hardened boot

One compose project, `fengarde-lp`, on fresh volumes. The env file was written by
`python tools/hardened_env.py --write <file>` outside the repository, with two synthetic senders added
(`--add-sender lab-fw-01`, `--add-sender lab-fw-02`). `check_open_surfaces.py --profile hardened --strict` on it:
0 OPEN. Start: `docker compose -p fengarde-lp -f infra/docker-compose.yml -f infra/docker-compose.tls.yml -f
infra/docker-compose.hardened.yml --env-file <file> up -d --build`.

- `up -d` exit 0 after 123 s; all 23 services running-healthy or exited 0 after 141 s.
- `tools/hardened_live_check.py`: every check passed ("the hardened profile booted and every check passed").

## 2. Per-sender token rotation on the running stack (PR #307)

The tokens were compared by a helper (not committed) that reads the env file before and after, sends each token
only as an `Authorization` header to the ingest endpoint through Caddy, and prints status codes and the labels
"old" (in the env file before the rotation) and "new" only. Its test events carry their own `Computer` value, so
they cannot be mistaken for the live check's shared-token events (the 2026-12-08 harness artifact).

**Step 1**, 16:22:12Z: `python tools/rotate_hardened.py --env-file <file> -p fengarde-lp --rotate-sender lab-fw-01`:
exit 0 after 10 s, "rotated sender lab-fw-01 ... the old one keeps working until --finish-sender", "containers
recreated: the sender-tokens file is re-rendered and ws1 restarted". Then:

| Token | Status |
|---|---|
| shared token | 200 |
| `lab-fw-01`, old token (still in the env file) | 200 |
| `lab-fw-01`, new token | 200 |
| `lab-fw-02` (untouched) | 200 |

**Step 2**, 16:22:24Z: the same command with `--finish-sender lab-fw-01`: exit 0 after 11 s, "finished the
rotation of sender lab-fw-01; only its newest token is left", containers recreated. Then:

| Token | Status |
|---|---|
| shared token | 200 |
| `lab-fw-01`, new token | 200 |
| `lab-fw-01`, old token (dropped from the env file) | **401** |
| `lab-fw-02` (untouched) | 200 |

So a sender's shipper can switch to the new token while the old one still works, and the old one stops working
once the rotation is finished; neither step touched the other sender or the shared token. Not covered here: the
refusal paths (tested with a fake stack in `tools/test_rotate_hardened.py`), Grafana and the rollback paths.

## 3. Flat-to-bucketed migration with the bucket lookup (`docs/guides/sizing.md` option 2)

The 2026-12-08 rehearsal ran option 2 for `entities` without the lookup step that `docs/guides/sizing.md` added after
review. This run covers the full documented sequence, for `entities` and `incident-graphs`, on the same hardened
stack after section 2.

Per family: one record (`<family>-rehearsal-shared`) was seeded into today's bucket (`entities-2026.12.11`,
`incident-graphs-2026.12.11`), standing in for an earlier, partial migration; a flat index named after the family
got 5 synthetic records plus an older copy of the seeded id (`rehearsal_stale: true`). Then the documented steps:

1. `docker compose stop ws3-indexer` (rc 0).
2. Lookup of every flat id (6) in `<family>-*.*.*` with a `terms` query on `_id` (one batch): 200, **exactly one hit,
   the seeded id**, in both families. That id was deleted from the flat index (200), since the bucket copy is the
   live one.
3. `POST _reindex` with `"conflicts": "proceed"` and `"op_type": "create"` into today's bucket:

| Family | Flat docs after the lookup | `_reindex` | Bucket docs | Bucket's own record |
|---|---|---|---|---|
| `entities` | 5 | total 5, created 5, version conflicts 0, failures 0 | 1 -> 6 | kept (not the stale copy) |
| `incident-graphs` | 5 | total 5, created 5, version conflicts 0, failures 0 | 1 -> 6 | kept (not the stale copy) |

4. Every synthetic id present in the bucket; flat index deleted (200).
5. `docker compose start ws3-indexer`: healthy within 6 s. ISM: `entities-2026.12.11` under `entities-365d`,
   `incident-graphs-2026.12.11` under `incident-graphs-365d`.

The synthetic records and the seeds were removed afterwards. The count check `docs/guides/sizing.md` asks for (created =
source count, no version conflict, no failure) held because the lookup had removed the one id on both sides; on
2026-12-08, without the lookup, the same situation showed up as a version conflict. Not run: tenant-scoped flat
indices (same steps with the tenant part), a snapshot (fresh test volumes).

Then `docker compose ... down` (no `-v`).

## 4. `make demo`: time to first alert, with the `start_period` fix

The demo profile on `5004f333`, whose OpenSearch healthcheck has `start_period: 180s` (PR from the 2026-12-08
checks). Images were built beforehand for each project (`docker compose -p <project> build`: 17 s, 16 s and 20 s
with a warm cache, not timed in the table); preflight is not in the numbers either. The poller is the one of
2026-12-08: it starts `docker compose -p <project> up -d`, then once a second reads `docker compose ps` and
`GET alerts-*/_search` on :9200. The first alert is the `devkit-feeder` brute-force burst (rule `6f1c8a2e`,
`198.51.100.23`, score 70) in every run.

| Run | Project (all volumes new) | OpenSearch healthy | `up -d` returned | ws3-indexer healthy | first alert in `alerts-*` |
|---|---|---|---|---|---|
| 1, 16:23:52Z | `fengarde-lp1` | 44.3 s | 45.3 s, exit 0 | 50.8 s | **50.9 s** |
| 2, 16:39:16Z | `fengarde-lp2` | 38.6 s | 39.6 s, exit 0 | 44.6 s | **44.6 s** |
| 3, 16:54:44Z | `fengarde-lp3` | 46.5 s | 47.6 s, exit 0 | 54.2 s | **54.2 s** |

**Where the time goes.** In run 1 (runs 2 and 3 are within a few seconds) Compose creates the containers in about 6 s;
Redis is healthy at 17 s and every ws* service except ws3 by 21-29 s; `devkit-feeder` has sent its burst and exited by
19 s. OpenSearch's JVM logged `started` 26-36 s after its container's first log line (16:23:59.9Z to 16:24:31.9Z in
run 1, 32.0 s; 26.1 s and 35.9 s in runs 2 and 3) and turned healthy 2-5 s later. ws3-indexer and `provision` wait for
that; ws3 was healthy 6-8 s later and the alert indexed in the same second. OpenSearch is still the critical path, but
its JVM start took 26-36 s here against 94-172 s on the busy 2026-12-08 host, so no startup change is proposed from
these numbers.

The poller's summary line reports "all ws* healthy" as never reached: it counts every `ws*` service except
`*-init`, and the one-shot `ws10-seal-keygen` (added after 2026-12-08) exits 0 instead of turning healthy. That
is a poller artifact; the timelines above show every long-running ws* service healthy by the time of the alert.
Because the poller waited for that line, each run stayed up for its 900 s limit before `down`.

**What this says about `try-make-demo`.** On a quiet host with images already built, the first alert landed 45-54 s
after `docker compose up`, inside the README's "within about a minute". The claim stays FAIL by the owner's decision
until the remaining parts are measured: the console itself was not timed (the alert was read from OpenSearch, which
the console reads), and neither a cold build nor a fresh clone was run today; the 2026-12-02 fresh clone took 141 s
from `compose up` and 526 s wall clock from `git clone` to the first alert. The slow-boot case the `start_period` fix
is for did not occur (OpenSearch was fast), so the fix is still proven by its config test only.

## Leftover volumes

Kept, not removed (the owner decides). Every project was stopped with `down`, no `-v`; no container of these
projects is left.

| Project | Volumes |
|---|---|
| `fengarde-lp` | the hardened profile's volumes, as for `fengarde-lch` in `docs/reports/live-checks-2026-12-08.md` |
| `fengarde-lp1`, `fengarde-lp2`, `fengarde-lp3` | the demo profile's volumes |

`fengarde-lp`'s volumes hold the rendered token of the synthetic sender `lab-fw-01` and the generated test
passwords' hashes; the env file stayed outside the repository. Remove with `docker volume rm` per name, or
`docker compose -p <project> ... down -v`.

## Not done or not proven here

- The console's own time to the first alert; a cold build; a fresh clone.
- The `start_period` fix under a slow OpenSearch boot (not reproduced).
- Grafana password rotation and the rotation rollback paths on a live stack (fake stack only).
- Migration of tenant-scoped flat indices; the shipped ISM policies' own ages (90, 365, 400 days).
- The A1 Ollama eval: it needs at least 10 GB of free RAM; the most seen during this run was about 6 GB.
