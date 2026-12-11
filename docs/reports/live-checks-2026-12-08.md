# Live checks, 2026-12-08

Real compose stacks: Docker Desktop with engine 29.6.1 (WSL2 backend, 8 vCPU and about 7 GiB for Docker),
Compose 5.1.4, Windows 11, Git Bash, the same laptop as `docs/reports/live-verification-2026-12-02.md` (Intel i5-8365U).
Code at `origin/main` = `e2f87ad3`. All times UTC. Everything below is copied from real command output, trimmed to
the decisive lines; no secret value was printed or recorded. **The host was busy:** about 1.1 GB of its 15.3 GB RAM
was free and other sessions ran test tiers on it during every run, which matters for the timings in section 1.

`make` is not installed on this host, so each Makefile recipe was run directly: `sh infra/preflight.sh` for
`make preflight`, `docker compose ... up -d` plus a poller for `make demo`, `python tools/rotate_hardened.py` for
`make rotate-hardened`. Each run used its own compose project, so every stack started on fresh volumes and no other
project's volumes were mounted. Every stack was stopped with `docker compose ... down`, without `-v`.

## Verdict

| Step | Result | Claim row |
|---|---|---|
| 0 `make preflight` | PASS ("PRE-FLIGHT PASSED"; Docker has about 7 GiB, all ports free) | |
| 1 `make demo`, time to first alert, 3 runs | **run 1: `up` aborted, no alert; runs 2 and 3: 188 s and 180 s** | try-make-demo stays FAIL |
| 1 fix | OpenSearch healthcheck `start_period: 180s` in the demo profile (this PR) | |
| 2a `make rotate-hardened` on a running hardened stack | **PASS**: 3 OpenSearch users and Redis new 200 / old refused | hardened-profile-live (note) |
| 2b sender tokens on a running stack | **PASS** for revoke, and for rotation by revoke + add + restart; `make rotate-hardened` does not touch them | hardened-sender-tokens (note) |
| 2c ISM delete by age, test policy | **PASS**: index deleted about 5 min after creation (3 min policy, 1 min job interval) | ops-ism-retention, ops-s7b-buckets (notes) |
| 2c flat-to-bucketed migration rehearsal | **PASS with `op_type: create`**; the documented plain `_reindex` overwrote a record already in today's bucket (seeded by hand) | ops-s7b-buckets (note); `docs/guides/sizing.md` corrected |

## 1. `make demo`: time to first alert

Images built beforehand for each project (`docker compose -p <project> build`, not timed in the table): 309 s for
`fengarde-lc1`, the first build of `e2f87ad3` on this host, then 145 s and 85 s with a warm cache. Preflight is not
in the numbers either. The poller is the fixed one from 2026-12-02 (it reads Compose's output continuously): it
starts `docker compose -p <project> up -d`, then once a second reads `docker compose ps` and
`GET alerts-*/_search` on :9200. The first alert is the `devkit-feeder` brute-force burst (rule `6f1c8a2e`,
`198.51.100.23`, score 70).

| Run | Project (all volumes new) | `up -d` returned | all 9 ws* healthy | first alert in `alerts-*` |
|---|---|---|---|---|
| 1, 11:53:31Z | `fengarde-lc1` | 153.3 s, **exit 1** | never | **none** (ws3-indexer and provision never started) |
| 2, 12:09:11Z | `fengarde-lc2` | 153.3 s | 175.2 s | **188.1 s** |
| 3, 12:13:04Z | `fengarde-lc3` | 136.0 s | 162.7 s | **180.0 s** |

**Where the time goes (runs 2 and 3).** Compose creates the containers in 15-28 s. Redis and every ws* service
except ws3 are healthy by 35-70 s; `devkit-feeder` has sent its burst and exited by 40-60 s. OpenSearch is the
critical path: its JVM logged `started` 94-101 s after the container started (about 61 s on 2026-12-02, an idle
host), and it turned healthy about 5 s later, at T+150 s and T+135 s. ws3-indexer and `provision` wait for that;
ws3 was healthy 26-28 s later and the alert indexed 13-17 s after ws3. Neither the rule load nor the feeder is on
the critical path.

**Run 1 is a real failure, not a measurement fault.** OpenSearch logged `started` 172 s after its container
started (11:54:04Z to 11:56:56Z). Its healthcheck (`interval: 10s`, `retries: 10`, no `start_period`) allows about
100 s: it turned `unhealthy` at T+152 s, Compose stopped with exit 1 ("dependency failed to start") and never
started `ws3-indexer` or `provision`. OpenSearch did turn healthy at T+221 s, but nothing restarts the dependants,
so no alert can appear. A user typing `make demo` sees the same error and no alert.

**Fix in this PR:** the demo profile's OpenSearch healthcheck gets `start_period: 180s` (the hardened profile
already had `start_period: 300s`). Failed probes in the start period do not count, so a slow boot no longer aborts
`up`; a fast boot is healthy on its first good probe, so nothing gets slower. `tools/test_check_open_surfaces.py`
(`test_opensearch_start_period`) fails when either profile's start period is missing or under 180 s; it was run
with the line removed and failed. The slow boot itself was not reproduced with the fix in place. **It does not
make the demo faster:** on this host the first alert still takes about 3 minutes, most of it OpenSearch starting.

What this says about the README line "a real brute-force alert appears in the console within about a minute":
over a minute on an idle host (78 s and 85 s, 2026-12-02) and about 3 minutes on a busy one (this run), with
images already built. The Makefile banner's narrower statement (alert within ~30-60 s of every service being
healthy) held in runs 2 and 3 (13-17 s). The alert was read from OpenSearch, which the console reads; the console
was not timed.

## 2. Hardened profile

One compose project, `fengarde-lch`, on fresh volumes. The env file was written by
`python tools/hardened_env.py --write <file>` outside the repository, with two senders added
(`--add-sender lab-fw-01`, `--add-sender lab-fw-02`). `check_open_surfaces.py --profile hardened --observability
--strict` on it: 0 OPEN. Start: `docker compose -p fengarde-lch -f infra/docker-compose.yml -f
infra/docker-compose.tls.yml -f infra/docker-compose.hardened.yml --env-file <file> up -d --build`.

- **Boot:** `up -d` exit 0 after 268 s; all 20 services running-healthy or exited 0 after 284 s. This is the
  merged profile (volume guard, FENGARDE's own OpenSearch TLS, sender tokens) booted by hand, which the
  2026-12-03 runs in `docs/guides/hardened-profile.md` had not done.
- **`tools/hardened_live_check.py`:** every check passed: OpenSearch auth, closed host ports, Dashboards and
  inventory 401, the console over Caddy TLS with a Secure/HttpOnly/SameSite=Strict cookie, ingest 401/401/200
  and the event indexed, and both senders (tokens file `10001:999` mode `0400` with 2 lines, no token list in
  ws1's environment, only the renderer holds a token, `lab-fw-01`'s event indexed with
  `siem.sender.auth.id = lab-fw-01`).

Old and new values were compared by a helper (not committed) that reads the env file before and after, sends
credentials only on standard input (`curl -K -` inside the OpenSearch container, `AUTH` on `redis-cli`'s standard
input, a mode-600 curl config for Caddy), and prints status codes only.

### 2a. `make rotate-hardened` on the running stack

`python tools/rotate_hardened.py --env-file <file> -p fengarde-lch`, 12:26:32Z:

- `--dry-run` first: would rotate `OPENSEARCH_ADMIN_PASSWORD`, `OPENSEARCH_DASHBOARDS_PASSWORD`,
  `OPENSEARCH_INDEXER_PASSWORD`, `REDIS_PASSWORD`, `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD`; skip
  `GF_SECURITY_ADMIN_PASSWORD` (Grafana not running).
- The real run: exit 0 after 146 s, "OpenSearch: 3 password(s) changed and checked", "5 value(s) replaced",
  "containers recreated with the new values". Every service healthy again 10 s later.
- Afterwards: `admin`, `kibanaserver` and `fengarde_indexer` each 200 with the new password and 401 with the old
  one; Redis accepted the new password and refused the old one; the shared ingest token and both sender tokens
  unchanged and still 200; ws3-indexer logged no 401.
- A second `hardened_live_check.py` after the rotation reported 1 FAIL, "shared-token events carry no sender id
  (2 of 5 stamped)". **This is a test-harness artifact, not a product defect:** the comparison helper had sent its
  two sender-token test events with the same `Computer` value (`hardened-ci-check`) that the live check uses to find
  shared-token events, so the check counted them as shared-token events. Every other check passed.

Not covered: Grafana's password (the observability profile was not running), the rollback paths (still tested
with the fake stack only), and the audit log contents (checked on 2026-12-03, not again).

### 2b. Sender tokens on the running stack

From the env file as left by 2a:

1. `--revoke-sender lab-fw-01`, then `--add-sender lab-fw-01` (a new token for the same id: the rotation), then
   `--revoke-sender lab-fw-02`.
2. Strict open-surface check: 0 OPEN.
3. `up -d` (what `make up-hardened` runs after the check): exit 0 after 39 s; Compose recreated
   `ingest-sender-tokens` and `ws1-collectors`; the renderer logged "wrote 1 sender(s)".
4. Afterwards: `lab-fw-01`'s new token 200 and its old token 401; `lab-fw-02`'s revoked token 401; the shared
   token 200; OpenSearch users and Redis unchanged.

So revoking, and rotating by revoke + add + restart, work on a running stack. `make rotate-hardened` does not
rotate sender tokens (2a: unchanged after the default rotation, as `docs/guides/hardened-profile.md` "Known limits"
says). The rotation as done here refuses the sender from the restart until its shipper has the new token. Path to
yes: the `--rotate-sender <id>` described in "Known limits" (a second token for the same id, ws1 accepts up to 4,
and `make rotate-hardened` dropping the old one once the shipper has switched).

### 2c. ISM delete by age, and the flat-to-bucketed migration

**Shipped policies on live indices.** `GET _plugins/_ism/explain/events-*`: `events-common-2026.12.08` carries
`events-common-90d`. `alerts-*`, `entities-*` and `incident-graphs-*` held no index on this stack (no alert was
raised: the hardened profile has no demo feeder), so those patterns returned 400.

**Delete by age, with a test policy.** The shipped policies delete at 90 to 400 days, which a live run cannot
wait for, so a short-age TEST policy was used. It is not shipped and was deleted afterwards:

```json
{"policy": {"description": "FENGARDE live-check TEST policy: delete 3 minutes after index creation (never shipped)",
  "default_state": "hot",
  "states": [
    {"name": "hot", "actions": [], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "3m"}}]},
    {"name": "delete", "actions": [{"delete": {}}], "transitions": []}],
  "ism_template": [{"index_patterns": ["fgtest-ism-*"], "priority": 100}]}}
```

The ISM job interval was set to 1 minute for the test (`PUT _cluster/settings`
`plugins.index_state_management.job_interval: 1`; the default is 5) and reset afterwards. Timeline of index
`fgtest-ism-000002` (3 documents):

| Time | Event |
|---|---|
| 13:01:18Z | index created; the policy attached through its `ism_template` |
| 13:02:53Z | "Successfully initialized policy: fgtest-delete-3m", state `hot` |
| 13:04:10Z | "Evaluating transition conditions" |
| 13:05:13Z | "Transitioning to delete" |
| 13:06:14Z | index gone (`GET fgtest-ism-000002/_count` 404), about 5 min after creation |

A first attempt on `fgtest-ism-000001` (created 12:34:42Z) was also deleted (gone by 13:00Z), but its poller hung
on a `HEAD` request (curl waits for a body on `HEAD` without `-I`), so it recorded no timeline; the poller was fixed
and the run repeated. This proves ISM runs on this cluster and deletes an index by age through a policy attached by
`ism_template`, the same mechanism the shipped policies use. It does not prove the shipped policies' own ages.

**Flat-to-bucketed migration (`docs/guides/sizing.md`, option 2).** A pre-S7b install was simulated: a flat `entities`
index with 5 synthetic records (`flat-rehearsal-1..5`) and an older copy (`rehearsal_stale: true`) of a record
that today's bucket `entities-2026.12.08` already held. No entity existed on this stack, so that record was seeded
into the bucket directly; it and the synthetic records were removed afterwards.

- **The documented plain `_reindex`**, run into a scratch copy of the bucket: created 5, **updated 1**: the older
  flat copy overwrote the record already in today's bucket (seeded by hand in the rehearsal). WS-3 itself keeps
  updating a flat record in the flat index, so an id in both places comes from writes outside WS-3 (as here) or an
  earlier, partial migration; `op_type: create` is the safe default either way.
- **With `"op_type": "create"` and `"conflicts": "proceed"`**, on the real bucket after `docker compose stop
  ws3-indexer`: total 6, created 5, version conflicts 1, failures 0; the bucket went from 1 to 6 documents;
  created + conflicts = 6 = the flat index's count; every synthetic id present; the bucket's own record kept.
- Flat index deleted; `docker compose start ws3-indexer`: healthy after 7 s; `entities-2026.12.08` carries ISM
  policy `entities-365d`.

`docs/guides/sizing.md` now gives the `op_type: create` form, a lookup of the flat ids across every day bucket
(`entities-*.*.*`) before the reindex, deleting hits from the flat index since the bucket copy is the live one
(that lookup was added after review and was not part of this run), and then the count check (created = source,
no version conflict), and points here. Rehearsed for `entities` only; `incident-graphs` and the tenant variants use the same steps and were
not run. No snapshot was taken (fresh test volumes).

## Leftover volumes

Kept, not removed (the owner decides). Every project was stopped with `down`, no `-v`; no container of these
projects is left.

| Project | Volumes |
|---|---|
| `fengarde-lc1` | `hardened-profile-state`, `inventory-data`, `os-data`, `redis-data`, `tenants-config`, `ws1-spool`, `ws3-indexer-data` |
| `fengarde-lc2` | the same 7 |
| `fengarde-lc3` | the same 7 |
| `fengarde-lch` | `caddy-config`, `caddy-data`, `grafana-data`, `hardened-profile-state`, `ingest-sender-tokens`, `inventory-data`, `opensearch-ca`, `opensearch-tls`, `opensearch-tls-ca`, `os-data`, `redis-data`, `tenants-config`, `ws1-spool`, `ws3-indexer-data` |

`fengarde-lch_ingest-sender-tokens` holds the rendered token of the test sender `lab-fw-01`, and `fengarde-lch`'s
data volumes hold the rotated test passwords' hashes; both belong to throwaway test secrets whose env file
stayed outside the repository. Remove with `docker volume rm` per name, or `docker compose -p <project> ... down -v`.

## Not done or not proven here

- The slow OpenSearch boot was not reproduced with the `start_period` fix; the fix is proven by the config test.
- Grafana password rotation, the rotation rollback paths on a live stack, and `--rotate-sender` (not built).
- The shipped ISM policies' own ages (90, 365, 400 days) on a live cluster.
- Migration of `incident-graphs` and tenant-scoped flat indices.
- The A1 Ollama eval: it needs about 10 GB of free RAM, and the host had about 1 GB.
