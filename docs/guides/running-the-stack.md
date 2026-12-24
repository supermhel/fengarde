# Running the stack: prerequisites, make targets, ports, the console

These sections were in the README's Quickstart until 2026-12-16, when the README was shortened; the
wording is unchanged. The short path (clone, `make preflight`, `make demo`, or the zero-infra
`fengarde-demo`) stays in the [README Quickstart](../../README.md#quickstart).

## Prerequisites

**Prerequisites:** Docker Desktop or Docker Engine + Compose v2, ≥4 GB RAM
allocated to Docker; Linux, macOS, or Windows via WSL2 (Linux containers,
POSIX `sh` scripts). Python 3 only if you're contributing a parser — no
Docker needed for that (see [Contributing](../../README.md#contributing)).

<details>
<summary>Linux/WSL2: OpenSearch needs <code>vm.max_map_count</code> raised first</summary>

```sh
sudo sysctl -w vm.max_map_count=262144
# persist across reboots:
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-fengarde.conf
```

Without it, OpenSearch fails with a JVM crash, not a helpful error. Not
needed on macOS Docker Desktop (handled inside its VM). `make preflight`
checks this for you and prints the exact fix if anything's missing.

</details>

## Other make targets

Other targets:

```sh
make test     # full zero-infra contract test suite, no Docker needed
make up       # start the DEMO stack detached: no login, OpenSearch security off
make down     # stop the stack, remove volumes
make up-hardened  # non-demo install: TLS edge, console login, OpenSearch security, prod gate
make check-surfaces  # list the open surfaces of both profiles (reads config, starts nothing)
make ha-up    # opt-in: Redis Sentinel + 3-node OpenSearch HA (needs REDIS_PASSWORD)
make ha-down  # stop the HA profile, remove its volumes
```

### Windows without make

<details>
<summary>Windows without <code>make</code> (Git Bash / PowerShell)</summary>

Every `make` target above is a thin wrapper; without `make`, run the recipe
directly from the repo root (use `python` where the Makefile says `python3`).
`infra/preflight.sh` recognises Git Bash (MINGW/MSYS) and skips the
`vm.max_map_count` check, which Docker Desktop's WSL2 VM manages (it prints how
to check it: `wsl -d docker-desktop sysctl vm.max_map_count`).

```sh
# make preflight
sh infra/preflight.sh
# make demo (runs preflight first; stays in the foreground, streaming logs)
sh infra/preflight.sh && docker compose -f infra/docker-compose.yml up
# make up   (runs preflight first; detached)
sh infra/preflight.sh && docker compose -f infra/docker-compose.yml up -d
# make down
docker compose -f infra/docker-compose.yml down -v
# make test
bash run_all_tests.sh                 # set PYTHON=python if python3 is missing
# make test-live  (needs the stack from `make up`)
BUS_BACKEND=redis python services/shared/test_runner.py
BUS_BACKEND=redis python services/shared/test_bus_trim_acked.py
BUS_BACKEND=redis python services/shared/test_bus_lag.py
BUS_BACKEND=redis python services/shared/test_bus_read_count.py
python services/ws3-indexer/storage/test_opensearch_live.py
python services/ws3-indexer/storage/test_opensearch_ha_failover_live.py
python services/ws3-indexer/storage/test_opensearch_cas_concurrency_live.py
python services/ws3-indexer/storage/test_opensearch_shared_store_concurrent_live.py
SESSION_TEST_REDIS=1 FENGARDE_SESSION_SECRET=local-test-session-secret-not-for-production python services/shared/test_sessions.py
# make chaos      (needs the stack from `make up`; re-runnable on a non-empty cluster)
python tools/chaos_test.py
```

The `make test-live` list mirrors the Makefile; if it drifts, the Makefile wins.

</details>

## Ports

| Port | Service | What it is |
|------|---------|------------|
| 6379 | `redis` (`siem-bus`) | Message bus between services |
| 9200 | `opensearch` (`siem-store`) | Event/alert storage + query API |
| 5601 | `dashboards` (`siem-dashboards`) | OpenSearch Dashboards |
| 8000 | `ws6-inventory` | Inventory API (IP/MAC history) |
| 8080 | `ws7-dashboard` | FENGARDE alert console |
| 5514/udp | `ws1-collectors` | Live syslog ingestion (unauthenticated — trusted segment only) |
| 5515/tcp | `ws1-collectors` | Plaintext TCP syslog (RFC 6587), published on `127.0.0.1` only by default; unauthenticated, see [docs/guides/syslog-tcp.md](syslog-tcp.md) |
| 8013 | `ws3-indexer` | Triage API — internal only, not published to the host |
| 9090 | `prometheus` | Metrics — opt-in, `observability` compose profile |
| 3000 | `grafana` | Dashboards over Prometheus — opt-in, same profile; default `admin`/`admin`, see `SECURITY.md` §1 |
| 8081 | `goatcounter` | Self-hosted visit counter for a self-served copy of the project page — opt-in, same profile; cookie-free, nothing leaves your network (set up once via `docker exec`, see `docs/guides/deployment.md`) |

`make preflight` checks the published ports are free before you start.

## The console

After `make up` the console is at `http://localhost:8080` (React 18 and Vite; the previous
single-file UI at `/legacy/` was retired on 2026-10-20). Eleven views (ten in the sidebar plus Account) in three groups:

| Group | Views |
|---|---|
| **Detect** | Overview, Alarms (triage, AI verdict, "why it fired", NIS2 draft), Incidents (causal graph, evidence package, incident report) |
| **Investigate** | Events (query bar, facets, histogram, raw/OCSF), Coverage (MITRE heatmap, all rules, per-tenant switch for admins) |
| **Operate** | Sources (connect a device, wait for its first event), Inventory (live asset record, add a device as admin), Operations (service health, dead letters, Prometheus panel), Audit, Settings (users and notification channels, admin only) |
| **Account** | MFA enrolment |

German and English, light and dark, phone widths. Sign-in accepts an MFA code
and says which host it talks to, whether the sign-in service answers, and warns
on plain HTTP. What each role may do is listed on the sign-in page.

If you open the page before the stack is up, it reports that the sign-in service is
not reachable and does not retry by itself: reload it. New alerts then appear by
themselves; the page asks every 10 seconds.

**The demo alert of `make demo` is not shown in the console.** `devkit-feeder` stamps
its events with a fixed date in June 2025, and the longest time range of the console is
30 days. The alert is in OpenSearch (`alerts-2025.06.15`). To see one in the console,
send the same burst with the current time (needs the demo stack running, Linux or
macOS shell):

```sh
docker compose -f infra/docker-compose.yml run --rm \
  -e FEEDER_BASE_S=$(( $(date +%s) / 60 * 60 )) devkit-feeder
```

Checked on 2026-12-24: visible after 10.5 s
(`docs/reports/live-checks-2026-12-24-correlation-cloud.md` section 2).

**Alerts from the first seconds of a new install can be missing if it was first started
before `ws3-indexer` registered its readers ahead of its stream clean-up.** Before that
change, the clean-up of the very first start (empty Redis) could remove alerts that
`ws3-indexer` had not read yet: in 3 of 16 default starts on 2026-12-24 the demo alert
never reached OpenSearch (same report, section 2b). The events themselves were stored,
under `events-*`. Later restarts are not affected. The lost alerts do not come back by
themselves; alerts raised afterwards were stored.

| | |
|---|---|
| ![Alarms](../img/console-alarms.png) | ![Incidents](../img/console-incidents.png) |
| ![Sources](../img/console-sources.png) | ![Coverage](../img/console-coverage.png) |

Recorded walkthroughs (`docs/video/`): attack to evidence, sign-in to settings,
analyst triage with the NIS2 draft in German, connecting a device. Everything
above is driven on a live stack by [`tools/console_e2e`](../../tools/console_e2e/README.md)
as admin, analyst and read-only, in both languages, in dark mode and at phone width.
