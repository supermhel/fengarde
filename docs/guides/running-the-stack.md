# Running the stack: prerequisites, make targets, ports, the console

These sections were in the README's Quickstart until 2026-12-16, when the README was shortened, and
have been extended since. The short path (clone, `make preflight`, `make demo`, or the zero-infra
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
make ha-up    # opt-in: Redis Sentinel + 3-node OpenSearch HA (needs the Redis passwords: python tools/hardened_env.py --redis-users infra/.env)
make ha-down  # stop the HA profile, remove its volumes
make ha-recovery  # test, about 40 min: kill and restart the HA stack under traffic, count what is lost or doubled
```

The commands below ask Redis and the Sentinels as the operator's user (`admin`, [redis-users.md](redis-users.md)). Define this
once per shell; it also works on a stack from before those users (a Sentinel then adds the line `AUTH failed`, which does no harm):

```sh
ask() { node=$1; shift; docker exec "$node" sh -c 'if [ -n "$REDIS_HEALTH_PASSWORD" ]; then set -- --user admin "$@"; fi
  REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --no-auth-warning "$@"' sh "$@"; }
```

**Upgrading a running HA stack to a version with `infra/redis-node-entrypoint.sh`** (added 2026-12-24): the Redis nodes
have no saved role at that first start and take the one from the compose file, `redis-1` as master. If a failover has
moved the master since, what the bus accepted after it can be lost, as at every full restart before this version. Ask a Sentinel first:

```sh
ask siem-sentinel-ha-1 -p 26379 sentinel get-master-addr-by-name mymaster   # want 172.28.0.11
```

If it names another node, hand the role back to `redis-1` before you run `make ha-up`:

```sh
ask siem-bus-ha-1 config set replica-priority 1
sleep 11   # the Sentinels read the priority every 10 s
ask siem-sentinel-ha-1 -p 26379 sentinel failover mymaster
```

Then ask the nodes for their role. For some seconds the old master can still say `master` too, so repeat it until only
`172.28.0.11` does:

```sh
for n in 1 2 3; do echo "$(docker exec siem-bus-ha-$n hostname -i) $(ask siem-bus-ha-$n role | head -1)"; done
```

`replica-priority 1` only makes the Sentinels prefer `redis-1` (the default is 100). It goes back to 100 by itself when the
container starts again, so also with `make ha-up` after an upgrade. If `redis-1` keeps running, set it back:

```sh
ask siem-bus-ha-1 config set replica-priority 100
```

Later restarts keep the role ([measured](../reports/ha-recovery-2026-12-24.md), with all nodes on one machine).

**Do not reset the Sentinels' state after a failover.** The Redis nodes keep their role on their volumes, the Sentinels
keep the name of the master on theirs. If only the Sentinels lose it (their volumes are deleted, or they start with
`REDIS_SENTINEL_FORCE_RECONFIG=1`, which needs a compose override file because the HA profile does not pass it on), they watch `redis-1` again. If `redis-1` is a replica by then, they never find the
real master: a service that connects anew cannot write (`ReadOnlyError`, later `MasterNotFoundError`), and a restart does
not heal it. The Sentinels' own health checks stay green, and services keep working only as long as their old connection lasts.
No data was lost in Redis when this was tried live on 2026-12-24, both ways.

**Before a reset** you need: hand the role back to `redis-1` with the commands above, and reset only when it is the only
master. **After a reset** that no longer works: the Sentinels know no replica and answer `NOGOODSLAVE`. Then repair it like
this. Ask the nodes which one is the master:

```sh
for n in 1 2 3; do echo "$(docker exec siem-bus-ha-$n hostname -i) $(ask siem-bus-ha-$n role | head -1)"; done
```

If exactly one says `master`, give its address to all three Sentinels (with no master or more than one, stop and find out
why first: the Sentinels would make the others copy the node you name):

```sh
MASTER=172.28.0.12   # the address that says master
for n in 1 2 3; do
  docker exec -e MASTER="$MASTER" siem-sentinel-ha-$n sh -c '
    export REDISCLI_AUTH="$REDIS_PASSWORD"
    redis-cli --user admin -p 26379 sentinel remove mymaster
    redis-cli --user admin -p 26379 sentinel monitor mymaster "$MASTER" 6379 2
    redis-cli --user admin -p 26379 sentinel set mymaster auth-user sentinel auth-pass "$REDIS_SENTINEL_PASSWORD" \
      down-after-milliseconds "${REDIS_SENTINEL_DOWN_AFTER_MS:-5000}" failover-timeout "${REDIS_SENTINEL_FAILOVER_TIMEOUT_MS:-20000}"'
done
```

Writes work again at once, and the Sentinels save the new state themselves. Take `REDIS_SENTINEL_FORCE_RECONFIG` out again,
or the next start resets them once more. Do not use `REDIS_PRIMARY_IP` for this: it also moves `redis-1` to that address.

**An installation from before the change of 2026-12-29 needs one command.** Sentinel 3 now waits 6.5 s instead of 5 s before it
calls the master down, so that the three Sentinels do not all stand for election at once and split their votes (a failover
then took about 47 s instead of 6 s). A Sentinel keeps the settings in its saved file, so `make ha-up` alone does not change them.
Run this while the stack is up, with `ask` from the start of this section; Sentinel 3 uses it at once and saves it:

```sh
ask siem-sentinel-ha-3 -p 26379 sentinel set mymaster down-after-milliseconds 6500
```

Check all three; it should print 5000, 5000 and 6500:

```sh
for n in 1 2 3; do ask siem-sentinel-ha-$n -p 26379 sentinel master mymaster | grep -A1 '^down-after-milliseconds$' | tail -1; done
```

Do not use `REDIS_SENTINEL_FORCE_RECONFIG` for this: it also forgets which node is the master (see above).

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

## How long the demo takes

From the start of the demo to the alarm row in the console, in a real browser. Measured on commit `d5206c32`, with the
images built beforehand and fresh volumes, on the two parts of `make demo`: the preflight, then `docker compose up -d`.

The first time is for a console page opened once the alert exists. A page that is already open asks for new alerts every
10 seconds, so it can show the alarm that much later.

- **Quiet Windows laptop** (Intel i5-8365U, 15.3 GB): 42 to 61 s, 5 of 5 starts (four under 50 s, the first one
  60.5 s). On a page that was already open: 47 to 68 s.
- **Shared cloud machine** (4 vCPU, 15.7 GiB): 20 to 22 s in 17 of 18 starts seen in a browser. On a page that was already
  open: 20 to 31 s; 5 of the 10 cold starts took 29.4 to 30.1 s there. One start took 51 s, and why is not known. In 20
  further starts only OpenSearch was read: the alert was there after 19 to 20 s.
- **The same laptop, fully busy** (100 % CPU, 2 GB free): about 7.5 minutes, in one trial. 263 s of it was the preflight
  of that commit, which has since been made faster.

**The very first start also builds the images.** Building took 9 minutes on that laptop, with the base images already
there. On the cloud machine, on a data-centre network, clone, downloads and build took under a minute (50 and 57 s), and
`git clone` to the alarm 70 and 78 s.

Not measured: a home connection, a fresh clone on the laptop for this commit, other hardware, and `make demo` exactly as
typed (`make` does not exist on Windows; the cloud machine needed an overlay that lets OpenSearch run without locked
memory). Records: [the laptop](../reports/demo-start-pc-2026-12-25.md),
[the cloud machine](../reports/demo-and-speed-2026-12-24-cloud.md).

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
| 8554 | `ws1-collectors` | HTTP/JSON ingest, on `127.0.0.1` only by default; the listener starts only with a token set, see [docs/guides/ingest-http.md](ingest-http.md) |
| 8013 | `ws3-indexer` | Triage API — internal only, not published to the host |
| 9090 | `prometheus` | Metrics — opt-in, `observability` compose profile |
| 3000 | `grafana` | Dashboards over Prometheus — opt-in, same profile; default `admin`/`admin`, see `SECURITY.md` §1 |
| 8081 | `goatcounter` | Self-hosted visit counter for a self-served copy of the project page — opt-in, same profile; cookie-free, nothing leaves your network (set up once via `docker exec`, see `docs/guides/deployment.md`) |

`make preflight` checks the published ports are free before you start.

## Failed-logon alerts that are not attacks

Two harmless patterns raise an alert:

| What happens | Rule that fires | Rule id |
|---|---|---|
| A client retries a wrong password every few seconds (10 or more failures from one address in 60 s) | `common_bruteforce` | `6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01` |
| 8 or more different accounts fail from one address within 5 minutes (typing errors behind a shared gateway) | `common_password_spray_by_source` | `8c2f6a14-3d97-4e05-b1a8-7f4d9c0e5b26` |

The first alert repeats once a minute for as long as the client retries. Fix the client first. To keep the rule and leave out one address, add your own list, for example
`contracts/allowlists/known_egress.yml`:

```yaml
entries:
  - "203.0.113.7/32"
```

and name it in **both** selections of the rule (`failed_auth` and `failed_auth_status`):

```yaml
    src_endpoint.ip: {not_in: known_egress}
```

The rule then sees nothing from that address, a real attack included. **Rules and allowlists are copied into the image,**
so on a running stack an edit does nothing, also after a restart, until you rebuild that one service (add your other `-f` files if you use any):

```sh
docker compose -f infra/docker-compose.yml up -d --build ws4-detection
```

Check that the alerts for that address stop; those for other addresses go on. For the retrying client, do the same in
`contracts/rules/common_bruteforce_by_account.yml`: this rule counts the same failures per account and stays quiet
only while `common_bruteforce` fires, so it would raise a medium alert instead. (Tried on a live stack on 2026-12-25 with both files changed.)

To switch a rule off for a whole tenant, list its id under `disabled_rules`
([tenant files](../../contracts/tenants/README.md)). The stack keeps these files on a volume, so a file you write in the repository
does nothing by itself, not even with a rebuild. Copy it in; it works within seconds, without a restart (`default` is the tenant of an install that names
none). It replaces the tenant's file, with every rule switched off in the console before:

```sh
docker compose -f infra/docker-compose.yml cp contracts/tenants/default.yml ws3-indexer:/app/contracts/tenants/default.yml
```

With `common_bruteforce` off, the per-account rule is off too.

## The console

After `make up` the console is at `http://localhost:8080` (React 18 and Vite; the previous
single-file UI at `/legacy/` was retired on 2026-10-20). Eleven views (ten in the sidebar plus Account) in three groups:

| Group | Views |
|---|---|
| **Detect** | Overview, Alarms (triage, AI verdict, "why it fired", NIS2 draft), Incidents (entity graph with event-time evidence, evidence package, incident report) |
| **Investigate** | Events (query bar, facets, histogram, raw/OCSF), Coverage (MITRE heatmap, all rules, per-tenant switch for admins) |
| **Operate** | Sources (connect a device, wait for its first event), Inventory (live asset record, add a device as admin), Operations (service health, dead letters, Prometheus panel), Audit, Settings (users and notification channels, admin only) |
| **Account** | MFA enrolment |

German and English, light and dark, phone widths. Sign-in accepts an MFA code
and says which host it talks to, whether the sign-in service answers, and warns
on plain HTTP. What each role may do is listed on the sign-in page.

If you open the page before the stack is up, it reports that the sign-in service is
not reachable and asks again every 2 seconds. New alerts appear by themselves; the page
asks for them every 10 seconds.

The burst of `make demo` carries the current time, so its alert is in every time range
of the console ([how long it takes](#how-long-the-demo-takes)): on a shared cloud machine
visible 20-21 s after `docker compose up -d`, up to about 29 s on a page that was already open
(`docs/reports/first-alert-2026-12-24-cloud.md`). To send another burst later (needs the
demo stack running):

```sh
docker compose -f infra/docker-compose.yml run --rm devkit-feeder
```

**Installs first started before
[PR #404](https://github.com/supermhel/fengarde/pull/404)** can lack alerts from their
first seconds: the stream clean-up could remove them before `ws3-indexer` had read them.
Those alerts do not come back; their events are stored under `events-*`. The demo events
of that time are dated June 2025, outside the console's longest range of 30 days.

| | |
|---|---|
| ![Alarms](../img/console-alarms.png) | ![Incidents](../img/console-incidents.png) |
| ![Sources](../img/console-sources.png) | ![Coverage](../img/console-coverage.png) |

Recorded walkthroughs (`docs/video/`): attack to evidence, sign-in to settings,
analyst triage with the NIS2 draft in German, connecting a device. Everything
above is driven on a live stack by [`tools/console_e2e`](../../tools/console_e2e/README.md)
as admin, analyst and read-only, in both languages, in dark mode and at phone width.
