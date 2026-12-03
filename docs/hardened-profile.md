# Hardened profile (roadmap S3)

FENGARDE ships two profiles:

| Profile | Start it with | For |
|---|---|---|
| **Demo** | `make up`, `docker compose -f infra/docker-compose.yml up`, and every zero-infra path (`make e2e`, `make one-minute`, `fengarde-demo`) | trying FENGARDE on synthetic data on your own machine. No login, OpenSearch security off, Grafana `admin`/`admin`. Not for real data. |
| **Hardened** | `make up-hardened` | any install that is not a demo: real logs, a shared host, a LAN. |

The hardened profile is the base compose file plus two overrides, loaded in this order:
`infra/docker-compose.tls.yml` (the Caddy TLS edge of [tls-profile.md](tls-profile.md)) and
`infra/docker-compose.hardened.yml`. It does not change the demo path: the base file, the
zero-infra tools and their tests are untouched.

## Start

```sh
python tools/hardened_env.py --write infra/hardened.env     # once: random secrets, mode 600, git-ignored
make up-hardened                                            # check (strict), then compose up
```

Without `make`:

```sh
python tools/check_open_surfaces.py --profile hardened --env-file infra/hardened.env --observability --strict
docker compose -f infra/docker-compose.yml -f infra/docker-compose.tls.yml \
  -f infra/docker-compose.hardened.yml --env-file infra/hardened.env up -d
```

Then trust Caddy's local root once and open the console at `https://siem.internal`, as described in
[tls-profile.md](tls-profile.md) (add `siem.internal` and `ingest.internal` to your hosts file for
127.0.0.1, or for `FENGARDE_TLS_BIND`). Log in as `admin` with `FENGARDE_ADMIN_PASSWORD` from the
env file, then enable TOTP for that account on the Account page.

Every required secret of the core stack is written `${VAR:?...}` in the override (Redis, the API
key and pepper, the first console admin, the HTTP ingest token and the three OpenSearch users), so
compose refuses to render the stack when one is missing: there is no silent fallback to the demo
behaviour. The one exception is Grafana, which is in the opt-in observability profile: a `:?` there
would stop every hardened start without that profile, so its password is checked by a start-up
guard instead (Grafana refuses to start; the rest of the stack runs). On top of that,
`FENGARDE_PROFILE=prod` arms the start-up gate of [secure-defaults.md](secure-defaults.md), which
refuses short or default values.

You need Docker Compose 2.24 or newer: the override uses `!reset` and `!override`. The demo feeder
(`devkit-feeder`, which injects a synthetic brute-force burst) is moved to a profile nobody
enables, so it never runs in a hardened install.

## Design note: every SECURITY.md surface, and what the hardened profile does to it

Sections refer to [SECURITY.md](../SECURITY.md) "Threat boundary".

| § | Surface | Demo profile | Hardened profile |
|---|---|---|---|
| 1 | Published ports | syslog UDP 5514 on all interfaces; Redis, OpenSearch, Dashboards, inventory, console, ingest on loopback | nothing on all interfaces. Published: Caddy `127.0.0.1:443` (or `FENGARDE_TLS_BIND`), Dashboards `127.0.0.1:5601` (login), inventory `127.0.0.1:8000` (key), syslog UDP `127.0.0.1:5514` (or `FENGARDE_SYSLOG_BIND`); with `--profile observability` also Grafana `127.0.0.1:3000` (guarded password), Prometheus `127.0.0.1:9090` (open by design) and GoatCounter `127.0.0.1:8081`. Redis, OpenSearch and the console: not published. The check prints one line per published port with its reason; a port of a service it does not know is OPEN. |
| 1 | OpenSearch security plugin | disabled (`DISABLE_SECURITY_PLUGIN=true`) | **on**. `infra/opensearch/hardened-entrypoint.sh` writes three internal users before the first boot: `admin` (all access), `kibanaserver` (Dashboards), `fengarde_indexer` (WS-3, read/write on `events*`, `alerts*`, `incidents*`, `reports*`, `entities*`, `assets*` only). The image's demo users with published passwords are not created. |
| 1 | OpenSearch Dashboards | no login | security plugin **on**: login page, operator accounts only. Session cookies use the plugin's default cookie password (LIMIT below). |
| 1, 10 | Grafana (observability profile) | `admin`/`admin` | a start-up guard refuses an empty, `admin` or shorter-than-12 password; anonymous access and sign-up off |
| 2 | Console login (C1) | none: no RBAC store | **on**: `FENGARDE_RBAC_DB` in the persistent ws3 volume, first admin from `FENGARDE_ADMIN_PASSWORD` (required); the console shows its login page and the session cookie is `Secure` (`FENGARDE_COOKIE_SECURE`). MFA (TOTP) is available per user, not forced (LIMIT below). |
| 2 | Prod start-up gate | not armed | `FENGARDE_PROFILE=prod` on all eight gated services |
| 2 | Redis `AUTH` | off | required (`REDIS_PASSWORD`), and Redis is not published |
| 2 | HTTP ingest (WS-1) | listener refuses to start without a token | `FENGARDE_INGEST_TOKEN` required (`:?`); reached only through `https://ingest.internal` |
| 2 | Inventory API (WS-6) | no key | `FENGARDE_API_KEY` required, pepper set |
| 3 | Rule files are executed | operator responsibility | unchanged (operator responsibility) |
| 4 | Demo credentials | the demo has defaults | no default credential anywhere; secrets come from `infra/hardened.env` (git-ignored) |
| 5 | Syslog UDP (unauthenticated) | all interfaces | loopback; `FENGARDE_SYSLOG_BIND` puts it on a management segment you choose. Authenticated ingest is HTTPS via `https://ingest.internal` with `FENGARDE_INGEST_TOKEN`. |
| 6 | LLM triage prompt injection | advisory | unchanged (advisory by design) |
| 7 | Triage API (WS-3) | unauthenticated | session or `FENGARDE_API_KEY`; not published, reached through the console only |
| 8 | Ingest spool in cleartext | off | off; the check flags it if you enable it |
| 9 | Webhooks | none configured | unchanged (operator configuration) |
| 10 | API key pepper | empty | required (`FENGARDE_API_KEY_PEPPER`) |
| 10 | TLS | none | Caddy at the edge (`tls internal`); console and HTTP ingest are reachable only through it |
| 11 | `/metrics` endpoints | open by design | unchanged: open by design, compose network only (ACCEPTED) |
| 12 | Modbus change ticket | unvalidated | unchanged (no ticketing system to check against) |

## Checking an install: `tools/check_open_surfaces.py`

```sh
python tools/check_open_surfaces.py                                   # the demo profile
python tools/check_open_surfaces.py --profile hardened --env-file infra/hardened.env
python tools/check_open_surfaces.py --profile hardened --env-file infra/hardened.env --observability --strict
make check-surfaces                                                   # both profiles
```

It renders the merged compose configuration the way `docker compose up` would (with
`docker compose config` when the CLI is present; nothing is started) and prints one line per
surface: `OPEN`, `CLOSED`, `ACCEPTED` (open on purpose), `LIMIT` (a gap configuration cannot close)
or `INFO` (operator configuration). `--strict` exits 1 when anything is OPEN; `make up-hardened`
runs it that way before starting. On the current files the demo profile lists 12 OPEN surfaces and
the hardened profile none.

It reads configuration, not a running stack. It tells you what a fresh install of these files
exposes, not what is listening right now; a port you published by hand outside these files is not
in it.

## Known limits (the check prints them as LIMIT)

- **MFA is not forced.** TOTP is per-user opt-in; enable it for every admin right after the first
  login. Enforcing it needs a ws3 change (follow-up).
- **OpenSearch HTTP is plaintext inside the compose network.** It uses basic auth and is not
  published; TLS terminates at Caddy. Anyone who can join the compose network can see that
  traffic.
- **Transport TLS uses the image's demo certificates.** That is fine for the single node here.
  Replace them before running a cluster; `infra/docker-compose.ha.yml` is not covered by this
  profile.
- **Passwords are applied on first boot only.** OpenSearch copies its users into the security
  index on the first start of an empty `os-data` volume. Grafana keeps its admin password in
  `grafana-data`, and the RBAC store keeps the first admin. A new `infra/hardened.env` does not
  change passwords on existing volumes. To rotate, use the OpenSearch security REST API (or
  `securityadmin.sh`), Grafana's admin UI and the console's user management, then update the env
  file. Or start from fresh volumes (`make down-hardened`, then `docker volume rm` the volumes;
  this deletes data).
- **Moving from the demo to the hardened profile on the same volumes** keeps the demo's
  unsecured OpenSearch data and Grafana's `admin` password. Start the hardened profile on fresh
  volumes.
- **Dashboards cookie password not set.** `opensearch_security.cookie.password` keeps the plugin's
  default, so Dashboards session cookies are signed with a known key. Setting it needs a mounted
  `opensearch_dashboards.yml` (follow-up).
- **`infra/hardened.env` is mode 600 on POSIX only.** On Windows the mode bits are ignored; restrict
  the file yourself (for example `icacls infra\hardened.env /inheritance:r /grant:r "%USERNAME%:F"`).
- **The users file is rewritten when the OpenSearch container is recreated.** The marker
  `.fengarde-hardened` lives in the container filesystem, not in a volume. That is harmless: the
  security index in `os-data` is already initialised and is not re-read from the file.
- **`FENGARDE_FIRST_BOOT_FILE`**, the prod gate's alternative to `FENGARDE_ADMIN_PASSWORD`, needs a
  secrets mount: add it in your own override.
- **Only the shared HTTP ingest token is provisioned.** Roadmap S2 (PR #245, ADR-012 amendment S2)
  adds per-sender tokens for "observed" evidence keys, read from
  `FENGARDE_INGEST_SENDER_TOKENS_FILE` (one `<sender_id> <token>` per line; the shared
  `FENGARDE_INGEST_TOKEN` stays required). This profile does not generate or mount that file yet,
  so a hardened install has no per-sender tokens (no key is `observed`) until you add them
  yourself. Follow-up (S3b): `tools/hardened_env.py` writes a sender-tokens file and this override
  mounts it.
- **Grafana is guarded at start-up, not by compose.** See "Start" for why.
- **The live boot runs in CI, on Linux only.** CI job `hardened-boot` boots the profile on every PR
  (ubuntu-latest, fresh volumes, secrets generated for the run) and checks it from outside with
  `tools/hardened_live_check.py` (see "Live check"). It does not cover what the hand runs below
  also checked: the Dashboards login itself (CI checks only that anonymous access gets 401), the
  Grafana guard, the RBAC store surviving a ws3 restart, and Docker Desktop on Windows.

## Live runs, 2026-12-02 (by hand, Docker Desktop on Windows 11, Compose 5.1)

Two runs, each on a fresh set of volumes, both by hand, before CI job `hardened-boot` existed.

### First run

- **OpenSearch**: the entrypoint override wrote the three users before first boot; the image
  installer kept them. Anonymous requests and every demo credential (including `admin:admin` and
  `readall:readall`) got 401; `admin`, `kibanaserver` and `fengarde_indexer` with their own
  passwords got 200. First boot took about 2.5 minutes, hence the 300 s healthcheck start period.
  Provisioning exited 0, and WS-3 indexed alerts, events, entities and reports as
  `fengarde_indexer`.
- **Host ports**: 8080 (console), 9200 (OpenSearch), 6379 (Redis), 8554, 5515 and 8013 were not
  reachable from the host. `https://siem.internal` answered 200 with Caddy's root certificate and
  failed without it.
- **Console and triage API**: anonymous `/api/alerts`, `/api/inventory` and a triage POST got 401; a
  wrong password got 401; the admin login got 200 with a cookie flagged `HttpOnly; SameSite=Strict;
  Secure`. The admin login still worked after a ws3 restart (persistent RBAC store).
- **Dashboards**: anonymous 401, `readall` 401, `admin` 200.
- **Grafana guard**: an empty, `admin` or short password stopped the container with its message; a
  strong password kept it running.
- It also showed the demo feeder running in the hardened stack; the feeder was then excluded.

### Re-run on the review fixes (PR #238 head 658f21c4)

The compose files at that head are the ones in this commit, except for `WS1_SEED_MOCK` (last item).

- **Required secrets**: `docker compose ... up -d` with `FENGARDE_ADMIN_PASSWORD` removed from the
  env file exited 1 with "required variable FENGARDE_ADMIN_PASSWORD is missing a value: hardened
  profile: set FENGARDE_ADMIN_PASSWORD (12+ characters)" and created no container. The same with
  `FENGARDE_INGEST_TOKEN` removed: exit 1, its message, no container.
- **Open-surface check**: `--strict` on the run's env file: 0 OPEN, exit 0.
- **Boot**: `up -d` exited 0 after 255 s on fresh volumes (first boot included); every service
  running, healthy where it has a healthcheck; provisioning exited 0.
- **Demo feeder**: not in the rendered services and no container created.
- **OpenSearch healthcheck (password on stdin)**: healthy, failing streak 0, the last five probes
  exited 0. The healthcheck as stored by Docker holds the variable name, not the password, and a
  20 s scan of every process command line in the container found no password (it caught no probe
  in flight, so that scan shows only that nothing else held it).
- **OpenSearch auth**: anonymous, `admin:admin` and `readall:readall` 401; `admin` and
  `fengarde_indexer` with their own passwords 200.
- **Host ports**: 8080, 9200 and 6379 not reachable; 5601 (Dashboards) answered with its login
  redirect, 8000 (inventory) with 401.
- **Console over TLS**: `https://siem.internal` 200 with Caddy's root, no answer without it;
  anonymous `/api/alerts` 401; a wrong password 401; `admin` with `FENGARDE_ADMIN_PASSWORD` 200,
  cookie `HttpOnly; SameSite=Strict; Secure`.
- **HTTP ingest through Caddy**: no token 401, a wrong token 401, the right token 200 with
  `accepted: 1` (also 200 straight to ws1 inside the compose network). ws1 logged
  `token_set: true, dev_loopback: false`. A first right-token attempt got no answer because of a
  defect in the test script (the request never reached ws1); repeated with a fixed script.
- **Mock seed**: the re-run showed ws1 seeding its bundled mock events (`seeded raw_events 9`).
  The override now sets `WS1_SEED_MOCK=0`; a boot with that change logged `mock seed disabled`.

Not covered by the re-run (unchanged since the first run): the Dashboards login itself, the
Grafana guard, indexing as `fengarde_indexer`, and the RBAC store surviving a ws3 restart.

## Live check

`tools/hardened_live_check.py` checks a running hardened stack from outside: every service healthy
and no demo feeder; compose refuses to render without `FENGARDE_ADMIN_PASSWORD` or
`FENGARDE_INGEST_TOKEN`; OpenSearch 401 for anonymous and the demo credentials, 200 for the three
FENGARDE users, WS-3 configured as `fengarde_indexer`; console, OpenSearch, Redis, HTTP ingest and
syslog TCP not reachable from the host, Dashboards and the inventory API 401 anonymous; the console
over `https://siem.internal` only with Caddy's root, 401 anonymous and for a wrong password, admin
login 200 with an `HttpOnly`, `SameSite=Strict`, `Secure` cookie; HTTP ingest over
`https://ingest.internal` 401 without or with a wrong token, 200 with the right one, and that event
indexed in `events-*`. Secrets go to curl on stdin, never on a command line. Exit 0 all passed, 1 a
check failed, 2 the stack is not up. CI job `hardened-boot` runs it on fresh volumes on every PR;
`tools/test_hardened_live_check.py` (gate) proves each check can fail.

```sh
python tools/hardened_live_check.py --env-file infra/hardened.env
```

The same by hand, a few of the checks:

Only one stack at a time: the hardened profile uses the same container names and ports as the
demo stack.

```sh
python tools/hardened_env.py --write infra/hardened.env
make up-hardened
docker compose -f infra/docker-compose.yml -f infra/docker-compose.tls.yml \
  -f infra/docker-compose.hardened.yml --env-file infra/hardened.env ps   # all healthy, provision exited 0
set -a; . infra/hardened.env; set +a
docker exec siem-store curl -s -o /dev/null -w '%{http_code}\n' http://localhost:9200/            # 401
docker exec siem-store curl -s -o /dev/null -w '%{http_code}\n' -u "readall:readall" http://localhost:9200/   # 401
printf 'user = "admin:%s"\n' "$OPENSEARCH_ADMIN_PASSWORD" | docker exec -i siem-store curl -s -K - http://localhost:9200/_cat/indices   # FENGARDE indices
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/        # 000: the console is not published
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9200/        # 000: OpenSearch is not published
curl --cacert fengarde-root.crt --resolve siem.internal:443:127.0.0.1 -s -o /dev/null \
  -w '%{http_code}\n' https://siem.internal/api/alerts                  # 401 until you log in
```

Export `fengarde-root.crt` as in [tls-profile.md](tls-profile.md). After `make down-hardened`, remove
`infra/hardened.env` if the run was a test.
