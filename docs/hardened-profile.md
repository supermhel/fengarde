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
python tools/hardened_env.py --write infra/hardened.env     # once: random secrets, owner-only, git-ignored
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
env file. The console opens the Account page and nothing else: the hardened profile requires TOTP for
every admin (`FENGARDE_REQUIRE_ADMIN_MFA=true`), so WS-3 answers every other request from that
session with 403 `mfa_setup_required` until you have added the secret to an authenticator app and
verified a code. The session that verified the code then works normally, and WS-3 ends every
other session of that account; later logins need the code. The second factor counts per session:
a session that logged in with the password alone stays enrolment-only, even after the account has
enrolled from another session. Enrol right after the install: until then the admin account is
protected by its password alone, and whoever knows it can enrol first (see Known limits).

While TOTP is active, a new secret is refused (409) unless you replace your own authenticator with
a current code from it (Account page, "Replace authenticator"), or a full admin resets another
user's TOTP with `"reset": true` for a lost device. Either way the target's other sessions end,
and the reset is audited as `mfa_reset`. Wrong enrolment codes are locked out per account (5 in 5
minutes). If the user store fails while a new secret is requested, WS-3 answers 503 and changes
nothing, rather than reading the error as "no TOTP". "Full admin" (a session that presented a code)
applies only while `FENGARDE_REQUIRE_ADMIN_MFA` is on, as in this profile. Without it (the demo
stack), any admin session, password-only included, can reset another admin's TOTP.

A code for a new secret must come from the step after the one you used to request it. A code is
accepted once, so verifying in the same 30-second step answers 401 and counts as a wrong code.
Wait for the next code (seen live, below).

Every required secret of the core stack is written `${VAR:?...}` in the override (Redis, the API
key and pepper, the first console admin, the HTTP ingest token, the three OpenSearch users and the Dashboards cookie password), so
compose refuses to render the stack when one is missing: there is no silent fallback to the demo
behaviour. The one exception is Grafana, which is in the opt-in observability profile: a `:?` there
would stop every hardened start without that profile, so its password is checked by a start-up
guard instead (Grafana refuses to start; the rest of the stack runs). On top of that,
`FENGARDE_PROFILE=prod` arms the start-up gate of [secure-defaults.md](secure-defaults.md), which
refuses short or default values.

You need Docker Compose 2.24 or newer: the override uses `!reset` and `!override`. The demo feeder
(`devkit-feeder`, which injects a synthetic brute-force burst) is moved to a profile nobody
enables, so it never runs in a hardened install.

### Per-sender ingest tokens

The shared `FENGARDE_INGEST_TOKEN` lets a shipper in, but it does not say which shipper. A
per-sender token does (ADR-012 amendment S2, [ingest-http.md](ingest-http.md#per-sender-tokens-adr-012-amendment-s2)):
events sent with it carry `siem.sender.auth.id`, which lets causal keys reach scope trust
`observed`. The live run below shows the sender id on the indexed event; the step from that id to
`observed` is covered by a cross-service test in `tools/` (`tools/test_sender_trust_s2.py`: ws1, ws2
and ws4 in one process), not checked live.

```sh
python tools/hardened_env.py --add-sender fw-01      # issues a token, stored in infra/hardened.env
make up-hardened                                     # re-renders the tokens file, restarts ws1
python tools/hardened_env.py --revoke-sender fw-01   # then make up-hardened again
```

The token is in `infra/hardened.env` (`FENGARDE_INGEST_SENDER_TOKENS`, after `fw-01=`); the tool
prints the sender id only. Give the shipper that token as its `Authorization: Bearer` value for
`https://ingest.internal`.

- **The env file stays owner-only.** `--add-sender` and `--revoke-sender` write the whole file anew
  next to the old one, with the same owner-only creation and checks as `--write`, and then replace
  it in one rename. A duplicate id is refused, revoking an id that is not there changes nothing,
  and every other line is kept.
- **Only one container receives the tokens.** Compose passes `FENGARDE_INGEST_SENDER_TOKENS` to the
  one-shot `ingest-sender-tokens` service and to no other. It writes ws1's tokens file into the
  named volume `ingest-sender-tokens`, owned by ws1's user (uid 10001) with mode 0400. ws1 mounts
  that volume read-only and gets only the file's path. The renderer has no network
  (`network_mode: none`). Why not a host file (reasoning, not tested): an owner-only file on a Linux
  host belongs to your user, and ws1 runs as uid 10001, so ws1 could not read it.
- **A bad list is refused before compose starts.** The rules: id 1-31 characters of
  `A-Z a-z 0-9 . _ : @ -`, token 32-512 characters of `A-Z a-z 0-9 _ -`, no id or token twice. These
  are the tool's rules and a subset of ws1's (ws1 takes any printable ASCII token; the env file and
  the comma-separated list cannot carry all of it). `make up-hardened` runs the strict check first,
  which applies them (surface `sender-tokens`, OPEN on a bad list) and stops before compose. Messages
  name the pair's position, never a value.
- **Without the strict check, a bad list stops ingest.** A plain `docker compose ... up -d` reaches
  the renderer, which checks the same rules before it writes and exits 1, leaving the previous file
  untouched. compose then does not start ws1: on a running stack it has already stopped ws1 to
  restart it (`restart: true`), and on a fresh start ws1 is never started. HTTP and syslog ingest stay
  down until the list is fixed and `up` runs again. (A reviewer reproduced this with a throwaway compose
  project; the gate test covers the renderer's refusal, not compose's behaviour.)
- **Changes take effect on `make up-hardened`.** When the list changed, compose re-runs the
  renderer and restarts ws1 (`depends_on` with `restart: true`); ws1 does not reload the file
  itself. A revoked token keeps working until that restart.
- With no senders, the renderer writes an empty file and ingest accepts the shared token only.
  `tools/test_sender_tokens_hardened.py` checks the wiring (no token value anywhere in the rendered
  config outside the renderer, also through `docker compose config`), the add and revoke rules, that
  the tool, the renderer and ws1 agree on the character rules, and runs the renderer with `sh` on a
  good list (ws1's own loader reads the result) and on each bad class (skipped where no POSIX `sh`
  exists).

### Volumes from another profile

`make up` (demo) and `make up-hardened` use the same compose project, so they share the named
volumes. Volumes a demo run filled hold its unsecured OpenSearch indices and synthetic events,
Grafana's `admin`/`admin` (Grafana stores it in `grafana.db` on its first start and ignores the env
file afterwards), and the demo inventory and audit trail.

A one-shot container, `hardened-volume-guard` (`infra/hardened-volume-guard.sh`, busybox), runs
first. Every service that mounts a named volume waits for it to exit 0, directly (Redis,
OpenSearch, WS-3 and its init container, WS-6, Grafana, the ws1 spool init, goatcounter) or
through one of those (ws1, ws4, Prometheus, Caddy); the surface check follows the whole dependency
chain. It mounts `os-data`, `redis-data`, `ws3-indexer-data`, `inventory-data` and `grafana-data`
read-only and looks for the files each service writes on its first start (`nodes`, `dump.rdb` or
`appendonly*`, `audit.jsonl` or `rbac.sqlite`, `inventory.db`, `grafana.db`). A shared volume,
`hardened-profile-state`, holds one marker file:

- marker `hardened`: the volumes were approved before, the stack starts;
- marker `demo`: the demo started on these volumes (below); the guard exits 1;
- no marker and none of those files: fresh volumes, the guard writes `hardened`, the stack starts;
- no marker but data found: the guard exits 1 and names the files.

On a refusal no service that mounts a named volume starts (`docker compose ps -a` shows the
guard's exit code; `docker logs siem-hardened-volume-guard` says why).

The demo marks the volumes itself. The base compose file has a one-shot `demo-profile-mark` that
writes `demo` into `hardened-profile-state` on every demo start, before any demo service that
holds data starts; the hardened override turns it into a no-op. So `make up` on volumes the
hardened profile created makes the next `make up-hardened` refuse, even if the demo wrote nothing
the guard looks for. `hardened-profile-state` is declared in the base file too, so `make down`
(`down -v`) deletes it with the data.

To start the hardened profile after a demo, delete the demo's volumes first (`make down`; this
deletes the demo data) or use another compose project (`docker compose -p fengarde-prod ...`).
The container names are fixed (`siem-*`), so two projects cannot run at the same time, and a
stopped container of one project blocks the other's `up` until it is removed.

The ordering holds for `up` and `make up-hardened`. Operator actions that skip dependencies also
skip the guard and the demo mark: `docker compose up --no-deps`, `docker compose run --no-deps`,
and `docker start` of an existing container. A marker that is neither `hardened` nor `demo`
(an empty file, say) is refused like the demo's, even with `FENGARDE_ADOPT_VOLUMES=hardened`.

Volumes from a hardened run made before this guard existed have data and no marker. Adopt them
with one start, the variable on the command line only:

```sh
FENGARDE_ADOPT_VOLUMES=hardened docker compose -f infra/docker-compose.yml -f infra/docker-compose.tls.yml \
  -f infra/docker-compose.hardened.yml --env-file infra/hardened.env up -d
```

Never set it for demo volumes, and never put it in `infra/hardened.env`: the surface check reports
`volumes-from-demo` OPEN while it is set, so `make up-hardened` stops. It does not adopt volumes
marked `demo`. If you are sure such volumes hold only hardened data, delete the marker yourself
(`docker run --rm -v infra_hardened-profile-state:/state busybox:1.36 rm /state/fengarde-profile`)
and adopt them as above.

## Design note: every SECURITY.md surface, and what the hardened profile does to it

Sections refer to [SECURITY.md](../SECURITY.md) "Threat boundary".

| § | Surface | Demo profile | Hardened profile |
|---|---|---|---|
| 1 | Published ports | syslog UDP 5514 on all interfaces; Redis, OpenSearch, Dashboards, inventory, console, ingest on loopback | nothing on all interfaces. Published: Caddy `127.0.0.1:443` (or `FENGARDE_TLS_BIND`), Dashboards `127.0.0.1:5601` (login), inventory `127.0.0.1:8000` (key), syslog UDP `127.0.0.1:5514` (or `FENGARDE_SYSLOG_BIND`); with `--profile observability` also Grafana `127.0.0.1:3000` (guarded password), Prometheus `127.0.0.1:9090` (open by design) and GoatCounter `127.0.0.1:8081`. Redis, OpenSearch and the console: not published. The check prints one line per published port with its reason; a port of a service it does not know is OPEN. |
| 1 | OpenSearch security plugin | disabled (`DISABLE_SECURITY_PLUGIN=true`) | **on**. `infra/opensearch/hardened-entrypoint.sh` writes three internal users before the first boot: `admin` (all access), `kibanaserver` (Dashboards), `fengarde_indexer` (WS-3, read/write on `events*`, `alerts*`, `incidents*`, `reports*`, `entities*`, `assets*` only). The image's demo users with published passwords are not created. |
| 1 | OpenSearch Dashboards | no login | security plugin **on**: login page, operator accounts only. Session cookies are signed with `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD` (48 random characters from `tools/hardened_env.py`), read by the mounted `infra/opensearch/opensearch_dashboards.hardened.yml`; Dashboards refuses to start when it is missing. |
| 1 | Volumes a demo run filled | n/a | refused: `hardened-volume-guard` stops the start ("Volumes from another profile" above) |
| 1, 10 | Grafana (observability profile) | `admin`/`admin` | a start-up guard refuses an empty, `admin` or shorter-than-12 password; anonymous access and sign-up off |
| 2 | Console login (C1) | none: no RBAC store | **on**: `FENGARDE_RBAC_DB` in the persistent ws3 volume, first admin from `FENGARDE_ADMIN_PASSWORD` (required); the console shows its login page and the session cookie is `Secure` (`FENGARDE_COOKIE_SECURE`). TOTP is required for admins (`FENGARDE_REQUIRE_ADMIN_MFA`): an admin without it gets an enrolment-only session. |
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
runs it that way before starting. On the current files the demo profile lists 12 OPEN surfaces (with
`--observability`) and the hardened profile none, with three LIMIT lines.

It reads configuration, not a running stack. It tells you what a fresh install of these files
exposes, not what is listening right now; a port you published by hand outside these files is not
in it.

## Known limits (the check prints them as LIMIT)

- **MFA is enforced for admins only.** Analyst and read-only accounts keep TOTP as an opt-in.
- **The first enrolment trusts the password.** Until an admin has enrolled, or after a full admin
  resets their TOTP, the password alone lets someone log in and enrol: whoever verifies first owns
  the second factor, and the other party's sessions end. Enrol right after the install and after
  creating or resetting each admin, and check the audit trail for `mfa_verify_success`.
- **Session rows are signed over their fields, not their key.** Whoever can write to the bus Redis
  can copy a full admin's session row under another token. Redis is password-protected and not
  published; this predates S3b. Binding the token into the signature is a follow-up.
- **Code guesses have two budgets.** Wrong codes at login count per user name, and wrong codes at
  enable or verify count per account in a separate namespace. Someone holding the password
  therefore gets two lockout windows' worth of guesses (5 + 5 in 5 minutes), still far from the
  million codes per step.
- **The machine key has no second factor.** `FENGARDE_API_KEY` (in `infra/hardened.env`) passes
  `/auth/check-admin`, so it reaches `/api/ops/*` and the Prometheus routes. Whoever can read the
  env file holds a credential that MFA does not cover.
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
- **The demo does not refuse hardened volumes.** `make up` (demo) on volumes the hardened profile
  created starts OpenSearch with its security plugin off on the hardened data, so that data is
  readable without a login on `127.0.0.1:9200` while the demo runs. The demo only marks the
  volumes, so the next hardened start refuses them. Use a separate compose project for demos on a
  host with a hardened install.
- **Without a marker, the volume guard checks for known data files only.** It recognises the
  first-start files listed in "Volumes from another profile", in those five volumes. A volume
  holding only other files (for example `tenants-config` or `ws1-spool` recreated on their own)
  passes as fresh. Any demo start writes the `demo` marker, so this matters only when
  `hardened-profile-state` was deleted separately.
- **Anyone with Docker access on the host reads every secret.** The profile passes secrets as
  environment variables (`docker inspect`, `docker compose config` print them), and the volumes
  hold the data unencrypted.
- **`infra/hardened.env` is owner-only from creation, and only then.** `tools/hardened_env.py`
  creates the file (never an existing one) already restricted: POSIX mode 600; on Windows, where mode
  bits are ignored, a protected access list with one entry, the current user's SID with full access,
  set by `CreateFileW` at creation, so the file never inherits the folder's entries. Owner and access
  list are checked on the open handle before any secret is written, the secrets go through that same
  handle, and on Windows no other handle can open, rename or delete the file meanwhile (share mode 0).
  Afterwards the path must still name that file; any failure deletes it and exits 1. Tested with a
  fake Win32 API on Linux and the real one on Windows (CI job `env-file-acl-windows`). Not covered:
  it does not re-check later (an administrator, a backup tool, a copy or a move can widen access).
- **The users file is rewritten when the OpenSearch container is recreated.** The marker
  `.fengarde-hardened` lives in the container filesystem, not in a volume. That is harmless: the
  security index in `os-data` is already initialised and is not re-read from the file.
- **`FENGARDE_FIRST_BOOT_FILE`**, the prod gate's alternative to `FENGARDE_ADMIN_PASSWORD`, needs a
  secrets mount: add it in your own override.
- **Per-sender tokens are not rotated by `make rotate-hardened` yet.** Rotating one sender today means
  `--revoke-sender` and `--add-sender`, and that sender is refused from the restart until its shipper
  has the new token. Path to yes: a `--rotate-sender <id>` that adds a second token for the same id
  (ws1 accepts up to 4 per sender), and `make rotate-hardened` drops the old one once the shipper has
  switched, with the same rollback rules as the other secrets.
- **The renderer's stopped container keeps the tokens in its environment**, like every secret in
  this profile ("Anyone with Docker access on the host reads every secret"): `docker inspect
  siem-ingest-sender-tokens` shows them. ws1 and every other container do not have them.
- **Grafana is guarded at start-up, not by compose.** See "Start" for why.
- **The live boot is not part of CI.** It was run by hand (below); CI checks the configuration
  only.

## Live runs (by hand, Docker Desktop on Windows 11, Compose 5.1)

Two runs on 2026-12-02 and more on 2026-12-03 and 2026-12-04. The first ones started on a fresh
set of volumes; later runs per S3b item say which volumes they used. None is part of CI.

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

### S3b items a and b, 2026-12-03 (branch head 755ef8a8)

- **Fresh volumes** (new compose project): `up -d` exit 0 after 141 s, image build included. The
  guard exited 0 ("fresh volumes; marked them as hardened") and the marker reads `hardened`. Every
  service was healthy or had exited 0. The guard's read-only mounts did not change volume
  ownership: `os-data` belongs to `opensearch:opensearch`, and the ws3 data directory to
  `10001:10001` with `rbac.sqlite` in it.
- **Restart on the same volumes** (`down`, then `up -d`): the guard exited 0 ("volumes were created
  by the hardened profile"), twice.
- **Volumes holding data without a marker.** These were the volumes of the 2026-12-02 re-run, a
  hardened run made before the guard existed. `up -d` exit 1: `service "hardened-volume-guard"
  didn't complete successfully: exit 1`. The guard named `os-data/nodes`, `redis-data/dump.rdb`,
  `redis-data/appendonlydir`, `ws3-indexer-data/audit.jsonl` and more. None of Redis, OpenSearch,
  WS-3, WS-6 or Grafana started: their containers stayed `created`. A demo set of volumes (`make
  up`) was listed read-only and holds the same files. The refusal itself was not run on a demo set.
- **Dashboards cookie key.** The mounted file carries the `${FENGARDE_DASHBOARDS_COOKIE_PASSWORD}`
  line, and the container has a 48-character value. Login as `admin`: 200, with a
  `security_authentication` cookie. The account API answered 200 with that cookie and 401 without
  it. Unsealing that cookie inside the container (`@hapi/iron`, the library Dashboards seals it
  with) succeeded with the env key and was refused with the plugin's default key (`Bad hmac
  value`).
- **Missing variable.** The Dashboards image with the mounted file and no
  `FENGARDE_DASHBOARDS_COOKIE_PASSWORD` exits 1: `Unknown environment variable referenced in config
  : FENGARDE_DASHBOARDS_COOKIE_PASSWORD`.

### Review fix for #256: hardened, then demo, then hardened (2026-12-03)

One new compose project on fresh volumes, with the demo marker and the guard as in this commit.
`docker compose -f infra/docker-compose.yml config --volumes` lists `hardened-profile-state`, so
`make down` (`down -v` on that file) deletes it; `down -v` itself was not run.

- **Hardened on fresh volumes**: `up -d` exit 0 after 318 s (image build included); the guard
  exited 0 ("fresh volumes; marked them as hardened"); `demo-profile-mark` ran as the no-op and
  exited 0; the marker read `hardened`. `down` exit 0.
- **Demo (`make up`) on the same volumes**: `up -d` exit 0 after 106 s; `demo-profile-mark` exited
  0 before Redis started (finished 1.8 s earlier); the marker read `demo`. `down` exit 0.
- **Hardened again**: `up -d` exit 1 after 9 s, `service "hardened-volume-guard" didn't complete
  successfully: exit 1`; the guard said the demo profile had started on these volumes. Redis,
  OpenSearch, the ws3 init and the ws1 spool init stayed `created`; no container of the project
  was running.
- **The same with `FENGARDE_ADOPT_VOLUMES=hardened`**: exit 1 again, nothing running; the marker
  still read `demo`. `down` (no `-v`) left no container.

### S3b item c (admin TOTP), 2026-12-03 (branch head daf3e638)

Volumes from an earlier hardened run, whose `admin` had no TOTP. Requests went through Caddy and
nginx to WS-3, which logged `FENGARDE_REQUIRE_ADMIN_MFA=true`.

- Login as `admin`: 200, `mfa_setup_required: true`; `/api/auth/me` 200 with the same flag.
- With that session: `/api/alerts`, `/api/incidents`, `/api/audit`, `GET` and `POST
  /api/triage/users` answered 403 `mfa_setup_required`. `/api/ops/ws1`, which nginx gates with
  `auth_request /auth/check-admin`, answered 403 as well.
- `mfa/enable` 200 and `mfa/verify` 200 (`mfa_active: true`). The same session then got
  `mfa_setup_required: false` and 200 on `/api/alerts`, `/api/ops/ws1` and `/api/audit`.
- Next login without a code: 401. With the next code: 200, `mfa_setup_required: false`.
- Not covered: the console's enrolment screen in a browser (the flow above is the HTTP API it calls).

### S3b item c review fixes, 2026-12-03 (branch head c11766fc)

New compose project, fresh volumes; `up -d --build` exited 0 after 234 s. Every request went through
Caddy and nginx to WS-3.

- **Per-session gate**: two password-only sessions; the first one's `enable` ended the second one
  (401). A session opened between enable and verify was enrolment-only and was ended by `verify`.
  The verifying session became a full admin (alerts and audit 200). A login without a code then
  got 401. A login with a code got a full session.
- **Replace**: `enable` without a code 409, with a wrong code 409, with a current code 200 (other
  sessions ended; this one enrolment-only until verified). Verify in the same 30 s step 401 (the
  code's step was used), in the next step 200.
- **Reset**: an admin `bob` enrolled. Another admin's `enable` for bob without `reset` 409, with
  `"reset": true` 200. Bob's session ended; his next password login was enrolment-only. The audit
  trail holds `mfa_reset`.
- **Console**: the Account page (page text in a browser, English and German) shows "Two-factor
  authentication is active." with Password, "Current 6-digit code" and "Replace authenticator";
  no console errors.
- **Redis**: the bus Redis runs the Lua compare-and-set that `mark_mfa` now uses; a missing key is
  not created and the TTL is kept.
- The 503 on a user-store error and the `mark_mfa` race are tested in
  `services/ws3-indexer/test_admin_mfa_required.py`, not live (this run used the code before them).

### S3b item h: per-sender ingest tokens (2026-12-04, branch head f67764eb)

An existing compose project whose volumes were already marked `hardened` (adopted with
`FENGARDE_ADOPT_VOLUMES=hardened`), not fresh volumes. The env file was made by
`tools/hardened_env.py`; one sender was added with `--add-sender fw-01`.

- **Open-surface check**: `--strict` on that env file: 0 OPEN, exit 0.
- **Commands**: `docker compose -p <project> -f infra/docker-compose.yml -f infra/docker-compose.tls.yml
  -f infra/docker-compose.hardened.yml --env-file <env file> up -d --build --wait`, not `make
  up-hardened` (which runs the strict check and then `up -d` on the same files). The renderer at that
  head did not yet check the pairs (added after the review of #279; covered by the gate test, not by
  this run).
- **Boot**: `up -d --wait` brought every service up; the renderer logged "wrote 1 sender(s)". On a
  stack that was already running, `up --wait` exited 1 with `container siem-provision exited (0)`
  while every service was up and healthy: Compose's `--wait` counts the finished one-shot
  provisioning job as a failure. It is not specific to sender tokens.
- **Tokens file in ws1**: owned `10001:999`, mode `0400`, one line; ws1 logged "http ingest
  per-sender tokens loaded" with `senders: 1`. ws1's environment has
  `FENGARDE_INGEST_SENDER_TOKENS_FILE` and no `FENGARDE_INGEST_SENDER_TOKENS`.
- **Where the token is**: of every container in the project, only `siem-ingest-sender-tokens`
  shows the token value in `docker inspect`.
- **Ingest through Caddy**: the sender token 200, the shared token 200, a wrong token 401. The event
  sent with the sender token was indexed in `events-*` with `siem.sender.auth.id = fw-01`; the event
  sent with the shared token was indexed without a sender id.
- **Revoke**: `--revoke-sender fw-01` and `up -d` again: the renderer re-ran ("wrote 0 sender(s)"),
  ws1 restarted, the revoked token got 401 and the shared token still 200. `down` (no `-v`) left no
  container.
- The first three attempts were stopped by defects in the test script: a leftover empty token, ws
  container names, and Git Bash rewriting the in-container path of Caddy's root certificate. Each
  was fixed in the script before the run above; none involved the compose files.

## Live check (manual, not reproduced in CI)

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
