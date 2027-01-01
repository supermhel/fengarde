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

Generated values start with a letter or digit. An env file written before that rule may hold a
Dashboards password starting with `-`, which Dashboards' command line takes for an option, so it
does not start. The strict check reports it as OPEN `dashboards-password-option`. On a running
stack, replace it with `python tools/rotate_hardened.py --env-file infra/hardened.env --only
OPENSEARCH_DASHBOARDS_PASSWORD`. If the stack never started, write a fresh file.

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

To rotate one sender's token without refusing it in between, on a running stack:

```sh
make rotate-hardened ROTATE_ARGS="--rotate-sender fw-01"   # adds a second token, keeps the old one
# give the shipper the new token: the LAST `fw-01=` pair in FENGARDE_INGEST_SENDER_TOKENS
make rotate-hardened ROTATE_ARGS="--finish-sender fw-01"   # drops the old token
```

Each run changes only the env file (owner-only, one rename, like `--add-sender`) and then runs
`up -d` of the running services, which re-runs the renderer and restarts ws1. While the rotation is
in progress both tokens authenticate as `fw-01` (ws1 accepts up to 4 per sender; the env file lists
the id twice, newest last). A second `--rotate-sender` for the same id is refused until
`--finish-sender`. Without a running stack, `tools/hardened_env.py --rotate-sender` /
`--finish-sender` change the file and `make up-hardened` applies it. `ROTATE_ARGS="--dry-run
--rotate-sender fw-01"` runs the same refusal checks and changes nothing. Every run that rewrites
the env file (these, the default rotation and the `hardened_env.py` sender options) holds
`infra/hardened.env.lock` while it reads, changes and replaces it, so two runs cannot drop each
other's change: the second is refused and changes nothing, and its message names the holder's PID
and start time. A run removes only its own lock (except in the instant between its check and the
removal, which needs a manual delete at that moment). A run killed outright leaves the lock behind;
delete it once that PID is no longer running. Tested with a fake stack (`tools/test_rotate_hardened.py`)
and with the renderer and ws1's own loader (`tools/test_sender_tokens_hardened.py`, including ids
that start with another id, such as `dc1` and `dc10`), and run once on a live stack on 2026-12-11
(`docs/reports/live-checks-2026-12-11.md` section 2): after `--rotate-sender` the old and the new token were
both accepted, after `--finish-sender` the old one got 401.

The token is in `infra/hardened.env` (`FENGARDE_INGEST_SENDER_TOKENS`, after `fw-01=`); the tool
prints the sender id only. Give the shipper that token as its `Authorization: Bearer` value for
`https://ingest.internal`.

- **The env file stays owner-only.** `--add-sender` and `--revoke-sender` write the whole file anew
  next to the old one, with the same owner-only creation and checks as `--write`, and then replace
  it in one rename. `--add-sender` refuses an id that is already there, revoking an id that is not
  there changes nothing (revoking a rotating sender removes all its tokens), and every other line is
  kept.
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

### Sender identity by client certificate (ADR-012 S2-M)

A per-sender token travels as a bearer header. A TLS client certificate is the alternative: ws1
verifies it itself, so the shipper's private key never leaves the shipper. Opt-in overlay
`infra/docker-compose.mtls.yml`:

```sh
# in infra/hardened.env
FENGARDE_MTLS_DIR=/srv/fengarde/mtls      # server.pem, server.key, client-ca.pem (and crl.pem, optional)
FENGARDE_MTLS_CRL_FILE=/run/fengarde/mtls/crl.pem   # optional
FENGARDE_MTLS_BIND=10.0.5.2               # optional; default 127.0.0.1
make up-hardened MTLS=1                   # also: make rotate-hardened MTLS=1, make check-surfaces MTLS=1
```

ws1 then listens on 8555/tcp (HTTPS `POST /v1/ingest`, the same query parameters and headers as the
token listener, no `Authorization` header) and 6514/tcp (syslog over TLS, RFC 5425, octet-counting
framing only: a newline-framed sender's first line closes the connection). rsyslog: `omfwd` with
`StreamDriver="gtls"`, `StreamDriverMode="1"`, `StreamDriverAuthMode="x509/name"` and
`TCP_Framing="octet-counted"` (its default is newline framing). syslog-ng: the `syslog()` destination
driver with `transport("tls")`, which frames by octet count (the `network()` driver does not). That
driver sends RFC 5424 headers, which WS-2 reads ([RFC 5424 headers](syslog-tcp.md#rfc-5424-headers); tested with
lines in this format, not with a running syslog-ng).
Not tested with either shipper yet. Both require a
client certificate chained to `client-ca.pem`; the certificate's CN is the sender id
(`siem.sender.auth = {method: mtls | syslog_tls, id: <CN>}`), signed with `FENGARDE_SENDER_AUTH_KEY`
like a token id. These ports are not behind Caddy: a proxy that terminates TLS would hide the
certificate from ws1 (a proxy-verified certificate, `proxy_mtls`, is not built).

- **The client CA is the sender registry.** Use a CA that issues FENGARDE sender certificates and
  nothing else: any certificate it signed names a sender by its CN. The CN must be 1-64 characters
  of `A-Z a-z 0-9 . _ : @ -`, exactly one per certificate; others are refused (HTTP 403, syslog
  connection closed). Give each sender certificate the `clientAuth` extended key usage; one that
  lists only `serverAuth` is refused. **Issue no intermediate CA from it** (`pathLenConstraint=0` on
  the sender CA): OpenSSL accepts a chain through a sub-CA, so a sub-CA could name any sender, and
  ws1 does not limit the chain length.
- **Files.** `server.pem` / `server.key` are ws1's own certificate for these two ports (its SAN must
  match the name senders connect to). The directory is mounted read-only; ws1 runs as uid 10001, so
  make the key readable for it (`chown 10001 server.key; chmod 0400 server.key`). A missing or
  unreadable file, a `client-ca.pem` with no CA certificate, or a CRL file with no CRL stops ws1
  with status 2; the strict check reports a listener missing one of its settings as OPEN first
  (row `client-cert-ingest`).
- **Rotation.** Issue the new certificate with the same CN, switch the shipper, let the old one
  expire. Both name the same sender, so its evidence keys stay equal.
- **Revocation.** Revoke at the CA, replace `crl.pem`, restart ws1 (`make up-hardened MTLS=1`
  does not restart it for a file change: `docker compose ... restart ws1-collectors`). ws1 reads the
  CRL only at start. Without a CRL, a certificate stays valid until it expires or the CA is replaced.
  **With a CRL the check fails closed:** once the CRL is past its `nextUpdate`, every sender is
  refused, so replace it (and restart ws1) before that date; and `crl.pem` needs a CRL of every CA
  in `client-ca.pem`, or that CA's senders are refused ("unable to get CRL"). ws1 stops at start
  (status 2) on a CRL past its `nextUpdate` or not valid yet (unless a current CRL of the same CA
  sits next to it), a certificate in `crl.pem`, or a CA
  whose key identifier no CRL carries (CRLs and CAs matched by key identifier, so a rollover that
  reuses the CA's name is caught). Where key identifiers are missing it only warns at start. ws1 does
  not check a CRL's signature: one signed by another key is refused by OpenSSL at every handshake.
  The start log shows the CRL's `crl_next_update`; a CRL that goes stale while ws1 runs is not
  detected (watch `mtls_http_tls_handshake_failed` and `tls_syslog_tls_handshake_failed`).
- **CA rollover.** Put both CAs in `client-ca.pem` (with a CRL: both CAs' CRLs in `crl.pem`), move
  the senders, then remove the old CA and restart.
- **Load.** Any host that can reach 8555 can hold its `INGEST_HTTP_MAX_CONCURRENT` slots (default
  16) with handshakes it never finishes, 10 s at a time. Where ws1 sees each sender's own address,
  set `INGEST_MTLS_MAX_CONN_PER_PEER` (for example 4; `mtls_http_conn_refused_peer` counts
  refusals). Leave it off (the default) behind NAT or Docker Desktop, where every sender arrives
  from one gateway address and the cap would let one host lock all of them out. The same holds for
  6514 with `SYSLOG_TLS_MAX_CONN_PER_PEER` (default: the connection cap, i.e. no per-address
  limit). Syslog over TLS has its own rate
  budget (`SYSLOG_TCP_MAX_EVENTS_PER_SEC`, counters `tls_events_*`): plain UDP and TCP traffic
  cannot spend it. Setting any `INGEST_MTLS_*` or `SYSLOG_TLS_*` variable switches that listener on:
  without its certificate files ws1 stops with status 2.
- **Tested zero-infra only** (`services/ws1-collectors/test_client_cert_identity.py`,
  `tools/test_sender_trust_s2.py` section g, the overlay in `tools/test_check_open_surfaces.py`). The
  overlay has not been booted on a live stack, and no real shipper has been tested as a client.
- Bus outage: the certificate HTTP listener has no spool; it answers 503 and the shipper retries.
  Syslog over TLS shares the syslog spool (`SYSLOG_SPOOL_PATH`) like the plain TCP listener.

### Evidence sealer (ADR-013 WP-2b)

`ws10-sealer` keeps the per-tenant sealing logs and signs checkpoints. WS-3 publishes a `seal.leaves` message
per stored event and alert version (ADR-013 WP-3, `WS3_SEAL_LEAVES`, on by default here); see
`services/ws10-sealer/INTERFACE.md`.

- **A store from before the signed tail (ADR-013 Amendment 3) needs one command after the upgrade.** Until then the
  sealer refuses to start and nothing is sealed. Build the new image before you run it: an older one ignores the command
  and starts the old service. The steps are at the top of `services/ws10-sealer/INTERFACE.md`.
- **Its disk and start time grow with event volume.** The sealer keeps its tree on
  disk: about 1 KB per event or more on the `seal-log` volume, and after every start it re-verifies every leaf
  in the background before it signs a checkpoint again (about 240 s of CPU per million leaves at 100,000 leaves on a development
  laptop, more for a larger log: at 10 events/s at least 1.75 days after a year **[estimate]**); it takes leaves meanwhile. In memory it keeps about 20 MiB per tenant on purpose. Before
  pull request 432 (2026-12-29) its process grew on top of that: from 46 to 96 MB in 12 minutes at 100 events/s, from 46 to 268-346 MB at
  500, still rising at the end. The cause is fixed (`benchmark/loadtest.md` section 11l); in the
  live runs of 2026-12-31 the process grew from 46 to 74 MB in 12 minutes at 100 events/s and from 46 to 102 MB at 500 (section 11n, one run each, none
  longer). One checkpoint covers
  at most 10,000 leaves, so a backlog no longer makes it grow. This profile sets no memory limit on the sealer. Size it
  from `docs/guides/sizing.md` ("Sealing") and watch `leaves_total`.

- **The signing key is a file, written once.** The one-shot `ws10-seal-keygen` (the sealer's image, no
  network) writes `signing-key.pem` into the named volume `seal-key`, mode 0400, owned by uid 10001, and
  never overwrites one that exists. The sealer mounts that volume read-only. The key is never in the env file
  or any container's environment and is never logged; keygen prints only its key id and public key.
  `ws10-seal-init` (busybox, no network) first gives both sealer volumes to uid 10001 with mode 0700.
- **Give WS-3 the public key.** Copy the value after `public_key=` from the log of `ws10-seal-keygen` into
  `WS3_SEAL_TRUSTED_KEYS` in the env file and recreate `ws3-indexer`. Until then the evidence API reports
  `unverified` instead of `sealed`, because it cannot check who signed the checkpoint. Keep the same value outside
  this host: `fengarde-verify --trusted-key` needs it.
- **Before you change the signing key, add the new public key first.** Put it into `WS3_SEAL_TRUSTED_KEYS` next to
  the old one, separated by a comma, and recreate `ws3-indexer`; only then let the sealer sign with the new key. In the
  other order the evidence API reports `invalid` and logs an error for genuine checkpoints until the key is listed.
- **The sealer has no OpenSearch access** (ADR-013 decision 1). In prod it refuses to start with any
  `OPENSEARCH*` variable in its environment, or with a key file that has any permission for group or others.
- **The logs live on the named volume `seal-log`.** That store is local, not write-once: it detects changes
  made through OpenSearch, not by the host admin (ADR-013 decision 2, the owner's wording). Anyone with
  Docker access on the host can change the volume, the same as every other volume here.
- **A second copy of its newest signed records on another drive is optional and off by default** (ADR-013 Amendment 4,
  Part A). With it, a start refuses a store that was put back to an earlier state, for example from a backup. It does not
  stop someone who can write to both places, a host admin first of all. Set `SEAL_COPY_HOST_DIR` in `infra/hardened.env`
  to a directory on another drive (owned by uid 10001, mode 0700), then follow "Turn it on" in
  `services/ws10-sealer/INTERFACE.md`, and run `make up-hardened`, `down-hardened` and `rotate-hardened` with
  `SEAL_COPY=1` from then on. On a running stack use the full compose command of that guide (`up -d ws10-sealer`), or
  `make down-hardened SEAL_COPY=1` first: the preflight of `make up-hardened` fails while the stack itself holds the ports. Without
  the overlay the sealer refuses to start, on purpose. **While the sealer does not start, Redis grows, and at its memory limit
  the whole pipeline stops** (the way out: "The second copy" in that file). With `SEAL_COPY_HOST_DIR` set, that directory has to
  be there at every `make up-hardened`: if it is missing because its drive is not mounted, **no service of this profile
  starts,** since they all wait for the volume guard, which mounts it too. `make up-hardened` then names the directory and
  stops; plain `docker compose up` fails with Docker's `bind source path does not exist`. `make rotate-hardened` refuses in the
  same case. **Both, and `tools/check_open_surfaces.py` without `--seal-copy`, also refuse if `SEAL_COPY=1` is missing while the
  variable is set.** Run on a live stack on 2026-12-25 ([report](../reports/second-copy-live-2026-12-25.md)); a real rotation
  with the copy on was not, only `--dry-run`.
- Both volumes are checked by the volume guard below (`seal-log/.lock`, `seal-key/signing-key.pem`), and the second copy
  if there is one (`copy.mark`).
  `tools/hardened_live_check.py` checks the key file's owner and mode, that the sealer's environment has no
  OpenSearch setting, and that no container's configuration holds key material.

### Volumes from another profile

`make up` (demo) and `make up-hardened` use the same compose project, so they share the named
volumes. Volumes a demo run filled hold its unsecured OpenSearch indices and synthetic events,
Grafana's `admin`/`admin` (Grafana stores it in `grafana.db` on its first start and ignores the env
file afterwards), and the demo inventory and audit trail.

A one-shot container, `hardened-volume-guard` (`infra/hardened-volume-guard.sh`, busybox), runs
first. Every service that mounts a named volume waits for it to exit 0, directly (Redis,
OpenSearch and its certificate job, the sender-token renderer, WS-3 and its init container, WS-6, Grafana,
the ws1 spool init, goatcounter, the sealer
and its two one-shots) or through one of those (ws1, ws4, Dashboards, provisioning, Prometheus, Caddy); the surface check follows the
whole dependency chain. It mounts `os-data`, `redis-data`, `ws3-indexer-data`, `inventory-data`,
`grafana-data`, `seal-log` and `seal-key` read-only and looks for the files each service writes on its first
start (`nodes`, `dump.rdb` or `appendonly*`, `audit.jsonl` or `rbac.sqlite`, `inventory.db`, `grafana.db`,
`.lock`, `signing-key.pem`; the last two from the code, not yet checked on a live volume). With `SEAL_COPY_HOST_DIR` set
it also looks for `copy.mark` in that directory: a second copy on fresh volumes belongs to another store. A shared volume,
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

Sections refer to [SECURITY.md](../../SECURITY.md) "Threat boundary".

| § | Surface | Demo profile | Hardened profile |
|---|---|---|---|
| 1 | Published ports | syslog UDP 5514 on all interfaces; Redis, OpenSearch, Dashboards, inventory, console, ingest on loopback | nothing on all interfaces. Published: Caddy `127.0.0.1:443` (or `FENGARDE_TLS_BIND`), Dashboards `127.0.0.1:5601` (login), inventory `127.0.0.1:8000` (key), syslog UDP `127.0.0.1:5514` (or `FENGARDE_SYSLOG_BIND`); with `--profile observability` also Grafana `127.0.0.1:3000` (guarded password), Prometheus `127.0.0.1:9090` (open by design) and GoatCounter `127.0.0.1:8081`. Redis, OpenSearch and the console: not published. The check prints one line per published port with its reason; a port of a service it does not know is OPEN. |
| 1 | OpenSearch security plugin | disabled (`DISABLE_SECURITY_PLUGIN=true`) | **on**. `infra/opensearch/hardened-entrypoint.sh` writes three internal users before the first boot: `admin` (all access), `kibanaserver` (Dashboards), `fengarde_indexer` (WS-3, read/write on `events*`, `alerts*`, `incidents*`, `incident-members-*`, `incident-graphs*`, `reports*`, `entities*`, `assets*`, `seal-*` only; `seal-*` holds the sealer's checkpoints and receipts, ADR-013 WP-3). The image's demo users with published passwords are not created. |
| 1, 10 | OpenSearch TLS (HTTP and transport) | plaintext HTTP (security plugin off) | **FENGARDE's own CA**. The one-shot `opensearch-certs` service (`infra/opensearch/hardened-certs.sh`, keytool from the OpenSearch image) creates a CA, a node certificate (`opensearch`, `localhost`) and a super-admin client certificate before OpenSearch starts; `infra/opensearch/opensearch.hardened.yml` uses them for HTTPS and transport TLS. The image's demo installer, whose private keys ship with the plugin, is off. WS-3 (`OPENSEARCH_CA_FILE`), provisioning (curl `cacert`) and Dashboards (`verificationMode: full`) verify the certificate and the host name against the CA. Keys stay with the services that need them: the CA key in `opensearch-tls-ca` (certs service only), the node and admin keys in `opensearch-tls` (certs service and OpenSearch), the public `ca.pem` in `opensearch-ca` for the clients. Leaf certificates last 825 days and are re-issued on a start within 30 days of expiry. |
| 1 | OpenSearch Dashboards | no login | security plugin **on**: login page, operator accounts only. Session cookies are signed with `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD` (48 random characters from `tools/hardened_env.py`), read by the mounted `infra/opensearch/opensearch_dashboards.hardened.yml`; Dashboards refuses to start when it is missing. |
| 1 | Volumes a demo run filled | n/a | refused: `hardened-volume-guard` stops the start ("Volumes from another profile" above) |
| 1, 10 | Grafana (observability profile) | `admin`/`admin` | a start-up guard refuses an empty, `admin` or shorter-than-12 password; anonymous access and sign-up off |
| 2 | Console login (C1) | none: no RBAC store | **on**: `FENGARDE_RBAC_DB` in the persistent ws3 volume, first admin from `FENGARDE_ADMIN_PASSWORD` (required); the console shows its login page and the session cookie is `Secure` (`FENGARDE_COOKIE_SECURE`). TOTP is required for admins (`FENGARDE_REQUIRE_ADMIN_MFA`): an admin without it gets an enrolment-only session. |
| 2 | Prod start-up gate | not armed | `FENGARDE_PROFILE=prod` on all nine gated services |
| 2 | Redis `AUTH` | off | required, one user and password per service with only the rights it needs ([redis-users.md](redis-users.md)), and Redis is not published |
| 2 | HTTP ingest (WS-1) | listener refuses to start without a token | `FENGARDE_INGEST_TOKEN` required (`:?`); reached only through `https://ingest.internal` |
| 2, 5 | Sender ids on the bus (ADR-012 S2) | per-sender tokens need `FENGARDE_SENDER_AUTH_KEY`, empty by default | `FENGARDE_SENDER_AUTH_KEY` required (`:?`, 48 random characters, letter or digit first), passed to ws1 and ws2-normalization only: ws1 signs each per-sender id, ws2 copies it only with a valid signature |
| 2 | Client-certificate ingest (ADR-012 S2-M) | off | off; `make up-hardened MTLS=1` adds ws1's HTTPS (8555) and syslog-over-TLS (6514) listeners, loopback unless `FENGARDE_MTLS_BIND`, a client certificate from the operator's client CA required (row `client-cert-ingest`) |
| 2 | Inventory API (WS-6) | no key, no users | `FENGARDE_API_KEY` required, pepper set; a console login reads the devices of its own customer, WS-6 asks WS-3 who it is (ADR-014; also in the base profile once RBAC is on) |
| 3 | Rule files are executed | operator responsibility | unchanged (operator responsibility) |
| 4 | Demo credentials | the demo has defaults | no default credential anywhere; secrets come from `infra/hardened.env` (git-ignored) |
| 5 | Syslog UDP (unauthenticated) | all interfaces | loopback; `FENGARDE_SYSLOG_BIND` puts it on a management segment you choose. Authenticated ingest is HTTPS via `https://ingest.internal` with `FENGARDE_INGEST_TOKEN`. |
| 6 | LLM triage prompt injection | advisory | unchanged (advisory by design) |
| 7 | Triage API (WS-3) | unauthenticated | session or `FENGARDE_API_KEY`; not published, reached through the console only |
| 8 | Ingest spool in cleartext | off | off; the check flags it if you enable it |
| 9 | Webhooks | none configured | unchanged (operator configuration) |
| 10 | API key pepper | empty | required (`FENGARDE_API_KEY_PEPPER`) |
| 10 | TLS | none | Caddy at the edge (`tls internal`); console and HTTP ingest are reachable only through it. Inside the compose network, OpenSearch speaks HTTPS with FENGARDE's own CA (row above); the rest of the internal traffic is plaintext (Known limits). |
| 11 | `/metrics` endpoints | open by design | unchanged: open by design, compose network only (ACCEPTED) |
| 12 | Modbus change ticket | unvalidated | unchanged (no ticketing system to check against) |
| 13 | Reconstructed lineage state (WS-4) | bounded, fair-share eviction per sender, nothing reserved | unchanged; per-sender tokens make each collector its own fair-share sender, and `FENGARDE_LINEAGE_RESERVED_HOSTS` reserves slots for the ones that ship many hosts |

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
`--observability`) and the hardened profile none, and no LIMIT line (`spool-cleartext` appears once you
enable an ingest spool).

It reads configuration, not a running stack. It tells you what a fresh install of these files
exposes, not what is listening right now; a port you published by hand outside these files is not
in it. The files are the repository's own: an override file you add with another `-f` is not read, so
a port or a variable set there (WS-1's developer switch `FENGARDE_INGEST_DEV_LOOPBACK`, say) is not
reported.

## Rotating secrets: `make rotate-hardened`

```sh
make rotate-hardened ROTATE_ARGS=--dry-run                      # list what would change
make rotate-hardened                                            # rotate the default set
make rotate-hardened ROTATE_ARGS="--only FENGARDE_INGEST_TOKEN" # one secret (update your shippers too)
```

`tools/rotate_hardened.py` works on the running stack. The three OpenSearch users (`admin`,
`kibanaserver`, `fengarde_indexer`) are changed through the security REST API with the
super-admin client certificate, because `admin` and `kibanaserver` are reserved users that the
API refuses to change otherwise (live: the `admin` user got 403 "Resource 'kibanaserver' is
reserved"). Grafana's admin is changed through Grafana's API when Grafana runs, and skipped
otherwise. Each new password is checked by logging in with it. Only then does the env file get
the new values, and `docker compose up -d` recreates the services that were running.

Before any change it stops, with nothing done (exit 2), when a container that this `up -d` would
recreate has a fixed `container_name` already used by another compose project (the names come
from `docker compose config`, so new services are covered), and when `--no-restart` is asked for
while the OpenSearch admin password rotates (OpenSearch's healthcheck reads that password from the
container environment, which only the restart renews).

A failure before the env file is replaced is undone, or reported as uncertain; never silently
left. The undo of each change is registered before its request is sent, because a change can be
applied even when its answer is lost or its login check fails. A failed check, Ctrl-C and an
unexpected error (docker missing, a malformed answer) all run the undos, and an error inside one
undo does not skip the others. Each undo first logs in with the old value, sends the old value
again only if that fails, and then checks that the old value logs in. When every undo is checked,
the tool removes `infra/hardened.env.rotating` and says "rolled back" (exit 1). When an undo cannot
be checked (the service stopped answering, an undo raised an error, or a second Ctrl-C stopped
the undos, including one pressed while the failure line prints), it does not claim a rollback: it
prints `STATE UNCERTAIN` with the services to check and keeps `infra/hardened.env.rotating`,
possibly the only copy of a live value (exit 3). Find out which value each named service accepts,
make the env file hold it, then delete the `.rotating` file; a later run refuses to start while
that file exists and says the same. Ctrl-C is ignored while that final report prints, so it is not
cut short.

Once every change is checked, the env file follows the services instead. If replacing it fails
(a file lock on Windows, say) or is interrupted, the tool prints `STATE: the services use the NEW
values`, keeps `infra/hardened.env.rotating`, which holds those values, and exits 3: move it over the
env file and run the printed `up -d`. Interrupted just after the replace, the env file and the
services agree and the tool says the containers were not recreated (exit 4). With only
environment keys (nothing changed in a service), a failed replace changes nothing (exit 1).

Only a process that is killed outright (no chance to undo or report) leaves the state unchecked
without one of these messages. These cases are tested with a fake stack, not live.

The undo converges on the env file, not on whatever the service held before: OpenSearch users
are set back to the env file's values, so a password that had drifted from the file (changed by
hand before the run) ends on the file's value after a rollback. Grafana's undo has to log in, so
a Grafana password that had drifted is reported as uncertain instead.

If the final `docker compose up -d` fails (exit 4), the services and the env file already agree on the new
values, but compose creates every container before it starts any, so services may be left
stopped: the tool says so and prints the command to run once the error is fixed (seen live,
below). By default it also rotates
every Redis password (and `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD` when the file has it);
`FENGARDE_API_KEY` and `FENGARDE_INGEST_TOKEN` only with `--only`, because callers outside the
stack hold them. `FENGARDE_SENDER_AUTH_KEY` is also rotated only with `--only`: there is no
old-and-new key window, so events ws1 signed with the old key that are still queued on the bus read
`asserted`, and ws1 and ws2 are recreated by one `up -d` but not at the same instant. It refuses `FENGARDE_API_KEY_PEPPER` and `FENGARDE_ADMIN_PASSWORD`. No value is
printed or put on a command line. Pass `-p NAME` if the stack runs under its own compose project
name.

## Upgrading the `fengarde_indexer` role (S7b follow-up F4)

Before S7b follow-up F4 the role's index patterns lacked `incident-graphs*` (`incidents*` does not
match it), so under this profile WS-3 could neither write incident graphs nor look them up, and
those messages were redelivered until the dead-letter cap. `hardened-entrypoint.sh` now writes the
pattern, but only on the first boot of an empty OpenSearch volume: an install made before keeps
the old role in the security index. Add the pattern there with the super-admin certificate, from
the repository root (the keystore password is read inside the container, never on a command line):

```sh
docker compose -f infra/docker-compose.yml -f infra/docker-compose.tls.yml \
  -f infra/docker-compose.hardened.yml --env-file infra/hardened.env exec -T opensearch bash -c '
T=/usr/share/opensearch/config/fengarde-tls
{ printf "cert = \"%s:%s\"\ncert-type = \"P12\"\ncacert = \"%s\"\n" "$T/admin.p12" "$(cat "$T/tls.pass")" "$T/ca.pem"; } |
curl -s -K - -X PATCH https://localhost:9200/_plugins/_security/api/roles/fengarde_indexer \
  -H "Content-Type: application/json" \
  -d "[{\"op\":\"add\",\"path\":\"/index_permissions/0/index_patterns/-\",\"value\":\"incident-graphs*\"}]"'
```

The `add` appends `incident-graphs*` to the first permission block and keeps every pattern already
there, including any an operator added. Run it once: a second run appends a duplicate (harmless).
The answer should say `"status":"OK"`. This step has not been rehearsed on a live cluster.
`tools/test_ism_coverage.py` (in the gate) pins the role's pattern list, refuses a catch-all or
system-index pattern, and fails when an index WS-3 writes matches none of the role's patterns.

**Second pattern, `incident-members-*` (since 2026-12-24).** An install whose volume is older than that needs it the
same way: run the command above with `incident-members-*` as the value, before the new ws3 starts. If the step was skipped:

- OpenSearch refuses every record (403). Everything else is indexed as before, and the container stays healthy.
- The records wait on the bus until the pattern is there, and the stream `incident.members` grows in Redis. ws3 logs an
  error once a minute, `/ready` answers 503 after 60 seconds and names `incident.members`, and
  `incident.members.waiting_s` on `/metrics` rises. **The incident shows no sign of it:** it still reads
  `members_recorded: true`, because ws8 sent the records and does not learn that they were refused.
- To repair it, add the pattern. ws3 then stores what waited, by itself.
- Correction (2026-12-25): this page said that the records go to `incident.members.deadletter` after an hour. That
  happens only to a record that is refused while others get through (`docs/guides/upgrade.md`, "Incident member
  records"). Seen live with a write block, which answers 403 as well, not with the missing pattern
  (`docs/reports/incident-members-live-2026-12-25.md`).

## Known limits

The check prints a LIMIT line only for an enabled ingest spool (`spool-cleartext`), not for these.

- **MFA is enforced for admins only.** Analyst and read-only accounts keep TOTP as an opt-in.
- **The first enrolment trusts the password.** Until an admin has enrolled, or after a full admin
  resets their TOTP, the password alone lets someone log in and enrol: whoever verifies first owns
  the second factor, and the other party's sessions end. Enrol right after the install and after
  creating or resetting each admin, and check the audit trail for `mfa_verify_success`.
- **Code guesses have two budgets.** Wrong codes at login count per user name, and wrong codes at
  enable or verify count per account in a separate namespace. Someone holding the password
  therefore gets two lockout windows' worth of guesses (5 + 5 in 5 minutes), still far from the
  million codes per step.
- **The machine key has no second factor.** `FENGARDE_API_KEY` (in `infra/hardened.env`) passes
  `/auth/check-admin`, so it reaches `/api/ops/*` and the Prometheus routes. Whoever can read the
  env file holds a credential that MFA does not cover.
- **Other internal traffic is plaintext.** OpenSearch now uses TLS inside the compose network,
  but the Redis bus (AUTH, no TLS), nginx to WS-3 and WS-6, WS-3 to WS-6, and WS-6 to WS-3
  (carries the login cookie, as nginx does) do not. Of these only WS-6 is
  published, on `127.0.0.1:8000`; anyone who can join the compose network can read that traffic.
  Follow-up: TLS for the bus and the internal HTTP hops.
- **Anyone with Docker access on the host reads every secret.** The secrets are container
  environment variables (`docker inspect`, `docker compose config`), and the OpenSearch CA key is
  a file in a Docker volume (`opensearch-tls-ca`), next to `ca.pass`, the password that unlocks
  it: only the one-shot certificate job mounts that volume, so the pass file adds no protection
  beyond the volume's. Docker access is root-equivalent on the host anyway; keep it to the
  operators who already read `infra/hardened.env`. The volumes hold the data unencrypted. Leaf
  certificates are re-issued only when the stack starts within 30 days of their expiry (825
  days); a stack that runs for more than two years without a restart will need one. The six TLS files are replaced one at a time, not as one
  atomic step; `set.sha256`, written after the last, marks a complete set, and a start that finds
  a mix re-issues them all. To replace the CA itself, stop the stack and remove the three
  `opensearch-tls*`/`opensearch-ca` volumes; the next start makes a new CA.
- **Only one OpenSearch node is covered.** `infra/docker-compose.ha.yml` (three nodes) is not part
  of this profile and keeps its own configuration. With one node, transport TLS hostname
  verification is off (`enforce_hostname_verification: false`); nodes are still authenticated by
  the FENGARDE CA and the pinned `nodes_dn`. A multi-node version would need it on.
- **A new env file does not change stored passwords; `make rotate-hardened` does.** OpenSearch
  copies its users into the security index on the first start of an empty `os-data` volume, and
  Grafana keeps its admin password in `grafana-data`, so editing `infra/hardened.env` alone
  changes nothing there. Use `make rotate-hardened` ("Rotating secrets" above). It does not
  rotate the API key pepper, the console users (change those in the console) or the TLS CA, and
  the services see 401 from OpenSearch for the minute the restart takes.
- **The demo does not refuse hardened volumes.** `make up` (demo) on volumes the hardened profile
  created starts OpenSearch with its security plugin off on the hardened data, so that data is
  readable without a login on `127.0.0.1:9200` while the demo runs. The demo only marks the
  volumes, so the next hardened start refuses them. Use a separate compose project for demos on a
  host with a hardened install.
- **Without a marker, the volume guard checks for known data files only.** It recognises the
  first-start files listed in "Volumes from another profile", in those seven volumes and the sealer's second copy. A volume
  holding only other files (for example `tenants-config` or `ws1-spool` recreated on their own)
  passes as fresh. Any demo start writes the `demo` marker, so this matters only when
  `hardened-profile-state` was deleted separately.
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
- **Per-sender token rotation is proven live once, by hand, not in CI.** `make rotate-hardened` rotates
  one sender in two runs (`--rotate-sender`, then `--finish-sender`, above), never as part of the
  default set, because the shipper must switch in between. Tested with a fake stack and the real
  renderer, and run once on a live stack on 2026-12-11 (`docs/reports/live-checks-2026-12-11.md`); the refusal
  paths are tested with the fake stack only. The default rotation still leaves sender tokens alone.
- **The renderer's stopped container keeps the tokens in its environment**, like every secret in
  this profile ("Anyone with Docker access on the host reads every secret"): `docker inspect
  siem-ingest-sender-tokens` shows them. ws1 and every other container do not have them.
- **The sender-auth key comes with the tokens.** `FENGARDE_SENDER_AUTH_KEY` (ADR-012 S2) is generated by
  `tools/hardened_env.py` and required by this override for ws1 and ws2-normalization only: ws1 signs each
  per-sender id, ws2 copies it only with a valid signature. Per-sender tokens without it in ws1, or without
  the same value in ws2, are an OPEN line in `check_open_surfaces.py` (row `sender-auth-integrity`), so
  `make up-hardened` refuses first.
- **Upgrading an existing `infra/hardened.env` (2026-12-04).** A file written before this change has
  no `FENGARDE_SENDER_AUTH_KEY`, so the profile refuses to render. `hardened_env.py` never
  overwrites, so add the line yourself, for example
  `echo "FENGARDE_SENDER_AUTH_KEY=$(openssl rand -hex 24)" >> infra/hardened.env` (48 hex characters).
  Nothing is stored with it: the next start uses it.
- **Upgrading an existing `infra/hardened.env` (2026-12-25).** Every service now has its own Redis user. A file from before
  has no passwords for them, so the profile refuses to render and names the first missing one. Run
  `python tools/hardened_env.py --redis-users infra/hardened.env`, build the images, then `make up-hardened`
  ([redis-users.md](redis-users.md), "Update an existing installation").
- **Grafana is guarded at start-up, not by compose.** See "Start" for why.
- **The live boot runs in CI, on Linux only.** CI job `hardened-boot` boots the profile on every PR
  (ubuntu-latest, fresh volumes, secrets generated for the run) and checks it from outside with
  `tools/hardened_live_check.py` (see "Live check"). It does not cover what the hand runs below
  also checked: the Dashboards login itself (CI checks only that anonymous access gets 401), the
  Grafana guard, the RBAC store surviving a ws3 restart, and Docker Desktop on Windows.

## Live runs (by hand, Docker Desktop on Windows 11, Compose 5.1)

Two runs on 2026-12-02 and more on 2026-12-03 and 2026-12-04, all by hand, before CI job
`hardened-boot` existed. The first ones started on a fresh set of volumes; later runs per S3b
item say which volumes they used.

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

### S3b items d and e: own TLS certificates and rotation (2026-12-03)

One compose project on a fresh set of volumes, used for three passes in a row. The compose files
and the tool are the ones in this branch; the failed-restart message was improved after pass 2.

- **Boot (pass 1)**: `up -d` exited 0 after 284 s; `opensearch-certs` and provisioning exited 0;
  OpenSearch, ws3 and the console healthy.
- **TLS**: plain HTTP to OpenSearch inside its container got no answer (curl exit 52); no demo
  certificate file in `config/` and no sign of the demo installer in the log. The security
  plugin's certificate list showed `CN=opensearch,OU=FENGARDE` issued by
  `CN=FENGARDE OpenSearch CA` for both HTTP and transport. From the ws3 container, a TLS 1.3
  connection to `opensearch:9200` verified with the FENGARDE CA and failed with the system store
  (`CERTIFICATE_VERIFY_FAILED`); ws3 logged no TLS errors. Dashboards reported green over its
  verified connection and logged no TLS errors.
- **Rotation 1 (Grafana not running)**: dry run listed the plan; the real run skipped Grafana with
  its message, changed and checked the three OpenSearch passwords, replaced 5 values in the env
  file and recreated the containers; exit 0 after 181 s. Each OpenSearch user then got 200 with
  the new password and 401 with the old one; Redis refused the old password; Dashboards green.
  `down` (no `-v`) left no container.
- **Pass 2**: Grafana started with its env password (200); WS-3's own `OpenSearchStore` (https,
  `fengarde_indexer`, the CA file) indexed a document and read it back.
- **Rotation 2 (Grafana running)**: the three OpenSearch passwords and the Grafana admin password
  changed and checked, 6 values replaced in the env file. The final `docker compose up -d`
  failed: an unrelated stopped container from another compose project held the
  `siem-prometheus` name. Compose had already recreated the other containers but not started
  them, so the stack was down. The tool exited 1; its message then only said "run it again",
  which is why it now says services may be stopped, prints compose's error and the command.
- **Pass 3 (restart by hand)**: `up -d` exited 0 (Grafana started with `--no-deps`, Prometheus
  left out). Each OpenSearch user and Grafana `admin`: new password 200, old 401; the Grafana
  start-up guard passed with the new value; WS-3's `OpenSearchStore` indexed and read back a
  document as `fengarde_indexer`; Redis refused the old password and accepted the new one; the
  certificate job found its files current and issued nothing; ws3 logged no 401. Dashboards
  green (checked by the pass-2 script, whose remaining checks ran once pass 3 had restarted the
  stack). `down` (no `-v`) left no container.

### Review fixes for #262 (2026-12-03)

A new compose project on fresh volumes, with the tool at commit 8f1297e6:

- **Boot**: `up -d` exited 0 after 157 s; the certificate job exited 0; OpenSearch healthy;
  provisioning ran.
- **Rotation**: the default set without Grafana (skipped with its message): three OpenSearch
  passwords changed and checked, 4 values replaced, containers recreated, exit 0 after 168 s;
  OpenSearch healthy again afterwards.
- **Audit log**: `security-auditlog-*` held 20 documents (17 `INDEX_EVENT`, 2 `FAILED_LOGIN`,
  1 `COMPLIANCE_INTERNAL_CONFIG_WRITE`). Only the compliance document mentions `internalusers`.
  None of the 20 holds an old or a new OpenSearch password in plain text, and none holds a
  password hash.
- **Preflight against real Docker** (`clashes()`, nothing started): in a new project with Grafana
  running it reports `siem-prometheus (compose project 'infra')`, the clash that stopped rotation
  2 above. In project `infra`, or without Grafana, it reports nothing.
- `down` (no `-v`) left no container.

The rollback paths (R1-R3, Ctrl-C and unexpected errors, an error inside an undo, STATE UNCERTAIN) are
tested with the fake stack only.

Not covered: the env file's mode on Windows (it showed 644; S3b item f), certificate renewal
against a real clock (the 30-day window was tested by forcing it on throwaway volumes), and a
multi-node cluster.

These runs were made on each branch before #256 and #262 met: the merged profile (volume guard
and FENGARDE's own OpenSearch TLS together) has not been booted by hand yet.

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

## Live check

`tools/hardened_live_check.py` checks a running hardened stack from outside: every service healthy
and no demo feeder; compose refuses to render without `FENGARDE_ADMIN_PASSWORD` or
`FENGARDE_INGEST_TOKEN`; OpenSearch 401 for anonymous and the demo credentials, 200 for the three
FENGARDE users, WS-3 configured as `fengarde_indexer`; console, OpenSearch, Redis, HTTP ingest and
syslog TCP not reachable from the host, Dashboards and the inventory API 401 anonymous; the console
over `https://siem.internal` only with Caddy's root, 401 anonymous and for a wrong password, admin
login 200 with an `HttpOnly`, `SameSite=Strict`, `Secure` cookie; HTTP ingest over
`https://ingest.internal` 401 without or with a wrong token, 200 with the right one, and that event
indexed in `events-*`. When the env file lists senders (S3b item h): ws1's tokens file owned
`10001:999`, mode `0400`, one line per token (one per sender unless a rotation is in progress); no token list in ws1's environment; of the project's
containers only `ingest-sender-tokens` holds a token (`docker inspect`); the first sender's token
200 and its event indexed with `siem.sender.auth.id` set to that sender; shared-token events
without a sender id. Revoking needs a restart and stays a hand-run item. Secrets go to curl on
stdin, never on a command line. Exit 0 all passed, 1 a check failed, 2 the stack is not up. CI job
`hardened-boot` issues two senders (`--add-sender ci-fw-01`, `ci-fw-02`, each token masked in the
log) and runs it on fresh volumes on every PR;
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
CA=/usr/share/opensearch/config/fengarde-tls/ca.pem
docker exec siem-store curl -s -o /dev/null -w '%{http_code}\n' http://localhost:9200/                    # 000: HTTPS only
docker exec siem-store curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA https://localhost:9200/     # 401
docker exec siem-store curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA -u "readall:readall" https://localhost:9200/   # 401
printf 'user = "admin:%s"\n' "$OPENSEARCH_ADMIN_PASSWORD" | docker exec -i siem-store curl -s --cacert $CA -K - https://localhost:9200/_cat/indices   # FENGARDE indices
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/        # 000: the console is not published
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9200/        # 000: OpenSearch is not published
curl --cacert fengarde-root.crt --resolve siem.internal:443:127.0.0.1 -s -o /dev/null \
  -w '%{http_code}\n' https://siem.internal/api/alerts                  # 401 until you log in
```

Export `fengarde-root.crt` as in [tls-profile.md](tls-profile.md). After `make down-hardened`, remove
`infra/hardened.env` if the run was a test.
