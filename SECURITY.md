# Security Policy

FENGARDE is a Security Information and Event Management (SIEM) tool. We take the
security of the project — and the safety of anyone running it — seriously. This
document describes the **current threat boundary** (what FENGARDE does and does not
protect against today) and **how to report a vulnerability**.

---

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report privately through GitHub: **Security → Report a vulnerability**
(<https://github.com/supermhel/fengarde/security/advisories/new>; private
vulnerability reporting is enabled on this repository). If you cannot use GitHub,
email the maintainer at `dylandjomou@yahoo.de` (the contact also listed in
[`SECURITY-INSIGHTS.yml`](SECURITY-INSIGHTS.yml)).

Conduct problems (harassment, abuse) are not vulnerabilities: report them as
described in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

Please include:

- A description of the issue and its impact.
- Steps to reproduce (a proof-of-concept rule, log line, or request is ideal).
- The affected service / file and version or commit.

**What to expect:**

- Acknowledgement of your report within a few business days.
- An initial assessment and, where applicable, a coordinated disclosure timeline.
- Credit in the release notes if you would like it.

### Where vulnerabilities are published

- **[`CHANGELOG.md`](CHANGELOG.md), under `### Security`.** This is the channel in use. It holds security fixes and
  hardening, most of them found by the project itself. Until a release, its entries wait in `changelog.d/*.security.md`.
  An entry does not always name the affected versions.
- **[GitHub Security Advisories](https://github.com/supermhel/fengarde/security/advisories).** This is the place for a
  confirmed vulnerability in a released version. **It has not been used so far:** no advisory was published when we
  looked on 2026-12-24, and this repository names no CVE or GHSA number for FENGARDE's own code.

So an empty advisories page does not mean that nothing was fixed: read the `### Security` entries when you upgrade.
There is no mailing list and no other channel.

Published limits are described in this file, in the hardened profile guide
([Known limits](docs/guides/hardened-profile.md#known-limits)) and in the document of the
feature they belong to. The [threat assessment](docs/security/threat-assessment.md) sums up the main ones for each release.

---

## Threat boundary

> **Log-author trust (2026-10-22).** The record's own timestamp and account spelling are attacker-influenced. WS-4 clamps
> the window clock to the receipt time beyond `min(600 s, window/2)` (`FENGARDE_WINDOW_TIME_SOURCE`, default `clamp`; replay
> and backfill must use `event`). Account identity is folded only through an explicit per-tenant alias map that **operators
> must configure** (`contracts/identity_aliases.yaml`): without it `DOMAIN\name` and `name@upn` remain distinct accounts.
> See `contracts/identity-aliases.md`.

FENGARDE is a **local, single-host development and demonstration stack**. It is
**not** hardened for production or internet exposure. Sections below carry the
milestone that introduced them (v0.1 network boundary → v0.4 opt-in shared-secret
auth → M4 multi-tenancy + RBAC + webhooks + plugins) — each section's own
label is the accurate version marker; don't infer an overall repo version from
this file's title. Understand these boundaries before running it:

> **Demo vs. hardened profile (S3, 2026-12-02).** The sections below describe the
> **demo profile** (`make up`, the base `infra/docker-compose.yml`), which keeps
> these surfaces open for a zero-friction trial on synthetic data. For anything
> else use the **hardened profile** (`make up-hardened`): Caddy TLS edge, console
> login, OpenSearch and Dashboards security on, prod start-up gate, Redis and
> OpenSearch unpublished, syslog UDP on loopback, Grafana refusing `admin`/`admin`.
> [docs/guides/hardened-profile.md](docs/guides/hardened-profile.md) maps every section below to
> what that profile changes, and `python tools/check_open_surfaces.py` lists the
> open surfaces of either profile before you start it.

### 1. Localhost / Compose-network only — not internet-exposed

All v0.1 services are intended to run on `localhost` or inside the Docker Compose
network on a trusted machine. They are **not** designed to be reachable from the
public internet or an untrusted network.

- Do **not** expose the published ports (`6379`, `9200`, `5601`, `8000`, `8080`)
  to untrusted networks. As of v0.4, these ports (and `5515`, `8554`, and
  `9090`/`3000`/`8081` with the `observability` profile) are bound to
  `127.0.0.1` in `infra/docker-compose.yml` by default — rebinding
  them to `0.0.0.0` is a deliberate choice you're making, not an accident.
- **One port is open on all interfaces in the demo profile: syslog UDP `5514`**
  (`5514:5514/udp` on `ws1-collectors`), and it has no authentication (§5). Block
  it with a firewall on an untrusted network; the hardened profile binds it to
  loopback.
- The bundled OpenSearch runs with its security plugin **disabled** for
  zero-friction local development (`DISABLE_SECURITY_PLUGIN=true` in
  `infra/docker-compose.yml`). It must not be exposed beyond the local host.
- **Grafana** (opt-in `observability` profile, loopback-bound `127.0.0.1:3000`)
  ships with a default `admin`/`admin` credential
  (`GF_SECURITY_ADMIN_PASSWORD=admin` in `infra/docker-compose.yml`). Change it
  before enabling the profile on any host where port 3000 is reachable beyond
  localhost — it is protected only by the loopback binding, not by any auth
  beyond that default password.

### 2. Authentication is opt-in (v0.4+), layered up to real RBAC in M4.2

v0.1/v0.2/v0.3 shipped with **no authentication at all** — anyone who could
reach a port could call its API. v0.4 added a minimal, honest, **opt-in**
shared-secret layer; M4.2 adds a second, independent opt-in layer
with actual per-user identity and roles:

- **`FENGARDE_API_KEY`** — a shared secret checked via `X-Api-Key` on the WS-3
  triage API (`services/shared/authz.py`). **Unset (default) = every request
  allowed**, with one warning logged at service start
  (`"auth disabled: FENGARDE_API_KEY not set"`). Set it and every write/read on
  that API requires the matching header or, with RBAC on, a session.
  The WS-6 inventory API checks `X-Api-Key` against its own store of hashed,
  per-tenant keys (`services/ws6-inventory/keystore.py`): `FENGARDE_API_KEY` and
  `FENGARDE_API_KEYS` only seed that store, `manage_keys.py` adds and revokes
  keys, and an empty store allows every request, also with a warning.
  The dashboard's nginx never sends a key to the browser (WP-6.1): browsers use
  RBAC sessions, the key is for machine clients. For the inventory route it adds
  a server-side key itself (see "Inventory route" below).
- **The tenant allow-list is not an API control.** WS-3, WS-4 and WS-6 apply a configured list
  (`FENGARDE_TENANTS` or `allowed-tenants.txt`) to bus messages. The writes of the WS-3 triage API and
  WS-6's `POST /assets/upsert` are not checked against it: which tenant a request may write is decided
  by its key or session.
- **`FENGARDE_RBAC_DB`** (M4.2) — a SQLite file path. Unset (default) =
  the WS-3 triage/report endpoints stay exactly the pre-M4.2 API-key-only
  behavior; `/auth/login`, `/auth/logout`, `/auth/me` don't even exist. Set
  it and: real per-user accounts (`services/shared/users.py`, passwords
  hashed with `hashlib.scrypt` — stdlib, no new dependency — salted,
  constant-time verified), a role per user (`read_only` < `analyst` <
  `admin`, `services/shared/rbac.py`), a tenant per user (M4.1's
  `tenant_id` — a non-admin user can only reach their OWN tenant's alerts;
  cross-tenant requests get 404, never 403, so they don't confirm the
  resource exists), session cookies (`HttpOnly`, `SameSite=Strict`, 8h TTL,
  kept in the WS-3 process by default — a restart then logs everyone out; with
  `FENGARDE_SESSION_BACKEND=redis` (below) they are kept in Redis and shared
  by the replicas), and per-username login rate limiting (5 failures / 5 min lockout,
  `services/shared/rbac.py::LoginRateLimiter`; wrong TOTP codes count as failures; the count is in memory, so
  a locked-out user waits out the 5 minutes or an operator restarts ws3). First boot with an empty
  user DB creates one `admin` account **only if** the operator supplies
  `FENGARDE_ADMIN_PASSWORD` (read once at first boot; unset it afterwards) or,
  with `FENGARDE_PROFILE=prod`, names a `FENGARDE_FIRST_BOOT_FILE`. In that
  second case the service generates a password and writes it in plaintext to
  that file (mode 0600): change the password after the first login, then delete
  the file. Otherwise it never generates or stores a plaintext credential, only
  the scrypt hash reaches disk; it never logs one, and there is no `admin/admin`
  or any other default credential, ever. Neither set + empty store = fail-closed
  (nobody can log in) with a loud startup warning. See
  `services/ws3-indexer/test_rbac_api.py` for the full behavior proven over
  real HTTP.
- **`FENGARDE_SESSION_SECRET`** — required when `FENGARDE_SESSION_BACKEND=redis`
  (multi-replica session sharing, `services/shared/sessions.py`).
  `RedisSessionStore` HMAC-signs every session row it writes and rejects any
  row it reads back without a valid signature — so a process that can write
  to Redis directly (but doesn't hold this secret) cannot forge an
  authenticated session. The signature covers the row's key, so a signed row
  counts only for its own session, and that key holds the SHA-256 of the
  session token, never the token: reading Redis gives no usable session.
  Unset = `RedisSessionStore` **refuses to start**
  (fail loud, not a silent unsigned fallback); the default `memory` session
  backend does not need it. Generate a high-entropy value and keep it
  identical across every replica sharing the Redis session store — a
  mismatched secret across replicas makes every replica reject every other
  replica's sessions as forged.
- **MFA/TOTP** (`services/shared/mfa.py`, opt-in per user) — stdlib-only
  RFC 6238. `POST /auth/mfa/enable` provisions a secret (pending), `POST
  /auth/mfa/verify` confirms a code to activate it; once active, `/auth/login`
  requires a valid `totp_code`. Both MFA-config routes require the ACTING
  user's own current password in the request body, even though a valid
  session cookie is already presented — a stolen session cookie alone cannot
  disarm or re-provision an account's MFA. While TOTP is active,
  re-provisioning (which resets `totp_active` to 0 until the new code
  verifies) needs a current code for one's own account, or an explicit
  `"reset": true` by an admin for another account; both end the target's
  other sessions. Wrong enrolment codes are locked out per account. Rate-limited per username in a
  namespace separate from login lockout, and every attempt (success or
  failure) is written to the audit log below. `FENGARDE_REQUIRE_ADMIN_MFA=true`
  (set by the hardened profile) makes it mandatory for admins: an admin
  without active TOTP gets a session that can only enrol, and every other
  request, the nginx auth gates included, answers 403 until a code is verified.
  The second factor is recorded per session (a login with a code, or the
  session that verified the enrolment); a password-only session is never
  upgraded, and verifying ends the account's other sessions.
- **Admin audit log** (`services/ws3-indexer/audit.py`, always on when RBAC is
  enabled) — append-only JSONL, capacity-capped (oldest entries tail-trimmed,
  never rewritten in place), fail-open (a write failure is swallowed and
  logged, never breaks the request it's auditing). Records login
  success/failure, triage updates, and report generation. `GET /audit`
  requires the `admin` role. The Compose stack writes it to the named volume
  `ws3-indexer-data` (`FENGARDE_AUDIT_LOG=/app/ws3-indexer/data/audit.jsonl`),
  so it survives a new container, but `make down` deletes it. Without that
  setting the default is a path inside the container's own tree, which is lost
  with the container. Because of the cap, treat it as operational trail, not a
  durable compliance record.
- **Dashboard basic-auth** — opt-in via the `infra/docker-compose.auth.yml`
  override (nginx `auth_basic` + htpasswd). The main compose file ships this
  **off by default** so `docker compose up` stays zero-prerequisite.
- **Redis `AUTH`** — opt-in via `REDIS_PASSWORD`; unset = no password,
  matching prior behavior. When set, each service logs in as its own Redis
  user, which may use only the streams, key prefixes and commands it needs
  (`tools/redis_rights.py`); the `default` user is off, and a missing or
  shared password stops the start. No service may send Redis a Lua script of its
  own. A service can still fill its own streams, empty them (`XADD` with a length
  limit) or block them with the highest entry id until the operator repairs it. Rights, update steps and limits:
  [docs/guides/redis-users.md](docs/guides/redis-users.md).
- **Ingest sender identity** (ADR-012 S2, S2-M) — opt-in, ws1 only. A
  per-sender HTTP ingest token (`FENGARDE_INGEST_SENDER_TOKENS_FILE`) or, with
  the `infra/docker-compose.mtls.yml` overlay, a TLS client certificate that
  ws1 verifies itself against the operator's client CA (HTTPS on 8555, syslog
  over TLS on 6514; strict X.509 checks, `clientAuth` usage, optional CRL read
  at start) names the sender. ws1 signs the id onto the bus
  (`FENGARDE_SENDER_AUTH_KEY`), ws2 keeps it only with a valid signature, and
  only such an id makes a causal key `observed`. The certificate's subject CN
  is the id, so the client CA must issue sender certificates only. Revocation
  takes a CRL update and a ws1 restart; OCSP is not built.
- **OpenSearch's security plugin stays disabled in the demo profile** (see §1);
  the mitigation there is the network boundary (`127.0.0.1`-bound ports, never
  publish beyond localhost). The hardened profile turns it on with operator
  passwords and its own WS-3 user (docs/guides/hardened-profile.md).

**What M4.2's RBAC does NOT give you:** TLS anywhere (see
`docs/guides/deployment.md` for a reverse-proxy example), protection for
OpenSearch/Dashboards/the syslog listener (network boundary only),
session sharing between replicas by default (sessions live in
the WS-3 process; several replicas need `FENGARDE_SESSION_BACKEND=redis` and
`FENGARDE_SESSION_SECRET`, above; CI tests that session store against a real
Redis, `services/shared/test_sessions.py`), or
users of its own in WS-6 (it asks WS-3 who is logged in, see "Inventory route"
below). If you need
TLS or don't yet need real per-user accounts, `FENGARDE_API_KEY` behind a
reverse proxy/VPN you control remains the right minimum for a trusted LAN.

### 3. Rule files are executed by the detection engine — only run trusted rules

The detection engine (WS-4) loads and evaluates **rule files** from
`contracts/rules/`. Rule conditions are part of the engine's evaluation path.
**Treat rule files like code:** only load rules you have written or reviewed and
trust. Do not run rule files from untrusted sources. When accepting a community
rule via a pull request, review its `condition` and fields as carefully as you
would review code.

### 4. Demo credentials must not leak

The local stack is configured for convenience, not secrecy. Never commit a real
`.env`, real credentials, or production secrets to the repository. Default/demo
credentials must never be reachable from outside the Compose network.

### 5. Syslog UDP ingestion is unauthenticated — keep it on a trusted segment

v0.2 adds a real syslog UDP listener in WS-1 (`SYSLOG_UDP_PORT`, default `5514`).
Syslog over UDP is **inherently unauthenticated and spoofable** — there is no
sender verification. Anyone who can reach the port can inject arbitrary log lines,
which become events in the pipeline (event spoofing / detection poisoning / noise).
Bind it only to a trusted network segment or management VLAN; do not expose it to
untrusted networks. This is a property of the syslog protocol, not a bug.
The plain TCP listener (`SYSLOG_TCP_PORT`) has no sender verification either.
Where a sender must be identified, use syslog over TLS with a client
certificate (opt-in overlay `infra/docker-compose.mtls.yml`, port 6514,
`docs/guides/hardened-profile.md`): ws1 then names the sender by its verified
certificate, never by its source address.

### 6. LLM triage (WS-5) is advisory and prompt-injectable

v0.2 wires WS-5 to a local LLM (Ollama). Normalized event content — which can
include attacker-controlled log fields — is placed into the triage prompt, so a
crafted log line can attempt **prompt injection** to skew the model's verdict.
Two things bound the blast radius: (a) the verdict is **advisory** — it annotates
an alert that detection **already** raised; it does not gate or suppress detection;
and (b) model output is coerced to a fixed enum (`verdict`/`level`) with a safe
default, so malformed/hostile output cannot inject arbitrary data downstream.
Point `OLLAMA_URL` only at a local/trusted model; treat the triage summary as an
untrusted hint, not ground truth.

### 7. Triage API (WS-3) is an unauthenticated write surface

v0.3 adds a triage HTTP API in WS-3 (`TRIAGE_PORT`, default `8013`): `POST
/alerts/{id}/triage` sets a status + analyst note on any alert. Unless you enable the opt-in
API key / RBAC session auth (see section 2), it has **no authentication** (see the out-of-scope list) — anyone who can
reach the port can set/clear the triage state of any alert (tamper with an
investigation, clear a note, mark a real alert `false_positive`). Blast radius is
bounded: it touches only the additive `triage` field (never the alert's detection
fields), body size and note length are capped, status is enum-validated, the
handler thread never crashes on malformed input, and concurrent writes to one
alert are serialized against lost updates within a single replica. Keep the port
on the Compose/management network only — the dashboard reaches it
container-to-container; do **not** publish it to untrusted networks. Concurrent
writes are protected at two layers: an in-process lock (single replica) plus
OpenSearch **optimistic concurrency** (`if_seq_no`/`if_primary_term` CAS with
bounded retry, surfacing exhaustion as an honest 409) for writers the lock can't
see — another ws3 replica against a shared cluster. The CAS wire format is
unit-tested against a fake transport, and has been **proven live** (2026-08-11,
`test_opensearch_cas_concurrency_live.py`, 8 real threads racing a real 3-node
cluster, sensitivity-verified: deliberately breaking the CAS lost 7/8 writes,
confirming the test actually measures concurrency control) — wired into CI's
`opensearch-integration` job since 2026-08-21 so this can't go stale again.

### 8. On-disk spool (WS-1 B2) stores raw events in cleartext

The opt-in, size-capped backpressure spool (`SYSLOG_SPOOL_PATH`, off by default)
writes shed/undelivered raw syslog events to a local JSONL file, which can contain
sensitive log content in cleartext. When you enable it, place the spool on a volume
with restrictive filesystem permissions (not world-readable) and a retention
policy; it is a local buffer, not an audit store.

### 9. Outbound alert webhooks (M4.4) send alert content to operator-configured URLs

Opt-in via `contracts/webhooks/*.yml` (ships empty — no files, no outbound
requests, ever); see `docs/guides/webhooks.md` and `contracts/webhooks/README.md`.
Each configured webhook POSTs matching alert documents — which can contain
attacker-influenced fields (source IPs, usernames, rule titles built from log
content) — to a URL an **operator**, not an attacker, configures in a file
that ships to disk, never derived from event content itself. This is a data
egress path you are opting into, same posture as WS-5's outbound LLM calls
(§6): only point a webhook at a destination you trust with your alert data.

- **Authenticity, not confidentiality**: deliveries are HMAC-SHA256 signed
  (`X-Fengarde-Signature-256`, verified with `hmac.compare_digest`) so a
  receiver can confirm a request actually came from this deployment and
  wasn't tampered with in transit — but the body itself is **not**
  encrypted beyond whatever TLS the `url` scheme provides. Use `https://`
  URLs; `http://` is accepted but sends alert content in cleartext. A webhook
  whose host is or resolves to a private, loopback or link-local address is
  skipped with a warning when the config is loaded, so a receiver on the same
  host or Compose network does not work.
- **Secret handling**: `secret_env` in a webhook config names an environment
  variable, never the secret itself — `contracts/webhooks/*.yml` stays safe
  to commit (§4). An unset secret env var fails that one webhook closed
  (never sends an unsigned request); it does not affect other configured
  webhooks.
- **No SSRF surface from event content**: the destination URL comes only
  from the operator-authored config file, never from a field on the alert
  or the triggering event — a malicious log line cannot redirect a webhook
  to an attacker-chosen internal address.
- **At-least-once, not exactly-once**: bounded retries on connection errors
  and 5xx (never on 4xx) mean a rare duplicate delivery is possible;
  receivers should dedup on `X-Fengarde-Delivery-Id`. There is no
  dead-letter queue for exhausted webhook retries yet (unlike the bus's own
  DLQ) — a receiver down for an extended outage silently misses alerts
  fired during that window.

---

### 10. API key pepper defaults empty (defense-in-depth inactive without it)

`FENGARDE_API_KEY_PEPPER` (WS-6 keystore, `services/ws6-inventory/keystore.py`)
defaults to an **empty** byte string. When unset, API keys are HMAC-SHA256-hashed
with an empty key, so a leak of the keys table alone lets an attacker test guesses
offline. Keys that `manage_keys.py` generates are 256-bit random values and cannot
be guessed that way; a short key you chose yourself (`FENGARDE_API_KEY`) can. The
pepper's purpose (protecting against a DB-only leak *without* also leaking the
pepper) is **inactive**. A startup
warning is logged. **Set `FENGARDE_API_KEY_PEPPER` to a high-entropy random
value for production deployments.** Note the trade-off aired in `SSOT.md`:
rotating the pepper invalidates all provisioned keys by design (now detected and
announced via a pepper canary, but re-provisioning remains the recovery path).

**Related defaults worth remembering here, documented in full in their own
sections:**

- **Webhook secrets come from env vars (`contracts/webhooks/*.yml`
  `secret_env`)** — the repo never commits a secret itself; a config names an
  environment variable that must be set at deploy time (`secret_env`), and an
  unset secret makes that one webhook fail closed rather than send an unsigned
  request. See §9.
- **Grafana default credential** — the opt-in `observability` Grafana ships
  `admin`/`admin` until you change `GF_SECURITY_ADMIN_PASSWORD`; loopback-bound,
  but change it before exposing beyond localhost. See §1.
- **TLS / reverse-proxy** — no FENGARDE service serves TLS **by default**. ws1 has
  two opt-in listeners that require a client certificate (HTTPS ingest on 8555 and
  syslog over TLS on 6514, `infra/docker-compose.mtls.yml`); no other FENGARDE
  service has TLS of its own. The opt-in `infra/docker-compose.tls.yml` puts Caddy
  in front of the console and the HTTP ingest (`docs/guides/tls-profile.md`).
  Other production deployments are expected to terminate TLS at a reverse proxy (see
  `docs/guides/deployment.md` for a working nginx example) and to keep the backend
  ports on the Compose/management network. Any `http://` (including webhook
  URLs and the `OLLAMA_URL` for the AI triage backend) sends its content in
  cleartext once it leaves that network boundary.

### 11. Metrics endpoints (`/metrics`, `/metrics/prom`) are unauthenticated — accepted open surface

v0.4+ services expose a health/metrics HTTP server (`services/shared/runner.py`,
one port per service, set in its `serve(...)` call) with `/metrics` (JSON) and `/metrics/prom` (Prometheus text)
routes. **They are intentionally unauthenticated** — this is a recorded, deliberate
decision (WP-0.1-A, assertion #5, 2026-08-28), not an oversight. Why this is an
accepted surface:

- They expose **aggregate counters/gauges only** (per-service produced/dropped/shed
  counts, rule-health series like `rule_last_fired_timestamp:<id>` /
  `rule_never_fired:<id>`, flow/health metrics). WS-1 says how many syslog
  senders it tracks, the largest one's share of the events and how many hit the
  rate limit, without an address. No tenant data, no event/PII
  content, no write surface — an unauthenticated reader can learn *that* traffic
  exists and roughly *how much*, nothing about *what* it contains.
- `/ready`, on the same port and equally open, names the topics whose messages wait for a dependency, for
  how long, and the kind of failure (`OpenSearch: HTTP 503`). It never contains an address or an error text.
- The health/metrics server binds **all interfaces (`0.0.0.0`)** so `/metrics`
  and `/metrics/prom` are scrapeable from other containers on the Compose
  network (Prometheus, monitoring dashboards) — the real protection is the
  deployment topology, not the bind: keep the port reachable only on the
  Compose/internal network where Prometheus lives, and never publish it to
  untrusted networks. The payload itself is aggregate counters/gauges only —
  no tenant data and no write surface.
- **One setting widens this:** `SYSLOG_METRICS_PER_SOURCE=1` on `ws1-collectors`
  (off by default, logged as a warning at start) adds the senders' addresses to
  the JSON `/metrics`, for everyone who can reach the port. Turn it on to find a
  loud sender, then off again. While events are shed (no spool set, or a full
  one), the service's own log names a sender too.
- Authenticating it would break the intended consumption pattern: Prometheus
  scrapes `/metrics/prom` with plain HTTP, and the monitoring/rule-health
  dashboards rely on that.

The handler carries an inline `FENGARDE-OPEN-BY-DESIGN` marker, and
`tools/check_lane_coverage.py` assertion #5 recognizes that marker so the surface
counts as *covered-with-reason* (it cannot silently regress to an undocumented
open listener). If you expose the metrics port beyond a trusted network, put it
behind your reverse proxy's auth the same way as every other surface.

### 12. Modbus `changeTicketId` (`unmapped.ot.change_ticket_id`) is an unvalidated trust boundary

`services/ws2-normalization/parsers/modbus_anomaly.py` accepts an optional
`changeTicketId` on the transport ENVELOPE's `meta` channel (never from the
frame record — an attacker able to set frame bytes must never be able to forge
the downgrade; PR #80 review), mapped to
`unmapped.ot.change_ticket_id`. **This field is not validated against any
real ticketing/change-management system — there is none in this repo to
check it against.** Its presence changes which rule fires:

- Without it: `contracts/rules/ot_modbus_unauthorized_write.yml` fires —
  `level: high`, `score_weight: 75`.
- With it (a non-blank, ticket-shaped string accepted via the meta channel
  after a conservative shape check — no real-ticketing-system validation;
  every accepted value is also marked `change_ticket_unvalidated: true`):
  `contracts/rules/
  ot_modbus_unauthorized_write_ticketed.yml` fires INSTEAD — `level: low`,
  `score_weight: 10`. The event still reaches the index and is still
  huntable — it is a downgrade, not a suppression — but a `low` alert will
  not trigger the same escalation, paging, or triage-queue behavior a
  `high` one does.

**Whoever can populate this field can move a Modbus write from HIGH to LOW
severity with no cross-check.** This field must be populated by a source
independent of the observed Modbus wire — e.g. a tap/proxy that has
genuinely correlated the write against an open, approved change ticket in
an external system — and must never be derived from anything an attacker
with write access to the Modbus bus could also control. FENGARDE ships no
such integration; `eval/twin/negative_controls.py::scenario_maintenance_window`
exercises the downgrade mechanism against simulated data only, and that is
not a claim this solves real-world OT change authorization. If you wire a
real tap/proxy to populate this field, the trust of `ot_modbus_
unauthorized_write`'s HIGH/LOW split is only as strong as that
integration's own authentication and validation of the ticket it attaches.

### 13. Reconstructed process lineage (WS-4) is shared, bounded, in-memory state

`services/ws4-detection/lineage.py` rebuilds parent links from Windows 4688/4689
records that a sender controls (host name, PID, timestamps, image paths). Its
state is bounded per host and in total (ws4 `INTERFACE.md` gives the caps and
the highest measured memory, with its inputs). What a sender can still do to it:

- **Push out hosts by volume, within limits.** Eviction is fair-share per
  sender, and the host that goes belongs to the sender most past its
  reservation. A sender that ws1 verified (a per-sender token or a client
  certificate) counts by itself. All the others, called token-less here,
  count together as ONE sender, because a peer address or a source label can
  be made up; they share that one part among themselves by peer address, else
  source label, always per tenant. A token-less record never takes a place
  from a verified sender. Safe in every order of arrival: a collector token
  with a reserved share (`FENGARDE_LINEAGE_RESERVED_HOSTS`,
  `[<tenant>/]<sender id>=<hosts>`; a pair without a tenant is the `default`
  tenant's) while it holds no more than that share, against any number of
  other identities; and any verified sender holding no more than its
  reservation (if any) plus an equal share of the unreserved slots, where all
  token-less senders together count as one sender. The memory guard applies
  the same condition to lifetimes instead of hosts. Not safe:
  - A verified sender holding more than that is safe from token-less senders
    only for the hosts it holds BEFORE they fill the table (measured: a
    collector with a token and 8 000 hosts, no reservation, then 10 000 hosts
    from 10 000 addresses: 8 000/8 000 parent links kept; 0/8 000 before this
    rule). When the token-less ones come first, as they can after a ws4
    restart, or arrive mixed in, it gets its equal share and no more, and its
    own hosts push each other out there: 5 000 slots and 0/8 000 links, as
    before this rule. One host too many is enough: 5 000 hosts keep
    5 000/5 000; 5 001 that send in turn keep 0/5 001. With 8 000 reserved it
    keeps 8 000/8 000 in every order.
  - A verified sender holding more than its share can lose ALL its pre-burst
    ancestry to another VERIFIED sender's burst (measured: a collector with
    8 000 hosts kept 0/8 000 parent links when it was quiet during a
    10 000-host burst and 1 000/8 000 when it kept shipping, with no
    reservation or with only 5 000 reserved; 8 000/8 000 reserved at 8 000).
    Several colluding tokens split the unreserved slots with the others.
  - Token-less senders are not protected from each other: many addresses (UDP
    syslog addresses can be spoofed; an IPv6 /64 holds many) push out the
    hosts of a token-less forwarder (measured: 0/3 000 links left after 10 000
    addresses sent one host each). Token-less hosts behind one forwarder share
    its address as one identity.
  - **New with this rule (2026-12-24), and worse than before for token-less
    senders:** verified senders that fill the table first leave the token-less
    ones only the slots they hold at that moment, down to none. No attacker is
    needed (measured: a token with 10 000 hosts, then an honest token-less
    forwarder with 3 000 hosts: 0/3 000 parent links, 3 000/3 000 before).
    That number does not grow back while those hosts are held, and held hosts
    do not expire (a ws4 restart clears them). A token-less host without a slot
    is refused or pushed out by the next one: its events are scored as usual,
    but its alerts name no ancestors. How an operator sees it:
    `lineage_tokenless_lost_total` counts every record refused and every
    token-less host pushed out while verified senders hold hosts, and ws4 logs
    one warning with that count, at most every 10 minutes.
    `lineage_tokenless_refused_total` alone does not show it: with 100
    token-less slots held it stays 0, because the forwarder's hosts push each
    other out of those. `lineage_tokenless_hosts` is the number of slots held.

  Give every collector a per-sender token, and a reservation to those with
  many hosts. A deployment without any token works as before: with no verified
  host held, the token-less senders have the whole table.
- **Lose ancestry for good on a dropped host.** A dropped host comes back
  cold, and a child of any process started before the drop never links
  again. A returning host rejects a link when the child, or the parent
  start it would link to, falls at or before the latest time its dropped
  state covered (its last clock epoch, and earlier epochs left by steps
  back of up to 15 minutes). The tests cover three wrong-parent shapes: a
  clock step on the returning host, one late record before the drop, and a
  late older start of a still-running parent, however late it comes (the
  covered time never ages out). Not covered: a clock step back of more than
  15 minutes just before the drop. The cost: a true parent whose start
  record arrives after the return, dated inside the covered time, never
  links either. These times are held for the last 32 768 dropped hosts,
  shared out like the hosts: all token-less senders count as one, their
  entries never push out a verified sender's (before, 42 769 records from
  distinct peer addresses, about 2 s, did), and a reservation covers the same
  fraction of this table (8 000 of 10 000 hosts: 26 214 entries). Past the cap
  the oldest entry of the sender most past its reserved entries is forgotten.
  A verified sender holding no more than an equal share keeps its entries
  whatever another sender drops; one holding more can lose its oldest down to
  that share (two tokens, nothing reserved: 20 000 entries fell to 16 384
  after the other's 200 000 drops; with 8 000 hosts reserved all 20 000 stay).
  The same 16 384 are left when token-less entries filled the table first and
  the 20 000 came after them; in the other order all 20 000 stay.
  What remains: about 32 768 colluding TOKENS, each dropping one host, make
  the tracker forget another token's single unreserved entry, and as many
  token-less addresses do that to a token-less sender's, which is also
  forgotten when verified senders' entries fill the table. The wrong-parent
  link is then possible again for a forgotten host. Reconstructed links are
  never causal.
- **Blind its own hosts.** A sender's own records (clock steps, churn past
  the per-host caps) only ever affect hosts under its own key.

Follow-ups for resource exhaustion beyond these documented limits go through
this file's private reporting channel, not public issues. ADR-012 limit 9
records the measurements.

---

## Out of scope

The following are **known** and **deferred** to later releases:

- Full authentication / authorization is still **opt-in everywhere**, never
  default-on. v0.4 added a shared-secret layer (§2); M4.2 added a second,
  independent opt-in layer with real per-user identity/roles/tenant scoping —
  but nothing forces either on, and the WS-3 triage API (§7) and WS-6 inventory
  API stay open by default like every other service unless an operator sets the
  relevant env var.
- TLS between services and for external endpoints in the **demo** profile (see
  `docs/guides/deployment.md` for a reverse-proxy TLS example). The hardened profile
  has Caddy TLS at the edge and OpenSearch HTTPS + transport TLS with
  FENGARDE's own CA, verified by every client (roadmap S3b d); the Redis bus
  and the internal HTTP hops (nginx to WS-3 and WS-6, WS-3 to WS-6, and WS-6 to
  WS-3, which carries the login cookie) stay plaintext inside the compose network
  there too (docs/guides/hardened-profile.md, "Known limits").
- OpenSearch security in the **demo** profile (§1: the security plugin stays
  disabled; mitigation is the network boundary only). The hardened profile turns
  it on with its own users, its own certificates and `make rotate-hardened`.
- Multi-replica / HA is opt-in, not the default deployment. Redis Sentinel
  failover (`make ha-up`) is built and live-kill-tested (automatic promotion,
  every service resumes by itself, no acknowledged message lost from the bus in the
  measured rounds, all nodes on one machine: `docs/reports/ha-recovery-2026-12-24.md`; replication is asynchronous,
  so this is a measurement, not a guarantee: a master that dies with both replicas already cut off loses up to 10 s of
  acknowledged writes, `docs/reports/sentinel-split-vote-2026-12-29.md`). 3-node OpenSearch HA ships in
  the same compose profile and is now also live-kill-tested (2026-08-07,
  `services/ws3-indexer/storage/test_opensearch_ha_failover_live.py`: brought
  up the real 3-node cluster, `docker kill`'d `opensearch-1` directly,
  confirmed the write path still succeeded via round-robin failover to a
  surviving node, confirmed the cluster returned to `status: green` after
  restarting the killed node). The triage write path is multi-replica-safe
  via optimistic concurrency (§7) and RBAC sessions are single-process only
  unless `FENGARDE_SESSION_BACKEND=redis` (§2).
  **`services/ws1-collectors`'s UDP syslog listener still has no active/passive
  pair and is a genuine single point of failure with no failover option
  today** — unlike Redis/OpenSearch, this component has no opt-in HA profile;
  a deployment where ingestion availability matters needs its own
  network-level redundancy (e.g. a VIP/keepalived pair — active/active on the
  same UDP port double-ingests, not usable, see the design doc below) until
  this is addressed upstream. **Two related gaps closed 2026-08-21** (steps
  1-2 of a design scoped in `fengarde-sec`'s
  `docs/2026-08-06-ingestion-edge-redundancy.md`, private repo): (1) the
  opt-in, size-capped spool (`SYSLOG_SPOOL_PATH`, §8 above) now mounts on a
  named Docker volume (`ws1-spool`, `infra/docker-compose.yml`) instead of
  the container's writable layer — before this, an operator who enabled the
  spool without also hand-editing the compose file to add a volume mount got
  a spool that silently vanished on every container recreate, defeating the
  entire point of turning it on; verified with a real restart-simulating
  test (a second `BoundedSpool` instance opened against the same path a
  first instance left events in). (2) `/metrics`' `syslog_udp` block now
  reports `seconds_since_last_event`, and a background watchdog
  (`SYSLOG_SILENCE_WARN_S`, default 300s, 0 disables) logs once per outage
  when nothing has arrived — before this, a dead/misdirected/firewalled
  source produced no signal at all: with an empty handler map `/health` never
  probed anything (it answered a hardcoded 200), so a silently-starved ingest
  edge looked identical to a legitimately quiet
  network. Steps 3-4 of that design (an actual VIP active/passive failover
  pair) remain not built, correctly gated behind a demonstrated need per the
  design doc's own recommended stop-point.
- AI-triage prompt-injection guardrails. The AI service calls a local LLM; its
  verdict is advisory and enum-constrained (see threat-boundary §6), but robust
  prompt-injection defenses are still deferred.

**No longer out of scope, moved to §2/§9 above:** multi-tenancy and per-tenant
isolation (M4.1) and per-user RBAC (M4.2) shipped and are documented as opt-in
layers, not absent features — don't cite this section as saying otherwise.

Reports about these documented, out-of-scope limitations are welcome as
**feature requests**, but they are not treated as vulnerabilities against the
current release.

---

## Verifying release artifacts

Every release from **v0.11.3** on is signed **keylessly** with [Sigstore](https://www.sigstore.dev/)
cosign and carries **SLSA provenance** (the v0.2 predicate that `slsa-github-generator` v2.1.0 emits), and the signatures are published
with the release so you can actually check them. The signing workflow
(`.github/workflows/release.yml`) uses **no private key and no secret**: its
cosign signatures are bound to this repository's GitHub Actions OIDC identity
(`https://token.actions.githubusercontent.com`, issuer of every cert below).
A signature that could not be verified this way would be theatre — so here is
exactly how to verify it.

**Scope, honestly:** `v0.11.0` and `v0.11.1` have no verifiable signed provenance, and
`v0.11.2`'s signatures carry the `refs/heads/main` identity rather than a tag
identity, so the commands below do not verify them as written. Use `v0.11.3` or
later. For `v0.11.3` the tarball bundle, the provenance and all ten service
images were checked as documented here (2026-10-22, cosign v3.0.2). Releases before `v0.11.0` have no
signed or provenance assets that this section verifies.

The commands below assume you have installed `cosign` (≥ v2, e.g. via
[cosign-installer](https://github.com/sigstore/cosign-installer) or your
package manager) and are using the latest release tag in place of `<VERSION>`
(e.g. `v0.11.3`). A consumer verifies _before_ pulling the image or unpacking
the tarball.

### 1. Verify a signed container image (keyless)

Each service image published to GHCR is signed with `cosign sign` keyless.
Verify the image you pulled, binding the signature to this exact repository
and release:

```bash
cosign verify \
  ghcr.io/supermhel/fengarde-ws3-indexer:<VERSION> \
  --certificate-identity \
    'https://github.com/supermhel/fengarde/.github/workflows/release.yml@refs/tags/<VERSION>' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

`--certificate-identity` is matched as a literal string: it pins the signing identity to this repo's
`release.yml` running at exactly the tag you are verifying. A signature minted by an attacker's fork of the
workflow won't match it, even though both use the same public Sigstore root of trust, and neither will this
repository's own signature for a different tag (so an older release relabelled as a newer one fails). Put the
full tag in place of `<VERSION>`, including any pre-release suffix (`v1.2.0-rc1`): `release.yml` signs on any
`v*` tag (see its `:latest` image-tag gating, stable tags only, for which tag moves `:latest`). Until 2026-12-02
this page showed a `--certificate-identity-regexp` that accepted any version tag: it checked the signature and
the repository, but not which release the file belongs to.

### 2. Verify the source-tarball release artifact (sign-blob)

Each release ships `fengarde-<VERSION>.tar.gz` (a deterministic `git
archive` of the tag) plus its keyless signature **bundle**, named
`fengarde-<VERSION>.tar.gz.bundle` — the bundle carries both the signature
and the signing certificate (sigstore bundle format v0.3: cosign v3 verifies it as shown below; cosign 2.4.x needs `--new-bundle-format` added to `verify-blob`, tested 2026-10-21 against the v0.11.2 tarball; the legacy
`.sig`/`.pem` pair predates it and is no longer produced). Download both
files from the release and verify:

```bash
cosign verify-blob \
  --bundle   fengarde-<VERSION>.tar.gz.bundle \
  --certificate-identity \
    'https://github.com/supermhel/fengarde/.github/workflows/release.yml@refs/tags/<VERSION>' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  fengarde-<VERSION>.tar.gz
```

### 3. Verify the SLSA provenance (attestation)

Each release carries one `intoto.jsonl` file: a sigstore bundle (v0.3) whose DSSE envelope is the SLSA
provenance (v0.2 predicate) with the signing certificate inside it - there are no separate `.sig`/`.cert`
files. It is generated and keyless-signed by the official
`slsa-framework/slsa-github-generator` reusable workflow. It attests that the
release artifacts (the source tarball and every pushed service image) were
built from this repository and this git ref.

The provenance is NOT pushed to the registry as an image attestation (`cosign verify-attestation` against an image
fails: tested 2026-10-22, the generator attests the release file only). It lists every image digest of the release as a
subject instead, so after verifying the provenance file below, compare the digest you pulled with its subjects:

```bash
jq -r .dsseEnvelope.payload fengarde-<VERSION>.tar.gz.intoto.jsonl | base64 -d \
  | jq -r '.subject[] | "\(.name)  \(.digest.sha256)"'
docker buildx imagetools inspect ghcr.io/supermhel/fengarde-ws3-indexer:<VERSION> | grep Digest
```

Or verify the provenance file attached to the release, against the tarball it
subjects:

```bash
cosign verify-blob-attestation \
  --certificate-identity-regexp \
    '^https://github.com/slsa-framework/slsa-github-generator/\.github/workflows/generator_generic_slsa3\.yml@refs/tags/v2\.1\.0$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate-github-workflow-repository 'supermhel/fengarde' \
  --certificate-github-workflow-ref 'refs/tags/<VERSION>' \
  --bundle <provenance>.intoto.jsonl \
  --type slsaprovenance \
  fengarde-<VERSION>.tar.gz
```

The certificate's identity is the generator's reusable workflow, which any repository can call, so the identity
alone does not say whose build this is. The two `--certificate-github-workflow-*` flags pin the calling repository
and tag (Fulcio's GitHub workflow repository and ref extensions); without them, a provenance file made by another
repository with the same generator version would also pass. The signed statement says the same in
`.predicate.invocation.configSource` (`uri` `git+https://github.com/supermhel/fengarde@refs/tags/<VERSION>`,
`entryPoint` `.github/workflows/release.yml`), which the CI check below also compares.

(Tested 2026-10-22 with cosign v3.0.2 against the v0.11.2 release: `Verified OK`, before the two repository/ref
flags were added on 2026-12-02; the flags are exercised by the CI check below. With cosign 2.4.x add
`--new-bundle-format`. The attested subjects are the tarball and every service image digest.)

where `<provenance>` is the attestation filename from the release (it is the
tarball name with `.intoto.jsonl` appended, e.g.
`fengarde-<VERSION>.tar.gz.intoto.jsonl`).

**Re-runs.** The signing identity is the workflow ref that ran: a release run by pushing a `v*` tag is signed as
`release.yml@refs/tags/vX.Y.Z` and passes every check above. A manual `workflow_dispatch` re-run is signed as
`release.yml@refs/heads/main` and does NOT match these identities (it also re-signs the images), so
release by pushing a new tag; use a dispatch run only to repair an incomplete release and say so in its notes.
(v0.11.2 was re-run by dispatch on 2026-10-22: its tarball bundle and image signatures carry the `main` identity.)

**What verification proves and does not:** a green cosign check proves the
artifact you downloaded is byte-for-byte the artifact this repository built
and signed for that release (and, for image `verify`/`verify-blob-attestation`,
that the digest you pulled matches the signed digest) — it does **not** certify
that FENGARDE is free of vulnerabilities. That trust still rests on code
review, the CI gate, and the threat boundary documented above. See
`.github/workflows/release.yml` for how the signing is wired, and
`tools/verify_action_pins.py` for how every action it runs stays SHA-pinned.

**Checked in CI.** `.github/workflows/verify-release.yml` runs steps 1 to 3 above, with the identities pinned to
the exact tag as shown. It runs as the last job of a Release run started by a tag push (release.yml job `verify`
calls it), on demand for any tag (`workflow_dispatch`), and on a PR that edits it or release.yml: there
`verify-release-selftest.yml` calls it the same way release.yml does, against the latest release.
It downloads the tarball, its
bundle and the provenance file, verifies both, compares the provenance's `configSource`, verifies the signature of
every service image (the list is every `services/*/Dockerfile` in the verified tarball), and checks that each
image digest is a subject of the provenance. Negative controls follow: the same files checked against another
repository or another tag must be rejected. Any mismatch fails the run; the run summary lists what was verified.
The record for the latest release is the manual run cited in [docs/guides/reproduce.md](docs/guides/reproduce.md) (v0.13.0, 2026-12-08, run
48035839289, negative controls included). Until v0.13.0 the post-release run was meant to start from a
`workflow_run` trigger, but for the v0.13.0 tag push that trigger never fired, so the check was started by hand.
The direct call from release.yml replaces it. The self-test runs the called workflow on PRs; release.yml's own
`needs:` and `if:` on its `verify` job are untested until the next tag push. That job runs after the release is
published, so a red `verify` means the published release must be investigated and, if the mismatch is real,
yanked.

---

## Dashboard session gate (WP-6.1, replaces gap-hunt R4-52)

The dashboard no longer serves `FENGARDE_API_KEY` to the browser: `/api/config.js` and
the nginx key comparison are gone. The dashboard container holds one key, for the
inventory route only (below), and it is `FENGARDE_API_KEY` unless you set
`INVENTORY_API_KEY`. Browsers authenticate with the RBAC session cookie only (`FENGARDE_RBAC_DB`).
Read the limits before exposing port 8080:

- **Sessions require RBAC.** With RBAC off the browser has no credential and the
  gated routes answer 401 if a key is set (or are open if no key is set either,
  the zero-config demo).
- **Console feeds are tenant-scoped (WP-6.2).** `/api/alerts`, `/api/events` and
  `/api/ai-triage` no longer go from nginx straight to OpenSearch. nginx proxies
  them to ws3 `GET /dashboard/{alerts,events,ai-triage}`, which authenticates the
  caller itself and returns the same OpenSearch-shaped body filtered by the
  session's tenant (a non-admin session is pinned to its own tenant; a
  `tenant_id` query parameter cannot widen it; `admin` and a valid
  `FENGARDE_API_KEY` see all tenants). Anonymous callers get 401 whenever RBAC
  is on, with or without a key set. Proven by
  `services/ws3-indexer/test_dashboard_scope.py` (real HTTP, memory store, two
  tenants) and `services/ws7-dashboard/test_fix_read_plane.py` (template has no
  OpenSearch upstream or `auth_request` on those locations).
- **Admin-only operator routes (WP-6.2).** `/api/ops/*` and `/api/prom/*` reach
  auth-less upstreams (service `/metrics`, Prometheus). nginx guards them with
  `auth_request /api/auth/check-admin`, answered by ws3 `GET /auth/check-admin`:
  200 only for a valid `X-Api-Key` (key set) or an `admin` session; 401
  anonymous; 403 for any other role. With RBAC on and the key unset an anonymous
  caller gets 401 (same fail-closed rule as `GET /auth/check`, fixed in review
  of PR #165). `GET /auth/check` (any valid credential) still exists and only
  `/api/inventory/` uses it (see below).
- **RBAC off.** With RBAC off and no key (zero-config demo) the new routes are
  open and unscoped, as before; with RBAC off and a key set they need the key.
- **What still holds.** OpenSearch itself has no authentication
  (`DISABLE_SECURITY_PLUGIN=true` in the compose stack): anyone who can reach
  port 9200 directly bypasses all of the above, so do not publish it. Tenant
  scoping applies to documents by their `tenant_id` (events: `siem.tenant`); a
  document stored without one is treated as tenant `default`, as in the other
  list routes. The gate tests the scoping against the in-memory store and the
  OpenSearch query bodies (wire-format test). Through nginx and a live OpenSearch
  it was checked by hand, with two tenants, on 2026-11-19
  (`docs/reports/live-verification-2026-11-19.md`, section 2).
- **Inventory route.** `/api/inventory/` (GET/HEAD only, ws6) is gated with the same
  `auth_request /api/auth/check` (session or key). Browsers hold no key, so nginx
  passes the login cookie on, and ws6 asks ws3 (`GET /auth/me`, ADR-014) whose
  session it is: every role reads the devices of its own customer, `admin` those
  of every customer. A blocked account is refused on its next request; if ws3 does
  not answer, ws6 answers 503, never the list. ws6 holds no secret for this. Only
  `admin` may write at ws6 directly (`POST /assets/upsert`, port 8000, with the
  CSRF token). Without users (RBAC off) nginx sends the server-side key
  `WS6_INVENTORY_KEY` (compose: `INVENTORY_API_KEY`, else `FENGARDE_API_KEY`, else
  empty = zero-config demo) and every caller reads what that key sees. The key
  stays inside nginx and is never sent to the browser. A caller-supplied
  `X-Api-Key` takes precedence for machine clients (it must also pass the ws3 gate).
- **Legacy `ai-*` documents (WP-6.2 upgrade note).** AI-triage documents
  (`alert_id` prefix `ai-`) written before the ws5 tenant fix carry no
  `tenant_id`, so every scoped read treats them as tenant `default`: a `default`
  session sees them and no other tenant does. Purge or backfill them once after
  upgrading. Not run here; adjust the tenant and take a snapshot first:

  ```
  # backfill (assign the right tenant to old ai-* docs that lack one)
  POST alerts-*/_update_by_query?conflicts=proceed
  {"query":{"bool":{"filter":[{"prefix":{"alert_id":"ai-"}}],
                    "must_not":[{"exists":{"field":"tenant_id"}}]}},
   "script":{"source":"ctx._source.tenant_id='default'","lang":"painless"}}

  # or purge them (ws5 re-emits triage for new alerts only)
  POST alerts-*/_delete_by_query?conflicts=proceed
  {"query":{"bool":{"filter":[{"prefix":{"alert_id":"ai-"}}],
                    "must_not":[{"exists":{"field":"tenant_id"}}]}}}
  ```
- **Availability coupling.** Each gated request makes a sub-request to ws3. If ws3
  is down or rate-limiting, those panels fail (nginx returns 500; fail-closed).
- **Cookie flags.** The session cookie is `HttpOnly; SameSite=Strict`, no expiry
  attribute. nginx in this repo serves plain HTTP, so the cookie travels in clear
  text unless you terminate TLS in front, for example with the opt-in TLS profile
  (`infra/docker-compose.tls.yml`, `docs/guides/tls-profile.md`). Set
  `FENGARDE_COOKIE_SECURE=1` on ws3 when TLS terminates in front to add `Secure`.
  Do not expose port 8080 beyond a trusted network without TLS.

## Supported versions

FENGARDE is pre-1.0. Security fixes target the latest `main` and the current
release line only.

| Version | Supported |
|---------|-----------|
| `main` (unreleased work) | ✅ |
| v0.13.x (latest line) | ✅ |
| v0.6.0 - v0.12.x | ❌ (superseded; upgrade to the latest v0.13.x) |
| < v0.6.0 | ❌ |
