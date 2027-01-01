# Actors and actions

Who and what acts on a FENGARDE install, what each one can do, and which authentication the code really
enforces. Checked against the code of `main` at `d44b1581` on 2026-12-24. This page says **what is enforced and
what the default is**; the reasons are in [SECURITY.md](../../SECURITY.md) and the
[hardened profile guide](../guides/hardened-profile.md), the ports in [external-interfaces.md](external-interfaces.md),
the risks in [threat-assessment.md](threat-assessment.md).

**Two profiles.** "Demo" is `make up` (`infra/docker-compose.yml` alone, for synthetic data). "Hardened" is
`make up-hardened` ([hardened-profile.md](../guides/hardened-profile.md)). Authentication is **off by default in the
demo** and required in the hardened profile.

## Trust zones

| Zone | Who is in it | What separates it |
|---|---|---|
| Host | operators with a shell or Docker access | the operating system; FENGARDE adds nothing |
| Compose network | all services, Redis, OpenSearch | Docker network; inside it, Redis checks each service's own login and rights if `REDIS_PASSWORD` is set, OpenSearch checks users in the hardened profile only |
| Loopback of the host | local users and programs | the port binding `127.0.0.1` |
| Network around the host | log senders, browsers behind the TLS edge | in the demo only syslog UDP 5514 is reachable from here; in the hardened profile nothing is, until the operator sets a bind address |
| Outside | webhook receivers, a remote LLM or report backend | reached only when the operator configures an address |

## People

"RBAC" means that `FENGARDE_RBAC_DB` is set: users, roles, sessions. Without it the console and the WS-3 API have no
users at all.

| Actor | Authentication enforced | Default | What they can do |
|---|---|---|---|
| Anyone who reaches the console or WS-3, no RBAC, no key | none | **demo** | read all alerts, incidents, events, rules and the audit list; set triage states and notes; create reports; through the console also read the inventory and the service metrics |
| Anyone who reaches WS-3, no RBAC, key set | `FENGARDE_API_KEY` in `X-Api-Key`; one shared key, no person behind it | off | the same as above, with the key |
| `read_only` user | session cookie after password login; own tenant only | hardened | read alerts, incidents, evidence packages, entities, events, rules, triage states and reports; read the inventory |
| `analyst` user | the same | hardened | also: set triage state and note, create alert and incident reports |
| `admin` user | the same, plus a TOTP code when enrolled; TOTP is mandatory with `FENGARDE_REQUIRE_ADMIN_MFA` (hardened) | hardened | also: read every tenant, manage users, switch rules on and off per tenant, add an inventory device, list webhooks (without secrets), read the audit list, reset another user's TOTP, read service metrics through the console |
| Operator | none by FENGARDE: shell or Docker access to the host | always | everything: code, configuration, secrets, volumes, the sealing key |
| Rule or plugin author | none by FENGARDE: their files are loaded from disk or from installed packages | always | their rule conditions and parser code run inside WS-4 and WS-2 with the rights of those services ([SECURITY.md](../../SECURITY.md) §3) |
| Holder of an evidence package | not needed: checks offline with `fengarde-verify` | always | verify the package; with a pinned public key also the seal |

What holds for sessions: 8 hours, cookie `HttpOnly` and `SameSite=Strict`, `Secure` in the hardened profile; writes
need a CSRF token, and WS-3 checks the access again when the body of a write has arrived and right before the write; a new
password, a new role, a changed second factor or a disabled account ends the sessions of that user (people who change their own password or second factor keep the session they use); 5 wrong logins lock a user name for 5 minutes (counted in memory); passwords are stored as
scrypt hashes. A role that is too low gets 404, a missing login 401.

**The inventory and the tenant of the user.** WS-6 asks WS-3 whose session a request carries (`WS3_AUTH_URL`, set by
Compose; ADR-014) and applies that role and tenant. Without users (RBAC off) the console calls WS-6 with one key of the
server, and every caller sees what that key sees; with the default key that is tenant `default`
([SECURITY.md](../../SECURITY.md) "Dashboard session gate").

**What `FENGARDE_API_KEY` alone opens, with RBAC on:**

- In WS-3: `/auth/check`, `/auth/check-admin` and the `/dashboard/*` feeds (all tenants). The other routes want a session.
- Through the console, whose gates ask those two checks: the operator metrics and the inventory.
- In WS-6, by default: reading and writing the inventory of tenant `default`. At its first start WS-6 takes the value over
  as a read-write key, unless `FENGARDE_API_KEYS` names keys per tenant. It is also the inventory key that WS-3 and the
  console use, unless `INVENTORY_API_KEY` is set. So a device for another tenant can be added in the console only with an
  `INVENTORY_API_KEY` for all tenants (`manage_keys.py provision '*'`); without one it is refused.

### Actions on the WS-3 API by role

The complete route list is [`contracts/triage-api.yaml`](../../contracts/triage-api.yaml); a test keeps it equal to
the code (`services/ws3-indexer/test_route_contract.py`).

| Action | Route | Smallest role with RBAC |
|---|---|---|
| Read alerts, incidents, events, rules, entities, graph, evidence, reports, triage | `GET` on `/alerts…`, `/incidents…`, `/events`, `/rules`, `/entities/{id}`, `/dashboard/…` | `read_only` (`/dashboard/…` also takes the key) |
| Set triage state and note | `POST /alerts/{id}/triage` | `analyst` |
| Create a report | `POST /alerts/{id}/report`, `POST /incidents/{id}/report` | `analyst` |
| Switch a rule for a tenant | `PUT /rules/{id}/enabled` | `admin` |
| Manage users | `GET`/`POST /users`, `PATCH /users/{username}` | `admin` |
| List webhooks, read the audit list | `GET /webhooks`, `GET /audit` | `admin` |
| Add an inventory device; it is stored under the tenant of the server's inventory key, if that key belongs to one | `POST /inventory/assets` | `admin` |
| Enrol or confirm TOTP | `POST /auth/mfa/enable`, `/auth/mfa/verify` | any user for the own account, `admin` for others; the caller's password is needed |

### Actions on the WS-6 inventory API by role

A request with an API key is judged by the key. The rights are in `services/ws6-inventory/session_access.py`;
`test_session_roles.py` there tests each route.

| Action | Route | Smallest role |
|---|---|---|
| Read the devices and the key list (no key material) of the own tenant | `GET /assets`, `/assets/{mac}`, `/assets/resolve`, `/keys` | `read_only` |
| Read another tenant's | the same, with `tenant_id` | `admin` |
| Add or change a device; under another tenant | `POST /assets/upsert`, not through the console's `/api/inventory/`; not in the audit list, only in the log of WS-6 | `admin` |

## Senders

"Default" is the demo; the addresses and the hardened values are in [external-interfaces.md](external-interfaces.md).

| Actor | Authentication enforced | Default | What they can do |
|---|---|---|---|
| Syslog sender, UDP 5514 | **none**; the source address can be forged | on | add any log line |
| Syslog sender, TCP 5515 | **none** | on, loopback only | the same |
| HTTP sender, 8554 | bearer token, one shared (`FENGARDE_INGEST_TOKEN`) or one per sender | listener does not start without a token, unless the developer switch `FENGARDE_INGEST_DEV_LOOPBACK` is set (this machine only; ws1 refuses to start with it under `FENGARDE_PROFILE=prod`); hardened requires one | add records; a shared token does not say which sender it was |
| HTTPS or syslog sender with a client certificate, 8555 and 6514 | TLS client certificate from the operator's CA; its CN is the sender id | off (opt-in overlay `infra/docker-compose.mtls.yml`) | add records under a verified sender id |
| Author of a log text (a user or attacker on a monitored system) | none possible | always | choose names, times and text inside a record; reaches rules, the console and the LLM prompt as data |

WS-1 signs the id of a per-sender token or certificate (`FENGARDE_SENDER_AUTH_KEY`), and WS-2 keeps the id only with a
valid signature. All other origin details are statements of the sender.

## Services

With `REDIS_PASSWORD` set (required in the hardened profile), every service that uses Redis logs in as **its own user
with its own password**. Redis refuses every topic, key and command that this user has no right to. The rights are
defined in [`tools/redis_rights.py`](../../tools/redis_rights.py); the full table is in
[redis-users.md](../guides/redis-users.md). A service that is taken over can still write false content to its own
topics, fill, empty or block them, and WS-3 can delete from every topic it cleans up. **Without `REDIS_PASSWORD` (the
demo's default) Redis has no login**: whoever reaches it can read and write everything.

The table leaves out the dead-letter topics, which every consumer may write for the topics it reads, and each service's
own Redis password (all except WS-7, which does not use Redis). Topics are defined in
[`contracts/bus-topics.md`](../../contracts/bus-topics.md).

| Service | Reads | Writes | Holds which secrets |
|---|---|---|---|
| WS-1 collectors | network input, `ws1.liveness` | `raw.events`, `assets.updates`, `ws1.liveness` | ingest tokens, sender signing key |
| WS-2 normalization | `raw.events` | `normalized.events` | sender signing key (to check) |
| WS-3 indexer and API | `normalized.events`, `scored.events`, `ai.results`, `alerts`, `incidents`, `incident.graph`, `incident.members`, `entity.updates`, `seal.checkpoints`, `seal.receipts` | OpenSearch, `seal.leaves`, `seal.catchup`, webhooks, tenant rule files, audit file, user database | OpenSearch user (hardened), `FENGARDE_API_KEY`, inventory key (by default the same value), webhook secrets |
| WS-4 detection | `normalized.events`, rule files | `scored.events`, `alerts`, `ai.requests` | none of its own |
| WS-5 AI triage | `ai.requests` | `ai.results`, `alerts` | none of its own; calls an LLM only when `OLLAMA_URL` is set |
| WS-6 inventory | `assets.updates`, HTTP, WS-3 `/auth/me` (who is logged in) | own database, `raw.events` (new device) | its API keys, stored as hashes; `FENGARDE_API_KEY` in its environment |
| WS-7 console (nginx) | WS-3 and WS-6 over HTTP | nothing | inventory key: `INVENTORY_API_KEY`, by default `FENGARDE_API_KEY` |
| WS-8 correlation | `alerts` | `incidents`, `incident.graph`, `incident.members` | none of its own |
| WS-9 resolver | `alerts`, `entity.updates` | `entity.updates` | none of its own |
| WS-10 sealer | `seal.leaves`, `seal.catchup` | its own log volume, `seal.checkpoints`, `seal.receipts` | the Ed25519 signing key, the only copy the stack uses; no OpenSearch access |

The WS-6 API accepts a key per tenant with the scope read-only or read-write. With no key provisioned (demo) it is
open for reading and writing. Every service also answers `/health` and `/metrics` without authentication inside the Compose network
([SECURITY.md](../../SECURITY.md) §11).

**Start-up gates.** `FENGARDE_PROFILE=prod` (set by the hardened profile) makes the Python services refuse to start
with missing or weak credentials (`services/shared/prodcheck.py`), and WS-1 with the HTTP ingest's developer switch set. `FENGARDE_REQUIRE_AUTH=1` does it for WS-3 and WS-6 only. Both are off in the demo.

## Infrastructure in the stack

| Component | Authentication | Demo | Hardened |
|---|---|---|---|
| Redis (bus) | one user and password per service, with rights per topic; `admin` for the operator | off | required, not published |
| OpenSearch (store) | users and TLS of its security plugin | **plugin off** | on; WS-3 has its own user, limited to FENGARDE's indices; not published |
| OpenSearch Dashboards | login of the same plugin | none | on |
| Caddy (TLS edge) | none of its own; ends TLS in front of the console and HTTP ingest | not started | on |
| Prometheus, Grafana, GoatCounter (opt-in profile `observability`) | Prometheus none, Grafana password, GoatCounter its own | Grafana `admin`/`admin` | Grafana refuses weak passwords |
| Demo feeder (`devkit-feeder`) | — | injects a sample attack once | not started |

## Outside systems

None is contacted until the operator configures it.

| System | When | What it receives | What it can cause |
|---|---|---|---|
| LLM (Ollama) | `OLLAMA_URL` set for WS-5 | event content in the prompt | an advisory verdict from a fixed list of values; it cannot stop or delete an alert |
| Webhook receiver | a file in `contracts/webhooks/` | alert documents, signed with HMAC-SHA256 | nothing in FENGARDE; redirects are not followed, and private target addresses are refused when the file is loaded |
| Report backend | `REPORT_BACKEND=http` | one alert with its triage state | the text of a report; if it fails, the built-in template is used |

## Not covered

- The roles of the project itself (maintainer, contributors, CI) are in [GOVERNANCE.md](../../GOVERNANCE.md) and
  [MAINTAINERS.md](../../MAINTAINERS.md).
- This page was made by reading the code and the Compose files. It is not tied to them by a test, except for the route
  list. A change to authentication, roles, listeners or topics has to update it.
