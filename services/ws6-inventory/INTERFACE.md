# WS-6 Inventory — Interface Declaration

**Re-synced 2026-08-06** — this file previously described only the basic
CRUD HTTP API; the auth model, MFA hosting, and bus-consumer half were all
undocumented. `services/ws6-inventory/` now has 7 substantive modules
(`app.py`, `authz.py`, `bus_consumer.py`, `keystore.py`, `manage_keys.py`,
`store.py`, plus tests) — everything below reflects the current set.

## Consumes
- Topic `assets.updates` (opt-in, `BUS_BACKEND` set; `services/ws6-inventory/
  bus_consumer.py`) — `{mac, ip, hostname, seen_at}`. `redis` is only pulled
  into `sys.modules` when `BUS_BACKEND` is set, so the zero-infra HTTP-only
  path stays dependency-free.
- Contract C (this service IS the implementation).

## Tenant allow-list (`shared/tenant_gate.py`)
The same gate, list, variables and order as ws3-indexer and ws4-detection
(`FENGARDE_TENANTS`, else `FENGARDE_TENANTS_FILE`, default
`contracts/tenants/allowed-tenants.txt`), applied to `assets.updates`.
- **Enforced only when a list is configured.** With neither variable nor file every tenant is stored, as
  before (one warning at start, `tenant_allow_list_enforced` = 0). `TENANT_ID` alone enforces nothing.
- Enforced, an observation is judged by `tenant_id or "default"`. An unlisted, malformed or non-string
  tenant is neither stored nor announced on `raw.events`: it goes to `assets.updates.deadletter` as
  `{topic, group, reason, payload}`, is acked, counted (`unknown_tenant_deadlettered`) and logged (at most
  10 lines a minute). After listing the tenant, `tools/dlq_peek.py --requeue assets.updates.deadletter`
  replays it. Entries above `FENGARDE_TENANT_DEADLETTER_MAX` (default 10,000) or 16 KiB are dropped and
  counted (`services/ws3-indexer/INTERFACE.md` has the sizes).
- **WS-1's observations carry no `tenant_id`**, so they are `default`: a list without `default` refuses
  all of them.
- The list file is re-read on change; a file that goes away keeps the previous list while running. A
  configured file that is missing, or an unusable, empty or malformed one, refuses the start (exit 2, only
  with `BUS_BACKEND` set).
- **The HTTP API is not checked against the list**, as the WS-3 triage API's writes are not: a `*` admin
  key (or auth off) can `POST /assets/upsert` any well-formed `tenant_id`, and a key bound to a tenant
  writes into that tenant whether or not it is listed (another `tenant_id` is refused, 403). Revoke the keys of a tenant you remove.
- Devices already on file for a tenant that is not listed stay, and stay readable.

## Produces
- HTTP API (Contract C): `GET /assets`, `GET /assets/resolve`, `GET /assets/{mac}`,
  `POST /assets/upsert`, `GET /keys` (2026-08-20: key metadata — id/tenant/scope/
  source/created/last-used, never key material — tenant-narrowed like every GET
  above; existed in `TenantKeyStore.list_keys()` since the keystore shipped but
  had no HTTP route until now). Consumed by WS-7 (dashboard, via `INVENTORY_API` —
  now proxied by default, `templates/default.conf.template`'s `/api/inventory/`,
  see WS-7's own INTERFACE.md). **Not consumed by WS-2**: `services/ws2-normalization/
  enrichment/` (A5) is local-file-only (an IOC list + a static CIDR→country map) —
  it never calls this API. This was previously documented as consumed by both;
  corrected 2026-07-21.
- **Topic `raw.events`** (M7 Track Y follow-up, 2026-08-05, `bus_consumer.py`):
  a first-ever sighting of a MAC per tenant, gated behind a per-tenant
  baseline window (`INVENTORY_BASELINE_SECONDS`, default 1h), republishes as
  a `source_type=inventory_diff` raw event — the producer side of
  `services/ws2-normalization/parsers/inventory_diff.py` and
  `contracts/rules/ot_new_device_on_segment.yml`. Was previously entirely
  undocumented in this file. The event's MAC and partition key are the
  canonical `AA:BB:CC:DD:EE:FF` form since 2026-12-16 (the parser takes
  colons only, so a dash-spelled MAC was dropped there before). `meta` carries
  `tenant_id` and `received_at` (epoch seconds, stamped here because the event
  does not pass WS-1), which WS-3 picks the daily index by.

## Auth (`keystore.py` + `authz.py`, opt-in via `FENGARDE_API_KEYS`/`FENGARDE_API_KEY`)
- Per-tenant, independently-revocable API keys (`key_id` PK), HMAC-SHA256
  keyed by a server-side pepper (`FENGARDE_API_KEY_PEPPER`) — **not** scrypt;
  these are 256-bit random tokens, not low-entropy passwords, so a
  memory-hard KDF only bought a throughput ceiling and an unauth DoS lever.
  `read_only`/`read_write` scopes (a leaked read key can't poison inventory
  that feeds detection). First-boot migration
  (`ensure_legacy_keys_migrated()`) hashes any existing
  `FENGARDE_API_KEYS`/`FENGARDE_API_KEY` value once, so an operator's
  current credential keeps working unchanged after upgrading. `manage_keys.py`
  CLI for provisioning/rotation/revocation — a raw key is shown exactly once,
  never logged or stored. `app.py::_check_auth` is a single
  `TenantKeyStore.verify()` call for a key. See `SSOT.md`'s "WS-6 inventory: keystore hardened" rows for the
  full security history (this is the 3rd iteration after two earlier ones
  were found insufficient by independent review).

### Login sessions (roadmap C11, ADR-014, `session_access.py`, on with `WS3_AUTH_URL`)
- WS-6 has no users and no secret for sessions. It sends the cookie `fengarde_session` to WS-3 `GET /auth/me` and takes
  role, customer and CSRF token from the answer, on every request, with no cache: a logout, a new password, a disabled account or a new
  role counts on the next request. A write asks again once its body is there.
  This is an exception to bus-only coupling (`tools/test_bus_only_coupling.py`).
- A request with `X-Api-Key` is judged by the key alone, as before, and before a write the key too is looked up again
  once the body is there. If the customer of the key or login changed in between, the write is refused (401).
  A write with a key that names another customer is refused (403, `this API key belongs to another customer`) and stores
  nothing. An empty keystore means open only while WS-3 answers that it has no users (RBAC off).
- **How old an answer can be.** A new password, a new role, another customer, a disabled account and a logout end the
  session in WS-3, and WS-6 sees that on its next question. One answer counts for at most 3 s from the question
  (`MAX_ANSWER_AGE_S`), then: a write that waited longer for the store asks again before it writes (503 after three
  such waits), a read that found something answers 503 (one that found nothing says 404). So a change can be up to 3 s late for a request that was already running, never for
  a new one. Only SQLite's own file lock can add to that for a write, when another process (`manage_keys.py`) is
  writing at that moment. All of this holds for an API key too, counted from before its lookup.
- Rights (the table `RIGHTS`), with the existing roles:

  | Right | Routes | Smallest role | Which customer |
  |---|---|---|---|
  | read devices and key metadata | every `GET` | `read_only` | the own one; `admin`: any |
  | change a device | `POST /assets/upsert` | `admin` | the own one |
  | write a device under another customer | the same, with another `tenant_id` | `admin` | any |

  A read that names another customer is answered for the own one, as with a key; a write is refused (403). No route moves
  a stored device from one customer to another: the store's key is `(tenant_id, mac)`.
- 401 no valid session; 403 role too low, wrong `X-CSRF-Token` on a write, another customer's device, or an admin without
  the second factor while `FENGARDE_REQUIRE_ADMIN_MFA` is on; **503 when WS-3 does not answer within 2 s,
  or with anything but a complete identity** (never open; redirects are not followed). That includes WS-3's own 503 while
  its session store (Redis) is away: nobody is logged out, and the login works again when it is back. WS-6 itself asks no
  Redis for a request. Through the console, nginx asks WS-3 `/auth/check` first, which answers 401 when its
  session store refuses the connection. When WS-3 or Redis hangs instead, nginx gives up after 5 s and answers 500.
- At start, a `WS3_AUTH_URL` that is no plain `http(s)://host:port` ends the process with one sentence. WS-3 need not run yet.
- To WS-3 every login request comes from WS-6's address: with `RATE_LIMIT_REQUESTS_PER_MIN` on (off by default) WS-3 counts
  them as one client, and past the limit WS-6 answers 503.
- A device written by a login is in WS-6's log (`device written by a login session`), not in WS-3's audit trail; one added
  in the console goes through WS-3 and is audited.
- Tests: `test_session_roles.py`, `tools/test_shared_login.py` (WS-3 and WS-6 together).

## MFA — MOVED OUT of this service (2026-08-11)
- The stdlib-only RFC 6238 TOTP primitive now lives at `services/shared/mfa.py`.
  It was never wired into WS-6's own auth (WS-6 uses the API-key scheme above);
  its only consumer has always been `services/shared/users.py` for WS-3's RBAC
  session login, which reached it via a `sys.path` insert into this directory.
- That insert resolved correctly in a source checkout and **not** in any
  deployed image — ws3-indexer copies `services/shared`, not `ws6-inventory`,
  so the import failed and MFA silently disabled itself in the shipped
  container. Moving it to `shared/` (where every image already copies it) is
  the fix. See `services/shared/users.py`'s import block for the full account.

## Model
- MAC = primary key (stable), now scoped `(tenant_id, mac)` since the F1
  tenant-isolation fix. The key is always the canonical `AA:BB:CC:DD:EE:FF`
  form (`shared.ip_utils.canonical_mac`): `aa:bb:..`, `AA:BB:..` and
  `AA-BB-..` are one device on upsert, get and list. Keys stored in another
  spelling before 2026-12-16 are renamed, or merged into the canonical row,
  when the store opens; after a merge the open IP interval is the one for
  the merged `ip_current`. IP historised as intervals →
  `/assets/resolve?ip=&at=` is historically correct under DHCP churn. SQLite
  store, swappable to OpenSearch `assets` index (Contract E) later.
- **New-device diff** (`InventoryStore.upsert_with_diff()`): detects a
  first-ever sighting of a MAC per tenant, baseline-gated so standing the
  service up against an existing segment populates inventory instead of
  alerting on every device already present; durable in SQLite so a restart
  isn't mistaken for the segment reappearing. Surfaced as `new_device` on
  `POST /assets/upsert`'s response.

## Contract tests
- `python test_contract.py`  (in-memory SQLite + live stdlib HTTP server)
- `python test_keystore.py`, `test_auth.py` — auth/keystore scenarios
- `python test_tenant_isolation.py`, `test_new_device_diff.py` — tenant
  scoping and the baseline-gated new-device signal
- `python test_tenant_allowlist_gate.py` — the allow-list on the bus consumer
- `python test_bus_supervisor.py`, `python test_bus_stall.py` — restart of a dead consumer, and
  detection of a hung one
- `python test_bus_consumer.py` — zero-infra round-trip of the
  `assets.updates` → `raw.events` producer path

## Run locally
- `python app.py`  (serves on :8000)

## Environment (read by `app.py` / `keystore.py` / `store.py` / `bus_consumer.py`)
- `PORT` (default `8000`) — HTTP listener port.
- `INVENTORY_DB` — SQLite path for inventory (Contract C).
- `INVENTORY_KEYSTORE_DB` — SQLite path for the keystore (F1 hardening).
- `INVENTORY_BASELINE_SECONDS` (default `3600`) — first-sighting baseline window
  (a device is only "new" after this window since the tenant's first observation).
  Re-read per call while a tenant's window is still open (gap-hunt #4): flipping
  it to `0` disables baselining immediately, no restart needed. Devices first seen inside the window are
  inventory only: no new-device event reaches ws2/ws4, so a fresh install is silent about new devices for the first
  hour by design (it avoids one alert per device already on the segment). A log line `new-device baseline window
  opened` (tenant, seconds, until) is written when a tenant's window starts. Raising the value past 24 h is clamped. The window end is stored per tenant at first sighting, so raising the value
  later never lengthens or re-opens a window that already exists; only shortening (or `0`) takes effect while it is
  open, and a longer value applies to tenants first seen afterwards.
- `INVENTORY_BUS_HEALTH_PORT` (default `8006`) — health/metrics port for the
  opt-in bus consumer (`runner.serve`'s per-topic acked/failed/deadlettered
  counters + the API's auth-failure slow counter; gap-hunt #8). It answers only
  while the consumer runs: while a restart waits out its back-off, the port is
  closed, so the healthcheck reports unhealthy. A 200 carries
  `bus_consumer_restarts`; `/metrics` carries
  `ws6_inventory.bus_consumer_restarts_total`.
- `INVENTORY_BUS_RESTART_BACKOFF_MAX_S` (default `30`) — the bus consumer is
  supervised (R3-1, `bus_consumer.py::run_supervised`). When it dies (`Bus()`
  fails, or the runner's worker thread ends), it is restarted after 1 s, 2 s,
  4 s, ... capped at this value. Each restart is logged with the error class.
  A run of 60 s or more resets the streak.
- `INVENTORY_BUS_MAX_RESTARTS` (default `10`) — failures in a row before WS-6
  exits with code 1, so the container restart policy restarts it (the API
  alone would keep an exit-less process alive). `0` = never exit; then the
  container stays unhealthy until the bus comes back. For both settings an
  invalid value (non-numeric, `inf`, `nan`, negative, or a fraction for the
  count) is logged and replaced by the default; a cap below 1 s is raised
  to 1 s.
- `INVENTORY_BUS_STALL_S` (default `120`, `0` = off, a smaller value is raised to 10) — detection of a
  consumer that **hangs** (D4): its worker is alive but blocked in a call that never returns. **Noticed:**
  a stuck lock, a write to a stalled disk or log pipe inside a message, a read with no timeout. **Not
  noticed:** anything that keeps returning, even with an error. A Redis that accepts connections and never
  answers is such a case: the calls time out after 5 s, and `/health` changes between 200 and 503 while
  the process stays up. The
  worker's bus calls are a progress stamp; an idle consumer makes them every second or two and a batch
  makes them between two messages. After this many seconds without one, `/health` (8006) is 503; after
  twice that, WS-6 exits with code 1 so the restart policy restarts the container. No second consumer is
  started beside the hung one, and unacked messages are reclaimed after the restart. With
  `INVENTORY_BUS_MAX_RESTARTS=0` the process is never exited: `/health` stays 503. With either setting at `0`, a stalled log
  reader (a full output pipe) can stop the consumer for good, with nothing to end the process; with
  `INVENTORY_BUS_MAX_RESTARTS=0` each restart then also leaves one blocked thread. The exit also stops
  the HTTP API until the restart. A kill between publishing a new-device notification and committing the
  row publishes it again on redelivery. `/metrics` carries `ws6_inventory.bus_consumer_progress_age_s`.
  A single message or bus call that legitimately takes longer than twice the setting would be restarted
  over and over: raise the value then. While Redis takes no writes (full, for example), the consumer pauses up to 30 s
  between two tries (`shared/dependency.py`), without a bus call: with a value under 30 `/health` can answer 503 in such
  a pause, with one under 15 the process can exit. The exit needs two looks in a row past the limit, so a process
  that was paused (`docker pause`) normally gets to work again first; it may still exit once, which only
  restarts it.
- `FENGARDE_API_KEY` / `FENGARDE_API_KEYS` / `FENGARDE_API_KEY_PEPPER` — auth;
  `FENGARDE_API_KEYS` is the per-tenant map (`tenant:key,...`, `*:key` admin).
- `WS3_AUTH_URL` (Compose: `http://ws3-indexer:8013`) — where WS-6 asks who is logged in; unset = API keys only.
- `FENGARDE_REQUIRE_AUTH` (`1`/`true`/`yes`) — fail-loud boot guard (`authz.py`, `require_auth_or_die`):
  with an empty keystore (no key ever provisioned) WS-6 exits 1 instead of serving every
  request unauthenticated. Honored independently of WS-3's check of the same variable.
- `BUS_BACKEND` / `REDIS_URL` (and the shared Redis env set) — opt-in bus consumer
  backend; when `BUS_BACKEND=redis`, `bus_consumer.py` republishes
  `assets.updates` → `raw.events` (transparently skipped otherwise).

## Notes (2026-10-16)
- `POST /assets/upsert` stores an observation's `sector` (one of `bank`, `datacenter`, `common`) and `type` (a string up to 64 characters). Invalid values are ignored, never reject the observation, and a later observation that omits them does not erase them. Before this, both were silently dropped.
- Reads (`get`, `list`, `resolve`, key `count`/`verify`/`list`) share the stores' lock: one SQLite connection per store is not safe for concurrent cursors, and the console issues parallel GETs. Tests: `test_store_threading.py`, `test_upsert_attrs.py`.
