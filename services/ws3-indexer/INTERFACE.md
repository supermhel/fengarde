# WS-3 Indexer — Interface Declaration

## Consumes
- Topics `normalized.events`, `scored.events`, `alerts`, `ai.results`,
  `incidents`, `entity.updates`, `incident.graph` (group `cg-index`). The
  last two are Phase 5 (2026-09-04) — see `contracts/bus-topics.md`, both
  existed on the bus since Phase 2/3 with WS-3 only reaper-trimming the
  stream, no real consumer, until this.
- `seal.checkpoints` and `seal.receipts` (group `cg-index`, ADR-013 WP-3), from WS-10; see
  "Evidence sealing" below.
- Contracts: A (events), E (index templates / ILM), B (bus).

## Produces
- Writes to OpenSearch indices: `events-{bank|dc|common}-YYYY.MM.DD`,
  `alerts-YYYY.MM.DD` for the default tenant. A non-default `siem.tenant` (M4.1
  multi-tenancy) gets its own index per family: `events-{family}-{tenant}-
  YYYY.MM.DD`, `alerts-{tenant}-YYYY.MM.DD` (`router.py`, `tenant_id` validated
  and rejected — never normalized — before it reaches an index name).
- The other families (`router.py` `route()`) are one-document-per-id stores:
  `incidents[-{tenant}]-YYYY.MM.DD` (WS-8 incidents, dated by `first_seen`),
  `entities[-{tenant}]-YYYY.MM.DD` (WS-9 `entity.updates`) and
  `incident-graphs[-{tenant}]-YYYY.MM.DD` (WS-8 `incident.graph`),
  bucketed by first-seen when an id is new; an existing
  record is updated where it lives, including the flat pre-S7b indices, and is
  moved to today's bucket when its own nears retention; a new id whose
  first-seen bucket is already that old (a backfill) starts in today's bucket (`canonical.py`,
  `docs/guides/sizing.md`). The batch path looks up where ids already live once per
  batch and family (`canonical.place_many` -> `StorageAdapter.locate_canonical`:
  one `terms` search on `_id` per 500 uncached ids on OpenSearch; a failed lookup
  fails every uncached message of that family). New buckets take the
  `entities` / `incident-graphs` index templates (one shard, `dynamic: false`).
  Generated reports (alert and incident) are written
  by the triage API to `reports-YYYY.MM.DD` (`reporting._report_index()`),
  pre-created at startup.

### Which day (`router._day_index`, one rule for every family)
The day in the name is the document's own date (`time`, `first_seen`, `first_seen_ms`, the oldest edge)
only if that date lies between `WS3_INDEX_PAST_DAYS` (default 7) days before and 1 day after a
**reference time**; otherwise it is the day of the reference time. The date comes from whoever sent the
log, and every new date costs an index, so without a limit one sender could open indices until
OpenSearch refuses new ones for everybody.

- **Reference for events:** WS-1's receipt time, `siem.received_ms` (WS-2 stamps it from
  `meta.received_at`; WS-1 and WS-6 both set it). It is part of the message,
  so a redelivery or a replay from the bus days later picks the same index, and so do the normalized and the
  scored copy. WS-3's own clock cannot promise that. An event without a usable receipt time (from an older
  WS-2 or another producer) is measured against WS-3's clock: the limit holds, but if it is late and its
  message is redelivered on another day, it depends on the lookup below.
- **Reference for alerts, incidents, graphs, entities:** WS-3's clock; they carry no receipt time. They are
  written where their id already is, so a later version does not move.
- **Alerts and late events are looked up first.** A record its sender repeats under the same idempotency
  key gets a new receipt time, and versions of one alert can carry different dates, so two copies can be
  measured differently. For every alert, and for an event outside the window or less than 6 hours inside it,
  `canonical.place` / `place_many` ask the store whether the id is already in an index of the same tenant and
  family (`StorageAdapter.locate_dated`, one `terms` search per 500 ids) and write there. Copies in one batch
  go to one index, and a memory cache (300 s) covers the time until a search sees a new document. A later
  version of an alert with another date now updates the stored one instead of being skipped. An event further
  inside the window costs no lookup. The 6 hours are a judgement, not a measurement: they cover a sender that
  retries through an outage of a few hours, and stay below 10 hours, from where a device with a wrong time zone
  (up to 14 hours ahead) would cost a lookup for every log.
- **A failed lookup leaves those messages unacked**, and so does an answer without some shards (`_shards.failed`,
  a shard without a copy, `timed_out`) that is still incomplete when asked again at once, because the id may be on
  a missing one. This holds for every batch lookup, entities, graphs and incidents included. When such answers
  have kept coming for 2 minutes, WS-3 logs a warning and goes on with them: otherwise one old shard lost for good
  would send every alert to the dead-letter stream. Complete answers in between do not prolong the 2 minutes,
  because all messages of a tenant and family share them. After 2 minutes without a partial answer the next one
  starts a new wait: each outage gets its own, and with a shard lost for good an alert that follows a quiet spell
  is stored about 2 minutes late. Each try counts as one of the message's five deliveries, so one that has used
  up most of them on an outage just before can still end in the dead-letter stream.
- **The rule drops and rewrites nothing.** `time` stays the sender's date, and `siem.received_ms` and
  `siem.clock_skew_ms` stand beside it. All reads search `events-*`, `alerts-*` and so on and filter on `time`,
  so a search finds a late event under its own date, not under the day it arrived. Only a tool that picks
  one daily index by name must know the rule. Sealed hashes cover the document, not the index name.
  Retention counts from the day an index was created, so it is not affected either.
- **The bound.** On its first day of receipt a sender can cause at most 9 daily indices per family and tenant
  (7 days back, that day, 1 ahead), after N days at most N + 8. It can reach 7 families (events common,
  bank and dc; alerts, incidents, incident graphs, entities): at most 63 indices per tenant on the first day,
  7 more per further day, each 1 primary and 1 replica. The tenant is set by the collector, not by the
  sender. With another `WS3_INDEX_PAST_DAYS` P: P + 2 per family on the first day.
- **Importing old logs:** with the default they are all stored in the index of the day they arrive, one shard
  per family. For a large import raise `WS3_INDEX_PAST_DAYS` (1 to 400) first, count one index per day,
  family and tenant, and set it back when the import has drained. Not for bank events: `events-bank-*`
  indices become read-only 30 days after they were created (`ism-events-400d-pci.json`), so with a raised
  window an event dated to such an existing index is refused and ends in the dead-letter stream. Import old
  bank logs with the default.
- **Why not limit `time` in WS-2:** that would replace the sender's date in the stored evidence and its sealed
  hash, and shift WS-4's windows and time-of-day rules, incident ordering and every evaluation set with fixed
  dates. The index name is storage only.
- **Still possible as two documents** (the price of closing the first five would be to look up every event, as for alerts):
  - a record with no date of its own (its `time` is then the receipt time) that its sender repeats on another
    day, for example a retry across midnight UTC. Not new: the index always followed `time`;
  - an event dated more than 1 day ahead that is repeated more than 6 hours later, when its date is inside
    the window (without a receipt time, a redelivery from the bus is enough);
  - a late event repeated after `WS3_INDEX_PAST_DAYS` was raised so far that its date is now inside;
  - an event whose first copy failed to be written, while a repeat received more than 6 hours later, and by
    then outside the window, was stored first;
  - an event received inside the window and again more than 6 hours later outside it, when both copies are
    handled within OpenSearch's refresh delay (1 s by default) but in different batches, for example while WS-3
    works through the backlog after an outage;
  - two copies of a late event, or two versions of an alert with different days, handled by two WS-3 processes
    (or before and after a restart) within the refresh delay;
  - a record on a shard that OpenSearch leaves out of its answers for more than 2 minutes, all the time or now
    and then (above). Without batch writes (`WS3_BULK=0`), lookups for incidents, graphs and entities do not
    notice a missing shard at all.

Tests: `test_index_window.py` (memory store and the OpenSearch request); `storage/test_opensearch_live.py` has a
check for the lookup on a real cluster.

## Evidence sealing (ADR-013 WP-3, `seal.py`)
WS-3 never holds the signing key and never checks a signature (ADR-013 decision 1).
- **Produces `seal.leaves`** (key `tenant_id`): `{v: 1, tenant_id, doc_type, doc_id, doc_sha256,
  recorded_at_ms}` for every message on `normalized.events`, `scored.events`, `alerts` and `ai.results`
  that routes to an `events-*` (`doc_type: event`) or `alerts*` (`doc_type: alert`) index, hash only,
  never content. (`ai.results` payloads carry no `alert_id` or `siem.ingest_id`, so today none routes and
  nothing on that topic is sealed; the WS-5-enriched `ai-*` alert arrives on `alerts` and is sealed there.) Incidents, incident graphs, entities and reports are not sealed.
  - **Order:** the write, then the leaf, then the ack. A failed write publishes nothing; a failed publish
    leaves the message unacked, and its redelivery rewrites the document (idempotent on `siem.ingest_id` /
    `alert_id`) and publishes the same leaf again (WS-10 dedupes on the leaf hash). A benign no-op (a
    create-only 409, an alert skipped for routing drift whose stored copy is this same version) still
    publishes, because an earlier delivery may have written and then failed to publish. A write that stored
    nothing (`main.NOT_WRITTEN`: a drift skip whose stored copy differs, CAS retries exhausted outside the
    daemon's strict mode) is acked as before, without a leaf. In a batch, repeats of one id coalesce to one
    write and get one leaf, for the payload written (the last for an upsert, the first for create-only);
    the first failed publish leaves that message and every later one in the batch unacked. So no stored
    event or alert message is acked before its leaf is on the bus, apart from the unhashable case below.
  - **What is sealed:** `doc_sha256 = shared.sealing.doc_sha256(doc without the unsealed fields)`. The
    unsealed list (`seal.UNSEALED_FIELDS`) is exactly `("triage",)`: the only field changed on a stored
    document outside the bus write (`POST /alerts/{id}/triage`, carried across re-emissions by the CAS
    merge). Every version WS-3 writes from the bus is sealed on its own: an event's normalized copy and its
    scored copy (with `siem.score`) are two leaves, and so is each re-emission of an alert. A verifier
    hashes the stored document minus `triage` and looks for a receipt with that hash: a document changed
    in OpenSearch to content no sealed version had has none. Rolling a document back to an EARLIER sealed
    version (the normalized copy of a scored event, an earlier emission of an alert with fewer
    `event_ids`) still has a receipt; WP-4's verifier must report a document's sealed versions to catch
    that.
  - A document that is not canonical JSON (NaN or infinity) is counted (`leaves_unhashable`) and logged,
    and has no leaf: the evidence package will report it unsealed.
  - A document whose `doc_id` is too long to seal (leaf input over `shared.sealing.MAX_DOC_LEAF_INPUT`,
    4,000 bytes) is counted (`leaves_unsealable`) and logged, and has no leaf: it reads unsealed, and no
    gap opens in WS-10's index (review of #340, M1).
  - `WS3_SEAL_LEAVES=0` switches leaf publishing off (default on). `/metrics` reports `seal`
    (`leaves_published`, `leaf_publish_errors`, `leaves_unhashable`, `leaves_unsealable`) and, per seal topic, `seal_docs` and
    `seal_invalid`.
- **Indexes `seal.checkpoints` and `seal.receipts`**, create-only, per tenant:
  `seal-checkpoints[-{tenant}]-YYYY.MM.DD` (day of `time_ms`, id `{tree_size}-{digest}`) and
  `seal-receipts[-{tenant}]-YYYY.MM.DD` (day WS-3 stored it; one document per leaf, id
  `{leaf_index}-{digest}`). The digest is the full SHA-256 of the stored fields (a receipt's without `tree_size`), so a
  redelivery is idempotent, and a different checkpoint at the same `(tenant_id, tree_size)`, a forked or
  forged log, is stored beside the first instead of over it. A redelivered receipt processed on a later
  day is an identical copy in that day's index; readers dedupe on the fields. Each message is checked
  for shape (version, tenant id, kinds, sizes, hex formats, `leaf_index < tree_size`, at most 1,000
  leaves); a message that fails is dropped, counted and logged with the field's name, never its content.
  Bulk requests carry at most `WS3_BULK_MAX` documents, and the receipts consumer reads `WS3_BULK_MAX / 100`
  messages per pass (a receipts message holds up to 1,000 documents), so a backlog never builds an
  oversized `/_bulk` request.
  Templates `seal-checkpoints.json` / `seal-receipts.json`, retention `ism-seal-400d.json` (400 days, the
  longest document retention, so a document's leaf and checkpoint outlive it).
- **What these indices are, and are not.** They are a lookup aid, not evidence: anyone who can write
  OpenSearch can edit them too. A changed or deleted receipt or checkpoint can make a document unprovable
  (reported unsealed, or mismatch when WS-10's signed map names another version), never falsely proven:
  since ADR-013 Amendment 1 the evidence route reads the checkpoint, the per-document map, the inputs and the
  proofs from WS-10's own files, and uses receipts only to find an older version's leaf (each checked against
  the tiles). The verifier checks the checkpoint signature against a pinned key, each inclusion proof against
  the signed root and each map lookup against the signed map root.
- **Evidence package v3 (ADR-013 Amendment 1; v2 before WS-10's first v2 checkpoint).**
  `evidence_seal.plan()` reads WS-10's store read-only from `WS3_SEAL_TILES_DIR`
  (`services/shared/seal_tiles.py` `IndexReader`; the compose mounts the `seal-log` volume `:ro` at
  `/var/lib/fengarde/seal-tiles`): the newest checkpoint from WS-10's `checkpoints.jsonl` (its root checked
  against the tiles), the per-document map and the inputs WS-10 received after it. Each alert and event block
  gets a `seal` status: sealed (the map names this version), pending (WS-10 received it after the
  checkpoint), superseded (the map names a newer version, and a receipt of this older one is on disk),
  mismatch (WS-10 has no record of this version: 409), or unsealed. Receipts are queried per document,
  newest first (`find_doc_receipts`). Alerts and events of another tenant than the incident's get no block.
  Unset or unreadable store: every block is unsealed, never pending or sealed.
  Every map record a lookup reads, the root record included, must match the checkpoint's signed `map_root`;
  otherwise the block is unsealed and the reason names the record. When a v2 checkpoint's position in
  `inputs.log` (it is not signed) is not one in that file, or the file is missing or cannot be read, WS-3 cannot
  tell which versions wait for a checkpoint: every block is unsealed, with the reason, and the route answers 200.
- **`seal_catchup.py` (ADR-013 Amendment 1, opt-in).** `python services/ws3-indexer/seal_catchup.py
  --tenant T [--below N]` replays the stored receipts below WS-10's index start onto `seal.catchup`, newest
  first, and stops at the first leaf without a receipt (gap-free, owner answer 2). With WS-10's store mounted
  it then waits (`--wait`, default 60 s) and reads WS-10's frontier again: exit 0 when WS-10 holds every record
  sent, exit 3 with the real frontier when one was refused (a forged or edited receipt) or WS-10 is behind.

## Triage API — HTTP, separate listener (grown well past v0.3 C1; refreshed 2026-07-21)
- `TRIAGE_PORT` (default `8013`), on its own thread alongside the bus consumer.
- `GET /alerts/{id}/triage` → current `{status, note, updated_at}` (defaults to
  `status: "new"` for an alert with no triage yet — tolerant reader).
- `POST /alerts/{id}/triage` → `{status?, note?}`; partial update (an omitted field
  is preserved), status enum-validated, note length + body size capped,
  concurrent writes to one alert serialized (in-process) + OpenSearch optimistic
  concurrency (`find_alert_versioned`/`index_cas`) across replicas. Adds an
  OCSF-additive `triage` field to the existing alert doc.
- `GET/POST /alerts/{id}/report` (v0.4 Track R) — existing draft report, or
  generate one (`?template=nis2` for the M5 German/English NIS2 generator,
  otherwise the generic markdown backend). Every report is `status: "draft"` with
  a mandatory disclaimer.
- `GET /incidents` — newest-first (by `last_seen`) correlated-incident listing
  (WS-8 incidents), same bounded/filtered convention as `GET /alerts`.
- `GET /dashboard/alerts|events|ai-triage` (WP-6.2) — the console feeds nginx used to
  read straight from OpenSearch, now served here as `{"hits":{"hits":[{"_source":..}]}}`
  (alerts: newest 50 with `rule_title`; events: newest 100; ai-triage: newest 200
  with `alert_id` prefix `ai-`; `?gte=<epoch ms>` on alerts/events, invalid means 0).
  Caller must hold a session or `FENGARDE_API_KEY` (401 otherwise whenever RBAC is
  on). Scope: non-admin session = its own tenant (a `tenant_id` param cannot widen
  it); `admin` and the key = all tenants (`tenant_id` narrows); RBAC off + no key =
  open. Storage: `StorageAdapter.dashboard_hits(kind, tenant_id=, gte_ms=)`
  (memory + OpenSearch; other adapters answer 501).
- `GET /auth/check` (any valid credential) and `GET /auth/check-admin` (WP-6.2: key or
  `admin` session only; 401 anonymous, 403 other roles) — nginx `auth_request`
  targets; `/api/ops/*` and `/api/prom/*` use the admin one.
- `GET /entities/{id}` (Phase 5, 2026-09-04) — a WS-9-resolved entity's
  current canonical state (`entity.updates` topic, indexed).
- `GET /incidents/{id}/graph` (Phase 5) — the typed entity graph WS-8 emitted
  for this incident (`incident.graph` v2, indexed). When the graph carries
  ADR-012 `links`, the RESPONSE (never the stored doc, never the bus payload)
  adds to each link `keys` (`[{ns, h, from_role, to_role, from_trust,
  to_trust}]`: the hashed keys of the link's namespace that both endpoints'
  member alerts hold with the roles WS-8 links on) and `from_alert_ids` /
  `to_alert_ids` (`graph_links.py`, ADR-012 WP 9; test
  `test_graph_links.py`). Alerts of another tenant never contribute. An empty
  `keys` means the member alerts were not found or hold no matching key; the
  link is served as WS-8 emitted it. A `process_reconstructed` link (ADR-012
  S13) never has keys: its evidence is `hops` + `grade` from the alerts'
  `lineage`, so an empty `keys` there is by design. A graph without links is served
  unchanged.
- `GET /incidents/{id}/evidence` (Phase 5; v2 since ADR-013 WP-4, v3 since Amendment 1) — builds,
  hash-verifies, and serves this incident's evidence package (`fengarde.evidence-package.v3`, with per-block
  seals, map lookups and the signed checkpoint; see "Evidence package v3" above). A block whose stored copy
  WS-10 has no record of (`mismatch`) is a verification failure, so the route answers 409 naming the block;
  the body's `detail` reads "changed after sealing (WS-10 has no record of this version)". A version WS-10
  received but has not checkpointed reads `pending` (200), not 409. Serves the package on demand
  (`evidence_package.py`'s first real HTTP consumer); 409 (never a silent
  200) if a freshly-built package fails `verify_evidence_package()`.
- `POST /incidents/{id}/report` — builds and verifies the incident's evidence
  package, then renders and stores an incident-level draft report from it
  (`route_post_incident_report`; the same draft/disclaimer rules as the alert report).
- `/api/v1/...` (M4.3) — versioned aliases for every route above (`/alerts`,
  `/incidents`, `/events`, `/rules`, `/audit`, `/auth/*`, the entity/graph/evidence
  and admin routes), alongside the unchanged bare paths. Spec-vs-code drift is
  CI-tested against `contracts/triage-api.yaml`.
- `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` (M4.2, RBAC — see
  Auth below) — session cookie + `csrf_token`. Every session-authenticated
  `POST` (including `/alerts/{id}/triage` and `/alerts/{id}/report`) must echo
  the token back as `X-CSRF-Token` or gets 403.
- `POST /auth/mfa/enable`, `POST /auth/mfa/verify` (E3, 2026-08-06, opt-in
  per-user TOTP) — both require the acting user's own current password in
  the body (session cookie alone is not sufficient to touch MFA config),
  rate-limited separately from login lockout, every outcome audited.
  `FENGARDE_REQUIRE_ADMIN_MFA=true` (S3b, set by the hardened profile) makes
  TOTP mandatory for admins: an admin without active TOTP still logs in, but
  that session reaches only `/auth/me`, `/auth/logout` and these two routes
  (own account); everything else, `/auth/check` and `/auth/check-admin`
  included, answers 403 `{"error": "mfa_setup_required"}` until the code is
  verified. The second factor is per session: only a login with a code, or
  the session that verified the enrolment, becomes a full admin session;
  verify ends the account's other sessions. While TOTP is active, `enable`
  answers 409 unless the body carries a current `totp_code` (own account) or
  `"reset": true` (an admin resetting another user); wrong codes at enable
  and verify lock out per account (429). Login and `/auth/me` return
  `mfa_setup_required`; `/auth/me` also returns `mfa_active`. Other roles and
  the machine key are not affected.
- `GET /audit` (E1, 2026-08-06, admin-only) — recent entries from the
  append-only, capacity-capped, fail-open audit log
  (`services/ws3-indexer/audit.py`); records login/triage/report events.
- **Admin routes (2026-10-15, RBAC mode only, role=admin; any other role gets
  404, no session 401; every write needs the session's `X-CSRF-Token`; every
  write is audited; none exist when RBAC is off).** Handlers live in
  `admin_api.py` and `inventory_write.py`; `do_PUT`/`do_PATCH` mirror `do_POST`.
  - `GET /users`, `POST /users {username,password,role,tenant_id?}`,
    `PATCH /users/{name} {role?,password?,disabled?}` — password min. 12
    characters (`shared/users.py password_problem`); a role change, reset or
    disable ends that user's live sessions; the last active admin cannot be
    demoted or disabled (409); `password_hash`/`totp_secret` never leave the
    store; the audit entry names the changed fields, never a password.
  - `GET /webhooks` — `contracts/webhooks/*.yml` reduced to scheme + host,
    `secret_env` (the variable NAME), `min_score`, `tenant_id`, and `enabled`
    (whether that variable is set in this process). Read-only.
  - `PUT /rules/{id}/enabled {enabled, tenant_id?}` — edits the tenant's
    `disabled_rules` in `contracts/tenants/<tenant>.yml` (atomic replace;
    never touches rule conditions). WS-4 re-reads a changed tenant file on the
    next event (no restart). In compose the file lives on the shared
    `tenants-config` volume (rw here, ro in ws4-detection).
  - `POST /inventory/assets {mac,hostname?,ip?,sector?,type?,tenant_id?}` —
    validates strictly, then calls WS-6 `POST /assets/upsert` server-side
    (`INVENTORY_URL`, optional `INVENTORY_API_KEY`); WS-6 400 is relayed, any
    other WS-6 failure is a 502. nginx's `/api/inventory/` stays GET-only.
- Outbound webhooks (M4.4, `services/ws3-indexer/webhooks.py`) run in a
  separate thread on their OWN consumer group (`cg-webhook`) on the `alerts`
  topic — a slow/down receiver can never delay or duplicate indexing itself.
  Opt-in via `contracts/webhooks/*.yml`; no configs = no thread started.
- **Auth is opt-in, not absent**: `FENGARDE_API_KEY` (shared-secret, `services/
  shared/authz.py`) gates the triage/report/webhooks-config surface;
  `FENGARDE_RBAC_DB` (SQLite users + scrypt + sessions + roles) additionally
  gates everything behind a real session when set. Both default OFF (every
  pre-M4 deployment stays fully open, unchanged) — "unauthenticated write
  surface" is the default state, not the only state; see SECURITY.md §7.

## Storage adapter (swappable)
- `MemoryStore` (default, tests) / `OpenSearchStore` (env `STORAGE_BACKEND=opensearch`).
  Request construction is unit-tested against a fake transport; live-verified against
  a real OpenSearch cluster (idempotent upsert, real 409 CAS conflict, transient-retry)
  via `services/ws3-indexer/storage/test_opensearch_live.py` (`make test-live` /
  CI's `redis-integration`-adjacent live lane).
- Idempotent on `siem.ingest_id` / `alert_id` (at-least-once delivery).

## Environment (read by `main.py` / `triage_api.py` / `audit.py` / `reporting.py`)
- `STORAGE_BACKEND` (`memory` default | `opensearch`) — which storage adapter `main.py` builds.
- `WS3_SEAL_LEAVES` (default on; `0`/`false`/`no`/`off` = off) — publish `seal.leaves` (ADR-013 WP-3).
- `WS3_INDEX_PAST_DAYS` (default `7`; `1` to `400`, anything else = default with a warning) — how old a
  document's own date may be to name its daily index; see "Which day" above.
- `FENGARDE_OPT_IN_RULES` and `FENGARDE_PLUGIN_RULE_DIRS` — read by `rules_view.py` so
  `GET /rules` and the rule switch show what WS-4 actually evaluates (default-off rules
  opted in for every tenant; rules shipped in plugin packs). WS-4 reads the same two
  variables for detection itself; keep the values in sync across both services.
- `RATE_LIMIT_TRUST_PROXY_HEADER` (`1`/`true`/`yes`) — rate-limit per the client IP in the
  proxy's forwarded header instead of the socket peer (nginx reverse-proxy topology).
- `TRIAGE_PORT` (default `8013`) — HTTP listener port.
- `PORT` — alias read by the runner for the health/metrics listener host/port
  wiring (see `shared/runner.py`).
- `OPENSEARCH_URL` — storage endpoint (else `http://localhost:9200`); may be a
  comma-separated node list (multi-node write failover, FIX H6).
- `BUS_BACKEND` / `REDIS_URL` / `REDIS_PASSWORD` / `REDIS_SENTINEL_HOSTS` /
  `REDIS_SENTINEL_MASTER` — bus backend (memory / redis / redis-sentinel).
- `FENGARDE_API_KEY`, `FENGARDE_REQUIRE_AUTH`, `FENGARDE_RBAC_DB`,
  `FENGARDE_ADMIN_PASSWORD` — auth (see SECURITY.md §2).
- `FENGARDE_SESSION_BACKEND` (memory|redis) and `FENGARDE_SESSION_SECRET`
  (required non-empty for the redis session backend — signing).
- `INVENTORY_URL` (default `http://ws6-inventory:8000`), `INVENTORY_API_KEY` —
  target of the admin add-device route (`inventory_write.py`).
- Startup pre-creates today's `reports-*` index so the first report on a fresh
  stack does not pay OpenSearch's lazy index creation inside nginx's 5s timeout.
- `STREAM_REAP_INTERVAL_S` — acked-stream reaper cadence.
- `REPORT_BACKEND` (template|http), `REPORT_BACKEND_TIMEOUT`,
  `FENGARDE_SEC_REPORT_URL` — incident-report backend seam (`reporting.py`).
- `RATE_LIMIT_REQUESTS_PER_MIN` (default off / ≤0) — per-IP request rate cap.
- `FENGARDE_AUDIT_LOG` and `FENGARDE_AUDIT_MAX_ENTRIES` — audit JSONL path /
  capacity cap (`audit.py`; fail-open, never breaks a request).

## Contract tests
- `python test_contract.py`  (MemoryStore; routing + idempotency)
- `python test_seal.py`  (ADR-013 WP-3: leaf order and content, triage unsealed, checkpoint/receipt
  indexing and shape checks, and end to end with the real WS-10 service: every stored event and alert
  verifies against a signed checkpoint, a document changed to content no sealed version had does not;
  a batch seals only the payloads it wrote; seal bulk requests stay bounded)

## Run locally
- `python main.py`  (memory store + memory bus by default)
