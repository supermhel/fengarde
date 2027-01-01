# WS-7 Dashboard — Interface Declaration

## Consumes (via nginx same-origin proxies, `templates/default.conf.template`
## — envsubst'd at container start; replaces the older `nginx.conf`)
- `/api/alerts` → WS-3 `GET /dashboard/alerts` (WP-6.2; was OpenSearch directly),
  same OpenSearch-shaped body `{"hits":{"hits":[{"_source":..}]}}`, newest 50 with
  `rule_title`, `?gte=` epoch ms; tenant-scoped by the session. Polled every 10s when
  live + tab visible (C2, `document.hidden` guard, skips DOM rebuild when the
  fetched set is byte-identical — protects an in-progress triage-note edit).
- `/api/triage/` → WS-3 triage API (`ws3-indexer:8013`) — GET/POST forwarded,
  prefix stripped. This location, `/api/incidents/`, `/api/entities/` and `/api/inventory/` pass the path on as it was
  sent (`$request_uri`), so an id's `%2F` arrives encoded; a path that only decoding or `..` brings there answers 404.
  The report feature (v0.4 Track R) has no separate `/api/report`
  location — it's reached through this same proxy at
  `/api/triage/alerts/{id}/report`, incl. the M5 `?template=nis2` NIS2/§32 BSIG
  draft option — "Rapport" button per alert row.
- `/api/rules` (C3, MITRE coverage heatmap) → WS-3's `/rules` read model
  (`list_rule_summaries`) — feeds the dashboard's "Coverage" view, shaded by real
  alert counts per tactic×technique.
- `/api/auth/` (M3 remainder) → WS-3's `/auth/{login,logout,me,check}`. Since WP-6.1
  (GH-2) the browser authenticates by its RBAC session cookie only; nginx does
  not hold, inject or compare `FENGARDE_API_KEY` (the dashboard container no
  longer receives it). The key is for machine clients, who send `X-Api-Key`
  and are passed through to WS-3.
- `/api/inventory/` → WS-6 inventory API (`ws6-inventory:8000`), prefix
  stripped — `window.INVENTORY_API` now DEFAULTS to this (2026-08-20 fix: it
  previously had no default at all, unlike every other `*_API` constant, so
  the Inventory view showed mock data on every deployment). Fetches
  `/assets?limit=200` and `/keys` (key metadata, never material). Falls back
  to `mocks/mock_data.js` only if explicitly overridden with
  `window.INVENTORY_API = null`. `/assets/{mac}` (Phase 5, 2026-09-04) is now
  called too: clicking a device in the Inventory drill-in renders the list
  snapshot immediately, then refreshes with this authoritative single-device
  read once it resolves ("live device record" vs "list snapshot" badge shows
  which one is on screen; a failed/unavailable fetch just keeps the snapshot,
  never blanks the panel).
- `/api/incidents` → WS-3's `GET /incidents` (WS-8 correlation) — the "Incidents"
  nav view's list. `/api/incidents/{id}/graph` and `/api/incidents/{id}/evidence`
  (Phase 5, 2026-09-04, separate nginx `location /api/incidents/` block —
  prefix match, does not disturb the exact-match list route above) feed the
  incident detail panel's entity-graph SVG (rendered client-side, no chart
  library — a layered-DAG layout derived from the edges themselves), the
  ADR-012 key-link list under it, the edge/link evidence panel (ADR-012 WP 9:
  kind in ADR-012's vocabulary, derived in `app/src/lib/evidence.ts`; basis,
  hashed keys, ADR-011 interval, scope trust, order and a "not causal
  because ..." list; DE/EN in `app/src/views/graph.i18n.ts`) and its
  on-demand "Build + verify" evidence-package button. `/api/entities/{id}`
  exists (same pattern) but nothing calls it yet — `incident.graph`'s own
  nodes already carry `entity_type`/`entity_value`/`label` inline, so the
  graph doesn't need a per-node entity lookup; it's there for a
  possible future standalone entity-browser view.
- `/api/audit` (2026-08-20) → WS-3's `GET /audit`, admin-scoped by the backend's
  own session check — the "Audit" nav view.
- `/api/ops/{ws1,ws2,ws3,ws4,ws5,ws8}` (2026-08-20; `ws5` added later) → each workstream's own
  `GET /metrics` (`services/shared/runner.py`) — the "Ops" nav view. Gated by
  `auth_request /api/auth/check-admin` (WP-6.2: admin session or valid API key;
  401 anonymous, 403 other roles), since these health ports were previously
  reachable only container-to-container. `/api/prom/*` (read-only Prometheus
  allowlist) uses the same admin-only gate.
- `/api/inventory/` (GET/HEAD) → WS-6, behind the same `auth_request /api/auth/check`
  gate; a login cookie goes on to WS-6, which applies the role and the customer of the session
  (ADR-014). A caller with neither a cookie nor an `X-Api-Key` (no users in WS-3) gets the server-side
  `WS6_INVENTORY_KEY` upstream (empty by default = zero-config demo) (SECURITY.md, "Dashboard session gate").
- `/api/events` → WS-3 `GET /dashboard/events` (newest 100, `?gte=`) and
  `/api/ai-triage` → WS-3 `GET /dashboard/ai-triage` (newest 200 alert docs with
  `alert_id` prefix `ai-`) (WP-6.2; were OpenSearch directly). Same body shape, so
  `app/src/data/api.ts` only adds an optional `?tenant_id=` (admin scope). nginx adds no `auth_request` there: WS-3
  authenticates and scopes by tenant itself (non-admin session = own tenant,
  `admin`/API key = all, anonymous = 401 with RBAC on; RBAC off + no key = open
  demo). On 502/503/504 nginx still answers an empty-hits body. A missing index
  now yields an empty hit list (200) instead of OpenSearch's 404. `/api/config.js`
  no longer exists (removed in WP-6.1). See SECURITY.md, "Dashboard session gate".
- Upgrade note: `ai-*` documents written before the ws5 tenant fix have no
  `tenant_id` and read as tenant `default`; purge or backfill them with an
  `_update_by_query` / `_delete_by_query` on `alerts-*` (`alert_id` prefix `ai-`,
  no `tenant_id`; exact snippets in SECURITY.md, "Dashboard session gate").

## Produces
- **The console (2026-10-15)** is a React + Vite + TypeScript app in `app/`,
  built in the Dockerfile's first stage and served at `/`. The old single-file
  UI at `/legacy/` was retired on 2026-10-20 (nginx location and file removed).
  Views, grouped:
  Detect (Overview, Alarms, Incidents), Investigate (Events log explorer,
  Coverage), Operate (Sources = how devices get connected, Inventory,
  Operations incl. System health from Prometheus, Audit, Settings), plus
  Account (MFA). Settings, the Inventory add-device form and the Coverage rule
  switch show for `role=admin` only and call WS-3's admin routes via
  `/api/triage/*` (see ws3-indexer/INTERFACE.md). DE/EN, light/dark, mobile.
  `/index.html` is `no-cache`, `/assets/*` immutable (hashed). `/api/prom/` is a
  read-only window onto Prometheus (`targets`, `query` only). The feature-by-
  feature status is `docs/archive/console-feature-matrix-2026-10-16.md`.
- **Demo build** (`npm run build:demo`, output `docs/console/`): the same console with every `/api/*` call answered in the browser by `src/demo/adapter.ts` from `src/demo/fixtures.json`, a recording of a lab run made by `tools/console_e2e/record_fixtures.mjs`. Timestamps are shifted to now, writes are in-memory only, the attack is hidden until "Replay the attack", and the page that embeds it can start the replay and hears about alarms through `postMessage` (same origin). The normal build contains none of it (`import.meta.env.VITE_DEMO`). Details: `docs/guides/console-demo.md`.
- Sign-in: username, password and an optional MFA code (the backend answers a missing or wrong code with the same 401 as a wrong password). The page shows the host, whether WS-3 answers, and a warning on plain HTTP away from localhost.
- The built bundle (`app/dist`, from `app/index.html`) is served as static files by nginx. No backend of its own.
- **Deep-linkable nav**: the URL hash (`#incidents`, `#audit`, ...) selects the active view
  on load and via `hashchange` (`app/src/App.tsx`) — bookmarkable/shareable links to one view;
  the routable ids are `overview`, `alarms`, `incidents`, `events`, `coverage`, `sources`,
  `inventory`, `operations`, `audit`, `account`, `settings` (see `tools/console_e2e/lib.mjs`).
  An unknown or empty hash falls back to Overview.
- Alert/triage/inventory/source-derived values are rendered through React, which escapes text
  by default; the source (`services/ws7-dashboard/app/src`) has no `dangerouslySetInnerHTML`,
  and the report view renders as text. (The `esc()` helper belonged to the retired single-file UI.)
- **Login gate** (M3 remainder, opt-in): when `FENGARDE_RBAC_DB` is set on WS-3,
  a login form gates the app behind a real session (username + role + Sign out
  badge once authenticated); every session-write echoes the CSRF token WS-3
  issued at login. `GET /auth/me` 404s when RBAC is off, so the gate is skipped
  and the app renders exactly as before — byte-for-byte unaffected for every
  pre-M3 deployment.

## Structure
- `app/` — the React + Vite + TypeScript console (`app/src/views/*.tsx` is one file per view
  plus the sign-in screen; `app/src/lib/i18n.ts` holds the German/English strings).
- `templates/default.conf.template` — nginx config, envsubst'd at container start.
- `Dockerfile` — two stages: Node builds `app/`, nginx serves the output.

## Contract tests
- `python test_contract.py`  (static checks of the Dockerfile and nginx proxy contract: the built
  bundle is copied in, no `/legacy/` UI or location remains, the `/api` proxies exist, the
  console source and lockfile are present)

## Run locally
- `docker compose -f infra/docker-compose.yml up ws7-dashboard` (nginx + the built console on :8080), or
  for console development `cd services/ws7-dashboard/app && npm run dev`.
