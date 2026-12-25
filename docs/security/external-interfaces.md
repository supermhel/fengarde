# External interfaces

An index of every interface through which something outside a FENGARDE service can talk to it, or it to the outside:
listener, authentication, default address, and where the interface is described. Checked against the code and the Compose
files of `main` at `d44b1581` on 2026-12-24. Who uses them and with which rights is in
[actors-and-actions.md](actors-and-actions.md).

"Demo" is `make up`; "hardened" is `make up-hardened`. To list what your own configuration publishes, run
`python tools/check_open_surfaces.py --profile demo` or `--profile hardened --env-file infra/hardened.env`.

## Network: into the stack

| Interface | Port | Authentication | Demo address | Hardened address | Described in |
|---|---|---|---|---|---|
| Syslog over UDP | 5514/udp | none | **all interfaces** | `127.0.0.1` (`FENGARDE_SYSLOG_BIND`) | [running-the-stack.md](../guides/running-the-stack.md), [SECURITY.md](../../SECURITY.md) §5 |
| Syslog over TCP | 5515/tcp | none | `127.0.0.1` | not published | [syslog-tcp.md](../guides/syslog-tcp.md) |
| Extra syslog ports with a fixed source type | operator's choice (`SYSLOG_EXTRA_LISTENERS`) | none | off | off | [WS-1 INTERFACE.md](../../services/ws1-collectors/INTERFACE.md) |
| HTTP ingest, `POST /v1/ingest` | 8554/tcp | bearer token; the listener does not start without one (a loopback-only developer switch exists) | `127.0.0.1` | through Caddy only, `https://ingest.internal` | [ingest-http.md](../guides/ingest-http.md) |
| HTTPS ingest with client certificate | 8555/tcp | TLS client certificate | off | off; `127.0.0.1` with `MTLS=1` (`FENGARDE_MTLS_BIND`) | [hardened-profile.md](../guides/hardened-profile.md) |
| Syslog over TLS with client certificate | 6514/tcp | TLS client certificate | off | off; as the row above | [hardened-profile.md](../guides/hardened-profile.md) |
| Console (web interface) | 8080/tcp | console login if RBAC is on; optional basic auth (`infra/docker-compose.auth.yml`) | `127.0.0.1`, **no login** | through Caddy only, `https://siem.internal`, login | [console-demo.md](../guides/console-demo.md), [SECURITY.md](../../SECURITY.md) "Dashboard session gate" |
| TLS edge (Caddy) | 443/tcp | none of its own | off | `127.0.0.1` (`FENGARDE_TLS_BIND`) | [tls-profile.md](../guides/tls-profile.md) |
| Triage and admin API (WS-3) | 8013/tcp | API key or session; **none by default** | not published; reached through the console | the same, login or key needed | [`triage-api.yaml`](../../contracts/triage-api.yaml), every route |
| Inventory API (WS-6) | 8000/tcp | API key; **none by default** | `127.0.0.1` | `127.0.0.1`, key needed | [`inventory-api.yaml`](../../contracts/inventory-api.yaml) |
| Health and metrics (`/health`, `/metrics`, `/metrics/prom`) | 8001 to 8006, 8008 to 8010 | none, by design | not published | not published | [SECURITY.md](../../SECURITY.md) §11 |
| Redis | 6379/tcp | password, **none by default** | `127.0.0.1` | not published, password needed | [`bus-topics.md`](../../contracts/bus-topics.md) |
| OpenSearch | 9200/tcp | **none** (security plugin off) | `127.0.0.1` | not published, users and TLS | [`opensearch-mappings/`](../../contracts/opensearch-mappings/) |
| OpenSearch Dashboards | 5601/tcp | **none** | `127.0.0.1` | `127.0.0.1`, login | [hardened-profile.md](../guides/hardened-profile.md) |
| Prometheus, Grafana, GoatCounter (opt-in `observability`) | 9090, 3000, 8081 | none; password (demo `admin`/`admin`); its own | `127.0.0.1` | `127.0.0.1`; Grafana refuses weak passwords | [hardened-profile.md](../guides/hardened-profile.md) |

The `127.0.0.1` in this table is the address on the host. Inside the containers the services listen on all addresses of
the Compose network. Started without Compose, WS-1 binds TCP 5515, 8554, 8555 and 6514 to loopback, and UDP 5514, the
WS-3 and WS-6 APIs and the health servers to all interfaces.

Other overlays publish other addresses: `infra/docker-compose.homelab.yml` puts all three ingest ports on loopback until
you set a bind address ([homelab.md](../guides/homelab.md)); `infra/docker-compose.ha.yml` adds, on loopback, three
Redis Sentinels (26379 to 26381), three OpenSearch nodes (9201 to 9203, no login) and Dashboards (5602, no login).

### Paths behind the console

nginx (WS-7) serves the static console and forwards these paths; everything else is a static file.

| Path | Goes to | Checked by |
|---|---|---|
| `/api/alerts`, `/api/events`, `/api/ai-triage` | WS-3 `/dashboard/…` | WS-3 |
| `/api/auth/…`, `/api/triage/…`, `/api/rules`, `/api/incidents…`, `/api/entities/…`, `/api/audit` | WS-3 | WS-3; `/api/triage/…` reaches every WS-3 route |
| `/api/inventory/…` (`GET`, `HEAD`) | WS-6, with the server-side key unless the caller sends its own | nginx asks WS-3 `/auth/check` first; **not separated by the tenant of the user** |
| `/api/ops/ws1` to `ws5`, `ws8`; `/api/prom/api/v1/targets` and `query` | service metrics, Prometheus | nginx asks WS-3 `/auth/check-admin` first |

## Network: out of the stack

All of these are off until the operator sets an address.

| Interface | Turned on by | Protection | Described in |
|---|---|---|---|
| Alert webhooks (HTTP `POST`) | a file in `contracts/webhooks/` | HMAC-SHA256 signature; not sent when the secret is missing; no redirects; private target addresses refused | [webhooks.md](../guides/webhooks.md) |
| LLM (Ollama API) | `OLLAMA_URL` for WS-5; the shipped Compose files do not pass it | no redirects; answer coerced to fixed values | [ADR-006](../design/adr/006-local-first-llm-triage.md) |
| Report backend (HTTP `POST`) | `REPORT_BACKEND=http` and `FENGARDE_SEC_REPORT_URL` for WS-3 | no redirects; private target addresses refused; no authentication towards the backend | [`reporting.md`](../../contracts/reporting.md) |

## Files

| Interface | Direction | Trust | Described in |
|---|---|---|---|
| Detection rules, `contracts/rules/*.yml` | in | **run by WS-4 like code**; review them | [`sigma-convention.md`](../../contracts/sigma-convention.md) |
| Tenant files: rule switches, allow-list, aliases, scoring, allow-lists, OT points, enrichment (`contracts/`) | in | operator only; WS-3 also writes the rule switches | [`tenants/README.md`](../../contracts/tenants/README.md), [`identity-aliases.md`](../../contracts/identity-aliases.md) |
| Parser and rule plugins (Python entry points `fengarde.parsers`, `fengarde.rule_packs`) | in | **code** with the rights of WS-2 and WS-4 | [plugin-development.md](../guides/plugin-development.md) |
| Environment files (`infra/.env`, `infra/hardened.env`) | in | secrets; never commit them | [hardened-profile.md](../guides/hardened-profile.md) |
| Event format (OCSF) | internal, stored in OpenSearch | — | [`ocsf-event.schema.json`](../../contracts/ocsf-event.schema.json) |
| Evidence package (JSON, from `GET /incidents/{id}/evidence`) | out | hash chain inside; sealed parts can be checked against a pinned key | [ADR-013](../design/adr/013-evidence-sealing.md) |
| Audit list (`audit.jsonl`), spool files, backups | out | plain text on the host's volumes | [SECURITY.md](../../SECURITY.md) §2 and §8, [ops-lifecycle.md](../guides/ops-lifecycle.md) |

## Command line

These run with the rights of the person who starts them; none asks for a login of its own.

| Command | Purpose | Reaches |
|---|---|---|
| `fengarde-demo` | sample run without Docker | nothing outside its own process |
| `fengarde-verify` | check an evidence package offline | the given files |
| `tools/check_open_surfaces.py`, `tools/hardened_env.py`, `tools/rotate_hardened.py` | check, create and rotate the hardened configuration | the env file; the last one also the running stack |
| `tools/backup.py`, `tools/restore.py`, `tools/migrate_opensearch.py` | operations ([ops-lifecycle.md](../guides/ops-lifecycle.md), [upgrade.md](../guides/upgrade.md)) | local state files; OpenSearch |
| `tools/dlq_peek.py`, `tools/agent_log_shipper.py` | read or requeue dead letters; ship JSON logs | **Redis directly** |
| `services/ws6-inventory/manage_keys.py` | create, list and revoke inventory keys | the WS-6 key database |
| `services/ws3-indexer/seal_catchup.py`, `services/ws10-sealer/keygen.py`, `accept_unsigned.py` | sealing maintenance ([WS-10 INTERFACE.md](../../services/ws10-sealer/INTERFACE.md)) | Redis and OpenSearch; the sealer's volumes |
| `services/ws3-indexer/seal_lost.py` | list the sealed entries that the sealer's log no longer holds ([WS-3 INTERFACE.md](../../services/ws3-indexer/INTERFACE.md)) | reads OpenSearch and the sealer's log; writes to neither |
| `services/ws3-indexer/alerts_twice.py` | list the alerts stored more than once ([WS-3 INTERFACE.md](../../services/ws3-indexer/INTERFACE.md)) | reads OpenSearch; writes nothing |
| `make` targets | shortcuts for the above and for Docker Compose (`make help`) | Docker |

The other scripts in `tools/` and `eval/` are for development and measurement.

## What is tested, and what is not

- `services/ws3-indexer/test_route_contract.py` compares the routes of WS-3 with `contracts/triage-api.yaml` in both
  directions, and with the assembled handler. It does not compare bodies, parameters, status codes or roles.
- `tools/test_check_open_surfaces.py` checks the published ports of both profiles against recorded reasons.
- The five WS-6 operations were compared with `contracts/inventory-api.yaml` by hand on 2026-12-24. No test does it.
- The other rows of this page are read from the code and are not tied to it by a test.
