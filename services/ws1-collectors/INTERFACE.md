# WS-1 Collectors — Interface Declaration

## Consumes
- External inputs: **live syslog over UDP** (`SYSLOG_UDP_HOST`/`SYSLOG_UDP_PORT`,
  default `0.0.0.0:5514`), **live syslog over TCP** (`SYSLOG_TCP_HOST`/
  `SYSLOG_TCP_PORT`, default `0.0.0.0:5515`, RFC 6587 framing — `newline`
  default, `octet-counting` via `SYSLOG_TCP_FRAMING`; WP-1.2,
  `collectors/syslog_tcp_server.py`; TLS/RFC 5425 is the follow-up PR),
  **live HTTP/JSON over TCP** (`POST /v1/ingest`, default `127.0.0.1:8554`,
  WP-1.1; see `docs/guides/ingest-http.md`), plus mock SNMP/NetFlow sources (see
  Mocks) — live SNMP/NetFlow transports are not yet wired.
- Contracts: B (bus topics).

## Produces
- Topic `raw.events` — `{source_type, raw, meta}`, partition key = source IP: the datagram's peer IP on the live UDP path (NOT written into `meta`, see below), `meta.ip` on the mock SNMP/NetFlow/sample-syslog path (`main.py`), **the poster's peer IP on the HTTP/JSON path** (`collectors/http_json_collector.py`, WP-1.1), **the TCP peer IP on the live TCP path** (`collectors/syslog_tcp_server.py`, WP-1.2).
  - **UDP syslog listener specifics** (`collectors/syslog_udp_server.py::build_raw_event`):
    every datagram is produced with `source_type=generic_syslog` (the listener
    cannot know the product) and `meta = {received_at, ingest_id, trace_id,
    tenant_id}`. The bus key is the datagram's peer IP, but the peer IP is NOT
    written into `meta` (no `meta.ip`), so parsers take endpoint IPs from the
    log line itself. WS-2 treats this one label as "unidentified syslog" and
    content-routes the line to a specific parser (sshd → `linux_ssh`, `%ASA-` →
    `cisco_asa`, `CEF:` → `cef`, dnsmasq `query[` → `dns_query`) when that parser
    parses it; anything else stays `generic_syslog`. See
    `services/ws2-normalization/INTERFACE.md` → Routing.
  - **TCP syslog listener specifics** (`collectors/syslog_tcp_server.py`, WP-1.2):
    RFC 6587 framing, one decoded frame = one `raw.events` record with the
    SAME shape as the UDP path (`source_type=generic_syslog`,
    `meta = {received_at, ingest_id, trace_id, tenant_id}`). `newline` framing
    (default) terminates frames on LF (CR stripped); `octet-counting` reads
    `MSG-LEN SP SYSLOG-MSG` with a tolerated trailing LF. Frames longer than
    `SYSLOG_TCP_MAX_FRAME_BYTES` (default 65536) or a non-numeric length header
    close that connection (counted in `/metrics`). Partial frames persist per
    connection; an idle connection (`SYSLOG_TCP_IDLE_TIMEOUT_S`, default 30 s)
    is closed, and `SYSLOG_TCP_MAX_CONNECTIONS` (default 64) bounds concurrent
    peers. Dispatch, rate limiting (token buckets) and the spool fallback
    (`SYSLOG_TCP_SPOOL_PATH`) are the shared `SyslogDispatcher` used by UDP.
    TLS (RFC 5425) is the follow-up PR.
  - **HTTP/JSON ingest specifics** (`collectors/http_json_collector.py`):
    `POST /v1/ingest?source_type=<registered parser>` with an NDJSON body
    (default) or a JSON array (`format=json-array`). `source_type` comes from
    the query parameter or the `X-Fengarde-Source-Type` header and MUST be a
    registered parser (`REGISTERED_SOURCE_TYPES` in the collector module,
    cross-checked against ws2's registry by `test_http_json_ingest.py`);
    unknown → 400. Each record becomes
    `{source_type, raw: <the record>, meta: {received_at, ingest_id, format,
    trace_id, tenant_id}}` — `raw` is the wire record (the parser's own key
    convention), `meta.format` is `ndjson`/`json-array`. Bearer token
    (`FENGARDE_INGEST_TOKEN`) required; 401 otherwise. Optional per-sender
    tokens (`FENGARDE_INGEST_SENDER_TOKENS_FILE`, one `<sender_id> <token>`
    per line; one id on several lines = rotation): a request presenting one
    gets `meta.sender_auth = {method: "token", id: <sender_id>}`, the only
    input that makes a causal key `observed` (ADR-012 amendment S2), signed in
    `meta.sender_auth_sig` (HMAC-SHA256 under `FENGARDE_SENDER_AUTH_KEY`, at least
    32 characters, 8 of them distinct, the same value in ws2; per-sender tokens without it are
    refused and ws1 exits with status 2). The shared token and the peer address
    never set it. Body cap → 413,
    per-source rate limit (reuses the syslog tenant/source token buckets; keyed by
    (sender, label) under a per-sender token, at most 64 labels per sender, the
    rest share one overflow bucket, counted in `http_sender_label_overflow`) → 429,
    malformed records counted in `skipped` (never abort the batch; also a record
    that cannot be serialised for the digest or the bus), bus down →
    spool (202) or 503 without a spool. Idempotent redelivery via the
    `X-Fengarde-Idempotency-Key` header (deterministic `ingest_id`; it also
    hashes the sender under a per-sender token). Full
    contract detail and response precedence: `docs/guides/ingest-http.md`.
- Topic `assets.updates` — `{mac, ip, hostname, seen_at}`, partition key = mac (fallback ip).

## Backpressure (B2, F4)
- Ingest-edge shedding: the UDP listener drops excess datagrams via a token bucket
  (`SYSLOG_MAX_EVENTS_PER_SEC`, default 2000/s) BEFORE the bus; no mid-pipeline
  trim. Depth watchdog (`RAW_EVENTS_DEPTH_WARN`) is monitoring-only.
- **Per-tenant, not a single global bucket** (`TenantTokenBuckets`): each
  `tenant_id` (from `meta.tenant_id`, stamped via the `TENANT_ID` env,
  `services/shared/envelope.py`) gets its own token bucket, so one tenant flooding
  the listener sheds only its own excess and can't consume another tenant's
  configured rate. Unknown/unset tenants share a bounded `_default` bucket.
- Opt-in zero-loss spool (`SYSLOG_SPOOL_PATH`, off by default;
  `SYSLOG_SPOOL_MAX_BYTES`): shed/undelivered events buffered to a bounded on-disk
  JSONL file and replayed. See SECURITY.md §8 (cleartext on disk).
- `WS1_SEED_MOCK` (default on): seed the bundled mock events and assets once per start (demo, e2e tests, quick-start).
  `0`/`false`/`no`/`off` skips the seed (real installs; the homelab override sets it). Any other unrecognised value
  keeps the seed on and logs a warning.
- Other tuning env vars: `SYSLOG_UDP_WORKERS`, `SYSLOG_UDP_QUEUE_MAXSIZE`,
  `SYSLOG_UDP_SO_RCVBUF`, `PORT` (health server).
- `/health` (on `PORT`) answers 503 `degraded` while the bus is unreachable, and also while a required ingest listener
  is down, with a fixed reason in `error`: syslog UDP always (failed bind, or its receive or a worker thread died),
  syslog TCP always (a failed bind or construction is kept as a failed listener, not as "not configured"), HTTP/JSON
  when requested (`FENGARDE_INGEST_TOKEN` or `FENGARDE_INGEST_DEV_LOOPBACK` set: a failed construction, for example
  an unusable `INGEST_HTTP_SPOOL_PATH`, a failed bind, or a stopped listener). With neither set, the HTTP listener is
  refused on purpose, logged at start, and counts as not configured. With `FENGARDE_INGEST_SENDER_TOKENS_FILE` set, a
  listener that does not start makes ws1 exit with status 2 instead.

## Mocks provided
- `mocks/sample_syslog.txt`, `mocks/sample_snmp.json`, `mocks/sample_netflow.json`
  let the whole service run offline with no sockets / SNMP agents.

## Contract tests
- `python test_contract.py`  (BUS_BACKEND=memory, no infra)

## Run locally
- `python main.py`  (offline, drains the mocks once)
