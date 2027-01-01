# WS-1 Collectors — Interface Declaration

## Consumes
- External inputs: **live syslog over UDP** (`SYSLOG_UDP_HOST`/`SYSLOG_UDP_PORT`,
  default `0.0.0.0:5514`), **live syslog over TCP** (`SYSLOG_TCP_HOST`/
  `SYSLOG_TCP_PORT`, default `0.0.0.0:5515`, RFC 6587 framing — `newline`
  default, `octet-counting` via `SYSLOG_TCP_FRAMING`; WP-1.2,
  `collectors/syslog_tcp_server.py`; no TLS on this port; syslog over TLS, RFC 5425, is a separate opt-in
  listener, see `SYSLOG_TLS_*` below),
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
    This listener has no TLS; the opt-in RFC 5425 listener is described below (`SYSLOG_TLS_*`).
  - **Extra syslog listeners with a declared `source_type`**
    (`collectors/extra_listeners.py`, `SYSLOG_EXTRA_LISTENERS`): optional
    extra UDP/TCP ports, each declared for one text-line parser, e.g.
    `SYSLOG_EXTRA_LISTENERS="5516/udp=cisco_asa,5517/tcp=linux_ssh"`. Every
    line on such a port is produced with `source_type=<declared>` instead of
    `generic_syslog`; record shape, `meta` and partition key (peer IP) are
    otherwise the same as the main ports. Mapping is by port, never by peer
    IP: behind a relay every line has the relay's address. Only text-line
    types are declarable (`collectors/text_line_types.py`:
    `cef`, `cisco_asa`, `dns_query`, `generic_syslog`, `linux_ssh`,
    `ruggedcom_ros`, `siemens_netsyslog`, all accepted by HTTP ingest too; equal to
    ws2's `parsers.TEXT_LINE_SOURCE_TYPES`, cross-checked by
    `test_port_source_type.py`). Grammar `PORT/PROTO=SOURCE_TYPE`, comma
    separated, at most 16; an empty entry, a bad port or protocol, a
    non-text type, a repeated `PORT/PROTO` or a port the main listeners,
    the HTTP ingest or the health endpoint use is refused. A refused spec or
    a failed bind is logged and makes `/health` answer 503 (`extra syslog
    listener <PORT/PROTO> is not running`). The extra listeners share the
    main UDP listener's dispatcher, else the main TCP listener's (token
    buckets, spool, counters, sender metrics; only the owner drains the
    spool); UDP host/worker knobs and TCP host/framing/limit knobs are the
    main ones'. Caveats: with neither main listener running they get a
    dispatcher of their own with NO spool, and each extra TCP port has its
    own `SYSLOG_TCP_MAX_CONNECTIONS` budget (up to 16 ports x the limit
    connection threads). `/metrics`
    adds `syslog_extra_listeners`, `syslog_extra_listeners_running` and
    `syslog_declared_events_produced_<type>`. WS-2 treats the declared type
    as authoritative, and a line its parser declines falls back to the
    unidentified-syslog path instead of dead-lettering (see
    `services/ws2-normalization/INTERFACE.md` → Routing). Recipe:
    `docs/guides/shipping/network-gear.md` → "One port per product".
  - **HTTP/JSON ingest specifics** (`collectors/http_json_collector.py`):
    `POST /v1/ingest?source_type=<registered parser>` with an NDJSON body
    (default) or a JSON array (`format=json-array`). `source_type` comes from
    the query parameter or the `X-Fengarde-Source-Type` header and MUST be a
    registered parser (`REGISTERED_SOURCE_TYPES` in the collector module,
    cross-checked against ws2's registry by `test_http_json_ingest.py`);
    unknown → 400. Each record becomes
    `{source_type, raw: <the record>, meta: {received_at, ingest_id, format,
    trace_id, tenant_id}}` — `raw` is the wire record (the parser's own key
    convention), `meta.format` is `ndjson`/`json-array`. **Text-line types**
    (`collectors/text_line_types.py`) are the exception, because their parsers
    read `raw` as one string: a bare JSON string record, or the first string
    `message` / `raw` / `line` of an object (trailing CR/LF stripped), becomes
    `raw`; an object WS-2's journald/Docker adapters WILL rewrite (decided by
    `collectors/adapter_mirror.py`, a copy of their rules drift-checked
    against `adapt_record` by `test_port_source_type.py`) passes through
    unchanged; a line must be one line (no embedded LF in `message`/`raw`/
    `line`; a journald `MESSAGE` or Docker `log` may span lines, which the
    adapter keeps as one event) of at most 64 KiB of UTF-8. A record with no
    usable line, a journald/Docker object the adapters would decline, an
    embedded LF in an unwrapped line or an oversized line makes the whole request
    a 422 with nothing produced (`http_text_line_rejected` counts the records;
    `errors` lists the first 20). Before this, such a batch got 200/202 and
    every record dead-lettered in WS-2. Bearer token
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
    spool (202, or 200 when a part reached the bus, or 429 when a part was rate
    limited) or 503 without a spool; the
    counts in the answer add up to `received`. Idempotent redelivery via the
    `X-Fengarde-Idempotency-Key` header (deterministic `ingest_id`; it also
    hashes the sender under a per-sender token). Full
    contract detail and response precedence: `docs/guides/ingest-http.md`.
    **Client certificates (ADR-012 S2-M, opt-in):** with `INGEST_MTLS_CERT_FILE`,
    `INGEST_MTLS_KEY_FILE` and `INGEST_MTLS_CLIENT_CA_FILE` set (optional
    `INGEST_MTLS_CRL_FILE`, `INGEST_MTLS_HOST`, `INGEST_MTLS_PORT` default 8555),
    a second HTTPS listener takes the same `POST /v1/ingest` and requires a client
    certificate chained to the client CA (TLS 1.2+, strict X.509, `clientAuth`,
    CRL checked when set). The subject CN (exactly one, `[A-Za-z0-9._:@-]{1,64}`)
    is the sender: `meta.sender_auth = {method: "mtls", id: <CN>}`, signed like a
    token id (so `FENGARDE_SENDER_AUTH_KEY` is required). No shared token, no
    proxy headers, no spool (503 when the bus is down), optionally at most
    `INGEST_MTLS_MAX_CONN_PER_PEER` connections per address (default 0 = off:
    NAT senders share one address). A certificate
    without a usable CN gets 403; a failed handshake never reaches HTTP. Metrics
    `mtls_http_*` (incl. `mtls_http_tls_handshake_failed`, `_tls_cert_rejected`,
    `_conn_refused_peer`).
    With `SYSLOG_TLS_CERT_FILE`, `SYSLOG_TLS_KEY_FILE`, `SYSLOG_TLS_CLIENT_CA_FILE`
    (optional `SYSLOG_TLS_CRL_FILE`, `SYSLOG_TLS_HOST`, `SYSLOG_TLS_PORT` default
    6514) a syslog-over-TLS listener (RFC 5425, octet-counting framing) does the
    same per connection: `method: "syslog_tls"`, the id re-checked against the
    certificate's expiry on every read (`tls_syslog_tls_cert_expired`); per-address
    cap `SYSLOG_TLS_MAX_CONN_PER_PEER` (default: the connection cap). It has
    its own dispatcher and rate budget (`tls_events_*`), writing to the UDP
    listener's spool when there is one. Any `INGEST_MTLS_*` / `SYSLOG_TLS_*`
    variable switches its listener on; a half-configured listener, an
    unreadable file, a CA file without a CA, or a CRL file without a CRL, with
    a certificate, past its nextUpdate, not yet valid, or missing a CA's CRL
    (by key identifier) stops ws1 with status 2.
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
- Opt-in, size-capped spool (`SYSLOG_SPOOL_PATH`, off by default;
  `SYSLOG_SPOOL_MAX_BYTES`): shed/undelivered events buffered to a bounded on-disk
  JSONL file and replayed. See SECURITY.md §8 (cleartext on disk).
- `WS1_SEED_MOCK` (default on): seed the bundled mock events and assets once per start (demo, e2e tests, quick-start).
  `0`/`false`/`no`/`off` skips the seed (real installs; the homelab override sets it). Any other unrecognised value
  keeps the seed on and logs a warning.
- Other tuning env vars: `SYSLOG_UDP_WORKERS`, `SYSLOG_UDP_QUEUE_MAXSIZE`,
  `SYSLOG_UDP_SO_RCVBUF`, `PORT` (health server).
- `/metrics` (on `PORT`, no login) has numbers about the syslog senders and no address: `syslog_senders` (tracked
  addresses, at most 1024, least recently seen dropped first), `syslog_top_sender_share` (0 to 1: the largest one's
  share of the events received from them since the start, spooled and shed ones included) and
  `syslog_senders_throttled` (how many of them have hit the rate limit). `SYSLOG_METRICS_PER_SOURCE=1` (off by default,
  warned about at start) adds `per_source`, the counters by address, to the JSON `/metrics`.
- `/health` (on `PORT`) answers 503 `degraded` while the bus is unreachable, and also while a required ingest listener
  is down, with a fixed reason in `error`: syslog UDP always (failed bind, or its receive or a worker thread died),
  syslog TCP always (a failed bind or construction is kept as a failed listener, not as "not configured"), HTTP/JSON
  when requested (`FENGARDE_INGEST_TOKEN` or `FENGARDE_INGEST_DEV_LOOPBACK` set: a failed construction, for example
  an unusable `INGEST_HTTP_SPOOL_PATH`, a failed bind, or a stopped listener). With neither set, the HTTP listener is
  refused on purpose, logged at start, and counts as not configured. With `FENGARDE_INGEST_SENDER_TOKENS_FILE` set, a
  listener that does not start makes ws1 exit with status 2 instead.
- `FENGARDE_PROFILE=prod` arms the start-up gate: ws1 exits with status 1, before any listener opens, without a proper
  Redis password or with `FENGARDE_INGEST_DEV_LOOPBACK` set (HTTP ingest without a token, loopback only; any non-empty
  value counts). Outside `prod` the switch works as before.

## Mocks provided
- `mocks/sample_syslog.txt`, `mocks/sample_snmp.json`, `mocks/sample_netflow.json`
  let the whole service run offline with no sockets / SNMP agents.

## Contract tests
- `python test_contract.py`  (BUS_BACKEND=memory, no infra)

## Run locally
- `python main.py`  (offline, drains the mocks once)
