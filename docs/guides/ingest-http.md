# HTTP/JSON ingest (`POST /v1/ingest`) — WP-1.1

FENGARDE can take structured JSON directly over HTTP. Point Vector, Fluent Bit,
Filebeat, n8n or an AI-agent gateway at ws1's ingest endpoint with one config
line; each record lands on `raw.events` exactly like the syslog path, with the
`source_type` you declare so WS-2 routes it to the right parser.

```
POST /v1/ingest?source_type=<registered-parser>         body: NDJSON (default)
POST /v1/ingest?source_type=<registered-parser>&format=json-array
Authorization: Bearer <FENGARDE_INGEST_TOKEN>
```

* The endpoint is served by ws1 (`services/ws1-collectors/collectors/
  http_json_collector.py`), bound to `127.0.0.1:8554` by default
  (`INGEST_HTTP_HOST`/`INGEST_HTTP_PORT`), published loopback-only in
  `infra/docker-compose.yml`.
* `source_type` comes from the query parameter **or** the
  `X-Fengarde-Source-Type` header. It MUST be a parser registered in WS-2
  (`generic_syslog`, `windows_eventlog`, `sysmon`, `linux_ssh`, `cef`, ...);
  unknown → `400`.
* Each JSON record is the dict the parser already expects in its own key
  convention (e.g. `EventID`, `TimeCreated`, `Computer` for
  `windows_eventlog`). It is placed in `raw` untouched; `meta` is stamped with
  `received_at`, `ingest_id`, `format`, `trace_id`, `tenant_id`. The bus
  partition key is the request's peer IP (same rule as the syslog path).
* The body is capped at `INGEST_HTTP_MAX_BODY_BYTES` (default 1 MiB) →
  `413`. A malformed line never aborts the batch: it is counted in `skipped`
  with its error in `errors` (first 20).
* Rate limiting `INGEST_HTTP_MAX_EVENTS_PER_SEC` (default 2000/s for all HTTP senders of the tenant together,
  same token-bucket machinery as the syslog listener; a cap per source is
  optional, see below) →
  `429` when any record was shed.
* When the bus is down: records are spooled with the same
  `collectors/spool.py` machinery as syslog if `INGEST_HTTP_SPOOL_PATH` is set
  → `202` (accepted for later delivery); without a spool → `503` (dropped,
  counted).
  A failed produce marks the bus down for 3 s: the rest of the batch and following
  batches in that window go straight to the spool (no per-event client timeout, so
  a large batch still answers `202` promptly); the drain thread probes recovery.
  A `http-json-spool-drain` thread replays the spool into the bus every 5 s
  once it accepts events again. Replay is **at-least-once**: a hard crash can
  re-send up to 500 already-delivered events (same `ingest_id`, so WS-3 stores
  one document). While the bus is up, live batches go straight to it and may
  overtake older spooled events (FIFO holds inside the spool only). An event the
  bus keeps rejecting is moved to `<spool>.dead` (capped at
  `INGEST_HTTP_SPOOL_MAX_BYTES`) so it cannot block the rest; a lone event with
  nothing behind it is parked after 10 failed passes. Parked events are not
  lost: after a clean drain pass the collector re-sends `<spool>.dead` at most
  every 5 minutes and keeps only what the bus still refuses (this undoes a
  bus flap that parked good events). If `<spool>.dead` cannot be written (disk error or its cap) the event stays in the spool, the pass stops and `http_spool_dead_letter_write_failures` counts it: nothing is dropped. A poison run of any length is walked past across passes (bounded work per pass), and one re-send call tries at most 500 parked lines. Watch `http_spool_pending_bytes`,
  `http_spool_drain_failed_passes`, `http_spool_dead_lettered` and
  `http_spool_dead_letter_redriven` on WS-1 `/metrics`.

## Auth

A bearer token is **required**. set `FENGARDE_INGEST_TOKEN` (compose passes it
through). Without a token the listener refuses to start (ws1 stays up for
`/health`, but `/v1/ingest` is not listening); a missing/wrong token on a
request → `401`. For local development only, an explicit loopback-only switch
(`FENGARDE_INGEST_DEV_LOOPBACK=1`) allows a missing token while bound to
loopback.

### Per-sender tokens (ADR-012 amendment S2)

The shared token says "some holder of the token", not which sender, and the
TCP peer address is a routing fact (behind Docker Desktop's published ports
every sender arrives as the gateway). To let causal keys reach scope trust
`observed`, give each shipper its own token in a file and point
`FENGARDE_INGEST_SENDER_TOKENS_FILE` at it:

```text
# <sender_id> <token>     one per line; # comments and blank lines are ignored
wks-jdoe   3f9c...64 hex chars...
plc-gw-07  a81e...64 hex chars...
```

- **sender id:** 1-31 characters of `[A-Za-z0-9._:@-]`. **token:** 32-512 printable ASCII characters, no
  spaces (generate with `openssl rand -hex 32`). The length rule makes a line written in the wrong order fail
  instead of turning the id into the bearer token.
- A request with `Authorization: Bearer <that token>` gets `meta.sender_auth = {method: "token", id}`.
  The token, not the address or `X-Fengarde-Source`, names the sender. The shared token keeps working, but
  it never names a sender.
- **Signing key (required with this file):** set `FENGARDE_SENDER_AUTH_KEY` to the same secret, at least 32
  characters with at least 8 distinct ones (`openssl rand -hex 32`), in ws1 **and** ws2-normalization. ws1 signs each `meta.sender_auth`
  (`meta.sender_auth_sig`, HMAC-SHA256 over the sender and the record) and ws2 copies the sender id only with
  a valid signature, so a process that writes the bus directly cannot name a sender. Without the key ws1
  exits with status 2; ws2 without it (or with another value) keeps every key `asserted`. Rotate it in both
  services together; events signed with the old key and still queued then read `asserted`. The signature covers
  the sender, ingest_id, tenant_id, received_at, source_type and the record, not the other meta fields.
  ADR-012, "Integrity on the bus".
- **Rotation:** up to 4 lines per sender id. Add the new token, switch the shipper, delete the old line,
  restart ws1. The sender's keys stay the same throughout. **Revocation:** delete the line and restart.
- **Refused:** a missing file, a short, non-ASCII, duplicated or shared-equal token, a malformed line
  (including one written as `<token> <id>`), or no usable `FENGARDE_SENDER_AUTH_KEY`. The log names the line number (never a value) and ws1 exits with
  status 2, so the orchestrator restarts or flags it; it does not stay up without its authenticated path. The
  file may carry a UTF-8 byte-order mark.
- Tokens travel as bearer headers: put TLS in front (the reverse proxy). The alternative is a TLS client
  certificate verified by ws1 itself on its own HTTPS port (8555, opt-in overlay
  `infra/docker-compose.mtls.yml`): the same `POST /v1/ingest` contract without an `Authorization` header,
  the certificate's CN as the sender id (`method: "mtls"`). See `docs/guides/hardened-profile.md`, "Sender
  identity by client certificate". Not built: a certificate verified by a trusted proxy (`proxy_mtls`).
- **Hardened profile:** `python tools/hardened_env.py --add-sender <id>` issues the token and
  `make up-hardened` installs it; the file is rendered for ws1 by a one-shot service
  ([hardened-profile.md](hardened-profile.md), "Per-sender ingest tokens").

The token port has **no** TLS. Put it behind the reverse proxy
described in `docs/guides/deployment.md` (Caddy) for transport encryption; the
deployment profile is WP-3.1.

## Idempotent redelivery

Add an `X-Fengarde-Idempotency-Key` header to make redelivery idempotent:
`ingest_id` is derived from the key + line ordinal + record content, so
resending the same batch with the same key produces the same `ingest_id`s
(downstream dedup by member just works). Without the key, every record gets a
fresh uuid4 — identical records are NOT collapsed (see the FIX-21 note in
`syslog_udp_server.py`). Redelivery must preserve line order. A request with a
per-sender token also hashes that sender into the id, so another sender who
knows your key and the exact record cannot produce your `ingest_id` (and a
sender's ids change if it switches between the shared token and its own token).
**Upgrade note (2026-12-03):** for a request with both a per-sender token and
`X-Fengarde-Idempotency-Key`, the `ingest_id` changes with this release. A batch
that was partly accepted (429/503) before the upgrade and resent after it is
indexed twice for its accepted part, so let shippers drain or finish in-flight
retries before upgrading ws1.

**Retrying a 429 or 503 without the key duplicates events.** Those responses can come back after part of the batch was
already accepted (the body says how many, and carries a `note` when it applies). A shipper that resends the whole batch
must send `X-Fengarde-Idempotency-Key`, or the accepted records are ingested twice.

## Behaviour notes

- Bodies may use `Content-Length` or `Transfer-Encoding: chunked`; the size cap applies to the decoded body.
- NDJSON records are separated by `\n` only. A line that is not valid JSON, is nested absurdly deep, or contains an integer
  over 4300 digits is counted as skipped; the rest of the batch is kept. (`format=json-array` rejects the whole body with 400.)
- `Authorization: Bearer` is matched case-insensitively. Query values are percent-decoded once.
- At most `INGEST_HTTP_MAX_CONCURRENT` connections are served at once (default 16); further connections get 503 immediately.
- `source_type` must be a built-in parser. Parser plugins register their own types inside ws2, which ws1 cannot see: list
  them in `INGEST_HTTP_EXTRA_SOURCE_TYPES` (comma-separated).
- **Text lines (`generic_syslog`, `linux_ssh`, `cisco_asa`, `dns_query`, `cef`, `siemens_netsyslog`, `ruggedcom_ros`).**
  These parsers read one syslog line, not a JSON object. Send each line as a JSON string, or as an object with a string `message`, `raw` or `line` (the first one
  present is used; a trailing CR/LF is stripped). The object's other fields (`host`, `timestamp`, shipper metadata) are
  dropped: put the device identity in `X-Fengarde-Source` (below). Each record is one line of at most 64 KiB of UTF-8,
  the same cap as the syslog TCP/UDP frames; an embedded line feed in `message`/`raw`/`line` is refused, not split.
  (A journald `MESSAGE` or Docker `log` may span lines, as a logged traceback does: the adapter keeps it as one event,
  and no second event can be smuggled in that way.) Full journald and Docker
  json-file records, sent as `generic_syslog` or `linux_ssh`, pass through unchanged for WS-2's adapters
  ([input-adapters.md](input-adapters.md)); a journald record without a usable entry timestamp is dated with its
  receipt time (`meta.journald_time = received_at`). A journald or Docker object the adapters cannot rewrite (journald without a
  valid `_HOSTNAME`, Docker without a container id or name and a `time`, or another source_type) is refused, because its
  text has no syslog header. If any record is refused, the whole request is a 422 and nothing of it is produced; `errors`
  says why for the first 20 records. (Before this, such a batch was accepted and every record dead-lettered in WS-2.) A
  line the declared parser does not model is normalized as a generic syslog event, not dead-lettered
  (`declared_text_fallback` on WS-2's `/metrics`). The generic parser needs a complete RFC 5424 header, or an RFC 3164 header
  followed by a program name and a colon (`app:`, `app[42]:`). A line with neither dead-letters in WS-2 unless the
  declared parser or another text parser recognises it (an `sshd[pid]:` or `CEF:` line with no header, for example),
  as on a syslog port declared for the same type. One difference from an undeclared syslog port: there a header-less
  SCALANCE sentence such as `Console: User bob logged in.` is still recognised; under a declared type it dead-letters.
  For `siemens_netsyslog` and `ruggedcom_ros`, send the whole syslog line with its header: the device name the Siemens
  rule pack groups on is the hostname in the line. `X-Fengarde-Source` labels the sender only, so a line without a
  hostname is normalized but not counted per device.

  ```sh
  printf '%s\n' '{"message":"<38>Dec  9 10:00:00 bastion01 sshd[4242]: Failed password for invalid user admin from 198.51.100.7 port 51000 ssh2"}' |
    curl -s -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=linux_ssh' -H "Authorization: Bearer $FENGARDE_INGEST_TOKEN" --data-binary @-
  ```
- **Device identity.** Send `X-Fengarde-Source: <device>` (or `?source=`; 1-128 characters of `[A-Za-z0-9._:@-]`) to label where
  a batch came from. The label keys the bus partition, the spool entry and the per-source rate limit, and is stored as
  `meta.source` (the TCP peer is always kept as `meta.shipper_ip`). Without it the TCP peer is used; behind a published Docker
  port or a relay every sender then looks like one address. The label is as trustworthy as the bearer token: any holder can
  claim any name, so it is never an authorization input.
- **Behind a reverse proxy (`INGEST_HTTP_TRUSTED_PROXIES`).** Default empty: `X-Forwarded-For` is ignored and the TCP peer is
  the client (so behind Caddy every unlabelled sender shares the proxy's address). Set it to the proxy's CIDR(s)
  (comma-separated) and, only when the TCP peer is inside that list, the client is the LAST `X-Forwarded-For` hop that is
  not itself trusted (if every hop is in the trusted ranges, the leftmost is the client); hops to the left of the first
  untrusted one are client-supplied and ignored, and an unparsable hop falls back to the peer. That
  address becomes `meta.shipper_ip`, the rate-limit/partition key (when unlabelled) and the spool key; the proxy hop is kept
  as `meta.shipper_proxy_ip`. A request from an untrusted peer can never spoof its address. The TLS profile sets this to Caddy's single fixed address (172.31.250.2), never to a whole private range: any other container on the compose network is then an ordinary client whose header is ignored. The forwarded IP is normalised (IPv6 case/compression, v4-mapped) before it becomes a key.
- **Per-source cap.** `INGEST_HTTP_MAX_EVENTS_PER_SEC_PER_SOURCE` (default 0 = off) limits one source's share of the tenant
  ceiling (`INGEST_HTTP_MAX_EVENTS_PER_SEC`). Under a per-sender token the bucket is keyed by (sender, label), so a sender
  that claims another sender's label drains only its own bucket; with the shared token the label alone is the key.
  One per-sender token gets its own bucket for at most 64 labels; further labels from that sender share one overflow
  bucket, so rotating labels cannot multiply the sender's rate (at most 65 times the per-source cap). Labels are kept
  until ws1 restarts: a sender with more than 64 devices behind one token shares the overflow bucket for the rest.
  Records routed to an overflow bucket are counted in `http_sender_label_overflow` on `/metrics`, and ws1 logs one
  line per sender when it first reaches the cap. The older nested per-IP bucket ran at the same rate as the tenant bucket and
  could never bind first, which is why a separate lower cap exists.

## Response codes (precedence)

| Status | When | Body |
|---|---|---|
| 200 | processed; body carries counts | `{accepted, skipped, errors}` |
| 202 | bus down, all records spooled | + `spooled`, `note` |
| 400 | unknown source_type/format, conflicting query+header, bad body | `error` |
| 422 | text-line source_type and a record with no usable line: none, a journald/Docker object the adapters cannot rewrite, an embedded line feed in `message`/`raw`/`line`, or over 64 KiB (nothing of the request is produced) | `error`, `errors` (the first 20 records, with the reason) |
| 401 | missing/wrong bearer token | `error` |
| 403 | dev switch used from a non-loopback peer | `error` |
| 404 | wrong path | `error` |
| 405 | non-POST method | `error` |
| 413 | body over `INGEST_HTTP_MAX_BODY_BYTES` | `error` |
| 429 | per-source rate limit shed records | + `rate_limited` |
| 503 | bus down, no spool (records dropped) or server busy | `error` |

## Verified against the compose stack

The output below was produced by running the real container stack
(redis + ws1-collectors), not a unit test. The bearer token in the curls is
shown as `<FENGARDE_INGEST_TOKEN>` — the literal value used for the run is
redacted from the repo (gitleaks gate).

```
$ docker compose ps ws1-collectors --format '{{.Ports}}'
0.0.0.0:5514->5514/udp, [::]:5514->5514/udp, 127.0.0.1:8554->8554/tcp

# NDJSON batch: 2 valid records + 1 malformed line (counted, batch continues)
$ curl -s -w '\nHTTP=%{http_code}\n' -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog' \
    -H 'Authorization: Bearer <FENGARDE_INGEST_TOKEN>' \
    --data-binary $'{"EventID": 4625, "TimeCreated": "2026-11-04T12:00:00.000Z", "Computer": "WIN-DEV-01"}\nnot-json\n{"EventID": 4634, "TimeCreated": "2026-11-04T12:00:02.000Z"}'
{"source_type":"windows_eventlog","format":"ndjson","accepted":2,"skipped":1,"errors":["line 2: Expecting value"]}
HTTP=200

# JSON array format
$ curl -s -w '\nHTTP=%{http_code}\n' -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=sysmon&format=json-array' \
    -H 'Authorization: Bearer <FENGARDE_INGEST_TOKEN>' -H 'Content-Type: application/json' \
    --data '[{"EventID":1,"Message":"x"},{"EventID":2}]'
{"source_type":"sysmon","format":"json-array","accepted":2,"skipped":0,"errors":[]}
HTTP=200

# Unknown source_type -> 400 (lists the registered parsers)
$ curl -s -w '\nHTTP=%{http_code}\n' -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=bogus' \
    -H 'Authorization: Bearer <FENGARDE_INGEST_TOKEN>' --data '{"a":1}'
{"error":"unknown source_type 'bogus'; registered: ['active_directory', 'cef', 'cisco_asa', 'cloudtrail', 'db_audit', 'dns_query', 'generic_syslog', 'inventory_diff', 'k8s_audit', 'linux_ssh', 'm365_audit', 'mail_gateway', 'mcp_agent', 'modbus_anomaly', 'n8n_audit', 'opcua_audit', 'ruggedcom_ros', 'siemens_netsyslog', 'suricata_eve', 'sysmon', 'vmware_vsphere', 'windows_eventlog', 'zeek_json']"}
HTTP=400

# No token -> 401; body over the 1 MiB cap -> 413
$ curl -s -o /dev/null -w 'HTTP=%{http_code}\n' -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog' --data '{"a":1}'
HTTP=401
$ python3 -c "print('{\"pad\":\"'+'x'*2000000+'\"}')" | curl -s -w '\nHTTP=%{http_code}\n' -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog' \
    -H 'Authorization: Bearer <FENGARDE_INGEST_TOKEN>' --data-binary @-
{"error":"request body exceeds 1048576 bytes"}
HTTP=413

# Idempotent redelivery: same X-Fengarde-Idempotency-Key -> SAME ingest_id on the bus
$ docker exec siem-bus redis-cli xrange raw.events - + COUNT 100 | grep -o '"ingest_id": *"[^"]*"' | tail -2
"ingest_id": "15fe782b-10b8-cc03-d298-6a940edd8fba"
"ingest_id": "15fe782b-10b8-cc03-d298-6a940edd8fba"

# WS-1 /metrics (inside the container): flat http_* counters
$ curl -s http://127.0.0.1:8001/metrics
{"service": "ws1-collectors", ... "http_events_accepted": 6, "http_events_malformed": 1,
 "http_body_over_cap": 1, "http_requests_ok": 4, "http_requests_4xx": 3, ...}
```

All six steps above ran on 2026-11-04 against `infra-ws1-collectors-1` built from
the WP-1.1 branch (compose project `infra`, redis = `siem-bus`); `XLEN raw.events`
counted exactly the accepted records (2 + 2 + 2 = 6), i.e. every accepted record
reached the bus and the malformed line did not.

## Shipper configs (one line)

Vector:

```toml
[sinks.fengarde]
type = "http"
inputs = ["parsed"]
uri = "http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog"
method = "post"
encoding.codec = "json"
framing.method = "newline_delimited"
auth.strategy = "bearer"
auth.token = "${FENGARDE_INGEST_TOKEN}"
```

Fluent Bit:

```
[OUTPUT]
    name       http
    match      *
    host       127.0.0.1
    port       8554
    uri        /v1/ingest?source_type=windows_eventlog
    format     json_lines
    header     Authorization Bearer ${FENGARDE_INGEST_TOKEN}
```

Until 2026-12-24 these two said `encoding.codec = "ndjson"` and `format ndjson`. Vector 0.64.0 refuses to start with the first;
Fluent Bit 5.2.2 takes the second, logs `unrecognized 'format' option` once and sends msgpack, which ws1 cannot read. Vector also
needs `VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true` to put the token in ([shipping/n8n.md](shipping/n8n.md)).

### Request limits

ws1 takes 1 MiB in one request (`INGEST_HTTP_MAX_BODY_BYTES`) and 2000 records per second (`INGEST_HTTP_MAX_EVENTS_PER_SEC`). A
shipper that catches up after a burst or an outage sends more than that in one request. ws1 answers `413` or `429`, the shipper sends the
same request again, and it never gets in; on a `429` ws1 also stores the first records of the request once more on every try.
Measured on 2026-12-24 with 5,000 lines written within 3 s:

| Shipper | ws1's default limits | ws1's limits changed as below |
|---|---|---|
| Fluent Bit `systemd` input, recipe in [linux-auth.md](shipping/linux-auth.md) | 900 to 3,100 arrived in seven of nine runs, all 5,000 in two; the missing ones were in a request that got `413` again and again | 5,000 arrived once, in 4 s |
| Fluent Bit `tail` input, recipe in [docker.md](shipping/docker.md) | 0 in eleven of thirteen runs, 1,300 and 1,400 in the other two | 5,000 arrived once, in 4 s |
| Vector `http` sink with `batch.max_events = 1000`, `request.rate_limit_num = 1`, `request.rate_limit_duration_secs = 1` ([tls-senders.md](shipping/tls-senders.md)) | 5,000 arrived once, in 5 s | not needed |

Fluent Bit 5.2.2 has no setting we found that keeps a request under a given size; it filled requests with 4,000 records. **Raise
the first two limits, and lower the third, before you connect Fluent Bit.** `infra/docker-compose.yml` does not pass them on, so put
them into a file of your own:

```yaml
# infra/ws1-http-limits.yml
services:
  ws1-collectors:
    environment:
      - INGEST_HTTP_MAX_BODY_BYTES=8388608
      - INGEST_HTTP_MAX_EVENTS_PER_SEC=20000
      - INGEST_HTTP_MAX_CONCURRENT=4    # memory, see below
```

Add the file to the `-f` files that you start FENGARDE with, as the last one. For the [homelab profile](homelab.md):

```sh
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml -f infra/ws1-http-limits.yml up -d ws1-collectors
```

**Do not leave out a file that you normally use.** With the base file alone the same command makes a homelab ws1 a demo one: UDP 5514
is published on all interfaces, both spools are off, and the bundled mock events are sent on every start. The hardened profile has
its own list of files and an `--env-file` ([hardened-profile.md](hardened-profile.md)). Later `up` commands need the new file too,
otherwise ws1 goes back to its default limits.

**Memory.** ws1 holds every request that it is reading in memory, up to `INGEST_HTTP_MAX_CONCURRENT` (16 by default) at once; the homelab
profile gives it 512 MiB. Measured on 2026-12-24 with journal records sent to ws1's HTTP listener alone, in a container:

| Requests at the same moment | ws1's peak memory | With homelab's 512 MiB |
|---|---|---|
| 16 of 8 MiB | 890 MiB | **the kernel killed ws1**, no record stored |
| 8 of 8 MiB | about 460 MiB | ran, with nothing to spare |
| 4 of 8 MiB | about 250 MiB | ran |
| 16 of 2.3 MiB, the largest that Fluent Bit sent here | about 300 MiB | ran |

A sender that finds all four places taken gets `503` and has to send again. For more places raise `mem_limit` of `ws1-collectors` in the
same file. The TLS port 8555 has as many places of its own: with both ports in use count the memory twice.

Filebeat→curl equivalent (or use `output.elasticsearch`-style custom output
plugins that push HTTP):

```
curl -X POST "http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog" \
  -H "Authorization: Bearer <FENGARDE_INGEST_TOKEN>" \
  --data-binary @events.ndjson
```

What each recipe does and does NOT cover, per source, is tracked in
[shipping/](shipping/README.md).

## Environment

| Var | Default | Meaning |
|---|---|---|
| `FENGARDE_INGEST_TOKEN` | — (required) | bearer token for `/v1/ingest` |
| `FENGARDE_INGEST_DEV_LOOPBACK` | off | allow missing token, loopback-only (dev) |
| `INGEST_HTTP_HOST` | `127.0.0.1` | bind address |
| `INGEST_HTTP_PORT` | `8554` | bind port (checked by `infra/preflight.sh`) |
| `INGEST_HTTP_MAX_BODY_BYTES` | `1048576` | per-request body cap → 413 |
| `INGEST_HTTP_MAX_EVENTS_PER_SEC` | `2000` | token bucket for all HTTP senders of the tenant together → 429 ([Request limits](#request-limits)) |
| `INGEST_HTTP_SPOOL_PATH` | unset | on-disk JSONL fallback when the bus is down |
| `INGEST_HTTP_SPOOL_MAX_BYTES` | spool default (64 MiB) | spool cap |
| `TENANT_ID` | `default` | tenant stamped on events and keying the tenant rate bucket |

**Docker Compose:** `infra/docker-compose.yml` passes `INGEST_HTTP_SPOOL_PATH`,
`INGEST_HTTP_SPOOL_MAX_BYTES` and `TENANT_ID` through from the host environment or
`.env` (empty spool path = disabled, so the default is unchanged). To enable the
spool put `INGEST_HTTP_SPOOL_PATH=/var/lib/fengarde/spool/http-spool.jsonl` in
`.env` (the `ws1-spool` volume is already mounted; keep it a different file from
`SYSLOG_SPOOL_PATH`), or add `-f infra/docker-compose.homelab.yml`, then
`docker compose ... up -d ws1-collectors`.
