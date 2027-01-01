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
  partition key is the device label (`X-Fengarde-Source`, below) if the request
  has one, else the client IP.
* The body is capped at `INGEST_HTTP_MAX_BODY_BYTES` (default 1 MiB) →
  `413`. A malformed line never aborts the batch: it is counted in `skipped`
  with its error in `errors` (first 20).
* Per-tenant rate limiting `INGEST_HTTP_MAX_EVENTS_PER_SEC` (default 2000/s,
  same token-bucket machinery as the syslog listener), and an optional lower
  cap per source (`INGEST_HTTP_MAX_EVENTS_PER_SEC_PER_SOURCE`, off by default,
  "Per-source cap" below) → `429` when any record was shed, also when others were taken or spooled (`503` if records were
  dropped too). **Resend the whole batch then**, with the key it had from the first try on (Idempotent redelivery, below).
* When the bus is down: records are spooled with the same
  `collectors/spool.py` machinery as syslog if `INGEST_HTTP_SPOOL_PATH` is set
  → `202` (accepted for later delivery; `429` if a part was rate limited); without a spool → `503` (dropped,
  counted).
  A failed produce marks the bus down for 3 s: the rest of the batch and following
  batches in that window go straight to the spool (no per-event client timeout, so
  a large batch still answers `202` promptly); the drain thread probes recovery.
  If the bus fails in the middle of a batch, the answer is `200`: `accepted` counts the records already on the bus,
  `spooled` those that follow later. **Neither needs a resend.** That holds as long as the spool had room (else `503`, and
  `dropped` counts the lost ones) and nothing was rate limited (else `429`).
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

Under `FENGARDE_PROFILE=prod` ws1 does not start when that switch is set, to any
value (`0` and `false` too) and with or without a token next to it: it exits 1
and the message names the switch. Under Compose it then restarts in a loop; read
the message with `docker compose logs ws1-collectors`. Remove the switch and set `FENGARDE_INGEST_TOKEN`, or
give each sender its own token (next section).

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

**Send the key from the first try on.** A 429 or 503 can come back after part of the batch was already taken (`accepted`
plus `spooled`; a `note` says so). If the first try had the key, resend the whole batch unchanged with the same key: nothing is
stored twice as long as each record keeps its event time, because that time picks the day index. **If it had none, every resend of the whole batch stores the taken records again, also one that now sends a
key:** six records, of which three were taken, became nine (`test_http_batch_answer.py`). The answer does not say which
records were taken.

**With the key, these records are still stored twice** (`tools/test_alert_time_of_line_date.py`), because the resend gives them another day:

- A record dated by its arrival, resent after midnight UTC: every `cisco_asa` line, and any record without a time that can be read (a
  `linux_ssh` line without a date, or with a zone in letters such as `CEST`).
- A `linux_ssh`, `cef`, `dns_query`, `siemens_netsyslog` or `ruggedcom_ros` line, or an RFC 5424 line of `generic_syslog`, resent more
  than 7 days after the date in it. Up to then its own date counts, and it is stored once. The same happens when the date was more than
  1 day ahead at the first try and no longer is at the resend (`syslog-tcp.md`, "Which time an event gets").

**After a 429, wait and resend the whole batch.** Only a key sent from the first try on keeps the records that were already on the bus or
spooled from being stored twice.

**Keep a batch at or below the number of records the limit allows per second.** A larger one can be cut again at every resend and
may never go through; without a key, the records taken are stored again each time. In a test with the bus down, 25 records and a
limit of 10, Vector wrote 58 spool lines in 30 seconds that held only 10 different records.

**The key must be new for each batch** and stay the same only for the resends of that batch. A fixed header in a shipper's configuration
gives the same id to a record that comes again with the same content at the same place in a later batch, and only one of them is stored.

**A record that gets the receipt time as its date**, resent on another day (UTC), is stored a second time in that day's
index, even with the key: the `ingest_id` is the same, the daily index is not. This happens to a record without a date of
its own, and to every record of these sources, because their parsers do not use the date in the line: OpenSSH, Cisco ASA,
RuggedCom, Siemens, CEF, dnsmasq. A few rarer cases are listed in `services/ws3-indexer/INTERFACE.md`, "Which day".

**Importing old logs.** A record keeps the date its sender gave it, and a search finds it by that date. It is
stored in the daily index of that date only if the date is at most 7 days old when the record arrives; older ones go
into the index of the day they arrive. Before a large import, consider raising `WS3_INDEX_PAST_DAYS` on `ws3-indexer`
([sizing.md](sizing.md), "One limit on source dates for every family"), but not for bank events: `events-bank-*`
indices become read-only after 30 days, so events dated to an existing one would be refused.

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

If a request has two of these faults, the row further up answers. Two exceptions: a body that cannot be read or parsed (400)
is only seen after its size (413), and a busy server answers 503 (body: `error` only) before it looks at anything.

| Status | When | Body |
|---|---|---|
| 405 | GET, PUT, PATCH or DELETE (any other method gets the Python server's own 501) | `error` |
| 404 | wrong path | `error` |
| 401 | missing/wrong bearer token | `error` |
| 403 | dev switch used from a non-loopback peer; on the client-certificate listener, a certificate that names no usable sender | `error` |
| 400 | unknown source_type/format, conflicting query+header, bad body | `error` |
| 413 | body over `INGEST_HTTP_MAX_BODY_BYTES` | `error` |
| 422 | text-line source_type and a record with no usable line: none, a journald/Docker object the adapters cannot rewrite, an embedded line feed in `message`/`raw`/`line`, or over 64 KiB (nothing of the request is produced) | `error`, `errors` (the first 20 records, with the reason) |
| 503 | bus down and no spool or a full one (records dropped) | the counts below, `error`, + `note` if a part was taken |
| 429 | rate limit (tenant or per-source) shed records, whatever happened to the others, and nothing was dropped | the counts, + `note` if a part was taken |
| 202 | bus down, nothing reached the bus, every well-formed record is spooled | the counts, + `note` |
| 200 | processed; what the bus did not take any more is spooled | the counts, + `note` if records are spooled |

**The counts** are in every 200, 202 and 429 and in the 503 for dropped records, also when they are 0:
`received` = `accepted` + `spooled` + `skipped` + `dropped` + `rate_limited`.

| Field | Meaning | Resend? |
|---|---|---|
| `received` | records in the body; blank NDJSON lines do not count | |
| `accepted` | on the bus | no |
| `spooled` | written to ws1's disk, delivered when the bus is back | no |
| `skipped` | malformed; `errors` has the first 20 reasons | not as they are |
| `dropped` | not taken: bus down and no room in a spool | yes: the whole batch, see [Idempotent redelivery](#idempotent-redelivery) |
| `rate_limited` | not taken: over the rate limit | yes, later: the whole batch, the same way |

New since 2026-12-25: `received` and `dropped` everywhere, `spooled` on 200, 429 and 503 (before: only on 202), `rate_limited` on 200, 202 and
503 (before: only on 429). The older fields are as before. One status code changed: a batch that was partly spooled and partly rate limited, with
nothing on the bus, answered 202 and now answers 429.

## Verified against the compose stack

The output below was produced by running the real container stack
(redis + ws1-collectors), not a unit test, in November 2026, before the answer had all the counts above. The bearer token in the curls is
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
# without a Redis password: docker exec siem-bus redis-cli ...
$ docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin xrange raw.events - + COUNT 100' | grep -o '"ingest_id": *"[^"]*"' | tail -2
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

Filebeat→curl equivalent (or use `output.elasticsearch`-style custom output
plugins that push HTTP):

```
curl -X POST "http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog" \
  -H "Authorization: Bearer <FENGARDE_INGEST_TOKEN>" \
  --data-binary @events.ndjson
```

What each recipe does and does NOT cover, per source, is tracked in
[`docs/guides/shipping/`](shipping/README.md) (WP-1.4).

## Environment

| Var | Default | Meaning |
|---|---|---|
| `FENGARDE_INGEST_TOKEN` | — (required) | bearer token for `/v1/ingest` |
| `FENGARDE_INGEST_DEV_LOOPBACK` | off | allow missing token, loopback-only (dev); with `FENGARDE_PROFILE=prod` ws1 refuses to start while it is set |
| `INGEST_HTTP_HOST` | `127.0.0.1` | bind address |
| `INGEST_HTTP_PORT` | `8554` | bind port (checked by `infra/preflight.sh`) |
| `INGEST_HTTP_MAX_BODY_BYTES` | `1048576` | per-request body cap → 413 |
| `INGEST_HTTP_MAX_EVENTS_PER_SEC` | `2000` | per-tenant token bucket → 429 |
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
