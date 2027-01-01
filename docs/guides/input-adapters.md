# Input adapters for real shippers (WP-1.3)

Structured sources reach the bus either as dicts in a parser's OWN convention
(EventID/TimeCreated/SubjectUserName, ...) or as whatever a real shipper emits.
The adapters in `services/ws2-normalization/adapters/` sit between the two:
a pure, total rewrite from the shipper's JSON shape to the dict the target
parser already expects. They run in WS-2, before parser `resolve()`, keyed by
`meta.shipper` — the value the sender puts in the `X-Fengarde-Shipper` header
(or `?shipper=` query param) on the HTTP ingest edge — with deterministic
shape-sniffing as fallback for unlabelled records.

```
shipper --NDJSON, X-Fengarde-Shipper: winlogbeat--> ws1 POST /v1/ingest
        --source_type=windows_eventlog&format=ndjson--------------> raw.events
        --> ws2 adapt_record() --> resolve() --> parser --> OCSF
```

## Adapters today

| `shipper` id | source | target parser | what changes |
|---|---|---|---|
| `fluentbit-winevtlog` | Fluent Bit `winevtlog` input, **`event_data_as_map: true`** (Windows) | `sysmon`, `windows_eventlog` or `active_directory` (4625, 4768, 4771) | nested `EventData` map (real Fluent Bit 4.2.8 shape) flattened to the parser keys; `TimeCreated` string → epoch ms; Sysmon records routed by provider/EventID |
| `winlogbeat` | Winlogbeat 7/8 ECS output (Windows); real records read from 8.19.3 only, `Security` channel | `sysmon`, `windows_eventlog` or `active_directory` (4625, 4768, 4771) | `winlog.*` nesting flattened to the parser keys; `winlog.time_created`, else `@timestamp` (what 8.19.3 writes) → epoch ms |
| `fluentbit-journald` | Fluent Bit `systemd` input (Linux) | `generic_syslog` → text-sniff routes sshd lines to `linux_ssh` | journald field map → RFC 3164 line built from record fields only |
| `docker-json` | Docker `json-file` driver lines plus `docker_id`/`docker_name` added by the shipper config (e.g. a Lua filter; Fluent Bit has no `docker` filter) | `generic_syslog` → text-sniff routes lines starting `sshd[pid]:` to `linux_ssh` | `{log,stream,time}` → RFC 3164 line; header rebuilt from record fields only |

One sender-side rule: `source_type` must stay a REGISTERED parser
(`windows_eventlog`, `sysmon`, `generic_syslog`, ... — ws1 rejects unknown
values with a 400). The adapter re-labels within its own family by record
content.

## Sending

```bash
# Winlogbeat (or any shipper) -> FENGARDE HTTP ingest
curl -sS -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog&format=ndjson' \
  -H "Authorization: Bearer <FENGARDE_INGEST_TOKEN>" \
  -H 'X-Fengarde-Shipper: winlogbeat' \
  -H 'Content-Type: application/x-ndjson' \
  --data-binary @winlogbeat.ndjson
```

`windows_eventlog` covers both parses: a Sysmon record in the same stream is
re-routed to `sysmon` by the adapter (mixed Security+Sysmon channels are the
documented Fluent Bit setup).

## Fixture provenance (honesty ledger)

- `fluentbit-winevtlog` FIXTURE — **hand-transcribed from a published third-party output (not a capture made here)**: output of
  fluent-bit 2.0.6's `winevtlog` input on a Windows host (2023-01-17),
  published by ClickHouse in *"Send Windows Event Logs to ClickHouse with
  Fluent Bit"* (clickhouse.com/blog/...). Transcribed by hand, not byte-exact:
  `StringInserts` is truncated to two entries (the adapter never reads it) and no
  capture file or hash is stored in this repo, so the "real" label rests on that post.
- `fluentbit-winevtlog` SECURITY_FIXTURE — **template-derived**: keys are the
  standard Security-4624 event-data names (Microsoft's event template, echoed
  by Winlogbeat's exported-fields catalog), values in the plugin's flat
  rendering mode.
- `winlogbeat` FIXTURE / SECURITY_LOGON_FIXTURE — **template-derived**: field
  catalog is the official
  `elastic.co/docs/reference/beats/winlogbeat/exported-fields-winlog`;
  values model real 4688 / 4624 records in that shape. (A real pre-ECS
  Winlogbeat 1.x capture from 2016 exists at logz.io/blog/windows-event-log-
  analysis — historical shape only; the adapter targets the current nested
  ECS shape.)
- Real records of `fluentbit-winevtlog` (Fluent Bit 4.2.8) and `winlogbeat` (8.19.3) from a runner on 2026-12-25 are
  committed as `docs/guides/shipping/samples/windows-*-capture.json`; the fixtures above are not those records.
- Real records of `docker-json` (Fluent Bit 5.1.5 with the committed recipe, 2026-12-25) are committed as
  `docs/guides/shipping/samples/docker-*-capture.json`.
- `fluentbit-journald` FIXTURE — **schema-derived**: field names per systemd
  `journal-fields(5)` (freedesktop.org) + Fluent Bit `systemd` input manual;
  values model a representative sshd auth-failure entry. The RFC 3164 header
  is rebuilt ONLY from fields present in the record.
- `docker-json` FIXTURE — **documented shape**: the keys and time format of Docker's
  json-file example (docs.docker.com/engine/logging/drivers/json-file), with an own `log` text;
  `docker_id`/`docker_name` are fields the shipper config must add; they are not a documented Fluent Bit filter output (Fluent Bit has no `docker` filter).
  Since 2026-12-25 a **captured** record stands beside it, `docs/guides/shipping/samples/docker-sshd-stderr.fluentbit.json`: Fluent Bit 5.2.2 with the
  committed config, reading the log Docker 29.10 wrote for a container running a real sshd. It has the fixture's fields plus `path`, a 64-hex `docker_id`
  and `docker_name` = its first 12, and maps the same way (`test_adapters.py`).
- `fluentbit-winevtlog` CAPTURED_WIN11_APPLICATION — **real capture**: Fluent Bit 4.2.8 on
  Windows 11 (2026-11-05), Application channel, only `Computer` replaced by a placeholder.

Of the fixtures, only the captured and the transcribed one hold values from a real host; the values in the
others are modelled. The real records are the samples named above.

## Honest scope notes

- Fluent Bit `winevtlog` WITHOUT `event_data_as_map: true` renders the event
  text into `Message` and the data into `StringInserts`; the adapter does not
  reverse-engineer that render (too format-fragile). The recipe sets
  `event_data_as_map true`.
- A naked Docker `json-file` line (no `docker_id`/`docker_name`; a
  `--log-opt tag` alone is not read) has no identifier to build an honest RFC 3164 host/program
  from: the adapter leaves it untouched and it dead-letters with the standard
  "set source_type" hint. The shipping recipe must add `docker_id`/`docker_name` itself (e.g. a Lua filter).
- Winlogbeat's time (`winlog.time_created` where a record has it, which 8.19.3 did not write; else `@timestamp`) is ISO-8601
  with a UTC `Z`; any offset form is accepted; a naive timestamp is assumed UTC. If neither can be read, the key is dropped; the Fluent Bit
  adapter leaves an unparseable `TimeCreated` as it is (the parser then uses its received_at default) — an adapter never fabricates a time.
- Fluent Bit prints `TimeCreated` with the host's CURRENT UTC offset, not the one in force at the event time, so a record read after a DST switch that happened before it is dated one hour off by default (the real capture says `+0100`; the host log says `+02:00`). Setting `FENGARDE_WINEVTLOG_TZ` (IANA zone, read at call time, `fluentbit-winevtlog` only; invalid = ignored with one warning) interprets the printed wall clock in that zone instead; prefer Winlogbeat (UTC) where DST accuracy matters. Measured at a real DST boundary on 2026-12-22 (Fluent Bit 4.2.8, one `Europe/Berlin` host, `System` and `Application`, 436 records): unset, the 50 records from before the switch were dated 3600 s late and the 386 after it were exact; with `Europe/Berlin` all 436 were exact. In the repeated autumn hour the printed offset chooses the pass: exact for a record read live; read afterwards both passes print the same text, and the first is dated one hour late (replayed from a runner's stamps of 2026-12-25). The shipped Windows recipe avoids all this since 2026-12-25: its Lua filter sends `TimeCreated` in UTC (`2026-10-25T01:30:00.016Z`), which the adapter passes on unchanged and the setting does not touch. See `docs/guides/shipping/windows.md`.
- The journald adapter only rebuilds a header from a plain-token `SYSLOG_IDENTIFIER`/`_COMM` (`[A-Za-z0-9_.@-]{1,64}`), and a plain `_HOSTNAME`; anything else (e.g. `logger -t 'sshd[9]: Accepted ...'`) leaves the record untouched. A `_PID` that is not digits only is left out of the header.
- One exception to "an adapter never fabricates a time": a journald record with neither a usable `_SOURCE_REALTIME_TIMESTAMP` nor `__REALTIME_TIMESTAMP` gets the RECEIPT time (`meta.received_at`, stamped by ws1) as the date in its rebuilt header, and `meta.journald_time` is set to `received_at`. Without a date the line has no RFC 3164 header, so `generic_syslog` cannot parse it, and the record dead-lettered after ws1's HTTP edge answered 200. This is the same received_at default the structured parsers fall back to. It is the receipt clock, not the entry's own. A record that also has no `received_at` (not one ws1 produced) still has no header.
- `adapt_record` is itself total: an exception inside any adapter or sniffer is treated as "declined" and the payload passes on unchanged.
- `meta.docker_time` is evidence only; it never overrides the WS-1 receipt
  clock (`meta.received_at`, Q12 semantics).

## Live verification (compose stack, 2026-11-04)

Rebuilt `ws1-collectors` + `ws2-normalization` from the WP-1.3 branch
(docker compose, redis untouched). One NDJSON record per shipper, each in its
own request with its own `X-Fengarde-Shipper` label — the label is per
request, which is exactly how a real fleet sends (one sender per label):

```
$ curl -sS -X POST 'http://127.0.0.1:8554/v1/ingest?source_type=windows_eventlog&format=ndjson' \
    -H 'Authorization: Bearer <FENGARDE_INGEST_TOKEN>' \
    -H 'X-Fengarde-Shipper: winlogbeat' ...           # -> HTTP 200
  (same for fluentbit-winevtlog -> windows_eventlog,
   fluentbit-journald -> generic_syslog, docker-json -> generic_syslog)

# without a Redis password: docker exec siem-bus redis-cli ...
$ docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin xlen normalized.events'   ->  5 (1 pre-existing + 4 new)
$ docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin xrange normalized.events - +' | grep -o '"source_type": "[a-z_]*"'
  "source_type": "windows_eventlog"   # winlogbeat 4624 logon  -> class 3002, actor jdoe
  "source_type": "sysmon"             # fluent-bit winevtlog Sysmon capture -> routed by ProviderName
  "source_type": "linux_ssh"          # journald sshd failure    -> RFC 3164 rebuild + text-sniff
  "source_type": "generic_syslog"     # docker json-file line    -> header rebuilt from record fields
```

Lesson captured by the live test's first attempt: labelling a whole mixed
batch `winlogbeat` made the other three shapes no-op (the winlogbeat adapter
correctly declined them) and they dead-lettered with "parser returned None" —
the shipper label must match the record shape within a batch. (Today a declined label falls
back to shape detection, but only for adapters that serve the request's `source_type`: a
journald record sent as `windows_eventlog` still dead-letters.)

## Ships with

- `services/ws2-normalization/test_adapters.py` — per-adapter fixture→parser
  checks through the full WS-2 path (incl. OCSF validation), sniff negative
  controls, shipper-label-vs-sniff precedence, no-op guarantee, and the
  extreme-value totality sweep (3,039 mutations, none raised; includes year-1/9999 and offset timestamps for every time field).
- Recipes for the shipping side are in `docs/guides/shipping/` (WP-1.4).