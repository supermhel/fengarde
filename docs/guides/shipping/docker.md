# Docker

> **Status of this recipe.** The configs were linted with the official container images (Vector 0.61.0, Fluent Bit 5.1.5, rsyslog 8.2610.0,
> syslog-ng 4.12.0) and, where Linux-capable, run live on Docker Desktop against a real ws1 listener and the real WS-2 path
> (see the [Verification log](README.md#verification-log)). What was not run is stated below. The committed samples are adapter
> fixtures / templates, except three captures below: `docker-sshd-stderr.fluentbit.json` and the two `docker-*.fluentbit-capture.json` records ([sample provenance](README.md#sample-provenance)). `tools/test_shipping_recipes.py` runs them through WS-2.

Parser: `generic_syslog` for ordinary container output; `linux_ssh` when the container line is an sshd line (via the text sniff).
A container's application logs are **not** parsed by an app-specific parser, only as generic syslog text.

## Fluent Bit -> HTTP (adapter `docker-json`)

The example host `192.0.2.10` is a placeholder: see [Reaching ws1 from another host](README.md#reaching-ws1-from-another-host) (published address change + firewall) before pointing a remote shipper at it.

Ingest path: `POST http://<ws1>:8554/v1/ingest?source_type=<type>&format=ndjson` with
`Authorization: Bearer $FENGARDE_INGEST_TOKEN`, optional `X-Fengarde-Shipper` (adapter label, one per sender) and
`X-Fengarde-Source` (device name). See [../ingest-http.md](../ingest-http.md). This port has no TLS; put it behind the proxy in
[../deployment.md](../deployment.md) before leaving a loopback/LAN segment.

The adapter needs `docker_id` and/or `docker_name` **and** `time` on each record; a bare json-file line is left untouched and
dead-letters (documented no-op). This recipe keeps `time` with a custom parser and derives the ids from the file path with a
Lua filter. The adapter docs suggest Fluent Bit can add these ids itself. It cannot: Fluent Bit has **no `docker` filter** (checked against the
fluent/fluent-bit-docs `pipeline/filters` listing on GitHub, 2026-11-05), so the ids are derived from the file path. Consequence: with this
recipe `docker_name` is the first 12 hex of the container id, not the human container name.

```ini fluent-bit-docker.conf
# Fluent Bit (Docker host) json-file logs -> FENGARDE HTTP ingest. Linted and run live on Linux containers 2026-11-05 (README Verification log).
# WARNING: Authorization: Bearer goes over plain http:// -- cleartext on the wire; use the TLS front from docs/guides/deployment.md or keep it on a trusted segment.
# Until 2026-12-24 DB and storage.type stood under [FILTER], and Fluent Bit did not start ("lua: unknown configuration property 'db'").
# Outage handling (measured 2026-11-11, README 'Delivery guarantees'): Retry_Limit no_limits + filesystem storage + a tail DB. Create /var/lib/fluent-bit and make it writable by the Fluent Bit user first.
[SERVICE]
    storage.path  /var/lib/fluent-bit/storage/
    Flush         5
    Parsers_File  fluent-bit-docker-parsers.conf

[INPUT]
    Name        tail
    Path        /var/lib/docker/containers/*/*-json.log
    Path_Key    path
    Parser      docker_keep_time
    Tag         docker.*
    DB            /var/lib/fluent-bit/docker.db
    storage.type  filesystem

# The adapter needs docker_id / docker_name. This derives them from the file path
# (name = first 12 hex of the id). Container NAMES are not in the path.
[FILTER]
    Name      lua
    Match     docker.*
    script    docker_ids.lua
    call      add_ids

[OUTPUT]
    Name             http
    Match            docker.*
    Host             192.0.2.10
    Port             8554
    URI              /v1/ingest?source_type=generic_syslog&format=ndjson
    Format           json_lines
    Json_Date_Key    false
    Header           Authorization Bearer ${FENGARDE_INGEST_TOKEN}
    Header           X-Fengarde-Shipper docker-json
    Header           X-Fengarde-Source docker-host-01
    Retry_Limit      no_limits
```

```ini fluent-bit-docker-parsers.conf
[PARSER]
    Name         docker_keep_time
    Format       json
    Time_Key     time
    Time_Format  %Y-%m-%dT%H:%M:%S.%L
    Time_Keep    On
```

```lua docker_ids.lua
function add_ids(tag, ts, record)
  local id = record["path"] and string.match(record["path"], "/containers/(%x+)/")
  if id == nil then return 0, ts, record end
  record["docker_id"] = id
  record["docker_name"] = string.sub(id, 1, 12)
  return 1, ts, record
end
```

Samples (the adapter fixtures, i.e. the shape the adapter accepts; **NOT this config's literal output**: they carry a human
`docker_name` such as `n8n_bankcorp`, whereas this config's Lua sets `docker_name` to the 12-hex id):
[n8n container line](samples/docker-n8n.fluentbit.json) -> `generic_syslog`; [sshd in a container](samples/docker-sshd.fluentbit.json) -> `linux_ssh`.

Captured with this config on 2026-12-25 (Fluent Bit 5.2.2, OpenSSH 10.0p2 run with `sshd -D -e`): [a real sshd's failed login](samples/docker-sshd-stderr.fluentbit.json) -> `generic_syslog`, **not** `linux_ssh`:
`sshd -e` writes no `sshd[pid]:` prefix, so logins at an sshd that logs to its container's stderr do not reach the SSH rules. Read them from the journal or `/dev/log` instead ([linux-auth.md](linux-auth.md)).
This config's literal output, captured on 2026-12-25 (Fluent Bit 5.1.5, Docker 29.10.2 on Linux; a test container printed one line to stdout and one to stderr with `echo`):
[plain line](samples/docker-app.fluentbit-capture.json) -> `generic_syslog`; [sshd line](samples/docker-sshd.fluentbit-capture.json) -> `linux_ssh`.
**Before that day this recipe did not start:** since 2026-11-11 `DB` and `storage.type` stood in the Lua filter instead of the `[INPUT]`, and Fluent Bit stopped with `unknown configuration property 'db'`.

**Verified (Fluent Bit 5.1.5, Linux container):** `%L` consumed the 9-digit Docker fraction and the trailing `Z`: `2026-11-05T08:30:00.123456789Z` parsed to
08:30:00.123457 UTC (double precision), `...01.5Z` to 01.5; non-time text logs `invalid time format ... for 'garbage'`. With `Time_Keep On` the original `time`
string reaches ws1 unchanged. Run live: the Lua `add_ids` script added `docker_id` (64 hex from the path) and `docker_name` (first 12); two
json-file lines reached ws1 as `docker-json` / `generic_syslog` and normalized to class 1002. **Limit found:** the program slot is the 12-hex id, so a container's
line becomes `linux_ssh` only when the container's own text carries a syslog-style `sshd[pid]:` prefix (as the sshd sample does); a bare
`Failed password ...` line resolves to `generic_syslog`. The glob in `Path` is re-scanned every 60 s by default, so containers created later appear after up to a minute.

**Partial (split) lines are not reassembled.** Docker's json-file driver splits a long line (over 16 KiB) into several records (the driver's "partial" messages; the non-final pieces have no trailing `\n` in `log`); each piece becomes its own event here
(Fluent Bit's `Docker_Mode` / a multiline parser would be needed to join them; not configured, not tested). A `Failed password ...` line is far below that size, but a long stack trace or JSON blob is cut.

**Event time.** The rebuilt header carries the Docker `time` in UTC. For a container sshd line that is the event time when it lies at most 7 days before and 1 day after receipt, else the time of receipt ([../syslog-tcp.md](../syslog-tcp.md#which-time-an-event-gets)). Ordinary container lines go to `generic_syslog`,
which uses the rebuilt header date without that limit (month/day/time; the header has no year, so it gets the year of receipt, or the neighbouring year at the turn of the year). Those keep their original time, also over New Year, unless a line is from last year and more than half a year old, or more than a year old, when it is received: it then gets the wrong year. Docker's original `time` also survives as `meta.docker_time`.

**Body cap.** ws1 rejects request bodies over `INGEST_HTTP_MAX_BODY_BYTES` (default 1 MiB, counted as `body_over_cap`). A big backlog flushed in one request (long ws1 outage, or a newly seen container with a large log read from the start)
may exceed it. This was measured only on the Windows recipe; for Docker it is a risk, not an observation. Raise the cap before a backfill.

## Vector -> TCP syslog 5515

Vendor docs: <https://vector.dev/docs/reference/configuration/sources/docker_logs/>. **Verified live** (Vector 0.61.0, Docker socket mounted, one test container): `.container_name`,
.stream, .timestamp, .message exist; stderr produced `<11>`, stdout `<14>`; frames reached the FENGARDE TCP listener LF-terminated; both lines normalized to class 1002 / `generic_syslog`
(the same `sshd[pid]:` prefix caveat applies). VRL warned `can't abort infallible function` for `join!`, so the config uses `join(...)`. The test copy added `include_containers` to avoid shipping other containers' logs.

**This source loses lines without any outage when a container writes to stdout and stderr at nearly the same moment.** Measured 2026-12-25
(Vector 0.64.0, Docker 29.10.2, this config, 200 pairs of lines, one to stdout and one to stderr): 1, 9, 8, 11, 3 and 16 of 400 lines never
arrived in six runs, though all 400 were in `docker logs`. With both lines of a pair on stdout: 0 of 400 in six runs. A separate review the same
day lost 27 and 25 of 400 in two runs with two streams and none with one; its raw output is not kept here. Why is not known. When a container
stopped, its last line arrived twice. If you need every line, let the container write to one stream (`2>&1`); whether the Fluent Bit recipe above
loses lines here was not measured. Raw output: [`docker-streams.json`](../../reports/shipping-proof/docker-streams.json), repeat with `python tools/shipping_proof.py docker-streams`.

```toml vector-docker.toml
# Vector docker_logs -> FENGARDE TCP syslog 5515. Linted and run live on Linux containers 2026-11-05 (README Verification log).
# Verified on Vector 0.61.0: .container_name, .stream, .timestamp and .message exist on docker_logs events. Needs the Docker socket mounted.
# Outage behaviour (measured 2026-12-25, README 'Delivery guarantees'): the TCP socket sink keeps the records when ws1 refuses connections (at most one in flight is lost), but loses the whole outage when packets are silently dropped, with a disk buffer too, unless ws1's SYSLOG_TCP_IDLE_TIMEOUT_S is longer than the outage. The http sink with a disk buffer lost nothing. Use the http-based recipes if loss matters.
[sources.docker]
type = "docker_logs"

[transforms.to_line]
type = "remap"
inputs = ["docker"]
source = '''
msg = string!(.message)
name = string!(.container_name)
pri = if .stream == "stderr" { "<11>" } else { "<14>" }
.message = join([pri, format_timestamp!(.timestamp, format: "%b %e %H:%M:%S"), " ", name, " ", name, ": ", msg], separator: "")
'''

[sinks.fengarde]
type = "socket"
inputs = ["to_line"]
mode = "tcp"
address = "192.0.2.10:5515"
encoding.codec = "text"
```

Sample: [line shape this remap targets](samples/docker-n8n.vector.syslog.txt) -> `generic_syslog`. The remap puts the container
**name** in both the host and the program slot; the `docker-json` adapter would put the 12-char id in the host slot, so this sample is the
adapter's output for the docker fixture with the host slot replaced by the name (the test asserts exactly that). Not a Vector capture.

## Not covered

- Containers using a non-`json-file` logging driver; Docker events; Kubernetes (different ids and shape).
- Multi-line records (stack traces) are separate lines.
- App-level parsing of the container's own output.
