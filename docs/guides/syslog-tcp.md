# TCP syslog ingest (RFC 6587) — WP-1.2

Point rsyslog, syslog-ng, or any stream-capable sender at ws1's TCP listener.
Every decoded frame goes through the same dispatcher as the UDP listener. With UDP running, the two transports share one
rate cap, one set of event counters and sender metrics (the unprefixed ones), and one spool (`SYSLOG_SPOOL_PATH`, drained
by the UDP loop); `SYSLOG_TCP_SPOOL_PATH` and `SYSLOG_TCP_MAX_EVENTS_PER_SEC` apply only when TCP runs alone. The `tcp_syslog_*`
counters are the transport-specific ones.

**Exposure.** The listener is plaintext and unauthenticated (for TLS see [TLS](#tls)). By default it binds `127.0.0.1` in code, and
compose publishes `127.0.0.1:5515` (the container binds `0.0.0.0` via `SYSLOG_TCP_HOST` behind that host-side publish). To
accept network devices, change the mapping to `5515:5515/tcp` and firewall it: anyone who can reach it can inject syslog lines.

```
TCP 127.0.0.1:5515   (SYSLOG_TCP_HOST / SYSLOG_TCP_PORT; compose publishes 127.0.0.1:5515:5515/tcp)
```

## Framing (`SYSLOG_TCP_FRAMING`)

| Value | Meaning |
|---|---|
| `newline` (default) | frames terminated by LF, trailing CR stripped. Netcat, `logger -n`, most one-shot tools. |
| `octet-counting` | RFC 6587 §3.4.1 `MSG-LEN SP SYSLOG-MSG`; what an rsyslog `omfwd` sender emits with `TCP_Framing="octet-counted"`. Listener-wide: a sender must match the configured value. One trailing LF after the message is tolerated for interop. |

The listener holds a per-connection buffer, so a frame split across any
number of TCP segments (including a length header arriving separately from
its message) is reassembled; no worker is pinned by a slow sender — each
connection owns one thread, bounded by `SYSLOG_TCP_MAX_CONNECTIONS` (64) and
an idle timeout `SYSLOG_TCP_IDLE_TIMEOUT_S` (30 s).

## Limits and failure modes

| Condition | Behaviour |
|---|---|
| frame > `SYSLOG_TCP_MAX_FRAME_BYTES` (65536) | connection closed, counted in `tcp_syslog_events_oversize` |
| non-numeric / runaway length header (octet mode) | same |
| more than `SYSLOG_TCP_MAX_CONNECTIONS` peers | newest connection refused (closed), `tcp_syslog_conn_refused` |
| more than `SYSLOG_TCP_MAX_CONN_PER_PEER` (16) connections from one address | the extra one is refused, `tcp_syslog_conn_refused_peer` |
| connection closes with an unterminated last line (newline mode) | the line is dispatched; in octet mode an unfinished frame is counted in `tcp_syslog_truncated_frames` |
| connection silent past the idle timeout | closed, `tcp_syslog_idle_closed`. If the network silently drops packets for longer than that, the sender does not notice and loses what it wrote ([measured](shipping/README.md#delivery-guarantees-what-happens-when-ws1-is-down)) |
| rate limit (default 2000/s for the tenant as a whole, and the same again for each source address in it; `SYSLOG_MAX_EVENTS_PER_SEC`, or `SYSLOG_TCP_MAX_EVENTS_PER_SEC` when TCP runs alone) | kept in the spool if one is set; without one, or when it is full, frames shed + counted like UDP (connection stays up) |
| bus down | kept in the bounded spool if one is set (`SYSLOG_SPOOL_PATH`, or `SYSLOG_TCP_SPOOL_PATH` when TCP runs alone); without one, or when it is full, dropped+counted |

## rsyslog (newline, the listener default)

```
# /etc/rsyslog.d/fengarde.conf
*.* action(type="omfwd" Target="192.0.2.10" Port="5515" Protocol="tcp"
          TCP_Framing="traditional")
```

`traditional` is LF-delimited and matches `SYSLOG_TCP_FRAMING=newline`. For octet-counted senders (`TCP_Framing="octet-counted"`)
set `SYSLOG_TCP_FRAMING=octet-counting` on the listener; the setting applies to every sender of that listener.

## syslog-ng / netcat (newline)

```
# syslog-ng destination
destination d_fengarde { network("192.0.2.10" port(5515) transport("tcp")); };
```

```
printf 'sshd: Failed password for admin from 198.51.100.1\n' | nc -q0 127.0.0.1 5515
```

Every record reaches `raw.events` as:
`{"source_type": "generic_syslog", "raw": "<frame text>", "meta": {received_at,
ingest_id, trace_id, tenant_id}}` with the frame's peer IP as the partition
key — WS-2 content-routes `generic_syslog` exactly as described in
`services/ws1-collectors/INTERFACE.md`.

## RFC 5424 headers

WS-2 reads `<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG` (the format of syslog-ng's `syslog()` driver) for
`generic_syslog`, `linux_ssh` (APP `sshd` / `sshd-<x>`, or an `sshd[pid]:` tag in MSG) and `cef`. `cisco_asa`,
`dns_query` and `siemens_netsyslog` already read their part of such a line. From `generic_syslog`, a line is read as
`linux_ssh`, `cisco_asa` or `dns_query` only when APP names that program, or when APP is nil (`-`) or a log forwarder
and the program's own tag starts MSG. HOST and APP are the sender's claim, not a proven sender.
`generic_syslog` keeps facility, the timestamp as sent, PROCID, MSGID and the structured data (unparsed text) under
`unmapped.syslog`.

A header that is not complete and valid (field lengths of RFC 5424, up to 9 fraction digits in the timestamp,
structured data up to 8192 characters with `"`, `\` and `]` escaped inside values) is not guessed at: the line is
handled as before. `generic_syslog` uses the header's timestamp when it is at
most 7 days before and 1 day after receipt, else receipt time: the index is named after the event time, so a sender
must not be able to pick any date. A timestamp outside that window is still recorded as `siem.clock_skew_ms`.

Tested with lines in this format through the TCP listener's framing code and WS-2 in process
(`services/ws2-normalization/test_rfc5424.py`), **not with a running syslog-ng** and not on the compose stack.
`ruggedcom_ros` reads such a line too when APP is nil (`-`): the ROS documents describe RFC 3164 only, so this is
the case of a relay that re-frames the message. A line with a program name, or with an RFC 3164 header left inside
MSG, is not read as ROS. Lines passed on by a
relay that fills in APP-NAME itself were not tried. Tested with synthetic lines, with no ROS device and no relay.

## Which time an event gets

Five types date an event by the date in its line and set `siem.time_from_line: true`:

| Type | Where the date stands | Forms |
|---|---|---|
| `linux_ssh` | syslog header in front of sshd's tag | `Dec 31 23:59:57`, ISO 8601, RFC 5424 |
| `dns_query` | the same; dnsmasq's own log file has the first form | `Dec 31 23:59:57`, ISO 8601, RFC 5424 |
| `siemens_netsyslog`, `ruggedcom_ros` | syslog header | `Dec 31 23:59:57`, RFC 5424 |
| `cef` | extension: `end`, else `rt`, else `start`; else the syslog header | milliseconds since 1970, `Dec 31 [2026] 23:59:57[.123] [zone]` |

With several headers (a relay's in front of the sender's) the one nearest to the message counts. Text behind the
program's tag never does, because a client can choose it. The rules:

- **No year:** the year that fits the time of receipt. A line from 31 December that arrives on 1 January keeps the old
  year.
- **No zone: read as UTC**, as in `generic_syslog` and for every other source. A host that writes local time in Berlin
  is therefore dated one or two hours ahead, and `siem.clock_skew_ms` shows it (it is set above 5 minutes). Before, its
  `linux_ssh` events had the time of receipt and were right to the second. Let such hosts send a date with a zone
  (rsyslog: `RSYSLOG_SyslogProtocol23Format`), or run their syslog daemon in UTC. FENGARDE has no zone setting per sender.
  In the console the events of a host east of UTC stand on top of the list until their time has come, and the chart
  leaves them out until then; those of a host west of UTC look hours old. Alerts are not affected. The query below
  finds such hosts.
- **Whole seconds.** The first form has no fractions, so such an event can stand up to a second before one that a source
  with milliseconds logged earlier in the same second.
- **A zone in letters** other than `UTC`, `GMT` or `Z` (`CEST`, `IST`) has no single meaning: time of receipt.
- **No date, or one that does not exist** (30 February, hour 29): time of receipt.
- **More than 7 days before or 1 day after receipt:** the next date of the line is tried (CEF can hold several). Without
  a good one it is the time of receipt, and the distance is in `siem.clock_skew_ms`. A backlog of up to 7 days keeps its
  dates, an older one does not. A line without a year that is more than a year old can still get a wrong date, when its
  day falls into those 8 days.

**A wrong or false clock moves no event out of a detection window.** The date is the sender's claim, so WS-4 counts
these events at their time of receipt, as before, in every window and for "outside office hours". Only the date of the
event and its index follow the line. An alert is dated by the time of receipt too (WS-4 and WS-5), so a burst whose
senders disagree about the time stays one alert, dated today, and an incident starts there. A backlog is counted when it
arrives; to replay old logs by their own dates, set `FENGARDE_WINDOW_TIME_SOURCE=event` on the WS-4 and WS-5 that handle
them.

**Find the hosts whose clock or zone is off** (Dashboards, Dev Tools):

```
GET events-*/_search
{
  "size": 0,
  "query": {"exists": {"field": "siem.clock_skew_ms"}},
  "aggs": {"source": {"terms": {"field": "siem.source_type"}, "aggs": {
    "off": {"histogram": {"field": "siem.clock_skew_ms", "interval": 3600000, "offset": 1800000, "min_doc_count": 1}, "aggs": {
      "device": {"terms": {"field": "dst_endpoint.hostname"}},
      "examples": {"top_hits": {"size": 3, "_source": ["time", "message", "actor.user.name",
        "src_endpoint.ip", "siem.clock_skew_ms"]}}}}}}}
}
```

Each group holds the events that are off by about the same number of hours: `key` 1800000 is one hour ahead, 5400000 two
hours ahead, -5400000 one hour behind. A group that keeps growing is a time zone or a wrong clock, a single batch behind
is a backlog. For the two Siemens types `device` names the host (for `dns_query` it is the name asked for). The stored
events of `linux_ssh`, `dns_query` and `cef` do not name their sender: take the account, address and time from
`examples` and look which host logged them.

Tested with synthetic lines (`services/ws2-normalization/test_date_in_the_line.py`). The form of dnsmasq and the absence
of a date in sshd's own text come from their source code. The CEF forms come from the ArcSight standard as quoted by
others and from Elastic's CEF decoder; the standard itself was not at hand. What date the Siemens devices write was not
found in a document that could be read, and no device was tried.

## Verified against the compose stack

Produced on 2026-11-04 against `infra-ws1-collectors-1` built from the
WP-1.2 branch (compose project `infra`, redis = `siem-bus`). Two things differ since then: the compose file
publishes 5515 on `127.0.0.1` only, and with UDP running too, as there, the event counters are the shared ones
without the `tcp_` prefix (`tcp_events_*` appears only when TCP runs alone):

```
$ docker compose ps ws1-collectors --format '{{.Ports}}'
0.0.0.0:5514->5514/udp, [::]:5514->5514/udp, 0.0.0.0:5515->5515/tcp,
[::]:5515->5515/tcp, 127.0.0.1:8554->8554/tcp

# one newline-framed line over TCP
$ python3 -c "
import socket
s = socket.create_connection(('127.0.0.1', 5515), timeout=5)
s.sendall(b'firewall: %ASA-4-106023: Deny tcp src outside:198.51.100.9/4444 '
          b'dst inside:10.0.0.5/22\n')
s.close()"

# /metrics shows the TCP share of the shared dispatch counters
$ curl -s http://127.0.0.1:8001/metrics   (inside the container)
tcp_events_produced: 1, tcp_events_dropped: 0, tcp_syslog_conn_accepted: 1,
tcp_syslog_conn_closed: 1

# the frame landed on raw.events with the full envelope
# without a Redis password: docker exec siem-bus redis-cli ...
$ docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin xrange raw.events - + COUNT 1'
{"source_type": "generic_syslog",
 "raw": "firewall: %ASA-4-106023: Deny tcp src outside:198.51.100.9/4444 dst inside:10.0.0.5/22",
 "meta": {"received_at": …, "ingest_id": …,
          "trace_id": …, "tenant_id": "default"}}
```

## TLS

This listener (port 5515) has no TLS. Syslog over TLS (RFC 5425) is a separate, opt-in ws1 listener on port 6514:
it is on only when `SYSLOG_TLS_*` settings are set, requires a client certificate from every sender and uses
octet-counting framing. Tested without infrastructure only. Setup:
[hardened profile](hardened-profile.md#sender-identity-by-client-certificate-adr-012-s2-m).

## Env

| Var | Default | Meaning |
|---|---|---|
| `SYSLOG_TCP_HOST` | `127.0.0.1` | bind address (compose sets `0.0.0.0` inside the container) |
| `SYSLOG_TCP_PORT` | `5515` | bind port (checked by `infra/preflight.sh`) |
| `SYSLOG_TCP_FRAMING` | `newline` | `newline` or `octet-counting` |
| `SYSLOG_TCP_MAX_FRAME_BYTES` | `65536` | frame cap → oversize reject |
| `SYSLOG_TCP_MAX_CONNECTIONS` | `64` | concurrent peers |
| `SYSLOG_TCP_IDLE_TIMEOUT_S` | `30` | idle connection close |
| `SYSLOG_TCP_MAX_EVENTS_PER_SEC` | `2000` | token bucket per tenant and, at the same rate, per source address (shared dispatch) |
| `SYSLOG_TCP_SPOOL_PATH` | unset | bounded on-disk JSONL fallback when the bus is down or the rate limit is hit |
| `SYSLOG_TCP_SPOOL_MAX_BYTES` | spool default | spool cap |
| `SYSLOG_METRICS_PER_SOURCE` | off | `1` adds the counters by sender address to `/metrics`, which has no login; without it `/metrics` says only how many senders there are, the largest one's share and how many are rate-limited |
| `SYSLOG_EXTRA_LISTENERS` | unset | extra UDP/TCP ports with a declared text-line `source_type`, e.g. `5516/udp=cisco_asa,5517/tcp=linux_ssh` ([network-gear.md](shipping/network-gear.md#one-port-per-product-declared-source-type)) |