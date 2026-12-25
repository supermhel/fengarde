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
| `octet-counting` | RFC 6587 §3.4.1 `MSG-LEN SP SYSLOG-MSG`; what an rsyslog `omfwd` sender emits with `TCP_Framing="octet-counted"` and syslog-ng's `syslog()` driver always does over TCP. Listener-wide: a sender must match the configured value. One trailing LF after the message is tolerated for interop. |

A sender that counts octets into the `newline` listener is not refused: the count stays in front of each line
(`124 <13>1 2026-...`), so the lines arrive and every one of them ends in the dead-letter queue.

`infra/docker-compose.yml` does not pass this setting on. To change it, or another one it does not list, add a small file:

```yaml
# infra/ws1-syslog-framing.yml
services:
  ws1-collectors:
    environment:
      - SYSLOG_TCP_FRAMING=octet-counting
```

and name it last, after **all** the `-f` files that you start FENGARDE with. For the [homelab profile](homelab.md):

```sh
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml -f infra/ws1-syslog-framing.yml up -d ws1-collectors
```

With the base file alone the same command makes a homelab ws1 a demo one: UDP 5514 is published on all interfaces, both spools are
off, and the bundled mock events are sent on every start. Later `up` commands need the new file too, otherwise the setting is gone.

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
| connection silent past the idle timeout | closed, `tcp_syslog_idle_closed`; the sender reconnects for its next message (syslog-ng after `time-reopen` seconds, 60 by default) |
| rate limit (default 2000/s for all syslog senders together; `SYSLOG_MAX_EVENTS_PER_SEC`, or `SYSLOG_TCP_MAX_EVENTS_PER_SEC` when TCP runs alone) | frames shed + counted like UDP (connection stays up). With `SYSLOG_SPOOL_PATH` they go to the spool and arrive a little later: 5,000 lines at once from each of four senders all arrived within 12 s. Without a spool each of the four lost 2,800 to 4,600 of them, and a sender that had the whole budget to itself 1,100 to 2,000 (two runs) |
| bus down | `SYSLOG_TCP_SPOOL_PATH` accepts to the bounded spool; without it, dropped+counted |

## rsyslog (newline, the listener default)

```
# /etc/rsyslog.d/fengarde.conf
*.* action(type="omfwd" Target="192.0.2.10" Port="5515" Protocol="tcp"
          TCP_Framing="traditional" Template="RSYSLOG_SyslogProtocol23Format")
```

`traditional` is LF-delimited and matches `SYSLOG_TCP_FRAMING=newline`. For octet-counted senders (`TCP_Framing="octet-counted"`)
set `SYSLOG_TCP_FRAMING=octet-counting` on the listener; the setting applies to every sender of that listener.

- **The template sends RFC 5424 lines**, whose date has a year and a time zone. Without it rsyslog sends RFC 3164, whose date
  has neither: WS-2 reads it as UTC, so every generic event of a host in Tokyo was nine hours off. (sshd events carry the
  receipt time in both formats.)
- **rsyslog cuts messages at 8 KB.** For longer ones put `global(maxMessageSize="64k")` at the top of `/etc/rsyslog.conf`,
  before the first `module(...)`. FENGARDE takes frames up to 64 KiB.
- A message of several lines arrives as one event with `#012` for each line break: rsyslog's own escaping.
- **A relay that takes UDP can lose lines in a burst** before they reach ws1, and ws1 does not count them
  ([shipping/network-gear.md](shipping/network-gear.md#opnsense--pfsense-relay)).
- The same action with `Port="5514" Protocol="udp"` and no `TCP_Framing` sends over UDP.

## syslog-ng / netcat (newline)

```
# /etc/syslog-ng/conf.d/fengarde.conf; s_src is the local source of Debian's and Ubuntu's syslog-ng.conf
rewrite r_one_line { subst("\n", "#012", value("MESSAGE"), flags("global")); };
destination d_fengarde {
  network("192.0.2.10" port(5515) transport("tcp") flags(syslog-protocol) time-reopen(5));
};
log { source(s_src); rewrite(r_one_line); destination(d_fengarde); };
```

- `flags(syslog-protocol)` sends RFC 5424; leave it out for RFC 3164.
- The `rewrite` keeps a message of several lines in one event. Without it each line becomes a frame of its own, and all but
  the first end in the dead-letter queue.
- Do not declare a second `source { system(); internal(); }` next to the distribution's one: syslog-ng then does not start
  (`Multiple internal() sources were detected`). If your configuration has no local source, take the complete files in
  [shipping/network-gear.md](shipping/network-gear.md).
- Do not use the `syslog()` driver over TCP here (see [Framing](#framing-syslog_tcp_framing)). Over UDP (`port(5514)
  transport("udp")`) and over [TLS](#tls) it is fine.

Both configurations, their UDP and RFC 3164 forms and the numbers above are from the [2026-12-24 run](../reports/real-syslog-senders-2026-12-24.md)
with rsyslog 8.2610.0 and syslog-ng 4.13.1.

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
handled as before. `linux_ssh` keeps using receipt time. `generic_syslog` uses the header's timestamp when it is at
most 7 days before and 1 day after receipt, else receipt time: the index is named after the event time, so a sender
must not be able to pick any date. A timestamp outside that window is still recorded as `siem.clock_skew_ms`.

rsyslog, syslog-ng and real sshd logins were run against ws1's listener code in a test process, over UDP, TCP and TLS, on 2026-12-24
([report](../reports/real-syslog-senders-2026-12-24.md)). The gate's own tests send
lines in process (`services/ws2-normalization/test_rfc5424.py`, and lines of real senders in `test_real_sender_lines.py`).
Neither was run on the compose stack.
`ruggedcom_ros` reads such a line too when APP is nil (`-`): the ROS documents describe RFC 3164 only, so this is
the case of a relay that re-frames the message. A line with a program name, or with an RFC 3164 header left inside
MSG, is not read as ROS. Lines passed on by a
relay that fills in APP-NAME itself were not tried. Tested with synthetic lines, with no ROS device and no relay.

## Verified against the compose stack

Produced on 2026-11-04 against `infra-ws1-collectors-1` built from the
WP-1.2 branch (compose project `infra`, redis = `siem-bus`):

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
$ docker exec siem-bus redis-cli xrange raw.events - + COUNT 1
{"source_type": "generic_syslog",
 "raw": "firewall: %ASA-4-106023: Deny tcp src outside:198.51.100.9/4444 dst inside:10.0.0.5/22",
 "meta": {"received_at": …, "ingest_id": …,
          "trace_id": …, "tenant_id": "default"}}
```

## TLS

This listener (port 5515) has no TLS. Syslog over TLS (RFC 5425) is a separate, opt-in ws1 listener on port 6514:
it is on only when `SYSLOG_TLS_*` settings are set, requires a client certificate from every sender and uses
octet-counting framing. rsyslog and syslog-ng configurations with certificates, run on 2026-12-24 against the listener code
but not against a booted stack: [shipping/tls-senders.md](shipping/tls-senders.md). Setup of ws1:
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
| `SYSLOG_TCP_MAX_EVENTS_PER_SEC` | `2000` | events per second for all syslog senders together (shared dispatch; `SYSLOG_MAX_EVENTS_PER_SEC` when UDP runs too) |
| `SYSLOG_TCP_SPOOL_PATH` | unset | bounded on-disk JSONL fallback when the bus is down |
| `SYSLOG_TCP_SPOOL_MAX_BYTES` | spool default | spool cap |
| `SYSLOG_METRICS_PER_SOURCE` | off | `1` adds the counters by sender address to `/metrics`, which has no login; without it `/metrics` says only how many senders there are, the largest one's share and how many are rate-limited |
| `SYSLOG_EXTRA_LISTENERS` | unset | extra UDP/TCP ports with a declared text-line `source_type`, e.g. `5516/udp=cisco_asa,5517/tcp=linux_ssh` ([network-gear.md](shipping/network-gear.md#one-port-per-product-declared-source-type)) |