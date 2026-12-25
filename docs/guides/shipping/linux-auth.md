# Linux auth / sshd

> **Status of this recipe.** The configs were linted with the official container images (Vector 0.61.0, Fluent Bit 5.1.5, rsyslog 8.2610.0,
> syslog-ng 4.12.0) and, where Linux-capable, run live on Docker Desktop against a real ws1 listener and the real WS-2 path
> (see the [Verification log](README.md#verification-log)). The committed files ran again unchanged on 2026-12-24 with Fluent Bit 5.2.2 and
> Vector 0.64.0 ([2026-12-24 run](../../reports/real-syslog-senders-2026-12-24.md)). What was not run is stated below. The committed samples are still adapter
> fixtures / templates, except [linux-sshd-session.journald.json](samples/linux-sshd-session.journald.json), a `journalctl -o json` entry captured in a container (not Fluent Bit output; [sample provenance](README.md#sample-provenance)). `tools/test_shipping_recipes.py` runs them through WS-2.

Parser: `linux_ssh` (class 3002 Authentication). Both paths below declare `generic_syslog`; the sshd identifier makes the
WS-2 text sniff hand the line to `linux_ssh`.

## Fluent Bit -> HTTP (journald, adapter `fluentbit-journald`)

Ingest path: `POST http://<ws1>:8554/v1/ingest?source_type=<type>&format=ndjson` with
`Authorization: Bearer $FENGARDE_INGEST_TOKEN`, optional `X-Fengarde-Shipper` (adapter label, one per sender) and
`X-Fengarde-Source` (device name). See [../ingest-http.md](../ingest-http.md). This port has no TLS; put it behind the proxy in
[../deployment.md](../deployment.md) before leaving a loopback/LAN segment.

The example host `192.0.2.10` is a placeholder: see [Reaching ws1 from another host](README.md#reaching-ws1-from-another-host) (published address change + firewall) before pointing a remote shipper at it.

Keep `Strip_Underscores Off`: the adapter reads `MESSAGE`, `_HOSTNAME`, `_PID`, `SYSLOG_IDENTIFIER`.

**Verified live (Fluent Bit 5.1.5 systemd input reading a real journal written by the systemd-journald of a debian:trixie-slim sibling container):** records carry exactly those keys
(`PRIORITY`, `_HOSTNAME`, `_PID`, `SYSLOG_IDENTIFIER`, `MESSAGE`, ...) and resolved to `linux_ssh` (class 3002). **Fixed by this test:** with `Read_From_Tail On` the plugin delivered
0 of 4 entries written after start (same setup, `Off` delivered 4 of 4), so the recipe uses `Read_From_Tail Off` plus `DB /var/lib/fluent-bit/journald.db`; a restart with the DB kept
delivered only the entry written afterwards (no replay). First start therefore ships the existing matching journal history once. `_SOURCE_REALTIME_TIMESTAMP` is absent for
stdout-transport entries (the sample has it; it comes from the syslog transport).

**What `Read_From_Tail` does, as measured.** `Off` starts at the beginning of the (filtered) journal: the first start ships all existing matching history, then follows. `On` should start at the end and ship only new
entries; in the same live test it delivered 0 of the 4 entries written after start (the cause was not determined, so `On` is unverified rather than known broken). The `DB` directory (`/var/lib/fluent-bit/` above) must exist and be
writable by the Fluent Bit user before it starts; Fluent Bit does not create it. Without a working `DB`, a restart re-reads from the beginning (`Off`).

**Event time of sshd events is the receipt time, so backfill and replay are stamped "now".** The `linux_ssh` parser stamps every event with `meta.received_at` (the repo's clock-skew policy: the sender's clock is not
trusted), not with the time inside the line. The journald adapter rebuilds the RFC 3164 date from `_SOURCE_REALTIME_TIMESTAMP`, but that date never reaches an sshd event. Probe: a 2023 journal entry delivered in 2026 became a 2026 event.
Consequences: the first start with `Read_From_Tail Off` (history), a restart without the `DB`, and anything replayed after a ws1 outage all arrive with the time they were received, not the time they happened, which distorts time-window
detections and any forensic timeline. The parser's time policy is deliberately unchanged. To keep history out of the timeline, start with `Read_From_Tail On` (unverified, see above) and accept that earlier entries are not shipped.

**Bursts, backfill and the ingest limits.** Change ws1's request limits before you connect Fluent Bit: [Request limits](../ingest-http.md#request-limits). Without that, a request over 1 MiB (counted as `body_over_cap`) or over 2,000 records is refused, and
Fluent Bit sends the same one again and again. Measured 2026-12-24 with Fluent Bit 5.2.2 and 5,000 journal entries written within 3 s: with ws1's defaults between 900 and 3,100 arrived in seven of nine runs, all 5,000 in two. The settings this recipe had before (`Flush 5`, no
`Max_Entries`) gave 900 in one run. With the limits of that page all 5,000 arrived once in every run. `Max_Entries 500` with `Flush 1` keeps requests smaller (5,000 entries written at once went out as ten requests of 500), but it is no upper bound.

```ini fluent-bit-journald.conf
# Fluent Bit (Linux) systemd/journald -> FENGARDE HTTP ingest. Linted and run live on Linux containers 2026-11-05 (README Verification log).
# WARNING: Authorization: Bearer goes over plain http:// -- cleartext on the wire; use the TLS front from docs/guides/deployment.md or keep it on a trusted segment.
# Outage handling (measured 2026-11-11, README 'Delivery guarantees'): Retry_Limit no_limits + filesystem storage + a tail DB. Create /var/lib/fluent-bit and make it writable by the Fluent Bit user first.
[SERVICE]
    storage.path  /var/lib/fluent-bit/storage/
    Flush        1

[INPUT]
    Name               systemd
    Tag                host.auth
    # OpenSSH 9.8+ (Debian 13) logs logins as sshd-session / sshd-auth; repeated Systemd_Filter lines are ORed.
    Systemd_Filter     SYSLOG_IDENTIFIER=sshd
    Systemd_Filter     SYSLOG_IDENTIFIER=sshd-session
    Systemd_Filter     SYSLOG_IDENTIFIER=sshd-auth
    Read_From_Tail     Off
    DB                 /var/lib/fluent-bit/journald.db
    Strip_Underscores  Off
    # Flush 1 and at most 500 entries per read keep requests small, but not under a fixed size: while the journal is being written
    # Fluent Bit reads more often. Raise ws1's request limits first ("Request limits" in docs/guides/ingest-http.md).
    Max_Entries        500
    storage.type  filesystem

[OUTPUT]
    Name             http
    Match            host.*
    Host             192.0.2.10
    Port             8554
    URI              /v1/ingest?source_type=generic_syslog&format=ndjson
    Format           json_lines
    Json_Date_Key    false
    Header           Authorization Bearer ${FENGARDE_INGEST_TOKEN}
    Header           X-Fengarde-Shipper fluentbit-journald
    Header           X-Fengarde-Source web01
    Retry_Limit      no_limits
```

Sample: [journald sshd failure, schema-derived](samples/linux-sshd.fluentbit-journald.json) (field names per `journal-fields(5)`;
values representative) -> `linux_ssh`.

**OpenSSH 9.8+ (Debian 13): `sshd-session` / `sshd-auth`.** (History: since 2026-12-24 the text sniff takes `sshd-session[pid]:` itself, so plain RFC 3164 syslog from such hosts is read as sshd too.) Since OpenSSH 9.8 the login lines are written by the per-connection helpers, so the journal's `SYSLOG_IDENTIFIER` is `sshd-session` (pre-auth/PAM lines of the
same attempt may say `sshd-auth`), not `sshd`; only start-up lines (`Server listening ...`) keep `sshd`. A filter on `SYSLOG_IDENTIFIER=sshd` alone therefore shipped none of the login events on such hosts, and the text sniff
(`sshd[`) did not match `sshd-session[pid]:` at that time. Checked 2026-11-07 on `debian:trixie-slim` (OpenSSH 10.0p2, a container with systemd-journald, one failed password login):
(1) before the fix the adapter rebuilt `... sshd-session[954]: Failed password for invalid user admin ...` and it resolved to `generic_syslog` (1002); (2) the recipe now filters on `sshd`, `sshd-session` and `sshd-auth`
(repeated `Systemd_Filter` lines are ORed): Fluent Bit 5.1.5 reading that journal delivered the 2 `sshd` and 5 `sshd-session` entries and none of an unrelated `logger -t` entry (the `sshd`-only filter delivers the 2 start-up lines
only, which is what the old recipe did); (3) the `fluentbit-journald` adapter maps exactly these two identifiers to the header program `sshd` (after the same identifier validation; any other `sshd-<x>` keeps its own name and a forged one
is still declined), so the line becomes `... sshd[pid]: Failed password ...` and resolves to `linux_ssh` (3002) with the user and source address filled. The sample
[linux-sshd-session.journald.json](samples/linux-sshd-session.journald.json) is that journal entry as `journalctl -o json` printed it (captured in a container, the host name is the container id; the source address is the loopback
address of the test login). It is journald output, not Fluent Bit output; the field names are the ones the `systemd` input emits. Fluent Bit's `Systemd_Filter` is on the identifier, so it also delivered the `ssh@...service` and `session-cN.scope` entries (33 of 33 in the 2026-11-11 run, 14 resolved to `linux_ssh`, 19 to `generic_syslog`: listener, `Connection closed`, `pam_unix` check, session-opened and disconnect lines). Not covered: other distributions, and the
Fluent Bit output itself being posted live for this sample.

## Plain syslog: rsyslog and syslog-ng

A host that already runs one of the two needs no extra shipper: [network-gear.md](network-gear.md#proxmox-host-forwards-itself) has the
forwarding files (all messages, not only sshd), and [tls-senders.md](tls-senders.md) the ones with TLS and a client certificate, also
for Fluent Bit and Vector.

## Vector -> TCP syslog 5515

Vector builds the RFC 3164 line itself and sends it to the syslog TCP listener
([../syslog-tcp.md](../syslog-tcp.md); default newline framing, plaintext and unauthenticated: keep it on a trusted segment).
Vendor docs: <https://vector.dev/docs/reference/configuration/sources/journald/> and
<https://vector.dev/docs/reference/configuration/sinks/socket/>. **Verified live** (Vector 0.61.0 debian image, which ships `journalctl`; the alpine image does not): `.host`, `._PID`, `.message`, `.timestamp` exist; the socket sink with `codec = "text"` sent LF-terminated frames;
`sshd` lines resolved to `linux_ssh`. **`include_units` (the earlier recipe) verified, then found incomplete** (Vector 0.61.0-debian reading the journal of a real systemd-as-PID-1 container, debian:trixie-slim, privileged, with `ssh.service` and an extra `noise.service`): the committed config shipped only the 9 `ssh.service` entries (no `noise.service`, kernel or systemd lines); with the line removed the same journal produced 4275 records, all labelled `sshd[pid]` (e.g. `noise-from-other-unit`, kernel network messages), and entries without `_PID` (kernel) fail the remap (`expected string, got null`) and are dropped. Of the 9 shipped lines, `Invalid user ...` resolved to `linux_ssh` (3002); `Server listening ...` and `Connection closed by ...` resolved to `generic_syslog` (1002). On Debian 13 (OpenSSH 10) the journal's own identifier for the per-connection process is `sshd-session`. **This recipe hardcodes `sshd[pid]` for every record, so the `sshd-session` lines are labelled `sshd` and parse as `linux_ssh` (the real identifier is not shipped). Measured 2026-11-11 (Debian 13, OpenSSH 1:10.0p1-7+deb13u4, systemd container, Vector 0.61.0-debian, a journal with stock `ssh.socket` (`Accept=no`) logins plus a custom per-connection `Accept=yes` socket with `ssh@.service`; 22 sshd entries): `include_units = ["ssh", "sshd"]` delivered 16 of 22. It missed every `ssh@<n>-<local>-<peer>.service` entry and every `session-cN.scope` entry (post-login lines such as `Disconnected from user ...`), and `include_units` has no wildcard (a `ssh@*` entry changed nothing in an earlier run on a 33-entry journal: 17 of 33). The committed config now selects by `include_matches.SYSLOG_IDENTIFIER = ["sshd", "sshd-session", "sshd-auth"]` instead; the same journal delivered 22 of 22. Debian 13's stock `ssh.socket` is `Accept=no` and starts `ssh.service` (there is no stock `ssh@.service`), so stock Debian was matched by the old config; only custom per-connection sockets and post-login `session-cN.scope` lines were lost.** In those runs `SYSLOG_IDENTIFIER` was `sshd` (start-up lines) or `sshd-session` (every login line, in both setups); `sshd-auth` never appeared (OpenSSH 10.0p1), so keep it as a harmless filter for other builds. Unit-based filters lose post-login lines whose `_SYSTEMD_UNIT` is `session-cN.scope`.

```toml vector-journald.toml
# Vector (Linux) journald -> FENGARDE TCP syslog 5515. Linted and run live on Linux containers 2026-11-05 (README Verification log).
# Verified on Vector 0.61.0 (debian image, which ships journalctl): .host, ._PID, .message, .timestamp.
# Selection is by SYSLOG_IDENTIFIER, not by unit. Verified 2026-11-11 (Debian 13, OpenSSH 10.0p1, systemd container): `include_units = ["ssh", "sshd"]`
# delivered only the entries of ssh.service (17 of 33 in the test journal) and missed every `ssh@<n>-...service` (per-connection socket) entry and every
# `session-cN.scope` entry (post-login lines); include_units has no wildcard. The identifier match below delivered all 33.
# `sshd-auth` produced no journal entry in those runs (harmless to keep). The remap below hardcodes the sshd[pid] label for every delivered record, which is why the
# selection must stay restricted to the sshd identifiers: an unrestricted journald source would label every unit's lines sshd.
# Outage behaviour (measured 2026-11-11, README 'Delivery guarantees'): the TCP socket sink discards the events in flight when the connection drops (3 of 24 in a 60 s outage; a disk buffer did not help). The http sink with a disk buffer lost nothing. Use the http-based recipes (or a syslog-ng / rsyslog relay) if loss matters.
[sources.journal]
type = "journald"

[sources.journal.include_matches]
SYSLOG_IDENTIFIER = ["sshd", "sshd-session", "sshd-auth"]

[transforms.to_line]
type = "remap"
inputs = ["journal"]
source = '''
# one line per event: a message of several lines would otherwise arrive as several frames
msg = replace(string!(.message), "\n", "#012")
.message = join(["<38>", format_timestamp!(.timestamp, format: "%b %e %H:%M:%S"), " ", string!(.host), " sshd[", string!(._PID), "]: ", msg], separator: "")
'''

[sinks.fengarde]
type = "socket"
inputs = ["to_line"]
mode = "tcp"
address = "192.0.2.10:5515"
encoding.codec = "text"
```

Sample: [the line this remap is meant to produce](samples/linux-sshd.vector.syslog.txt) -> `linux_ssh`. It is the body the
`fluentbit-journald` adapter produces for the journald fixture with the remap's `<38>` PRI prepended (the adapter emits no PRI; this
remap does; `.host` fills the host slot and the program slot is the hardcoded `sshd`). The test asserts that equality. Vector
0.64.0 wrote lines of this shape in the 2026-12-24 run.

## Not covered

- Non-sshd auth (sudo, PAM-only, `su`, login): lands as `generic_syslog`, not `linux_ssh`.
- The Vector `<38>` priority is hardcoded (auth.info); a failure line is not given a higher severity by the shipper.
- Journald binary export, `auditd`.
