# Network gear: OPNsense / pfSense and Proxmox (rsyslog, syslog-ng)

> **Status of this recipe.** The configs were linted with the official container images (Vector 0.61.0, Fluent Bit 5.1.5, rsyslog 8.2610.0,
> syslog-ng 4.12.0) and, where Linux-capable, run live on Docker Desktop against a real ws1 listener and the real WS-2 path
> (see the [Verification log](README.md#verification-log)). The committed files ran again unchanged on 2026-12-24 with rsyslog 8.2610.0 and
> syslog-ng 4.13.1 ([2026-12-24 run](../../reports/real-syslog-senders-2026-12-24.md)). What was not run is stated below. The committed samples are still adapter
> fixtures / templates; none of this recipe's samples is a capture ([sample provenance](README.md#sample-provenance)). `tools/test_shipping_recipes.py` runs them through WS-2.

Path: syslog TCP 5515 ([../syslog-tcp.md](../syslog-tcp.md)), declared `generic_syslog` by the listener. The listener default is
newline (LF) framing, and it is listener-wide ([README](README.md#common-settings-and-framing)). rsyslog is configured with
`TCP_Framing="traditional"` (LF-delimited) to match. **Verified live:** rsyslog 8.2610.0 (`TCP_Framing="traditional"`) and syslog-ng 4.12.0 (`network(transport("tcp"))`, no framing option) both sent LF-terminated frames
(raw bytes captured in front of the real listener); all four configs (forward and relay) delivered an sshd line that resolved to `linux_ssh` (3002). Observed caveats: `*.*` also forwards the
daemons' own startup messages (generic events, e.g. rsyslog's insecure-default TCP warning); the syslog-ng relay with its default `keep-hostname(no)` replaced the datagram's host with the sender's reverse-resolved name (`localhost` for a loopback sender, the sender container's name for a LAN one), so the committed relay config sets `options { keep-hostname(yes); };`, under which the datagram's own host name (`FWHOST` in the test) arrived intact. rsyslog's relay kept the datagram's host name without any option. The TCP
listener is plaintext and unauthenticated: firewall it. The IP `192.0.2.10` is a documentation placeholder; see
[Reaching ws1 from another host](README.md#reaching-ws1-from-another-host).

| Source | What reaches FENGARDE | Parser |
|---|---|---|
| Proxmox host (Debian) sshd lines | forwarded syslog | `linux_ssh` |
| OPNsense / pfSense sshd lines | relayed syslog | `linux_ssh` |
| OPNsense / pfSense `filterlog` (firewall) | relayed syslog | `generic_syslog` only: **no firewall parser exists** |

## Proxmox (host forwards itself)

```ini rsyslog-forward.conf
# /etc/rsyslog.d/fengarde.conf  (Proxmox host or any Linux box) -- Linted and run live on Linux containers 2026-11-05 (README Verification log).
# The RFC 3164 date has no time zone and ws2 reads it as UTC: on a host that does not run on UTC use rsyslog-forward-rfc5424.conf.
# "traditional" = LF-delimited, matches the FENGARDE TCP listener default (SYSLOG_TCP_FRAMING=newline).
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
*.* action(type="omfwd" Target="192.0.2.10" Port="5515" Protocol="tcp"
          TCP_Framing="traditional")
```

```ini syslog-ng-forward.conf
# syslog-ng on a Proxmox host or any Linux box -- Run live on Linux containers 2026-12-24 (docs/reports/real-syslog-senders-2026-12-24.md).
# The RFC 3164 date has no time zone and ws2 reads it as UTC: on a host that does not run on UTC use syslog-ng-forward-rfc5424.conf.
# Does your syslog-ng.conf already have a source with system() and internal() (Debian and Ubuntu call it s_src)? Then delete the
# "source s_local" line below and write that name in log{}: with a second internal() syslog-ng 4.13.1 does not start.
# Observed (syslog-ng 4.12.0, 4.13.1): network(transport("tcp")) sends LF-terminated frames, matching the FENGARDE default; no framing option needed.
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
source s_local { system(); internal(); };
# one line per event: without this rule a message of several lines arrives as several frames
rewrite r_one_line { subst("\n", "#012", value("MESSAGE"), flags("global")); };
# time-reopen: ws1 closes a connection after 30 quiet seconds; syslog-ng reconnects after this many (its default is 60)
destination d_fengarde { network("192.0.2.10" port(5515) transport("tcp") time-reopen(5)); };
log { source(s_local); rewrite(r_one_line); destination(d_fengarde); };
```

**Host not on UTC? Use RFC 5424.** The two files above send RFC 3164, whose date has no time zone; WS-2 reads it as UTC. A
generic event from a host in Tokyo came out nine hours in the future on 2026-12-24 (sshd events carry the receipt time and
are not affected). The next two files send the full date with its zone; put one of them in place of the file above.

```ini rsyslog-forward-rfc5424.conf
# /etc/rsyslog.d/fengarde.conf  (any Linux box) -- RFC 5424 lines: full date with time zone. Run live on Linux containers 2026-12-24 (docs/reports/real-syslog-senders-2026-12-24.md).
# TCP_Framing="traditional" = one line per message, matches the FENGARDE TCP listener default (SYSLOG_TCP_FRAMING=newline).
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
*.* action(type="omfwd" Target="192.0.2.10" Port="5515" Protocol="tcp"
          TCP_Framing="traditional" Template="RSYSLOG_SyslogProtocol23Format")
```

```ini syslog-ng-forward-rfc5424.conf
# syslog-ng on any Linux box, RFC 5424 lines (full date with time zone) -- Run live on Linux containers 2026-12-24
# (docs/reports/real-syslog-senders-2026-12-24.md). The notes in syslog-ng-forward.conf on "source s_local" apply here too.
# network() with flags(syslog-protocol) sends one RFC 5424 line per message, matching the FENGARDE default. Do not use the
# syslog() driver on this port: over TCP it counts octets (RFC 6587), and every event then lands in the dead-letter queue.
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
source s_local { system(); internal(); };
rewrite r_one_line { subst("\n", "#012", value("MESSAGE"), flags("global")); };
destination d_fengarde {
  network("192.0.2.10" port(5515) transport("tcp") flags(syslog-protocol) time-reopen(5));
};
log { source(s_local); rewrite(r_one_line); destination(d_fengarde); };
```

- **Long messages:** rsyslog cuts at 8 KB. Put `global(maxMessageSize="64k")` at the top of `/etc/rsyslog.conf`, on the relay
  too. syslog-ng sent 10 KB uncut with its default.
- **Bursts:** ws1 takes 2,000 syslog events per second, all senders together, and sheds the rest unless it has a spool
  ([../syslog-tcp.md](../syslog-tcp.md#limits-and-failure-modes)).
- **TLS:** [tls-senders.md](tls-senders.md).

Sample: [Proxmox sshd failure](samples/proxmox-sshd.syslog.txt) -> `linux_ssh`. Line shape modelled on the journald/sshd
fixture, hostname `pve01` is a placeholder; not a capture from Proxmox.

## OPNsense / pfSense (relay)

Point the appliance's remote-syslog setting at a relay host on UDP 514; the relay forwards to FENGARDE over TCP. (Some builds
can send TCP directly; check yours.)

```ini rsyslog-relay.conf
# /etc/rsyslog.d/fengarde-relay.conf  (relay for OPNsense/pfSense) -- Linted and run live on Linux containers 2026-11-05 (README Verification log).
# SECURITY: imudp below listens on ALL interfaces, unauthenticated. To restrict, add address="<LAN IP of this relay>"
# to the input() line (imudp "address" parameter) and firewall UDP 514 to the appliance IPs. Verified live (rsyslog 8.2610.0): with
# address="<relay LAN IP>" a datagram to that address was relayed and one to 127.0.0.1 was not (and the reverse with address="127.0.0.1").
# rsyslog relays the host name from the datagram unchanged by default (no extra option needed).
# "traditional" = LF-delimited, matches the FENGARDE TCP listener default (SYSLOG_TCP_FRAMING=newline).
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
module(load="imudp")
input(type="imudp" port="514")
*.* action(type="omfwd" Target="192.0.2.10" Port="5515" Protocol="tcp"
          TCP_Framing="traditional")
```

```ini syslog-ng-relay.conf
# syslog-ng relay for OPNsense/pfSense -- Linted and run live on Linux containers 2026-11-05 (README Verification log).
# SECURITY: network() below listens on ALL interfaces, unauthenticated. To restrict, add ip("<LAN IP of this relay>")
# inside the source's network() and firewall UDP 514 to the appliance IPs. Verified live (syslog-ng 4.12.0): with ip("<relay LAN IP>")
# a datagram to that address was relayed and one to 127.0.0.1 was not (and the reverse with ip("127.0.0.1")).
# Observed (syslog-ng 4.12.0): network(transport("tcp")) sends LF-terminated frames, matching the FENGARDE default; no framing option needed.
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
options { keep-hostname(yes); };
source s_gear { network(port(514) transport("udp")); };
# one line per event: without this rule a datagram with several lines arrives as several frames
rewrite r_one_line { subst("\n", "#012", value("MESSAGE"), flags("global")); };
# time-reopen: ws1 closes a connection after 30 quiet seconds; syslog-ng reconnects after this many (its default is 60)
destination d_fengarde { network("192.0.2.10" port(5515) transport("tcp") time-reopen(5)); };
# keep-hostname(yes) keeps the host name from the datagram. Observed with the syslog-ng default (no): the relayed HOST field became the sender's
# reverse-resolved name (localhost for a loopback sender, the sender container's name for a LAN sender), not the appliance's name.
log { source(s_gear); rewrite(r_one_line); destination(d_fengarde); };
```

**A relay can lose lines in a burst.** The way from the appliance to the relay is UDP, which has no resend. With 5,000 lines at once and a spool in ws1,
4,899 and 4,973 of them came through the rsyslog relay in two runs, 4,300 and 2,287 through the syslog-ng relay. ws1 did not refuse any and cannot count them. A larger
receive buffer on the relay was not tried.

**Hardening the relay.** As written, the relay binds UDP 514 on every interface and accepts syslog from anyone who can reach it
(unauthenticated, spoofable). Bind it to the LAN address facing the appliance (rsyslog `imudp` `address=` parameter; syslog-ng
`ip()` inside `network()`; both named in the config comments, not enabled, since the address is yours to fill in) and firewall
UDP 514 to the appliance IPs only. Both restriction options were **verified live** (rsyslog 8.2610.0 `address=`, syslog-ng 4.12.0 `ip()`, containers on a user-defined Docker network): with the option set to the relay's LAN address a datagram sent to that address was relayed and one sent to `127.0.0.1` was not; set to `127.0.0.1` the reverse held; unrestricted, both were relayed. This proves the bind, not a firewall: it does not stop a host that can reach the bound address. rsyslog 8.2610.0 warns that `omfwd` plain TCP is the backward-compatible insecure default (no TLS), which is the point of the firewalling advice.

Samples: [sshd failure](samples/opnsense-sshd.syslog.txt) -> `linux_ssh`; [filterlog block line](samples/pfsense-filterlog.syslog.txt) ->
`generic_syslog`. Both are illustrative: the filterlog CSV follows the field order Netgate documents for pfSense IPv4/TCP,
with documentation-range IPs and invented values; the sshd line is modelled on the repo's sshd fixtures. Neither is a capture.

## One port per product (declared source type)

The main ports label every line `generic_syslog` and WS-2 picks the parser from the line's content. That works when a
line carries a product marker (`sshd[`, `%ASA-`, `CEF:`, dnsmasq `query[`) where the writing program puts it: at the
start of the line, or right after the syslog header, a relay's header or a log forwarder's tag. A marker further on in
the message does not count. A `CEF:` record is the exception: it is read whenever it is the whole message, whichever
program's tag stands in front of it, because forwarders send CEF that way. When a line has none, when WS-2 does not know
the form of its header (list below), or when you want the product fixed by configuration rather than guessed, give that
product a port of its own and declare what arrives there:

```sh
# ws1 environment: every line on 5516/udp is cisco_asa, every frame on 5517/tcp is linux_ssh
SYSLOG_EXTRA_LISTENERS=5516/udp=cisco_asa,5517/tcp=linux_ssh
```

- **Header forms that are not read on the main ports.** Declare the port for these: a date with slashes or dots
  (`2026/12/24`), a full month name in English (`December`) or one in a language other than English, German, French,
  Spanish, Italian, Portuguese, Dutch, Polish, Swedish and Danish, kernel uptime (`[   12.3]`), a file path in front of
  the line, a time without minutes or seconds, a colon behind the host name (`gw1: sshd[7]: ...`, which looks like a
  program's tag; only `%ASA-` lines are read in that form), a host named like a log level (`info`, `error`) and, in a
  line without a timestamp, a host name that is one plain word (`gateway`; `gw1`, `gw-1` and `gw.example.net` are
  read). Behind a relay's or forwarder's own header, only English and German month names are read, without a German
  weekday and without the year in front.
- **What happens to a line whose header is not read.** A logon in it does not count for logon alerts. The line is stored as a
  general syslog event, or, when the general parser cannot read it either, it goes to the dead letters
  (`raw.events.deadletter`, counted as `dropped` in the metrics of ws2). A requeue (`tools/dlq_peek.py --requeue`)
  reads the line under the type it arrived with: it helps after an update that reads the form, not after declaring a
  port, which counts for new lines only.
- **Lines that name no program.** A message without a program tag cannot be told from a header: in `user1 sshd[7]: ...`
  the first word is read as the host, and after a timestamp any first word is. If an application sends such lines and
  its text can hold what others typed, give it a port of its own, or let its sender add a tag.
- **By port, not by sender address.** Behind a relay (this page's rsyslog/syslog-ng relays, a NAT, a published Docker
  port) every line arrives from the relay's address, so the port is the only thing that still says which product sent
  it. On the relay, route each appliance to its own FENGARDE port, for example in rsyslog:

  ```text
  # rsyslog relay: lines from the ASA (198.51.100.1, a placeholder) go to the declared port, the rest to 5515
  if $fromhost-ip == "198.51.100.1" then {
      action(type="omfwd" Target="192.0.2.10" Port="5516" Protocol="udp")
      stop
  }
  *.* action(type="omfwd" Target="192.0.2.10" Port="5515" Protocol="tcp" TCP_Framing="traditional")
  ```

  This snippet is illustrative: it was not linted or run like the configs above.
- **Publish the port, bound like its main counterpart.** Syslog has no authentication, and on a declared port every
  line is parsed as the declared product, so only the appliances (or the relay) may reach it. Inside the container the
  extra ports bind `SYSLOG_UDP_HOST` / `SYSLOG_TCP_HOST` (the base compose file sets `SYSLOG_TCP_HOST=0.0.0.0`), so
  the host-side publish decides the exposure. Extra TCP ports also take `SYSLOG_TCP_FRAMING` and the other TCP limits.
  - **Base profile** (`infra/docker-compose.yml`, which publishes 5514/udp on all interfaces and 5515/tcp and 8554 on
    loopback): add the port to the `ws1-collectors` `ports:` list, for example `"5516:5516/udp"`, and firewall it to
    the appliance or relay addresses.
  - **Hardened profile** (`infra/docker-compose.hardened.yml`): it replaces that list with `!override` and keeps
    syslog on loopback, or on `FENGARDE_SYSLOG_BIND` (a management-segment address). Add the extra port to the same
    override list with the same bind variable, never as a bare `"5516:5516/udp"`, which would publish it on every
    interface:

    ```yaml
    # your override file, layered after docker-compose.hardened.yml
    services:
      ws1-collectors:
        ports: !override
          - "${FENGARDE_SYSLOG_BIND:-127.0.0.1}:5514:5514/udp"
          - "${FENGARDE_SYSLOG_BIND:-127.0.0.1}:5516:5516/udp"
    ```

    This override is illustrative: it was not run through `docker compose config` or a live stack.
- **What can be declared:** text-line parsers only (`cef`, `cisco_asa`, `dns_query`, `generic_syslog`, `linux_ssh`,
  `ruggedcom_ros`, `siemens_netsyslog`).
  A typo, a JSON parser, a repeated port or a port ws1 already uses is refused at startup: ws1 logs it and `/health`
  answers 503 until it is fixed, as it does when an extra port cannot bind.
- **Lines the declared parser does not model** (another product mixed in by the relay, a firmware message the parser
  does not map) are not lost: WS-2 handles them as an unidentified syslog line (content sniff, then `generic_syslog`),
  marks them `unmapped.declared_source_type` and counts them in `declared_text_fallback`.
- **Shared limits.** The extra ports share the main UDP listener's dispatcher (else the main TCP listener's): its rate
  limits (per tenant, then per sender address), spool and counters; `/metrics` adds
  `syslog_declared_events_produced_<type>`. Two exceptions: with neither main listener running, the extra ports get a
  dispatcher of their own **with no spool** (lines are dropped while the bus is down), and each extra TCP port has its
  own connection budget (`SYSLOG_TCP_MAX_CONNECTIONS` per port, not shared).
- **Siemens SCALANCE / RUGGEDCOM:** their plain SCALANCE sentences carry no marker a safe content sniff can claim
  without extra conditions, which is the case this feature exists for. On a port declared `siemens_netsyslog` the
  Siemens parser reads every line directly, so the sniff's local0 and interface-word conditions do not apply (see
  the next section).

Proven zero-infra by `services/ws1-collectors/test_port_source_type.py` (env grammar, stamping on real UDP/TCP sockets,
shared dispatcher, `/health`, the WS-2 fallback, and a line on an extra port reaching the declared parser through
WS-2). Not run against a live stack or a real appliance.

## Siemens SCALANCE / RUGGEDCOM network components

These devices send their security events as plain syslog (SCALANCE: facility local0; RUGGEDCOM RX1400: auth,
authpriv, daemon). Point the device's syslog client at ws1's syslog listener (UDP 5514 / TCP 5515) directly, or at
one of the rsyslog / syslog-ng relays above. Keep two things intact on the way:

- **the facility** (SCALANCE: local0). A relay that rewrites the PRI, or a device configured to log on another
  facility, turns the SCALANCE sentences into generic events;
- **the device's hostname** in the line (syslog-ng `keep-hostname(yes)`, as in the relay above). The rule
  `ot_netdevice_failed_logon_burst` counts failures per device by that name, and a line without one is not counted.

ws1 labels every syslog line `generic_syslog`; WS-2 then routes a Siemens line to the parser
`services/ws2-normalization/parsers/siemens_netsyslog.py` by its content. The SCALANCE firewall record, the RUGGEDCOM
`login failed,` record and its session line have shapes no other source writes, but the line must also come from the
device itself: a SCALANCE line names no program, and a RUGGEDCOM line names none, `confd` or `rmfmgr`, on facility
auth, authpriv or daemon. (The two names are those of this repository's synthetic lines; if your device writes
another one, declare the port as `siemens_netsyslog`.) A plain SCALANCE sentence such as `Console: User <u> logged in.`
is claimed only if all four hold: the line names no program, the parser fully parses
it, its PRI facility is local0, and its interface word is one the documented templates use (Console, WBM, UDP, TCP,
Telnet, SSH, PNIO, PB, OPC). Anything else stays a generic event. The parser reads the event messages listed in
Siemens Industry Online Support doc 109805218 ("Syslog Security Events - SCALANCE & RUGGEDCOM Network components",
V1.0, 12/2021). `services/ws2-normalization/test_siemens_syslog_e2e.py` proves the whole path in-process: lines
handed to ws1's syslog dispatcher come out of WS-4 as alerts from both rules.

Since 2026-12-24 an account lockout (`User <u> account is locked for <n> minutes after <m> unsuccessful login attempts.`)
is Authentication (3002), activity Other (99) named `Lockout`, and `Device configuration changed.` is Device Config
State Change (5019). Which device family writes these two, and with which `<iface>:` prefix, is not recorded here: both
forms are read, and from the syslog listener only with a documented interface word on local0.

These devices send syslog; a relay that can only post JSON can hand the same lines to
[HTTP ingest](../ingest-http.md) with `source_type=siemens_netsyslog`, syslog header included. On the syslog side, a
device on a facility other than local0, or one that writes another interface word, is not claimed by the content
sniff. Give it a port of its own declared `siemens_netsyslog`
([One port per product](#one-port-per-product-declared-source-type)), for example
`SYSLOG_EXTRA_LISTENERS=5518/udp=siemens_netsyslog`: every line on that port goes to the Siemens parser first, whatever
its facility, and a line the parser does not map falls back to the generic path as described there.
`services/ws1-collectors/test_port_source_type.py` proves this zero-infra for a SCALANCE sentence on facility local3.

**Not verified:** no device was available. The parser, the routing and both rules are tested on synthetic lines
written from the document's templates, and no recipe here was run against real Siemens hardware. What is mapped and
what is dropped is listed in the parser's module docstring.

## Siemens RUGGEDCOM ROS switches

RUGGEDCOM ROS (the Rugged Operating System of the RUGGEDCOM RS/RSG/RST/RMC switches) sends its log as RFC 3164 over
UDP (port 514 by default) to up to five remote syslog servers, all of it on ONE facility you choose (USER or
LOCAL0..LOCAL7; LOCAL7 by default). Configure it under Administration » Configure Syslog » Configure Remote Syslog
Server and point it at ws1's syslog listener (UDP 5514), directly or through a relay that keeps the hostname. Keep the
server's severity at DEBUGGING (the default) or INFORMATIONAL: the login and logout messages are Info level, and a
stricter setting drops them. If a relay re-sends the lines with an RFC 5424 header, the parser reads them only when
the relay leaves APP-NAME nil (`-`) and does not leave the old header inside MSG. This was not run with a relay.

WS-2 routes a ROS line to `services/ws2-normalization/parsers/ruggedcom_ros.py` by its content, whatever the
facility: most documented templates carry a quoted account next to ROS wording (`logged in with admin level`,
`Failed SSH user '<u>' login attempt <ip>`, `cmd: Logged out`, `Passwords Admin Password - MODIFIED`), the two
802.1X ones say `port <n> authorized addr` or `auth failed, addr`, and a line is claimed only when the parser fully
parses it. `Configuration changed` is claimed only
behind ROS's own level and temperature (`WARN 37C`). A port of its own declared `ruggedcom_ros` also works
(`SYSLOG_EXTRA_LISTENERS=5519/udp=ruggedcom_ros`). [HTTP ingest](../ingest-http.md) accepts
`source_type=ruggedcom_ros` too, for a relay that posts the lines as JSON with their header.

What is mapped: console and network logons (password or SSH public key), failed logons and logouts, manual or
timed out (Authentication, 3002; ROS prints the console session-locked-after-inactivity entry with the logout's own
text, so it maps as a logout), password changes per access level and an account deleted by emptying its user name
(Account Change, 3003). Since 2026-12-24 also the two 802.1X port-security messages, port authorized and
authentication failed (Authentication, 3002): they name no account, the client's MAC is `src_endpoint.mac`, and the
port and VLAN are in `unmapped.siemens`. The manual prints `port 1` and `{VLAN ID}` where these go, so reading both
as plain numbers is inferred, not proven. A locked login service (`Excessive failed <proto> access/login attempts,
service locked.`) is Authentication (3002), activity Other (99) named `Lockout`, with no account and no address. `Configuration
changed` is Device Config State Change (5019): it says neither who changed nor what, and the event carries the switch as
`device`. No rule in `contracts/rules/` fires on either.
OCSF 5019 requires `device`: it is the line's hostname, else the sender's address (`meta.ip`; behind a relay that is
the relay's). A line with neither gives a 5019 event with no `device`, so it lacks that required attribute. The same holds
for `Device configuration changed.` above.

What is dropped, and why:

| ROS message | Why it is not mapped |
|---|---|
| Factory defaults, `... - MODIFIED` on a setting | Their exact wording is not recorded in this repository; only `Configuration changed` is read. |
| `Secure port <n> learned addr` | Written next to `authorized addr` for the same admission; counting both would count one device twice. |
| User rename, `'<level>' level password changed` | No activity fits a rename; the second line repeats a password change and names no acting user. |
| `closing connection`, RADIUS unreachable, `clearlogs`, firmware signature, backups | No class in the table fits them. |

The device's hostname goes to `unmapped.siemens.device` like the SCALANCE lines. Since 2026-12-16
`ot_netdevice_failed_logon_burst` counts ROS failed logons on that key too (5 in 300 s on one device, console
attempts included) and leaves 802.1X port failures out, since a refused device on a switch port is not a login to
the switch; no rule in `contracts/rules/` fires on the 802.1X events. `ot_netdevice_default_credential_logon` still
selects `siemens_netsyslog` only. ROS failures that carry a source address are also counted by `common_bruteforce`.

The templates come from the public "RUGGEDCOM ROS v5.5 Configuration Manual" (C79000-G8976-1472-01, 10/2020,
section 1.3 "Logged Security Events"; remote logging in section 4.6.4). The manual prints no concrete date or time
for the `{date} {time} LEVEL {temperature}` prefix and does not say whether the remote line repeats it, so the
parser accepts the message with or without that prefix.

**Not verified:** no ROS device was available. The parser and its routing are tested on synthetic lines written from
the manual's templates (`parsers/test_ruggedcom_ros.py`, `test_contract.py`, and `test_ruggedcom_ros_e2e.py` for
ws1's syslog dispatcher -> WS-2 -> WS-4: `common_bruteforce` fires on logon failures, 802.1X failures raise no
alert), not on real firmware output.

## Not covered

- Firewall rule/connection semantics: `filterlog` is stored as a generic event; no detection rule reads its fields.
- Proxmox GUI/API auth (`pvedaemon`, `pveproxy`) and cluster/VM events.
- RFC 5424 structured data from the appliance is not parsed: a generic event keeps it as text ([RFC 5424 headers](../syslog-tcp.md#rfc-5424-headers)). This recipe was not run with an RFC 5424 sender.
- TLS syslog (ws1 has an opt-in listener, this recipe does not set it up); authenticated relay (the hardening note above is address binding and firewalling only).

## Surviving a ws1 outage (measured, not in the committed configs)

The committed rsyslog and syslog-ng configs lose data in an outage (see Delivery guarantees in [README.md](README.md)). These variants were run on 2026-11-11 against a ws1 listener stopped for 60 s, with and without a restart of the daemon, and lost nothing; they are test copies of the forward configs, not tested on the relay configs.

```
# rsyslog (global() workDirectory must exist and be writable)
global(workDirectory="/var/spool/rsyslog")
*.* action(type="omfwd" Target="192.0.2.10" Port="5515" Protocol="tcp" TCP_Framing="traditional"
          action.resumeRetryCount="-1" action.resumeInterval="5"
          queue.type="LinkedList" queue.filename="fgq" queue.maxDiskSpace="100m" queue.saveOnShutdown="on" queue.size="10000")

# syslog-ng (dir() must exist and be writable)
destination d_fengarde { network("192.0.2.10" port(5515) transport("tcp")
    disk-buffer(reliable(yes) mem-buf-size(1000000) disk-buf-size(50000000) dir("/var/lib/syslog-ng/fgbuf"))); };
```

The run used `workDirectory="/tmp"` and `dir("/tmp/ngdb")`. Without the disk buffer syslog-ng delivered everything but 61-120 s late and lost the buffer on a restart. Black-holed networks and overflow were not tested.
