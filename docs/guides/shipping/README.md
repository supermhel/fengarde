# Shipping recipes (WP-1.4)

How to get real logs into FENGARDE with Vector, Fluent Bit, rsyslog or syslog-ng. Each recipe names the parser that handles
the data, the ingest path and what is **not** covered. Background: [../input-adapters.md](../input-adapters.md),
[../ingest-http.md](../ingest-http.md), [../syslog-tcp.md](../syslog-tcp.md).

| Source / shipper | Recipe | Ingest path | Parser (`source_type` in the registry) | Sample checked | Sample provenance |
|---|---|---|---|---|---|
| Windows Sysmon (Fluent Bit) | [windows.md](windows.md) | HTTP, `source_type=windows_eventlog`, `fluentbit-winevtlog` | `sysmon` (**no field mapping** for this old shape: message `Process created: ? (by ?)`) | [windows-sysmon.fluentbit.json](samples/windows-sysmon.fluentbit.json) | hand transcription of a third-party 2023 output that predates `Event_Data_As_Map`, not byte-verified |
| Windows Sysmon, real `EventData` shape (Fluent Bit) | [windows.md](windows.md) | same | `sysmon` (image, command line, user, parent image, pid asserted) | [windows-sysmon-eventdata.fluentbit.json](samples/windows-sysmon-eventdata.fluentbit.json) | template-derived from Sysmon event 1 field names in the verified Windows 11 envelope, **not a capture** |
| Windows Application (Fluent Bit) | [windows.md](windows.md) | same | `windows_eventlog` (no event: EventID 1001 unmapped) | [windows-application.fluentbit.json](samples/windows-application.fluentbit.json) | captured on Windows 11 with Fluent Bit 4.2.8 on 2026-11-05 (Application channel), scrubbed |
| Windows Security (Fluent Bit) | [windows.md](windows.md) | same | `windows_eventlog` | [windows-security.fluentbit.json](samples/windows-security.fluentbit.json) | template-derived |
| Windows Security 4625 failed logon (Fluent Bit) | [windows.md](windows.md) | same | `active_directory` (adapter re-route; class 3002 / 300204, brute-force rules asserted) | [windows-4625.fluentbit.json](samples/windows-4625.fluentbit.json) | template-derived: EventData key set seen in the 2026-11-13 Windows 11 lab run, values invented |
| Windows 4688 (Winlogbeat) | [windows.md](windows.md) | HTTP via a relay (no config), `winlogbeat` | `windows_eventlog` | [windows-4688.winlogbeat.json](samples/windows-4688.winlogbeat.json) | template-derived |
| Windows 4624 (Winlogbeat) | [windows.md](windows.md) | same | `windows_eventlog` | [windows-4624.winlogbeat.json](samples/windows-4624.winlogbeat.json) | template-derived |
| Linux sshd (Fluent Bit journald) | [linux-auth.md](linux-auth.md) | HTTP, `source_type=generic_syslog`, `fluentbit-journald` | `linux_ssh` | [linux-sshd.fluentbit-journald.json](samples/linux-sshd.fluentbit-journald.json) | schema-derived |
| Linux sshd, OpenSSH 9.8+ `sshd-session` (Fluent Bit journald, Debian 13) | [linux-auth.md](linux-auth.md) | HTTP, `source_type=generic_syslog`, `fluentbit-journald` | `linux_ssh` | [linux-sshd-session.journald.json](samples/linux-sshd-session.journald.json) | captured: a `journalctl -o json` entry from `debian:trixie-slim` (OpenSSH 10.0p2) in a container on 2026-11-07; it carries the field names Fluent Bit's systemd input emits but is journald output, not Fluent Bit output |
| Linux sshd (Vector journald) | [linux-auth.md](linux-auth.md) | syslog TCP 5515 | `linux_ssh` | [linux-sshd.vector.syslog.txt](samples/linux-sshd.vector.syslog.txt) | adapter output shape plus `<38>` PRI (what the remap targets; not a Vector capture) |
| Docker n8n container (Fluent Bit) | [docker.md](docker.md) | HTTP, `generic_syslog`, `docker-json` | `generic_syslog` | [docker-n8n.fluentbit.json](samples/docker-n8n.fluentbit.json) | documented example: adapter fixture shape, NOT this config's literal output (the config's Lua sets `docker_name` to a 12-hex id; `linux_ssh` needs a `sshd[pid]:` prefix in the container's own text, see docker.md) |
| Docker sshd container (Fluent Bit) | [docker.md](docker.md) | same | `linux_ssh` | [docker-sshd.fluentbit.json](samples/docker-sshd.fluentbit.json) | documented example |
| Docker, a real sshd's stderr (Fluent Bit) | [docker.md](docker.md) | same | `generic_syslog` (no `sshd[pid]:` prefix, so not `linux_ssh`) | [docker-sshd-stderr.fluentbit.json](samples/docker-sshd-stderr.fluentbit.json) | captured on 2026-12-25 with Fluent Bit 5.2.2 and the committed config from a container running OpenSSH 10.0p2 |
| Docker (Vector) | [docker.md](docker.md) | syslog TCP 5515 | `generic_syslog` | [docker-n8n.vector.syslog.txt](samples/docker-n8n.vector.syslog.txt) | adapter output with the container name in the host slot, as the remap emits (not a Vector capture) |
| dnsmasq / Pi-hole (Vector, rsyslog, syslog-ng) | [dnsmasq-pihole.md](dnsmasq-pihole.md) | syslog TCP 5515 | `dns_query` | [dnsmasq.syslog.txt](samples/dnsmasq.syslog.txt) | documented (parser docstring) |
| dnsmasq / Pi-hole, real log (Vector, Fluent Bit) | [dnsmasq-pihole.md](dnsmasq-pihole.md) | syslog TCP 5515 | `dns_query` | [pihole-v6.dnsmasq.txt](samples/pihole-v6.dnsmasq.txt) | captured from `pihole/pihole:2026.10.1` on 2026-11-05, client addresses scrubbed |
| dnsmasq / Pi-hole (Fluent Bit) | [dnsmasq-pihole.md](dnsmasq-pihole.md) | syslog TCP 5515 | `dns_query` | [dnsmasq.fluentbit-wrapped.syslog.txt](samples/dnsmasq.fluentbit-wrapped.syslog.txt) | template-derived (assumed header) |
| n8n (Vector, Fluent Bit) | [n8n.md](n8n.md) | HTTP, `source_type=n8n_audit` | `n8n_audit` | [n8n-audit.json](samples/n8n-audit.json) | documented (parser docstring); native n8n shape unverified |
| Proxmox sshd (rsyslog, syslog-ng) | [network-gear.md](network-gear.md) | syslog TCP 5515 | `linux_ssh` | [proxmox-sshd.syslog.txt](samples/proxmox-sshd.syslog.txt) | illustrative |
| OPNsense/pfSense sshd (relay) | [network-gear.md](network-gear.md) | syslog TCP 5515 | `linux_ssh` | [opnsense-sshd.syslog.txt](samples/opnsense-sshd.syslog.txt) | illustrative |
| OPNsense/pfSense filterlog (relay) | [network-gear.md](network-gear.md) | syslog TCP 5515 | `generic_syslog` (no firewall parser) | [pfsense-filterlog.syslog.txt](samples/pfsense-filterlog.syslog.txt) | illustrative |

### Sample provenance

One class per sample, from this closed set (enforced by `tools/test_shipping_recipes.py`, which also fails if any doc presents a non-captured sample as a capture):

| Class | Meaning | Samples |
|---|---|---|
| captured | produced by real software and stored (scrubbed where noted) | `windows-application.fluentbit.json` (Fluent Bit 4.2.8, Windows 11, 2026-11-05), `pihole-v6.dnsmasq.txt` (`pihole/pihole:2026.10.1`, 2026-11-05), `linux-sshd-session.journald.json` (`journalctl -o json`, `debian:trixie-slim`, OpenSSH 10.0p2, container, 2026-11-07), `docker-sshd-stderr.fluentbit.json` (Fluent Bit 5.2.2, Docker 29.10, 2026-12-25) |
| hand-transcribed | copied by hand from a third-party published output, not byte-verified | `windows-sysmon.fluentbit.json` |
| template-derived | built from vendor field names inside a verified envelope; values invented | `windows-sysmon-eventdata.fluentbit.json`, `windows-security.fluentbit.json`, `windows-4625.fluentbit.json`, `windows-4688.winlogbeat.json`, `windows-4624.winlogbeat.json`, `dnsmasq.fluentbit-wrapped.syslog.txt` |
| schema-derived | field names from the vendor schema, values representative | `linux-sshd.fluentbit-journald.json` |
| adapter-output | the adapter's own output with the transformation a config's remap performs | `linux-sshd.vector.syslog.txt`, `docker-n8n.vector.syslog.txt` |
| documented | the shape a parser docstring or recipe documents | `docker-n8n.fluentbit.json`, `docker-sshd.fluentbit.json`, `dnsmasq.syslog.txt`, `n8n-audit.json` |
| illustrative | hand-written example of a plausible line | `proxmox-sshd.syslog.txt`, `opnsense-sshd.syslog.txt`, `pfsense-filterlog.syslog.txt` |

**Windows config caveat.** `configs/fluent-bit-windows.conf` lists `Security`, `System` and `Sysmon` but that exact file was never run: the run used a copy with `Channels Application,System` (so `System`, the source of 7045 and 104, did run; Security needs an administrator account, Sysmon was not installed). A second run on 2026-11-13 (administrator, Sysmon installed) did read Security and Sysmon; see the Verification log. **Windows time caveat.** Fluent Bit prints the *current* UTC offset on `TimeCreated`, so events from the other side of a DST switch are dated one hour off unless `FENGARDE_WINEVTLOG_TZ` is set on ws2
or Winlogbeat (UTC) is used; see [windows.md](windows.md#time-zone-and-dst). **sshd time caveat.** `linux_ssh` events are stamped with receipt time, so replayed or backfilled sshd lines (journald, Docker) get "now"; see
[linux-auth.md](linux-auth.md) and [docker.md](docker.md).

## Delivery guarantees (what happens when ws1 is down)

Measured again on 2026-12-25 with a committed driver, `tools/shipping_proof.py` (Linux containers: fluent-bit 5.2.2, vector 0.64.0, rsyslog 8.2610 `rsyslog/rsyslog:2026-10`, syslog-ng 4.13.1; ws1's own `HttpJsonCollector` / `SyslogTCPServer` with their defaults). ws1 is away for **60 s** in two ways: **refused** (listener stopped, connections refused, then started on the same port) and **dropped** (the listener keeps running, a firewall rule silently drops every packet both ways). Each run writes one record every 2 s: 10 before, 30 during the outage, 10 after, then one every 10 s for two more minutes; the committed config runs byte for byte unless the row names a change. "Restart" runs stop the shipper halfway through the outage, write 3 records while it is stopped (not for rsyslog and syslog-ng: nobody reads `/dev/log` then) and start it again. Every record's times are in [`docs/reports/shipping-proof/`](../../reports/shipping-proof/), all counts in the [report](../../reports/shipping-proof-2026-12-25.md); `tools/test_shipping_proof.py` compares them with this table in the gate and turns red when a config's settings change without a new run. **What this does not cover:** buffer-overflow limits (runs are at most 66 records), the Windows config, anything on a non-Linux host. No duplicates were seen. Verdicts: **proven** = ran as stated, **contradicted** = ran and the earlier claim was wrong, **unverified** = not run.

ws1 itself answers `202` (spooled, if `INGEST_HTTP_SPOOL_PATH` / `SYSLOG_TCP_SPOOL_PATH` is set) or `503`/`429` and caps a body at `INGEST_HTTP_MAX_BODY_BYTES` (1 MiB, `413`); a retry after `429`/`503` without an idempotency key can duplicate events ([../ingest-http.md](../ingest-http.md)). **Keep the shipper's batch size at or below ws1's rate limit per second:** a larger batch can be cut again at every retry and may never go through. Delivery is at-least-once everywhere downstream.

| Shipper and config | What ran (60 s outage) | Verdict |
|---|---|---|
| Fluent Bit `http`, **before** 2026-11-11 (no `Retry_Limit`, memory buffer, no `DB` on tail) | refused: 5 of 30 delivered, the rest lost (documented default `Retry_Limit` 1); with a restart 0 of 18 of what was written before it or while stopped. Dropped: 12 of 30 | **proven** (retries up to `Retry_Limit`, then drops). Not the committed config |
| Fluent Bit `http`, `Retry_Limit no_limits` alone | refused 30 of 30, dropped 30 of 30; memory buffer only: a restart loses what it held and the lines written while it was stopped (0 of 18 delivered) | **proven** |
| Fluent Bit, **committed configs** (`Retry_Limit no_limits`, `storage.type filesystem` + `storage.path`, tail / journald `DB`) | refused, all four configs (n8n, docker, journald, dnsmasq): 30 of 30; with a restart 28 of 28. Dropped, the three `http` configs (n8n, docker, journald): 30 of 30, with a restart 28 of 28. Up to 147 s late. Dropped, dnsmasq (the `syslog` output, TCP): **0 of 30** | **proven** for the `http` configs. The dnsmasq config keeps everything when the connection is refused and **loses the outage when packets are dropped**: see below the table |
| Fluent Bit Windows config | not changed, not run for outages | **unverified** |
| Vector `socket` sink, TCP (dnsmasq, docker, journald configs) | refused: 30 of 30 for all three with 0.64.0; 29 of 30 with 0.61.0 (one record in flight; 3 of 24 were lost on 2026-11-11). A restart loses what was buffered (0 of 15); a disk buffer keeps it (15 of 15). `docker_logs` also misses what a container wrote while Vector was stopped (0 of 3). Dropped: **0 of 30** for all three, disk buffer or not | **contradicted** ("sink retries, buffer pushes back"): the sink cannot know what a broken TCP connection still held. Prefer the `http` sink if loss matters |
| Vector `http` sink (n8n config), default memory buffer | refused 30 of 30, dropped 30 of 30. A restart loses what was buffered (0 of 15); lines written while it was stopped arrive | **proven** (retry); **proven** loss on restart with the default buffer |
| Vector `http` sink with `[sinks.fengarde.buffer] type = "disk"` | refused 30 of 30, with a restart 28 of 28; dropped 30 of 30, with a restart 28 of 28 | **proven**. Not in the committed Vector configs; add it for loss-sensitive hosts |
| Vector `journald` checkpoint / `data_dir` | the entries written while Vector was stopped arrived after its start (3 of 3) although Vector's `data_dir` was the container's own; the ones it had read and buffered did not (0 of 15) | **proven** for the checkpoint; it does not cover the buffer |
| rsyslog `omfwd`, **committed config** (no queue) | refused: 0 of 30, all lost; the first record after ws1 is back arrives (on 2026-11-11 three more were lost). Dropped: 0 of 30 | **proven** |
| rsyslog with `action.resumeRetryCount="-1" action.resumeInterval="5" queue.type="LinkedList" queue.filename="fgq" queue.maxDiskSpace="100m" queue.saveOnShutdown="on" queue.size="10000"` and `global(workDirectory=...)` | refused: 30 of 30, with a restart 27 of 27. Dropped: **0 of 30** | **proven** for refused connections and exactly these settings; the queue does **not** help when packets are dropped. **Not in the committed configs** |
| syslog-ng `network()`, **committed config** (in-memory buffer) | refused: 30 of 30, sent when syslog-ng next tries to connect (every 60 s by default). If syslog-ng restarts, everything buffered is **lost** (0 of 15). Dropped: **0 of 30** | **proven**. "Overflow drops" and "UDP never back-pressures" were **not** tested: **unverified** |
| syslog-ng with `disk-buffer(reliable(yes) mem-buf-size(1000000) disk-buf-size(50000000) dir("/tmp/ngdb"))` inside `network()` | refused: 30 of 30, with a restart 28 of 28. Dropped: **0 of 30** | **proven** for refused connections; the disk buffer does **not** help when packets are dropped. Not in the committed configs |

**Why plain TCP loses everything when packets are dropped.** Syslog over TCP has no answer from the receiver, so a shipper counts a record as sent once its own kernel has it. The kernel repeats the data until the network is back, but ws1 closes a connection that is silent for `SYSLOG_TCP_IDLE_TIMEOUT_S` (30 s by default), so what the kernel then delivers is refused and gone, and the records written until the shipper notices are gone with it (all 10 of the first 20 s after the outage, in every such run without a restart). Measured: with `SYSLOG_TCP_IDLE_TIMEOUT_S=600` on ws1 the same nine TCP cases (three with a queue or disk buffer added) delivered 30 of 30, 47 to 49 s after the network came back (`outage-dropped-idle-600.json`); a shipper restarted during the outage still lost what its kernel held. So on a path where packets can vanish (VPN, Wi-Fi, a firewall that drops) use an `http` recipe, or raise the idle timeout above the longest gap you want to survive. The price: a dead connection holds one of the listener's 64 places (16 per address) for that long.

The Fluent Bit settings are in the committed configs; the Vector, rsyslog and syslog-ng persistence options are not, and a stopped ws1 will lose events on those shippers as the table shows. Checked against vendor sources on 2026-11-06 (read, not run): Fluent Bit `Retry_Limit` default is 1 (fluent-bit-docs `administration/scheduling-and-retries.md`); Vector's default memory buffer is 500 events and `when_full` defaults to `block` (`lib/vector-buffers/src/config.rs` and `lib.rs`). Re-test any persistence setting against a stopped ws1 before relying on it: volumes here were tiny, and up to 32 shippers ran at the same time on the same machine as the listener.

**Other operational notes.** The Fluent Bit journald `DB` directory (`/var/lib/fluent-bit/` in the recipe) must exist and be writable before Fluent Bit starts; it is not created for you. Docker's `partial` (split) lines, from json-file records over 16 KiB, are
not reassembled: each fragment is a separate event ([docker.md](docker.md)).

## What was and was not verified

- **Test green per author run (zero-infra, in the CI gate):** every sample above runs through the real WS-2 path (`adapt_record` -> `parsers.resolve`
  -> parse -> OCSF validation) and resolves to the parser in the table, with the expected OCSF class. Samples that equal an
  adapter fixture are asserted equal to it; Vector-side syslog samples are asserted equal to the adapter output after the transformation the config's remap performs (PRI added / host slot = name);
  config blocks in the recipes are asserted byte-identical to `configs/`, must sit in a labelled fence of their recipe doc, and must carry the
  `source_type` / `X-Fengarde-Shipper` (HTTP) or TCP port 5515 (syslog) the recipe claims. A green run is the author's, not independent proof. Run: `python tools/test_shipping_recipes.py`.
- **Run on 2026-11-05 (see the Verification log):** every config except the Windows one (run in a separate pass, below) was linted with its vendor's official container image and then run live in Linux containers
  (Docker Desktop on Windows 11) against a real ws1 `HttpJsonCollector` / `SyslogTCPServer` on a memory bus, with the received payloads pushed through the real WS-2 path. That found and fixed four real defects
  (n8n Fluent Bit parser, n8n Vector decoding, Vector env-var expansion, journald `Read_From_Tail`).
- **Verified in a second pass (2026-11-05):** a real `pihole/pihole:2026.10.1` log (committed as a sample), the rsyslog `address=` / syslog-ng `ip()` relay bindings, syslog-ng `keep-hostname`, and Vector `include_units` against a journal written by real systemd units (superseded 2026-11-11: `include_units` missed `ssh@...service` and `session-cN.scope` entries; the config now matches on `SYSLOG_IDENTIFIER`).
- **Run 2026-11-11 (verification of PR #153):** socket-activated sshd (`ssh@...service`, `session-cN.scope`) against Fluent Bit and Vector, and 60 s ws1 outages against Fluent Bit, Vector, rsyslog and syslog-ng (see Delivery guarantees and the Verification log). It found and fixed: Vector `include_units` missing per-connection and post-login sshd entries (now `include_matches.SYSLOG_IDENTIFIER`); the Fluent Bit configs losing records in an outage (no `Retry_Limit`) and lines written while stopped (no tail `DB`); and it contradicted the Vector TCP `socket` sink claim and the 'None of this was exercised' sentence.
- **Checked 2026-11-07 (review fixes):** OpenSSH 9.8+ `sshd-session` / `sshd-auth` on Debian 13 in a container (Fluent Bit `Systemd_Filter` lines, adapter mapping, a captured journal entry; see [linux-auth.md](linux-auth.md)); nothing new on Windows.
- **Run on Windows 11, 2026-11-05 (third pass, Application and System channels only):** a modified copy of the Windows Fluent Bit config (`Channels Application,System`) ran as a normal user against a real ws1 listener; the shape Fluent Bit actually emits differs from the earlier assumption
  (nested `EventData`), which found and fixed an adapter defect (see windows.md and the Verification log).
- **Run on Windows 11, 2026-11-13 (administrator, Sysmon installed, Fluent Bit 4.2.8; repeated with 5.1.5, see below):** Security channel now RUN (4624, 4625, 4688, 4720 seen) and Sysmon (1, 3, 5, 11 seen). Found and fixed: Security 4625 dead-lettered (see windows.md). Security 4798 (~3,100 records in the first read) dead-letters as unmapped: noise, now dropped by a Lua filter in `configs/fluent-bit-windows.conf`.
- **Fluent Bit 5.1.5 on Windows, 2026-11-13 11:00 (same host, same lab, config = the committed `[INPUT]` with a file output):** it started and ran (log `Fluent Bit v5.1.5`); the earlier 2026-11-05 start-up exit was not reproduced and its cause remains unknown. 28,451 records; 19 channel/EventID pairs in common with the 4.2.8 run and **no difference in record keys or `EventData` keys**, same `TimeCreated` format, same WS-2 results (4624 -> 3002, 4688 -> 1002, 4720 -> 3003, Sysmon 1 -> 1002, Sysmon 11 -> 1001; 4625 -> 3002/300204 after the re-route). Not mapped: 4648 (3 records, `parser returned None`).
- **4798 filter:** the grep filter `Exclude EventID ^4798$` dropped nothing (EventID is an integer); a Lua filter dropped 4798 and kept 4624 in a Linux `fluent/fluent-bit:5.1.5` container with synthetic records. It was not run against the Windows build.
- **Run on Windows 11, 2026-12-22 (real DST boundary, Fluent Bit 4.2.8, not elevated, `System` and `Application` only):** 436 records around the 2026-10-25 switch in `Europe/Berlin`. With `FENGARDE_WINEVTLOG_TZ` unset the 50 from before the switch were dated 3600 s late; with `Europe/Berlin` all 436 were exact. See [windows.md](windows.md#time-zone-and-dst).
- **Still not verified:** an event inside the repeated autumn hour; a DST boundary on the `Security` or Sysmon channels; Winlogbeat output; the 4798 Lua filter on the Windows build; any real OPNsense / pfSense / Proxmox / n8n output (inputs were hand-written files, `logger`, `systemd-cat`
  or a real systemd journal in a container); a real Pi-hole other than this container image and version (no hardware, no DHCP, no real LAN clients); TLS paths. The only captured samples are `pihole-v6.dnsmasq.txt`, `windows-application.fluentbit.json`, `linux-sshd-session.journald.json` and `docker-sshd-stderr.fluentbit.json` (see [Sample provenance](#sample-provenance)); every other sample is an adapter fixture, template, transcription or illustration.
- **Optional lint:** `tools/lint_shipping_recipes.sh` runs `vector validate --no-environment`, `fluent-bit --dry-run -c`, `rsyslogd -N1 -f`, `syslog-ng --syntax-only -f` where those tools are installed, and skips cleanly otherwise
  (also the Windows-only and journald configs on a non-matching OS). It is a syntax lint only: `fluent-bit --dry-run` did **not** catch the unregistered `json` parser, and the
  Vector lint cannot see the missing env-var expansion. Not part of the default gate.

## Verification log

Images (tags read from Docker Hub on 2026-11-05): `timberio/vector:0.61.0-alpine` (`0.61.0-debian` for the journald source, which needs `journalctl`), `fluent/fluent-bit:5.1.5`, `rsyslog/rsyslog:2026-10` (rsyslogd 8.2610.0, Ubuntu 24.04),
`balabit/syslog-ng:4.12.0`; helpers `alpine:3.20`, `debian:trixie-slim`. `rsyslog/syslog_appliance_alpine` was skipped (last pushed 2018). Host: Windows 11, Docker Desktop, engine 29.6.1 (Linux containers).
Configs were mounted read-only; the ingest token was generated per run and passed by variable name, never printed.

Lint (all against the committed files):

```
vector validate --no-environment /c/<file>.toml   -> Validated (dnsmasq, docker, journald); n8n FAILED first: "unknown field `decoding`" -> fixed, Validated
fluent-bit --dry-run -c /c/<file>.conf            -> "configuration test is successful" (dnsmasq, docker, journald, n8n); windows: "[error] [config] section 'winevtlog' tried to instance a plugin name that doesn't exist" (Linux build; the Windows build was run, see below)
rsyslogd -N1 -f /c/<file>.conf                    -> clean, one warning: omfwd plain TCP is the "backward-compatible insecure default" (forward, relay)
syslog-ng --syntax-only -f /c/<file>.conf         -> exit 0 (forward, relay)
negative controls (bogus option) -> syslog-ng "syntax error, unexpected LL_IDENTIFIER", fluent-bit "check properties for input plugins is failed", rsyslog "parameter 'Bogus' not known"
```

**2026-12-25:** all Linux configs were run again from a committed driver, see the rows below and `docs/reports/shipping-proof/`. That found one that could not start: `fluent-bit-docker.conf` had `DB` and `storage.type` under `[FILTER]` since 2026-11-11 (`lua: unknown configuration property 'db'`); they now stand under `[INPUT]`.

Live runs of 2026-11-05 and 2026-11-11 (shipper container -> `host.docker.internal` -> ws1 listener on the host -> `adapt_record` -> `resolve` -> `normalize_one`; configs copied with the placeholder address / ports substituted, nothing else changed unless noted). The last sentence of a row, **2026-12-25**, is the committed driver's run: `python tools/shipping_proof.py recipes`, configs byte for byte, raw records in [`recipes.json`](../../reports/shipping-proof/recipes.json):

| Recipe | Image | Result |
|---|---|---|
| Fluent Bit docker (tail + parser + Lua + http) | fluent-bit 5.1.5 | 2 records accepted, `docker-json` / `generic_syslog`, class 1002. `%L` parsed `...00.123456789Z`; Lua set `docker_id` (64 hex) / `docker_name` (12 hex). A bare sshd text line is `generic_syslog`, not `linux_ssh` **2026-12-25** (5.2.2): 5 of 5 lines; ordinary text `generic_syslog` 1002, a line with `sshd[731]:` `linux_ssh` 3002, a real sshd's own `-e` output `generic_syslog` |
| Fluent Bit n8n | fluent-bit 5.1.5 | before fix: `parser 'json' is not registered`, records shipped as `{"log": ...}` and rejected by the parser; after adding `fluent-bit-n8n-parsers.conf`: `n8n_audit`, classes 6003 and 3002 **2026-12-25** (5.2.2): 2 of 2, classes 6003 and 3002. A line that was in the file before Fluent Bit's first start is not read |
| Vector n8n | vector 0.61.0 | before fix: `unknown field decoding`; then literal `${...}` token -> 401; with `VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true` and the remap: `n8n_audit`, 6003 and 3002 **2026-12-25** (0.64.0, with that variable): 2 of 2, 6003 and 3002. A line already in the file is read |
| Socket-activated sshd (Debian 13, OpenSSH 1:10.0p1-7+deb13u4, privileged systemd container with `ssh.socket`; stock `Accept=no`, then a custom `Accept=yes` socket with `ssh@.service` and `sshd -i`), 2026-11-11 | own image `fengarde-v-sshsock` (trixie-slim + systemd + openssh-server + sshpass); wrong password, unknown user, accepted login | `SYSLOG_IDENTIFIER` `sshd` (listener) / `sshd-session` (all login lines); `sshd-auth` never appeared. Units: `ssh.service`, `ssh@<n>-...service`, `session-cN.scope`. Fluent Bit committed config: all 33 entries of the first run delivered. Vector with `include_units`: 17 of 33 (first run), 16 of 22 (re-run); Vector with `include_matches.SYSLOG_IDENTIFIER` (committed now): 33 of 33 and 22 of 22 **2026-12-25** (stock `ssh.socket`, then a per-connection socket; 6 logins, 30 sshd entries, no `session-cN.scope` in this container): Fluent Bit 30 of 30, Vector 30 of 30 |
| Outage runs, 2026-11-11 (60 s listener stop, refused connections) | fluent-bit 5.1.5, vector 0.61.0, rsyslog `2026-10`, syslog-ng 4.12.0; real ws1 listeners on the host; `logger` on `/dev/log` for rsyslog / syslog-ng, an appended file for Fluent Bit / Vector | see the Delivery guarantees table; 17 runs by the verification session on the pre-change configs, 5 re-runs on the changed Fluent Bit config and Vector restart behaviour. Limits: 40 records at most, one shipper at a time, no black-hole outage, no overflow, no Windows **2026-12-25**: repeated with the driver, refused and dropped, 16 cases with and without a restart |
| Fluent Bit journald (real journal from a sibling container) | fluent-bit 5.1.5 | `Read_From_Tail On`: 0 of 4 new entries; `Off`: 4 of 4; with `DB` a restart did not replay. Records `linux_ssh`, 3002 **2026-12-25** (5.2.2): 30 of 30 sshd entries, all 6 logins `linux_ssh` 3002 |
| Vector journald (real journal from a sibling container without systemd units, `include_units` dropped in the test copy) | vector 0.61.0-debian | `.host`, `._PID`, `.message`, `.timestamp` present; sshd lines `linux_ssh`, 3002; journald's own messages were labelled `sshd[pid]` too **2026-12-25** (0.64.0-debian, the committed config): 30 of 30, all 6 logins `linux_ssh` 3002, nothing from another service |
| Vector docker_logs (Docker socket) | vector 0.61.0 | `.container_name`, `.stream`, `.timestamp`, `.message` present; `<14>` stdout / `<11>` stderr; `generic_syslog`, 1002; LF-terminated **2026-12-25** (0.64.0): ordinary line `generic_syslog` 1002, line with `sshd[731]:` `linux_ssh` 3002. Without `include_containers` it also ships its own log. A container that writes to stdout and stderr at nearly the same moment loses lines here, without an outage: 1 to 16 of 400 in six runs, none with one stream ([docker.md](docker.md#vector---tcp-syslog-5515)) |
| Fluent Bit dnsmasq (syslog output) | fluent-bit 5.1.5 | LF-terminated, wrapped `<14>... pihole01 fluent-bit: <line>`; query line `dns_query` 4002, reply line `generic_syslog` 1002 **2026-12-25** (5.2.2): the 81 lines of the Pi-hole sample, 25 `dns_query` 4002, 56 `generic_syslog` |
| Vector dnsmasq | vector 0.61.0 | LF-terminated; query line `dns_query` 4002; reply line and blank line dead-lettered (`parser returned None`) **2026-12-25** (0.64.0): the same 81 lines, 25 `dns_query` 4002, 56 dead-lettered |
| rsyslog forward / relay | rsyslog 8.2610.0 | `TCP_Framing="traditional"` = LF-terminated; sshd line `linux_ssh` 3002 (plus rsyslog's own startup messages as generic events) **2026-12-25**: both, `linux_ssh` 3002 |
| syslog-ng forward / relay | syslog-ng 4.12.0 | LF-terminated with no framing option; sshd line `linux_ssh` 3002; relay replaced the host field with the sender's resolved name; the relay config has set `keep-hostname(yes)` since. **2026-12-25** (4.13.1): both, `linux_ssh` 3002 |

Raw bytes seen by the TCP listener (captured by a proxy in front of it), for example syslog-ng: `b'<38>Nov  5 10:00:01 localhost sshd[77]: Failed password ... (ng-relay)\n'`.
The inputs were my own files and `logger` / `systemd-cat` / `/dev/udp` writes; the driver of those first runs was not kept; the one of 2026-12-25 is `tools/shipping_proof.py`. Not covered: real appliances other than the Pi-hole container, TLS, Windows other than the run below.

### Windows run (2026-11-05, Windows 11 Pro de-DE, normal user)

Downloaded `https://packages.fluentbit.io/windows/fluent-bit-4.2.8-win64.zip` (the vendor's download host); SHA256 `1bd0575c2ae6c1803b6288c5cd9efab1546aaa45933e1d5019f8401b409b8eec` equals the published
`.sha256` file. Extracted into a scratch directory, run without elevation, no service, registry, firewall or task changes; the binary and every captured file were deleted afterwards. The same SHA256 check for
`fluent-bit-5.1.5-win64.zip` (`96e9489e...04bcd`) also matched, but that build printed `socketpair: No error` / `pipe: No error` and exited 1 for every command including `--version` (cause undetermined; 4.2.8 ran). On 2026-11-13 the same 5.1.5 zip started and ran normally on the same machine (see the Verification log).

```
fluent-bit -i winevtlog --help          -> input present in 4.2.8; options match the vendor docs (channels, event_data_as_map, event_template_cache_size=256, ignore_missing_channels, read_existing_events, ...)
event_data_as_map=true, cache_size=0    -> [error] event_template_cache_size must be greater than zero when event_data_as_map is enabled; failed initialize input
Channels Application,Microsoft-Windows-Sysmon/Operational (Sysmon not installed) -> [error] cannot subscribe ... (15007); failed to open and no subscribed channels; input init failed; with Ignore_Missing_Channels true: starts
repo config, Channels=Application,System, Host/Port = local ws1 (memory bus, per-run token), Read_Existing_Events + last-hour Event_Query (test only) -> 2 POSTs of 1330 + 1310 records, HTTP 200, 0 skipped
```

Through `adapt_record` -> `resolve` -> `normalize_one`: 2,640 records, no exceptions; all routed to `windows_eventlog`; 2,638 `parser returned None` (EventIDs not mapped); 2 System 7045 -> class 1002, message
`Service installed: ? -> ? (by ?)` when first run; that provider has no `EventData` map (name/path only in `StringInserts`), which the `windows_eventlog` parser now reads (positional order ServiceName, ImagePath, ServiceType, StartType, AccountName, checked on a live 7045 event 2026-11-05; regression test in `parsers/test_recall_events.py`). Not run: Security and Sysmon channels, Fluent Bit 5.x on Windows, TLS.
Run harness (scratch only, not committed): ws1 `HttpJsonCollector` on `127.0.0.1` with a free port, memory bus and a generated token passed to Fluent Bit by environment variable, never printed.

The relay, host-field and Vector rows were measured again on 2026-12-25 by the committed driver (`relay` and `recipes`), output in [`relay.json`](../../reports/shipping-proof/relay.json) and [`recipes.json`](../../reports/shipping-proof/recipes.json).

Second pass (2026-11-05, same host and engine; extra images `pihole/pihole:2026.10.1` (tag read from Docker Hub, pushed 2026-10-31), a local `debian:trixie-slim` + `systemd` + `openssh-server` image built for the test, `alpine:3.20` as the UDP sender):

| Item | Setup | Result |
|---|---|---|
| Real Pi-hole log | `pihole/pihole:2026.10.1` (core v6.5, FTL v6.8, dnsmasq `pi-hole-v2.93+30`, Alpine); `nslookup`/`dig` inside and from a sibling; one `pihole deny` domain | 81 log lines committed as `samples/pihole-v6.dnsmasq.txt` (client bridge IPs scrubbed). Vector 0.61.0 tail of the file: 82 bus messages, 25 `query[...]` lines `dns_query` 4002, 56 other lines + 1 blank dead-lettered. Fluent Bit 5.1.5: 81 messages, 25 `dns_query` 4002, 56 `generic_syslog` 1002, each wrapped `<14>Nov  5 09:17:30 pihole01 fluent-bit: <line>`. A blocked query is an ordinary `dns_query`; the `exactly denied` line is a separate generic event or dead-letter |
| rsyslog `address=` | rsyslog 8.2610.0, user-defined Docker network `10.99.0.0/24`, relay `.10`, datagrams to `127.0.0.1` (inside the relay) and to `10.99.0.10` (from a sibling) | no option: both relayed; `address="10.99.0.10"`: only the LAN datagram; `address="127.0.0.1"`: only the loopback datagram. **2026-12-25** (relay config, 3 datagrams each way): 3 + 3, 3 + 0 and 0 + 3 arrived |
| syslog-ng `ip()` | syslog-ng 4.12.0, same network | no option: both relayed; `ip("10.99.0.10")`: only LAN; `ip("127.0.0.1")`: only loopback. **2026-12-25** (4.13.1, 3 datagrams each way): 3 + 3, 3 + 0 and 0 + 3 arrived |
| Host field through the relay | same datagrams, host name `FWHOST` | rsyslog: `FWHOST` kept (default). syslog-ng default `keep-hostname(no)`: replaced with the sender's reverse-resolved name (`localhost` / the sender container's name). With `options { keep-hostname(yes); };`: `FWHOST` kept. The committed syslog-ng relay config now sets it; the committed rsyslog and syslog-ng relay configs were re-run (placeholder address substituted) and `FWHOST` arrived, `syslog-ng --syntax-only` exit 0. **2026-12-25**, both committed configs: `FWHOST` kept on every line; without `keep-hostname(yes)` replaced as described |
| Vector `include_matches.SYSLOG_IDENTIFIER` (the shipped filter; it replaced `include_units` on 2026-11-11) | Debian 13 with systemd as PID 1 and OpenSSH 10.0p2: `ssh.service`, per-connection `ssh@...service` units and a `noise.service`; vector 0.64.0-debian reading the journal volume, 2026-12-25 | committed config: 30 of 30 sshd entries (16 from `ssh.service`, 14 from `ssh@...service`), none of `noise.service` or the kernel. With the earlier `include_units = ["ssh", "sshd"]` in its place: 18 records, the 14 per-connection entries missing |

Limits: the datagram senders were `/dev/udp` and `nc`, not an OPNsense/pfSense; the bind test proves the daemon option, not a firewall; a systemd container is a stand-in for a host; the stock `rsyslog/syslog_appliance_alpine` image was not used.

## Prerequisites

### Reaching ws1 from another host

Out of the box nothing here works from a different machine. `infra/docker-compose.yml` publishes ws1's HTTP ingest as
`127.0.0.1:8554` and TCP syslog as `127.0.0.1:5515` (UDP 5514 is already on all interfaces). The recipes use the documentation
placeholder `192.0.2.10` for your ws1 host; for a remote shipper to reach it:

1. Change the host-side mapping in the `ws1-collectors` `ports:` line of `infra/docker-compose.yml`: `"5515:5515/tcp"` and/or
   `"8554:8554"` (or prefix a specific LAN address, e.g. `"<lan-ip>:8554:8554"`). The in-container binds are already `0.0.0.0`
   (`INGEST_HTTP_HOST`, `SYSLOG_TCP_HOST`), so the publish is the only knob; see [../ingest-http.md](../ingest-http.md) and
   [../syslog-tcp.md](../syslog-tcp.md) (Exposure). Then `docker compose up -d ws1-collectors`.
2. Add a firewall rule on the ws1 host allowing only your shippers' addresses to TCP 8554 / 5515. The syslog listener is plaintext
   and unauthenticated, and the HTTP bearer token travels in cleartext over `http://` (every recipe config that sends it carries a
   WARNING comment): use the TLS front from [../deployment.md](../deployment.md) or keep it on a trusted segment.

Shippers on the same host as ws1 can use `127.0.0.1` instead.

### Common settings and framing

`$FENGARDE_INGEST_TOKEN` must be set on the sender (HTTP recipes); replace `192.0.2.10` with your ws1 host.

TCP syslog framing is a **listener-wide** setting (`SYSLOG_TCP_FRAMING`), not per sender. All recipes assume the default
`newline` framing (LF-delimited; rsyslog calls this `TCP_Framing="traditional"`). A sender that uses octet-counted framing (for
rsyslog `TCP_Framing="octet-counted"`) needs a separate listener configured with `SYSLOG_TCP_FRAMING=octet-counting`; do not mix
both on one listener.
