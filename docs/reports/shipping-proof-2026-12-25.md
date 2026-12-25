# Shipping recipes and outages, 2026-12-25

What the shippers of [`docs/guides/shipping/`](../guides/shipping/README.md) did with FENGARDE's own ws1 listeners, from a
committed driver, with the raw output in [`shipping-proof/`](shipping-proof/). Register rows: `shipping-outage-delivery`,
`shipping-live-runs`, `shipping-second-pass`, `input-adapters-table`.

## Repeat it

Needs Docker on Linux and this repository's Python packages; root (or `sudo`) for the dropped packets. It pulls about 2.7 GB.

```sh
python tools/shipping_proof.py recipes          # 4 minutes
python tools/shipping_proof.py relay            # 2 minutes
python tools/shipping_proof.py outage-refused   # 6 minutes
python tools/shipping_proof.py outage-dropped   # 6 minutes
python tools/shipping_proof.py tables           # the tables below, from the output
```

The driver gives this host the placeholder address of the recipes (`192.0.2.10`) on an empty Docker network and runs
ws1's `SyslogTCPServer` and `HttpJsonCollector` there on a memory bus, so the committed config files are mounted
unchanged. What arrives goes through WS-2's `normalize_one`. Not part of it: Compose, Redis, WS-3 and WS-4.

`tools/test_shipping_proof.py` runs in the gate without Docker. It sends every recorded record through today's WS-2 code
again, counts the outage records again and compares them with the tables here and in the shipping README, and fails when the
settings of a config, or of the Lua script or parsers file it loads, no longer are those of its run. These runs recorded
only the hash of the main config; the hashes of the other files were taken later from the commit the runs name, `b41f432b`
([`support-files.json`](shipping-proof/support-files.json)). No recorded result was changed.

In the output each case is one line. For an outage case it gives, per phase, when each record was sent and when it arrived
(seconds from the start of the outage, `null` = never), the ids that never arrived and those that arrived twice; the test
derives every count again from these times. The files were first committed with one line per record (`41fa3b4d`) and
rewritten on the same day by the driver's own writer, without a new run; all records were compared and are the same.

## What was wrong and is corrected

- **`fluent-bit-docker.conf` did not start.** Since 2026-11-11 `DB` and `storage.type` stood under `[FILTER]`
  (`lua: unknown configuration property 'db'`). They now stand under `[INPUT]`.
- **Plain TCP syslog loses an outage in which packets are silently dropped**, with a disk queue too. The page had this as not
  covered, and `network-gear.md` said the queue variants "lost nothing". Without a restart, all nine TCP cases lost 30 of 30
  records of the outage and the 10 after it; they delivered again 30 to 83 s after the network was back. Cause: ws1 closes a
  connection after 30 silent seconds (`SYSLOG_TCP_IDLE_TIMEOUT_S`), so what the sender's kernel repeats afterwards is
  refused. With 600 s the same nine cases delivered 30 of 30.
- **Vector's TCP sink** was described as losing 3 of 24 records when ws1 refuses connections. Vector 0.64.0 lost none of 30
  in three configs, 0.61.0 one of 30 in each (none with a disk buffer): it depends on what is in flight at that moment.
- **rsyslog without a queue** lost three more records after ws1 was back on 2026-11-11; not here (10 of 10).
- The row about Vector's `include_units` described a filter that no longer ships. The shipped identifier filter delivered 30
  of 30 sshd entries; `include_units` in its place misses the 14 of per-connection units.
- **A real sshd in a container** that logs to stderr (`sshd -D -e`) writes no `sshd[pid]:` prefix, so its logins stay
  `generic_syslog`. `docker.md` said so for a "bare" line; there is now a captured record of it.

## Two output streams of a container

`python tools/shipping_proof.py docker-streams` (4 minutes), added after a review had lost 27 and 25 of 400 lines in two runs without
any outage. Vector's Docker source with the committed config; a container writes 200 pairs of lines, with or without 0.02 s
between the pairs. All 400 lines were in `docker logs` in every run. Lost with one line of each pair on stderr: 1, 8 and 3
without the pause, 9, 11 and 16 with it. Lost with both lines on stdout: 0 in all six runs. The last line of a container came
twice. The cause was not looked for. Output: [`docker-streams.json`](shipping-proof/docker-streams.json).

## Limits

One host, one run per file. At most 66 records per case, so nothing about full buffers. Up to 32 shippers ran at the same time.
`fluent-bit-windows.conf` cannot run on Linux. The logins are real OpenSSH 10.0p2 logins in a systemd container; it had no
logind, so no `session-cN.scope` entries. The relay's datagrams came from `/dev/udp`, not from an appliance.

## Counts

"Outage" is what was written while ws1 was away; `x of y` = arrived of written. "Twice" counts second copies.

### `outage-refused.json`

`python tools/shipping_proof.py outage-refused`, 2026-12-25 06:17 UTC, ws1 idle timeout 30 s.

| Case | Changed in the committed config | Before | Outage | Shipper stopped | After its restart | 2 to 20 s after | 30 to 150 s after | Twice | First after ws1 is back (s) |
|---|---|---|---|---|---|---|---|---|---|
| fluent-bit-n8n-plain | without Retry_Limit, storage and DB (the recipe before 2026-11-11) | 10 of 10 | 5 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-n8n-plain-restart | without Retry_Limit, storage and DB (the recipe before 2026-11-11) | 10 of 10 | 0 of 15 | 0 of 3 | 5 of 13 | 10 of 10 | 13 of 13 | 0 | 1.9 |
| fluent-bit-n8n-retry-only | Retry_Limit no_limits, without storage and DB | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-n8n-retry-only-restart | Retry_Limit no_limits, without storage and DB | 10 of 10 | 0 of 15 | 0 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-n8n | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-n8n-restart | nothing | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-docker | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-docker-restart | nothing | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-journald | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-journald-restart | nothing | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-dnsmasq | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-dnsmasq-restart | nothing | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.9 |
| vector-dnsmasq | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 5.1 |
| vector-dnsmasq-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 8.6 |
| vector-docker | include_containers names the test container | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 4.8 |
| vector-docker-restart | include_containers names the test container | 10 of 10 | 0 of 15 | 0 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 11.3 |
| vector-journald | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 5.3 |
| vector-journald-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 8.7 |
| vector-dnsmasq-disk | disk buffer added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 5.5 |
| vector-dnsmasq-disk-restart | disk buffer added | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 8.6 |
| vector-n8n | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.9 |
| vector-n8n-restart | nothing | 9 of 10 | 0 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 2.0 |
| vector-n8n-disk | disk buffer added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 4.7 |
| vector-n8n-disk-restart | disk buffer added | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 14.7 |
| rsyslog-forward | nothing | 10 of 10 | 0 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 2.0 |
| rsyslog-forward-restart | nothing | 10 of 10 | 0 of 15 | - | 0 of 13 | 10 of 10 | 13 of 13 | 0 | 2.0 |
| rsyslog-forward-queue | disk-assisted queue and endless retry added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 1.1 |
| rsyslog-forward-queue-restart | disk-assisted queue and endless retry added | 10 of 10 | 15 of 15 | - | 12 of 12 | 10 of 10 | 13 of 13 | 0 | 2.5 |
| syslog-ng-forward | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.0 |
| syslog-ng-forward-restart | nothing | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 31.7 |
| syslog-ng-forward-disk | reliable disk-buffer added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.0 |
| syslog-ng-forward-disk-restart | reliable disk-buffer added | 10 of 10 | 15 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 31.7 |

### `outage-refused-vector-0.61.0.json`

`python tools/shipping_proof.py outage-refused --image vector=timberio/vector:0.61.0-debian --only vector-dnsmasq,vector-docker,vector-journald --label outage-refused-vector-0.61.0`, 2026-12-25 06:34 UTC, ws1 idle timeout 30 s.

| Case | Changed in the committed config | Before | Outage | Shipper stopped | After its restart | 2 to 20 s after | 30 to 150 s after | Twice | First after ws1 is back (s) |
|---|---|---|---|---|---|---|---|---|---|
| vector-dnsmasq | nothing | 10 of 10 | 29 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 7.0 |
| vector-dnsmasq-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 8.2 |
| vector-docker | include_containers names the test container | 10 of 10 | 29 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 6.5 |
| vector-docker-restart | include_containers names the test container | 10 of 10 | 0 of 15 | 0 of 3 | 11 of 11 | 10 of 10 | 13 of 13 | 0 | 10.9 |
| vector-journald | nothing | 10 of 10 | 29 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 7.0 |
| vector-journald-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 11 of 11 | 10 of 10 | 13 of 13 | 0 | 8.1 |
| vector-dnsmasq-disk | disk buffer added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 5.5 |
| vector-dnsmasq-disk-restart | disk buffer added | 10 of 10 | 15 of 15 | 3 of 3 | 11 of 11 | 10 of 10 | 13 of 13 | 0 | 8.1 |

### `outage-dropped.json`

`python tools/shipping_proof.py outage-dropped`, 2026-12-25 06:22 UTC, ws1 idle timeout 30 s.

| Case | Changed in the committed config | Before | Outage | Shipper stopped | After its restart | 2 to 20 s after | 30 to 150 s after | Twice | First after ws1 is back (s) |
|---|---|---|---|---|---|---|---|---|---|
| fluent-bit-n8n-plain | without Retry_Limit, storage and DB (the recipe before 2026-11-11) | 10 of 10 | 12 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-n8n-plain-restart | without Retry_Limit, storage and DB (the recipe before 2026-11-11) | 10 of 10 | 0 of 15 | 0 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.9 |
| fluent-bit-n8n-retry-only | Retry_Limit no_limits, without storage and DB | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-n8n-retry-only-restart | Retry_Limit no_limits, without storage and DB | 10 of 10 | 0 of 15 | 0 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-n8n | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-n8n-restart | nothing | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-docker | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-docker-restart | nothing | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-journald | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-journald-restart | nothing | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 0.8 |
| fluent-bit-dnsmasq | nothing | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 30.8 |
| fluent-bit-dnsmasq-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 0.8 |
| vector-dnsmasq | nothing | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 39.1 |
| vector-dnsmasq-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.5 |
| vector-docker | include_containers names the test container | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 30.5 |
| vector-docker-restart | include_containers names the test container | 10 of 10 | 0 of 15 | 0 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 10.3 |
| vector-journald | nothing | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 30.6 |
| vector-journald-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.8 |
| vector-dnsmasq-disk | disk buffer added | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 39.8 |
| vector-dnsmasq-disk-restart | disk buffer added | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.5 |
| vector-n8n | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 1.2 |
| vector-n8n-restart | nothing | 9 of 10 | 0 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 13.4 |
| vector-n8n-disk | disk buffer added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 0.6 |
| vector-n8n-disk-restart | disk buffer added | 10 of 10 | 15 of 15 | 3 of 3 | 10 of 10 | 10 of 10 | 13 of 13 | 0 | 13.7 |
| rsyslog-forward | nothing | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 30.0 |
| rsyslog-forward-restart | nothing | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.3 |
| rsyslog-forward-queue | disk-assisted queue and endless retry added | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 30.0 |
| rsyslog-forward-queue-restart | disk-assisted queue and endless retry added | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.3 |
| syslog-ng-forward | nothing | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 82.6 |
| syslog-ng-forward-restart | nothing | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.8 |
| syslog-ng-forward-disk | reliable disk-buffer added | 10 of 10 | 0 of 30 | - | - | 0 of 10 | 13 of 13 | 0 | 82.6 |
| syslog-ng-forward-disk-restart | reliable disk-buffer added | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.5 |

### `outage-dropped-idle-600.json`

`python tools/shipping_proof.py outage-dropped --idle-timeout 600 --only fluent-bit-dnsmasq,vector-dnsmasq,vector-docker,vector-journald,rsyslog,syslog-ng --label outage-dropped-idle-600`, 2026-12-25 06:28 UTC, ws1 idle timeout 600 s.

| Case | Changed in the committed config | Before | Outage | Shipper stopped | After its restart | 2 to 20 s after | 30 to 150 s after | Twice | First after ws1 is back (s) |
|---|---|---|---|---|---|---|---|---|---|
| fluent-bit-dnsmasq | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 49.3 |
| fluent-bit-dnsmasq-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 0.8 |
| vector-dnsmasq | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 49.3 |
| vector-dnsmasq-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.4 |
| vector-docker | include_containers names the test container | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 47.3 |
| vector-docker-restart | include_containers names the test container | 10 of 10 | 0 of 15 | 0 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 10.2 |
| vector-journald | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 49.3 |
| vector-journald-restart | nothing | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.6 |
| vector-dnsmasq-disk | disk buffer added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 49.3 |
| vector-dnsmasq-disk-restart | disk buffer added | 10 of 10 | 0 of 15 | 3 of 3 | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.6 |
| rsyslog-forward | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 47.3 |
| rsyslog-forward-restart | nothing | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.3 |
| rsyslog-forward-queue | disk-assisted queue and endless retry added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 47.3 |
| rsyslog-forward-queue-restart | disk-assisted queue and endless retry added | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.4 |
| syslog-ng-forward | nothing | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 47.3 |
| syslog-ng-forward-restart | nothing | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.6 |
| syslog-ng-forward-disk | reliable disk-buffer added | 10 of 10 | 30 of 30 | - | - | 10 of 10 | 13 of 13 | 0 | 47.3 |
| syslog-ng-forward-disk-restart | reliable disk-buffer added | 10 of 10 | 0 of 15 | - | 13 of 13 | 10 of 10 | 13 of 13 | 0 | 7.6 |
