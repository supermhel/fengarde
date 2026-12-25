# Real log senders against ws1, 2026-12-24

rsyslog, syslog-ng, Fluent Bit and Vector, each with the configuration files of [docs/guides/shipping/](../guides/shipping/README.md),
sent real `sshd` logins and other messages to ws1's listener code, running in a test process, over UDP, TCP, TLS and HTTP. Before this run no real sender had been
tried on the RFC 5424 path, and the guides said that their TLS settings were untested.

One command repeats it: `python tools/real_sender_check.py` (Docker needed, about 5 minutes).

## Verdict

| Question | Answer |
|---|---|
| Do rsyslog and syslog-ng work over UDP, TCP and TLS, in RFC 3164 and RFC 5424? | **Yes**, with the corrected files: every failed login read, both alerts raised, no dead letter. |
| Did the guides work as written before this run? | **No.** Three of the documented configurations did not start or sent nothing, and the logins of OpenSSH 10.0 (Debian 13) sent by rsyslog or syslog-ng in RFC 3164 raised no alert. |
| Fluent Bit and Vector from the systemd journal? | **Yes**, also with a client certificate over TLS. Fluent Bit loses bursts unless ws1's request limits are changed; the guides now say so. |
| Fluent Bit and Vector from Docker's container logs? | The lines arrive, but the logins of an `sshd` in a container are **not** recognised and raise no alert. |
| A burst of 5,000 lines? | **Shed with ws1's defaults**, 2,000 events per second for all senders together. Complete with the spool (syslog) and the raised limits (HTTP), except where a relay is fed over UDP. |

## What was run

| Role | Version | Image digest |
|---|---|---|
| rsyslog | 8.2610.0, `rsyslog/rsyslog-collector:2026-10` (Ubuntu 24.04, TLS driver `ossl`) | `sha256:d94de0a13a02bd243423808bdc85ba256814ee0edaace4b0fb1498ca70966341` |
| syslog-ng | 4.13.1, `balabit/syslog-ng:4.13.1` | `sha256:2538ac28268ed64b9593bbe9f5d6b7d8c92228f32d254780c6903dab34303ab0` |
| Fluent Bit | 5.2.2, `fluent/fluent-bit:5.2.2` | `sha256:eea52a2acac36efb36a1c19b14adce3b739ac2fe75aaa1a2cb6947a314db4caa` |
| Vector, and `systemd-journald` for the journal cases | 0.64.0, `timberio/vector:0.64.0-debian` | `sha256:7082f74b3b403057f75fdde4233a61e91c665b3c94106cd1792b86c2a5042a63` |
| `sshd` and `logger`, Debian 13 | OpenSSH 10.0p2, `jenkins/ssh-agent:trixie-jdk21` | `sha256:6e60dfb5955791ce10d735465eea81d75a352cff11133faf18ca44c30752a837` |
| `sshd` and `logger`, Debian 12 | OpenSSH 9.2p1, `jenkins/ssh-agent:bookworm-jdk21` | `sha256:0965faef3eb2fae77b97982b1f357e34224dfd7b1b6d0c8a810adea1280f5fa6` |

- Code: this branch with `main` at `a53149d1` merged in (`2aefa0b5`); the table is from two full runs on that state.
  After an outside review, with `main` at `d391b03b` and the last parser fix (`2250d23f`), a full run with ws1's defaults again gave 29 of
  29 cases as expected.
- Linux cloud machine, 4 CPUs, Docker 29.10.2. Debian's package mirrors were not reachable, so all senders are vendor images.
- ws1's own listener classes ran in one Python process with the defaults of `infra/docker-compose.yml`, on the memory bus. What
  arrived went through WS-2's `normalize_one` and WS-4's `Detector`. **It was not the compose stack.**
- The host had the guides' placeholder address 192.0.2.10 on a small Docker network, so the files were mounted byte for byte. Cases
  without a file of their own (UDP, octet counting) change only the strings named in the script.
- Each sender got, through its own `/dev/log`, journal or container log: 12 wrong-password logins per `sshd` with the real `ssh`
  client, an ordinary message, a message of three lines, one in German, Japanese and Greek, one of 10,003 characters, a burst of 5,000
  lines, and two messages after 36 s of silence (ws1 closes a silent TCP connection after 30 s).
- syslog senders burst four at a time and share one budget of 2,000 events per second; the TLS listener has its own. HTTP senders
  burst alone, over about 3 s.

## Results with the corrected files

| Case | Transport and format | Logins read (OpenSSH 10.0 / 9.2) | Alert | Host and time right | Several lines | Non-English | 10,003 characters | After 36 s of silence | Dead letters | Burst, ws1 defaults | Burst, spool and raised limits |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `rsyslog-tcp-3164` | TCP, RFC 3164 | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.3 s | 0 | **959** | 5,000 in 5.5 s |
| `rsyslog-udp-3164` | UDP, RFC 3164 | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.2 s | 0 | **1,844** | 5,000 in 5.4 s |
| `rsyslog-tcp-5424` | TCP, RFC 5424 | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.3 s | 0 | **1,244** | 5,000 in 5.5 s |
| `rsyslog-udp-5424` | UDP, RFC 5424 | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.3 s | 0 | **1,583** | 5,000 in 5.5 s |
| `rsyslog-octet-3164` | TCP octet-counted, RFC 3164 | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.3 s | 0 | **811** | 5,000 in 6.9 s |
| `rsyslog-tls-5424` | TLS, RFC 5424 | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.3 s | 0 | **3,508** | 5,000 in 1.8 s |
| `rsyslog-long` | TCP, RFC 5424, maxMessageSize 64k | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.2 s | 0 | **955** | 5,000 in 6.9 s |
| `rsyslog-relay` | UDP 514 -> relay -> TCP, RFC 3164 | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.2 s | 0 | **1,548** | **4,973** |
| `rsyslog-tz-3164` | TCP, RFC 3164, host in Asia/Tokyo | 12 / 12 of 12 | yes | **time off by 9 h** | one event | intact | **cut at 8 KB** | 0.3 s | 0 | **904** | 5,000 in 1.8 s |
| `rsyslog-tz-5424` | TCP, RFC 5424, host in Asia/Tokyo | 12 / 12 of 12 | yes | yes | one event | intact | **cut at 8 KB** | 0.3 s | 0 | **862** | 5,000 in 1.8 s |
| `syslog-ng-tcp-3164` | TCP, RFC 3164 | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.2 s | 0 | **1,057** | 5,000 in 7.0 s |
| `syslog-ng-distro-main` | TCP, RFC 3164, next to a distribution's own local source | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.3 s | 0 | **858** | 5,000 in 12.0 s |
| `syslog-ng-udp-3164` | UDP, RFC 3164 | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.3 s | 0 | **1,501** | 5,000 in 4.4 s |
| `syslog-ng-tcp-5424` | TCP, RFC 5424 | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.3 s | 0 | **986** | 5,000 in 4.5 s |
| `syslog-ng-driver-newline` | TCP, syslog() driver into the default listener | **0 / 0 of 12** | **no** | **no event** | **dead letter** | **dead letter** | **dead letter** | 4.3 s | 85 | **722** | 5,000 in 4.5 s |
| `syslog-ng-driver-octet` | TCP, syslog() driver into an octet-counting listener | 12 / 12 of 12 | yes | yes | one event | intact | whole | 4.5 s | 0 | **441** | 5,000 in 4.5 s |
| `syslog-ng-udp-5424` | UDP, RFC 5424 (syslog() driver) | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.3 s | 0 | **2,206** | 5,000 in 2.1 s |
| `syslog-ng-tls-5424` | TLS, RFC 5424 | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.2 s | 0 | **3,906** | 5,000 in 1.8 s |
| `syslog-ng-relay` | UDP 514 -> relay -> TCP, RFC 3164 | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.3 s | 0 | **1,838** | **2,287** |
| `fluent-bit-journald` | HTTP, journald records | 12 / 12 of 12 | yes | yes | one event | intact | whole | 1.4 s | 0 | **3,000** | 5,000 in 3.9 s |
| `fluent-bit-mtls` | HTTPS with client certificate, journald records | 12 / 12 of 12 | yes | yes | one event | intact | whole | 1.4 s | 0 | **2,962** | 5,000 in 3.5 s |
| `fluent-bit-docker` | HTTP, docker json-file records | **0 / 0 of 12** | **no** | time yes, host = container id | **3 events** | intact | whole | 3.2 s | 0 | **1,300** | 5,000 in 3.9 s |
| `vector-journald` | TCP, RFC 3164 built by the remap | 12 / 12 of 12 | yes | yes | one event | intact | whole | 0.9 s | 0 | **637** | 5,000 in 7.1 s |
| `vector-mtls` | HTTPS with client certificate, RFC 3164 built by the remap | 12 / 12 of 12 | yes | yes | one event | intact | whole | 1.7 s | 0 | 5,000 in 4.7 s | 5,000 in 5.0 s |
| `vector-docker` | TCP, RFC 3164 built by the remap | **0 / 0 of 12** | **no** | time yes, host = container name | **3 events** | intact | whole | 0.1 s | 0 | **2,166** | 5,000 in 2.1 s |

- `rsyslog-long` is the RFC 5424 file with `global(maxMessageSize="64k")` in `/etc/rsyslog.conf`.
- `rsyslog-tz-*` are hosts in Asia/Tokyo. RFC 3164 has no time zone, so ws2 reads the time as UTC. sshd events carry the receipt time.
- `syslog-ng-driver-newline` is a mistake the guides now warn of, kept as a case: the `syslog()` driver counts octets over TCP, and the
  default listener expects lines. Every line arrives and none is read.
- `*-docker`: each line of a message is a container log record of its own, and `sshd -e` in a container writes no `sshd[pid]:` in front.
  This was a documented limit before.
- The burst numbers under ws1's defaults vary from run to run. Fluent Bit was repeated most: from the journal 900, 2,970, 3,000,
  3,000, 3,000, 3,024, 3,100, 5,000 and 5,000 in nine runs; the same over TLS 2,962 to 3,064 in nine; the Docker recipe 0 in eleven
  of thirteen runs, 1,300 and 1,400 in the other two. The full run after the review took 3,888 lines from rsyslog and 3,039 from
  syslog-ng over TLS (table: 3,508 and 3,906). With the limits of the guide it was 5,000 in every run, also with
  `INGEST_HTTP_MAX_CONCURRENT=4`, which the runs of the table did not have yet (three runs).
- The two relays lost part of the burst even with the spool, a different part in every run (4,899 and 4,973 for rsyslog, 4,300 and 2,287
  for syslog-ng). ws1 shed nothing there, so the lines were lost on the UDP way to the relay or inside it. Not looked into further.
- **Wrong certificate authority:** with a `server-ca.pem` that had not issued ws1's certificate, none of the four TLS senders
  delivered anything.
- On the TLS paths the record that ws1 put on the bus named the certificate's CN (`web01`) as the sender, with `method` `syslog_tls` or
  `mtls`. What ws2 makes of it was not looked at here.

## What did not work, and what changed

| Found | Seen before the change | Change |
|---|---|---|
| OpenSSH 9.8 and later log as `sshd-session[pid]:`. The sniff looked for `sshd[`. | All 12 logins of Debian 13 arrived over RFC 3164, 0 were read as logins, no alert (rsyslog and syslog-ng, all transports) | Parser fix; `services/ws2-normalization/test_real_sender_lines.py` holds the exact lines |
| Line breaks inside a message were deleted | `line one` + `line two` became `line oneline two` | Parser fix with the lines as sent |
| rsyslog's RFC 5424 template leaves a space in front of the message | The same message differed between the two formats | Parser fix with the lines as sent |
| `fluent-bit-docker.conf`: `DB` and `storage.type` stood under `[FILTER]` | Fluent Bit did not start: `lua: unknown configuration property 'db'` | Moved to `[INPUT]` |
| `syslog-ng-forward.conf` next to a distribution's `syslog-ng.conf` | syslog-ng did not start: `Multiple internal() sources were detected` | The guide says which line to drop; case `syslog-ng-distro-main` |
| syslog-ng over TLS, prose only | Did not start: `transport(tls) was specified, but tls() options missing` | [tls-senders.md](../guides/shipping/tls-senders.md) with four complete files and the certificate commands |
| rsyslog over TLS, prose only (`StreamDriver="gtls"`) | `could not load module 'lmnsd_gtls'`, 0 lines | Same page, with `ossl` |
| ingest-http.md, Vector: `encoding.codec = "ndjson"` | Vector refuses the file | `json` with `framing.method = "newline_delimited"` |
| ingest-http.md, Fluent Bit: `format ndjson` | Fluent Bit warns once and sends msgpack | `json_lines` |
| syslog-ng over TCP and Vector from the journal: a message of several lines | Three frames; the second and third were dead letters | One line in the config writes each break as `#012`, as rsyslog does |
| syslog-ng after a silent minute | Reconnects only after 60 s | `time-reopen(5)` |
| Fluent Bit from the journal, burst | 900 of 5,000; the rest in one request that ws1 refused with `413` on every retry | Smaller requests, which help but are no remedy (900 to 5,000 arrive); the guides ask for ws1's request limits to be changed first (5,000 arrive) |
| No RFC 5424 sender configuration in any guide | | `rsyslog-forward-rfc5424.conf`, `syslog-ng-forward-rfc5424.conf` |
| The compose command for an extra settings file named only the base file (written on this branch, found in review) | On a homelab installation it would publish UDP 5514 on all interfaces, switch both spools off and the mock events on (`docker compose config`) | The command keeps all `-f` files, and the two guides use two file names |
| The Docker recipe promised `linux_ssh` for an `sshd` in a container | 0 of 12 logins read | The promise is gone; the guide says how to get them read |
| The parser fix above: `sshd-session` lines that are no login, under a label that ws2 has no parser for (found in review) | Dead letter instead of a generic event | Generic event again, also for older `sshd` |
| Guides called the rate limit "per source" | It is one budget for all senders of a tenant | Corrected in syslog-tcp.md and ingest-http.md |

## Larger faults, described only

1. **A big HTTP request never gets in.** ws1 refuses more than 1 MiB with `413`. Over 2,000 records it takes the first ones, answers
   `429`, and the shipper sends all of them again: the first ones are stored twice and the request still does not fit. Fluent Bit's
   requests reached about 4,000 records and 2.3 MB and it has no setting we found against that. Proposal: decide on a request as a whole
   before anything goes to the bus, let it overdraw the budget once, and raise the default size to 4 MiB. It changes a protective limit,
   so it needs a decision and tests of its own.
2. **`infra/docker-compose.yml` does not pass on** `INGEST_HTTP_MAX_BODY_BYTES`, `INGEST_HTTP_MAX_EVENTS_PER_SEC`,
   `INGEST_HTTP_MAX_CONCURRENT` and `SYSLOG_TCP_FRAMING`. The guides now show a second compose file. Passing them through with today's defaults would be simpler.
3. **No spool in the base compose file**, so a burst over TCP or UDP is shed there. `infra/docker-compose.homelab.yml` has it on.
4. **RFC 3164 time of a host that is not on UTC** is wrong by its offset for generic events. A time zone per sender would solve it; RFC 5424
   does already.
5. **An `sshd` inside a container** is not recognised from Docker's log. It would need a rule for what a container runs.
6. **sshd events do not name the host that reported them.** The line's host field is dropped by `linux_ssh`.
7. **rsyslog cuts at 8 KB** unless the sender's main configuration says otherwise.
8. **ws1 bounds the number of HTTP requests in memory, not their size together.** 16 requests of 8 MiB took 890 MiB, and with homelab's
   512 MiB the kernel killed ws1. The guides now allow four at a time (about 250 MiB). A budget in bytes for all requests together would be
   the better bound.
9. **An octet-counting sender on the line-based listener** fills the dead-letter queue without a hint. ws1 could notice the leading count.

## Not proven

- The compose stack, Redis and OpenSearch behind these senders, and the hardened stack with its TLS overlay.
- Distribution packages: Debian's or Ubuntu's own rsyslog and syslog-ng, and rsyslog's GnuTLS driver.
- Real appliances, a real systemd host (the journal was a real `systemd-journald` in a container), Windows.
- The dnsmasq and n8n recipes: with these versions their files pass each program's own syntax check, nothing was sent.
- Other versions of the four senders, a network with loss, and more than 12 senders at a time.
- A restart or outage of ws1 with the changed files; the runs of 2026-11-11 were not repeated.

## Proposed CI job

No workflow was changed. Proposal: a job `real-senders` in a nightly workflow, not in the pull request gate, because it pulls about
2.7 GB of images (size on disk) from Docker Hub and takes about 10 minutes.

```yaml
real-senders:
  runs-on: ubuntu-24.04
  timeout-minutes: 25
  steps:
    - uses: actions/checkout@<pinned commit>
    - uses: actions/setup-python@<pinned commit>
      with: {python-version: "3.13"}
    - run: pip install --require-hashes -r <the lock file the gate uses>
    - run: python tools/real_sender_check.py --json defaults.json
    - run: python tools/real_sender_check.py --spool --raised-limits --no-idle --json raised.json
    - uses: actions/upload-artifact@<pinned commit>
      if: always()
      with: {name: real-senders, path: "*.json"}
```

The script ends with status 1 when a check fails that its case does not list as known. A pull request that touches
`docs/guides/shipping/configs/`, `services/ws1-collectors/` or `services/ws2-normalization/parsers/` could run
`--only rsyslog-tcp --only syslog-ng-tcp --no-idle` in about a minute.

## Repeated on 2026-12-25 with the new recognition by program name

`main` at `3ff019cb` tells the type of a syslog line by the program that wrote it, no longer by words anywhere in the line. Both full
runs were repeated with it (merge commit `e68e7849`): 29 of 29 cases as expected, each time, and every check of every case has the
result it had before. No expected value was changed.

One detail changed, in `syslog-ng-driver-newline`, the wrong setting kept as a case. Of the 28 `sshd` lines from each server, 4 used to
become an event: `pam_unix(sshd:auth): authentication failure`, recognised by its words. They end in the dead-letter queue now, like the
other 24, because the octet count in front of the line hides the program name. "None is read" above is exact only since then. The
remedy is the same: one framing on both sides (`docs/guides/syslog-tcp.md`).
