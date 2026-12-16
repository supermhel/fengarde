# Live verification, 2026-12-02 (roadmap L1)

Real compose stack: Docker Desktop 29.6.1 (WSL2 backend), Compose 5.1.4, Windows 11, Git Bash, laptop with an
Intel i5-8365U (8 vCPU / ~7 GiB for Docker). Code at `origin/main` = `44254c39` (PR #230). All times UTC.
Everything below is copied from real command output, trimmed to the decisive lines. Product code was not changed;
the one fix is in a test script (section 3). The timings come from a git worktree checkout of the repository with the images already
built, not from a fresh `git clone`; a fresh-clone run of the project page's commands follows as a separate record.

## Verdict

| Step | Result | Claim row |
|---|---|---|
| 0 `make preflight` (`sh infra/preflight.sh`) | PASS ("PRE-FLIGHT PASSED") | |
| 1 `make demo`: time from `compose up` to the first alert | **78.4 s and 84.9 s** on fresh volumes with built images; a third run of about 10 min was a fault in the timing script, not the stack (section 1, "Run 1") | try-make-demo |
| 2 `make chaos` on a fresh cluster | **PASS, exit 0, lost=0, duplicated=0** (40 scenarios, 7 services SIGKILLed) | cap-chaos |
| 3 `check.mjs` / `mfa.mjs` on the live console | **93/93** and **7/7** after fixing one wrong check (it was the test, not the product) | cap-console |
| 4 Prometheus (observability profile) behind the Operations health panel | **PASS**: `prom.mjs` 3/3, 7 of 7 targets up, live per-target event rates | notdone-prometheus |
| 5 B8: does the real peer IP reach `siem.sender`? | **No, on any listener.** UDP/TCP never set `siem.sender`; HTTP sets the Docker gateway `172.21.0.1` | causal-key-linked (note) |
| 6 Re-record the lab demo | Done on this stack; drafts now read "Timeline of the incident"; `demo.mjs` 59/59, `pages.mjs` 75/75 | nis2-draft-causal-heading (note) |
| `docker compose ... down` (no `-v`) | done; the owner's `infra_*` volumes untouched | |

## Setup and deviations (read first)

* `make` is not installed on this host, so every Makefile recipe was run directly (`sh infra/preflight.sh`,
  `docker compose -f infra/docker-compose.yml up -d`, `python tools/chaos_test.py`). `make demo` runs `compose up` in
  the foreground; this run used `up -d` plus a poller, which starts the same services in the same order.
* **Fresh volumes, owner's data untouched.** Each run used its own compose project (`-p fengarde-l1`, `fengarde-l1a`,
  `fengarde-l1b`), so OpenSearch, Redis and the ws3 volume started empty, and the owner's `infra_*` volumes were never
  mounted read-write. That gives the clean cluster the chaos gate asks for without `down -v` on anyone's data. The
  three projects' volumes are kept (stopped with `down`, no `-v`).
* **Images:** `docker compose build` for this commit took 101 s with a warm layer cache (13:45:05-13:46:46Z). A cold
  machine without cache takes longer; that was not measured.
* **RBAC for the console checks** (section 3 onward): `rbac.sqlite` holding the three local test accounts was copied
  from `infra_ws3-indexer-data` through a read-only mount into `fengarde-l1b_ws3-indexer-data`, and ws3-indexer was
  recreated with `FENGARDE_RBAC_DB=/app/ws3-indexer/data/rbac.sqlite` (log line: `"rbac": "enabled"`). ws1 was given a
  random `FENGARDE_INGEST_TOKEN` (local env file, not recorded) for the HTTP listener test.
* **Prometheus container name:** the owner's exited `siem-prometheus` container (project `infra`, 4 weeks old) holds
  the fixed `container_name`, so a one-line local overlay renamed this run's profile service to `siem-prometheus-l1`.
  Nothing else in the service changed.
* The 8099 static-server port in `tools/console_e2e/README.md` was already served by another session on this machine;
  `demo.mjs` and `pages.mjs` ran against port 8097 (`FENGARDE_DEMO_URL`, `FENGARDE_PAGES_URL`).

## 1. `make demo`: time to first alert

Poller: starts `docker compose -p <project> up -d`, then once a second reads `docker compose ps` and
`GET alerts-*/_search` on :9200. The first alert is the `devkit-feeder` brute-force burst (rule `6f1c8a2e`,
`198.51.100.23`, score 70).

| Run | Project (all volumes new) | `up -d` returned | all 9 ws* healthy | first alert in `alerts-*` |
|---|---|---|---|---|
| 1, 13:47:29Z | `fengarde-l1` | did not return within 600 s | n/a | after ws3 started at 13:57:30Z (invalid: the timer blocked Compose, see below) |
| 2, 13:59:44Z | `fengarde-l1a` | 70.4 s | 74.6 s | **78.4 s** |
| 3, 14:02:22Z | `fengarde-l1b` | 78.5 s | 84.8 s | **84.9 s** |

Runs 2 and 3: the critical path is OpenSearch. Redis is healthy at ~14-30 s and every service except ws3 at ~35 s;
OpenSearch logs `started` at ~61 s and turns healthy at 66-76 s; ws3-indexer and `provision` wait for that; the alert
is indexed 0-4 s after ws3 is healthy.

Run 1 is a measurement fault, not a FENGARDE or Compose stall (cause found in a follow-up the same day).
OpenSearch logged `started` at 13:48:35Z and the `dashboards` container (which waits for the same
`opensearch: service_healthy` condition) started at about 13:49, but `ws3-indexer` and `provision` were only started
by Compose at 13:57:30.63Z. The first version of the timing script started `docker compose up -d` with its output on
a pipe (`subprocess.Popen(..., stdout=PIPE)`) and read that pipe only after Compose exited. Once Compose's progress
lines filled the pipe buffer, Compose blocked on the write and stopped starting containers. The script hit its
600 s limit and exited at 13:57:30Z (its log file's timestamp), which closed the pipe, and Compose started
`ws3-indexer` and `provision` 0.6 s later. Runs 2 and 3 used a fixed script that reads Compose's output
continuously, and neither stalled; neither did the fresh-clone run (`docs/reports/fresh-clone-2026-12-02.md`, ws3 started
the second OpenSearch turned healthy). Evidence: the script's code and these timestamps. Not reproduced on purpose.
A user typing `make demo` in a terminal cannot hit this, because the terminal reads Compose's output.

What this says about the README line "a real brute-force alert appears in the console within about a minute": two runs
took 1 min 18 s and 1 min 25 s from `up` with images already built (run 1 does not count, see above). The Makefile
banner's narrower statement (alert within ~30-60 s **of every service being healthy**) held in runs 2 and 3 (0-4 s).
The alert was read from OpenSearch, which the console's Alarms view reads through `/api/alerts`; the console itself
was not timed.

## 2. `make chaos` on a fresh cluster

`COMPOSE_PROJECT_NAME=fengarde-l1b python tools/chaos_test.py`, 14:04:12Z-14:09:02Z, against the stack from run 3
(fresh volumes; only the feeder alert was indexed before):

```
[chaos] replaying 480 raw events across 40 independent brute-force scenarios
[chaos] docker compose kill -s KILL ws1-collectors / start ... ws2 ... ws4 ... ws3 ... ws5 ... ws8 ... ws9
[chaos] WARNING -- replay thread did not finish within its budget
[chaos] scenarios=40 lost=0 duplicated=0 distinct_alert_ids=0
[chaos] PASS -- zero lost alerts, zero duplicate alerts, one deterministic alert_id per scenario across 40 scenarios, 7 services killed mid-replay
chaos exit=0
```

* `distinct_alert_ids` is a **failure counter** (scenarios that fired more than one distinct `alert_id`,
  `tools/chaos_test.py` `verify()`), so 0 is the passing value. This explains the "counter quirk" the 2026-11-19 run
  left uninvestigated.
* The replay thread ran past its join budget and was stopped; every one of the 40 scenarios still produced exactly
  one alert, so no scenario was cut short before its threshold.

## 3. Console end-to-end checks (`tools/console_e2e`)

Against `http://127.0.0.1:8080` on the `fengarde-l1b` stack, RBAC on, three roles.

**The one failing check was wrong, not the product.** `check.mjs` switched the first rule in the Coverage table off,
then "restored" it by clicking the first button anywhere reading "switch on", and asserted that no "switch on" button
was left. On a stock stack five rules are off by default (`siem.default_enabled: false`:
`common_credential_stuffing_sustained`, `common_impossible_travel`, `common_large_outbound_flow`,
`ot_opcua_write_unauthorized_node`, `ot_write_unlisted_source`), and the console correctly offers "switch on" for them
(`Coverage.tsx`: `r.enabled === false ? s.on : s.off`). So the assertion could never pass on a stock stack, and the
restore click could switch on a different, default-off rule. The flip check above it was also vacuous
(`... || before.length > 0`). This is the 92/93 failure the PR #220 reviewer saw. Fix: track the flipped rule by its id
and assert that it reads the opposite state after the first click and its starting state after the second.

| Run | Time | Result |
|---|---|---|
| `check.mjs` (fixed), no incident in the store yet | 14:10:39Z | 91/91; the three incident-panel checks took their "(no incident to open)" branch |
| `mfa.mjs` | 14:12:36Z | 7/7 (enrol, TOTP, no-code refused, form sign-in with the code, throwaway disabled) |
| `check.mjs` (fixed), after the two-stage lab attack made incident `default:ip:203.0.113.50:20789` | 14:28:36Z | **93/93**, incident panel checks real: entity graph title, edge panel entity-linked with a reason, "no key link" section |

```
[ok]   admin: rule switch flips state in the UI (6f1c8a2e: switch off -> switch on)
[ok]   admin: the same rule is restored to its starting state
[ok]   readonly: incident graph is titled an entity graph with event-time evidence, never 'Causal graph'
[ok]   readonly: an edge opens its evidence panel as entity-linked with a not-causal reason
[ok]   readonly: no key link on this incident, and the panel section says so
93/93 passed
```

Expected API errors logged by the script (not failures): `401 /api/auth/me` before sign-in, `404 /api/audit` for
non-admins, and in the 14:10 run `502 /api/prom/...` (Prometheus not yet started).

## 4. Prometheus health panel with data

`docker compose ... --profile observability up -d --no-deps prometheus` at 14:14:37Z (the profile's `prometheus`
service, `prom/prometheus:v2.53.0`, repo `infra/prometheus.yml`). `node prom.mjs` at 14:14:58Z and 14:28:25Z: 3/3 both
times.

```
[ok]   Prometheus API answered 200 (targets and queries)
[ok]   panel no longer says Prometheus is unreachable
[ok]   panel lists the seven scrape targets, all up
```

What the panel shows with data (screenshot inspected, not committed): seven `fengarde` targets (ws1, ws2, ws3, ws4, ws5,
ws8, ws9) all `up` with their last-scrape age, and the "bus events/s" column from
`sum by (instance)(rate(fengarde_topic_events_total[5m]))` (at 14:28 on the idle stack: ws1 0.20/s, the others 0).
CPU and memory columns stay hidden: the runners export no `process_*` metrics (stated in `Operations.tsx`), so
"health panel with data" means targets, scrape ages and event rates, not resource usage.

## 5. B8: listener peer IPs on Docker Desktop, and spoofed UDP

Question: for UDP 5514, TCP 5515 and HTTP 8554, does the sender's real IP reach `siem.sender`, or only the gateway?
Each line carried a unique marker; ws1's peer IP was read from the `raw.events` bus key (ws1 uses the socket peer as
the partition key), and `siem.sender` from the normalized event in `events-*`. Run at 14:30:29Z, ws1 at `172.21.0.13`
on network `fengarde-l1b_default` (gateway `172.21.0.1`).

| Path | ws1 sees peer | `siem.sender` in the event |
|---|---|---|
| UDP 5514 from the host, 127.0.0.1 | 172.21.0.1 (gateway) | none |
| UDP 5514 from the host to its own LAN address | 172.21.0.1 | none |
| UDP 5514 from a container on another Docker network via the published port | 172.21.0.1 | none |
| TCP 5515 from the host, 127.0.0.1 | 172.21.0.1 | none |
| HTTP 8554 from the host, 127.0.0.1 (bearer token) | 172.21.0.1 | `{"ip": "172.21.0.1"}` |
| UDP 5514 from a container on the stack network straight to ws1's IP | 172.21.0.15 (the real container) | none |
| UDP 5514 with source **forged** to 10.66.6.6, raw socket, on the stack network straight to ws1 | **10.66.6.6** | none |
| UDP 5514 with source forged to 10.66.6.6 via the published port | not delivered | n/a |

Then with `FENGARDE_WS1_DIRECT=1` on ws4 (local overlay for the test; ws4's compose environment does not pass this
variable through, so setting it in the shell alone has no effect), 14:34:06Z, one Sysmon EID 10 (lsass access, fires
`win_lsass_access_suspicious`, carries a process GUID) per path:

| Path | Normalized event | Alert `causal_keys` |
|---|---|---|
| HTTP 8554 from the host | `siem.sender = {"ip": "172.21.0.1"}`, `key_scope = {host, sensor: sysmon}` | `[{"ns": "proc", "role": "self", "scope_trust": "observed"}]` |
| The same record as one UDP datagram, source forged to 10.66.6.6, straight to ws1 | none (dead-lettered: UDP lines are `generic_syslog`, never `sysmon`) | none |
| The same record as plain UDP from the host | none (dead-lettered) | none |

Findings, per listener:

* **UDP 5514 and TCP 5515: the peer IP never reaches `siem.sender`.** ws1's syslog path (`syslog_dispatch.py`
  `build_raw_event`) puts no peer address into `meta`; WS-2 copies only `meta.shipper_ip` (`main.py` `_stamp_sender`),
  which only the HTTP collector writes. So syslog events can never carry `observed` keys, whatever `WS1_DIRECT` says,
  and a spoofed UDP source cannot produce them. Measured: a forged source address is accepted as the peer inside the
  Docker network (10.66.6.6 became the bus key, which feeds the per-source rate limit and metrics), but it reached no
  key. Through Docker Desktop's published port the forged datagram did not arrive at all.
* **HTTP 8554: the peer reaches `siem.sender`, but on Docker Desktop it is always the gateway `172.21.0.1`.** Every
  sender that comes in through the published port (host loopback, LAN, another container) shares that address, so
  `WS1_DIRECT=1` there turns keys `observed` while binding them to one shared address: it vouches for nothing. The real
  client address reaches ws1 only on the compose network itself (a container talking to ws1 directly).
* Consequence for the default (not changed here): on Docker Desktop with published ports `FENGARDE_WS1_DIRECT` must stay
  off. Not measured: a Linux host (where Docker publishes ports with iptables DNAT and usually keeps the client
  address), `network_mode: host`, or a sender on another physical machine. This is input for roadmap S2, not a decision.

## 6. Lab demo re-recorded

Procedure from `docs/guides/console-demo.md` on the `fengarde-l1b` stack: `close_alarms.mjs` (closed 41), then
`python tools/console_tour_traffic.py 127.0.0.1 5514 203.0.113.50` at 14:14:22Z (12 sshd, 48 DNS, 4 ASA, 2 CEF), then
`record_fixtures.mjs 203.0.113.50` at 14:15:37Z: 2 alarms and 60 events from the attacker, 43 alerts, 100 events,
1 incident, 3 assets, 14 reports. `npm ci` + `npm run build:demo`. The recorded incident report reads "Timeline of the
incident" / "Zeitlicher Ablauf"; no "Causal timeline" or "Kausaler Ablauf" remains in the fixture or the bundle. Only
the fixture data changed in the bundle (the other chunks are identical apart from their hashed names). `demo.mjs`
59/59 and `pages.mjs` 75/75 against the rebuilt `docs/` (and 59/59, 75/75 against the committed `docs/` before, as a
baseline). Privacy scan of the fixture: only documentation-range (203.0.113.0/24, 198.51.100.0/24) and private
(10.x) addresses, the local test account names, no e-mail addresses, paths or secrets. The re-record is its own PR.

## Not done or not proven here

* A deliberate reproduction of run 1's pipe block (the cause is read from the script and the timestamps).
* A cold build without a layer cache.
* B8 on a Linux Docker host or with a sender on another machine.
* CPU and memory in the health panel (no `process_*` metrics are exported).
