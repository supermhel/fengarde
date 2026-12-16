<p align="center"><img src="docs/img/logo.svg" alt="FENGARDE" width="84"></p>

<h1 align="center">FENGARDE</h1>

<p align="center"><a href="https://www.bestpractices.dev/projects/14443"><img src="https://www.bestpractices.dev/projects/14443/badge" alt="OpenSSF Best Practices"></a></p>

<p align="center"><b>Security evidence pipeline for IT, OT and AI agents.</b><br>
An open-source SIEM alternative that keeps going after the alert: raw logs to an incident with a hash-chained evidence package and a draft NIS2 notification (NIS2: the EU directive on network and information security).</p>

<p align="center">
<a href="https://supermhel.github.io/fengarde/"><b>Project page and live demo</b></a> ·
<a href="#try-it">Try it</a> ·
<a href="#quickstart">Quickstart</a> ·
<a href="#the-console">Console</a> ·
<a href="#architecture">Architecture</a> ·
<a href="SSOT.md">Status (SSOT)</a>
</p>

<p align="center">
<a href="https://github.com/supermhel/fengarde/actions/workflows/ci.yml"><img src="https://github.com/supermhel/fengarde/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/supermhel/fengarde/actions/workflows/codeql.yml"><img src="https://github.com/supermhel/fengarde/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
<a href="https://securityscorecards.dev/viewer/?uri=github.com/supermhel/fengarde"><img src="https://api.securityscorecards.dev/projects/github.com/supermhel/fengarde/badge" alt="OpenSSF Scorecard"></a>
<img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0">
</p>

<p align="center"><a href="https://supermhel.github.io/fengarde/"><img src="docs/img/console-overview.png" alt="The FENGARDE console, Overview" width="860"></a></p>

> Badges reflect the latest real run on `main`, not a promise. Every Scorecard
> check below 10, and every gap against OpenSSF Baseline levels 1 and 2 (neither
> is fully met yet), is listed with its path to yes or the reason it is accepted, in
> [docs/security/openssf-baseline-gap.md](docs/security/openssf-baseline-gap.md)
> (dated snapshot).

**FENGARDE connects security telemetry across IT, AI and OT to show what
happened, who or what acted, what was affected, how the events relate, and
what evidence supports the conclusion.**

Built for the European industrial Mittelstand: open source, self-hosted,
Apache-2.0, with a draft NIS2 incident-notification path, a deterministic
German/English report generator, opt-in RBAC/MFA/audit-log/multi-tenancy for
MSP-style deployments, an opt-in HA profile (live-kill-tested, not just
wired), and AI triage that never leaves your network.

Logs are collected, normalized to one schema ([OCSF](https://schema.ocsf.io/)),
run through correlation rules over a sliding window, grouped into incidents with
a typed graph and a hash-chained evidence package, and indexed in OpenSearch.
Every service is independent and talks to the rest only through a message bus,
so any piece can be scaled or replaced without rewriting the others.

Where it stands against a SIEM: it does the same job (collect, normalize,
correlate, alert, index, show it in a console) and then carries on to the
incident, its evidence and the notification draft. Throughput is measured at
laptop scale, not yet on server hardware, and the detection content is the
60 rules this repo ships, not a vendor library of hundreds. Next for
throughput: a re-measure on an idle host with the current rules, then a run on
server hardware (see the "Next" line under [Performance](#performance) and row
`perf-live` in [CLAIMS.md](docs/CLAIMS.md)). Next for rules: more of them, each with a
sample log that makes it fire; CI already checks that every MITRE-tagged rule
fires on its own sample (`eval/attack/fire_check.py`).

## Why FENGARDE

- **OCSF-native, not retrofitted.** Every source normalizes to the same open
  schema from day one, so one rule covers every source that emits the event: an
  SSH login, a Windows login and an Active Directory login are one brute-force
  detection, not three. No vendor log-format lock-in.
- **OT and IT in one pipeline.** OPC UA and Modbus/TCP normalize into the same
  schema as Active Directory, Windows and your firewall, so the plant floor runs
  through the same detection engine, console and report path as the office
  network, not a second toolchain.
- **AI triage that never leaves your network.** Local Ollama when `OLLAMA_URL` is set; otherwise a
  labelled deterministic stub. Alert data is never piped through a third-party LLM
  API, and the console names which engine actually ran. Verdict quality is poor in the three models measured (`qwen2.5:3b` 1 of 54 labelled alerts correct, `qwen2.5:7b` 7 of 54, mostly `suspicious` answers; `llama3.1:8b` 7 and 9 of 54 in two runs (production / `--direct`), calling most real attacks benign); see
  [`eval/llm_triage/RESULTS.md`](eval/llm_triage/RESULTS.md).
  **AI triage is a seam, not a feature** until a model clears the stated bar (defined in
  `eval/llm_triage/README.md`, § The bar): on the committed 54-case evaluation it must beat
  BOTH the always-malicious baseline AND the score-driven stub in accuracy, keep abstain
  under 20 % and error under 5 %, and carry 0 % stub share when measured `--direct`.
  Until then the console and the alert report name the engine (`stub` vs `ollama/<model>`)
  on every verdict so nothing is silently attributed to a model that did not run.
- **Evidence, not just alerts.** Incidents carry a typed graph and a
  Merkle hash-chain evidence package that the API verifies before serving it.
  Links are *causal* only where an id the source itself assigned backs them:
  Sysmon process trees (ProcessGuid) and Suricata/Zeek flows within one sensor,
  and only when the sender is identified by its own ingest token, never by its
  address (ADR-012 amendment S2, proposed; or, opt-in, by a client certificate
  ws1 verified itself, gate-tested only). Measured on
  synthetic, builder-authored data (61 of 61 links; a shuffled-key control
  collapses it); keyed coverage is 161 of 297 attack alerts (~54%), 143 (~48%)
  with a key ws8 can link (17 of them an agent key the agent declares, never
  causal); no real
  capture yet. Everything else is entity- or time-linked,
  not causal (see SSOT.md).
- **Honest status.** What is proven, what is claimed and what is stubbed is
  written down in [SSOT.md](SSOT.md) and enforced by tests; this README only
  summarizes it.

> **OpenSearch, not Elastic:** no license asterisk on the storage engine
> ([ADR 003](docs/design/adr/003-opensearch-not-elasticsearch.md)). Worth knowing, but
> not a differentiator against Wazuh (its indexer is an OpenSearch fork too).

---

## Try it

| Way | Needs | What you get |
|---|---|---|
| **`pip install -e .` then `fengarde-demo`** (in a venv, see Quickstart) | Python 3.11+ and a clone; installs only PyYAML | One command, a few seconds: 32 raw log lines (**synthetic**, written by the script: a Cisco ASA port scan and an SSH brute force from one IP) become OCSF events, two alerts, one WS-8 incident (two MITRE tactics), a hash-chained evidence package that is built and then verified, and a German and an English NIS2 incident draft. AI triage is the offline **stub**; no model runs. No Docker, Redis or OpenSearch. A test fails if any stage is skipped ([`tools/fengarde_demo.py`](tools/fengarde_demo.py)). |
| **[The project page](https://supermhel.github.io/fengarde/)** | A browser | The real console on a *recording* of a lab run with two replays (a recorded attack and a generated AI-to-OT chain), pages for technical evaluators, Mittelstand IT/OT and MSSPs, every claim with its register status, the architecture, the rule list generated from the rule files (all 60 rules the repo ships today) and four recorded walkthroughs. Static; writes stay in your browser ([`docs/guides/console-demo.md`](docs/guides/console-demo.md) says exactly what is real). |
| **`fengarde-verify FILE`** (installed with the line above) | Python 3.11+ and a clone | Checks an exported evidence package offline: every block hash, link and the chain head recompute, or it names the block that does not. **Internal consistency only, not proof the stored data is unchanged since ingest** (nothing is signed or anchored yet), and the top-level metadata (`tenant_id`, `built_at_ms`, `provenance`, ...) is not hashed at all. See [Checking an evidence package offline](#checking-an-evidence-package-offline). |
| **`make e2e`** | Python 3 | SSH brute-force to a real alert, idempotent under replay. No Docker, Redis or OpenSearch. |
| **`make demo`** | Docker | The full live stack; a real brute-force alert appears in the console within about a minute. |

Ran one of these? Tell us how it went, **failed runs included**: [TESTING.md](docs/guides/testing.md) lists the paths and the
[run report](https://github.com/supermhel/fengarde/issues/new?template=run_report.yml) template asks for OS, Python,
Docker or not, and what happened.

## Quickstart

```sh
git clone https://github.com/supermhel/fengarde.git && cd fengarde
make preflight   # doctor: checks vm.max_map_count, Docker RAM, free ports
make demo        # docker compose up -- a real SSH brute-force alert appears
                 # in the dashboard within ~30-60s, no manual step
# open http://localhost:8080
```

No Docker on hand? The whole detection pipeline runs zero-infra:

```sh
python3 -m venv .venv && . .venv/bin/activate   # Windows: python -m venv .venv && .venv\Scripts\activate
pip install -e . && fengarde-demo   # raw lines -> incident -> evidence package -> NIS2 draft DE+EN (synthetic input, stub AI)
make e2e         # SSH brute-force -> real alert -> idempotent replay, no Docker/Redis/OpenSearch
bash tools/demo.sh   # same test, narrated (Windows: powershell -File tools\demo.ps1)
```

Debian/Ubuntu: `sudo apt install python3-venv` before `python3 -m venv`. macOS: use a Python 3.11+ from Homebrew
or python.org; the one from Apple's command-line tools can be older than the 3.11 that `pip install -e .` requires.

### Checking an evidence package offline

```sh
fengarde-demo --evidence-out pkg.json        # or: curl the console's GET /incidents/{id}/evidence > pkg.json
fengarde-verify pkg.json                     # or: python tools/verify_evidence.py pkg.json
fengarde-verify fixtures/evidence/sample-evidence-package.json   # committed synthetic sample
```

[`tools/verify_evidence.py`](tools/verify_evidence.py) runs WS-3's own `verify_evidence_package()` on the
file, with no stack, network or service config (it loads one standard-library-only module). It prints
`PASS`, or one line per failure naming the block (exit 1); a test flips one byte of the sample and
expects the failure ([`tools/test_verify_evidence.py`](tools/test_verify_evidence.py)).

What a PASS covers: the chained blocks (the incident, its alerts, their events and the graph). Their
content hashes, `prev_hash` links, the chain head, the block count and the `package_id` all recompute,
so an edit to any of those blocks after export is caught and named.

What a PASS does **not** cover:

- **Fields no hash covers.** The top-level `tenant_id`, `primary_alert_id`, `built_at_ms` and
  `provenance` (the alert-to-event join list), any extra top-level key, and any extra key added inside
  a block can be edited and the file still passes. Treat them as unverified. The test pins this as a
  known limit, so the fix (roadmap S1) has to flip it.
- **The store.** The package is rebuilt from the store on each request and is not signed or anchored
  outside it, so a changed store, or blocks re-hashed end to end, gives a package that also passes.
  It does not show that the alerts and events are the ones originally ingested. A signature or
  external anchor is roadmap item S1, not built.

**What you're seeing:** 10 failed logins from one IP within 60 seconds (SSH
`Failed password` or Windows `EventID 4625` — both normalize to the same OCSF
Authentication event) trip
[`common_bruteforce.yml`](contracts/rules/common_bruteforce.yml)
(`threshold: 10`, `window_seconds: 60`, grouped by source IP), and the alert
lands in the dashboard's alert list, idempotent under redelivery.

**Prerequisites:** Docker Desktop or Docker Engine + Compose v2, ≥4 GB RAM
allocated to Docker; Linux, macOS, or Windows via WSL2 (Linux containers,
POSIX `sh` scripts). Python 3 only if you're contributing a parser — no
Docker needed for that (see [Contributing](#contributing)).

<details>
<summary>Linux/WSL2: OpenSearch needs <code>vm.max_map_count</code> raised first</summary>

```sh
sudo sysctl -w vm.max_map_count=262144
# persist across reboots:
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-fengarde.conf
```

Without it, OpenSearch fails with a JVM crash, not a helpful error. Not
needed on macOS Docker Desktop (handled inside its VM). `make preflight`
checks this for you and prints the exact fix if anything's missing.

</details>

Other targets:

```sh
make test     # full zero-infra contract test suite, no Docker needed
make up       # start the DEMO stack detached: no login, OpenSearch security off
make down     # stop the stack, remove volumes
make up-hardened  # non-demo install: TLS edge, console login, OpenSearch security, prod gate
make check-surfaces  # list the open surfaces of both profiles (reads config, starts nothing)
make ha-up    # opt-in: Redis Sentinel + 3-node OpenSearch HA (needs REDIS_PASSWORD)
make ha-down  # stop the HA profile, remove its volumes
```

<details>
<summary>Windows without <code>make</code> (Git Bash / PowerShell)</summary>

Every `make` target above is a thin wrapper; without `make`, run the recipe
directly from the repo root (use `python` where the Makefile says `python3`).
`infra/preflight.sh` recognises Git Bash (MINGW/MSYS) and skips the
`vm.max_map_count` check, which Docker Desktop's WSL2 VM manages (it prints how
to check it: `wsl -d docker-desktop sysctl vm.max_map_count`).

```sh
# make preflight
sh infra/preflight.sh
# make demo (runs preflight first; stays in the foreground, streaming logs)
sh infra/preflight.sh && docker compose -f infra/docker-compose.yml up
# make up   (runs preflight first; detached)
sh infra/preflight.sh && docker compose -f infra/docker-compose.yml up -d
# make down
docker compose -f infra/docker-compose.yml down -v
# make test
bash run_all_tests.sh                 # set PYTHON=python if python3 is missing
# make test-live  (needs the stack from `make up`)
BUS_BACKEND=redis python services/shared/test_runner.py
BUS_BACKEND=redis python services/shared/test_bus_trim_acked.py
BUS_BACKEND=redis python services/shared/test_bus_lag.py
BUS_BACKEND=redis python services/shared/test_bus_read_count.py
python services/ws3-indexer/storage/test_opensearch_live.py
python services/ws3-indexer/storage/test_opensearch_ha_failover_live.py
python services/ws3-indexer/storage/test_opensearch_cas_concurrency_live.py
python services/ws3-indexer/storage/test_opensearch_shared_store_concurrent_live.py
SESSION_TEST_REDIS=1 FENGARDE_SESSION_SECRET=local-test-session-secret-not-for-production python services/shared/test_sessions.py
# make chaos      (needs the stack from `make up`; re-runnable on a non-empty cluster)
python tools/chaos_test.py
```

The `make test-live` list mirrors the Makefile; if it drifts, the Makefile wins.

</details>

| Port | Service | What it is |
|------|---------|------------|
| 6379 | `redis` (`siem-bus`) | Message bus between services |
| 9200 | `opensearch` (`siem-store`) | Event/alert storage + query API |
| 5601 | `dashboards` (`siem-dashboards`) | OpenSearch Dashboards |
| 8000 | `ws6-inventory` | Inventory API (IP/MAC history) |
| 8080 | `ws7-dashboard` | FENGARDE alert console |
| 5514/udp | `ws1-collectors` | Live syslog ingestion (unauthenticated — trusted segment only) |
| 5515/tcp | `ws1-collectors` | Plaintext TCP syslog (RFC 6587), published on `127.0.0.1` only by default; unauthenticated, see [docs/guides/syslog-tcp.md](docs/guides/syslog-tcp.md) |
| 8013 | `ws3-indexer` | Triage API — internal only, not published to the host |
| 9090 | `prometheus` | Metrics — opt-in, `observability` compose profile |
| 3000 | `grafana` | Dashboards over Prometheus — opt-in, same profile; default `admin`/`admin`, see `SECURITY.md` §1 |
| 8081 | `goatcounter` | Self-hosted visit counter for a self-served copy of the project page — opt-in, same profile; cookie-free, nothing leaves your network (set up once via `docker exec`, see `docs/guides/deployment.md`) |

`make preflight` checks the published ports are free before you start.

---

## The console

After `make up` the console is at `http://localhost:8080` (React 18 and Vite; the previous
single-file UI at `/legacy/` was retired on 2026-10-20). Eleven views (ten in the sidebar plus Account) in three groups:

| Group | Views |
|---|---|
| **Detect** | Overview, Alarms (triage, AI verdict, "why it fired", NIS2 draft), Incidents (causal graph, evidence package, incident report) |
| **Investigate** | Events (query bar, facets, histogram, raw/OCSF), Coverage (MITRE heatmap, all rules, per-tenant switch for admins) |
| **Operate** | Sources (connect a device, wait for its first event), Inventory (live asset record, add a device as admin), Operations (service health, dead letters, Prometheus panel), Audit, Settings (users and notification channels, admin only) |
| **Account** | MFA enrolment |

German and English, light and dark, phone widths. Sign-in accepts an MFA code
and says which host it talks to, whether the sign-in service answers, and warns
on plain HTTP. What each role may do is listed on the sign-in page.

| | |
|---|---|
| ![Alarms](docs/img/console-alarms.png) | ![Incidents](docs/img/console-incidents.png) |
| ![Sources](docs/img/console-sources.png) | ![Coverage](docs/img/console-coverage.png) |

Recorded walkthroughs (`docs/video/`): attack to evidence, sign-in to settings,
analyst triage with the NIS2 draft in German, connecting a device. Everything
above is driven on a live stack by [`tools/console_e2e`](tools/console_e2e/README.md)
as admin, analyst and read-only, in both languages, in dark mode and at phone width.

---

## What is real

Summary of `main` (last tagged release: `v0.13.0`). The itemized history is
[CHANGELOG.md](CHANGELOG.md); the authoritative, continuously updated status is
[SSOT.md](SSOT.md). If they disagree with this table, SSOT wins. Measured,
externally-usable detection numbers (macro-F1, per-rule TP/FP/FN/TN, twin
scorecard — with units, methodology and the honest limits):
**[`benchmark/`](benchmark/)**.

Every capability row, "Why FENGARDE" bullet, callout, "Try it" row and table below has a row in
**[CLAIMS.md](docs/CLAIMS.md)** with its status, evidence and exit condition (generated from
[`docs/claims.yml`](docs/claims.yml); CI fails when one of those has no row or its wording changes
without the register). Prose elsewhere (the tagline, quickstart timings, the architecture text) is
not enforced row by row. To rerun the checks yourself (release signatures, the one-minute path, the
register, the scorecard, the causal-link gate, the evidence verifier) and read the limits, see
**[REPRODUCE.md](docs/guides/reproduce.md)**.

Rows marked **(console rebuild)** describe the rebuilt console, its admin APIs
and the demo, merged in [PR #100](https://github.com/supermhel/fengarde/pull/100)
and released in v0.11.0. Phase 5 ([PR #92](https://github.com/supermhel/fengarde/pull/92)) is merged.

**Pipeline and detection**

| Capability | Status | Notes |
|---|---|---|
| Detection pipeline (collect, normalize, detect, index, console) | ✅ Works | End-to-end since v0.1 |
| **Parsers (23)** | ✅ Works | Cisco ASA, Active Directory, VMware vSphere, Linux SSH, generic syslog, Windows Event Log, DB audit, MCP/AI-agent tool-call audit, OPC UA/OT audit, n8n audit, DNS query log, Kubernetes audit, CEF, AWS CloudTrail, Sysmon, Modbus/TCP anomaly detector, inventory-diff OT device detector, mail gateway, M365 audit, Suricata EVE JSON, Zeek JSON logs (these two read the logs of a sensor you run; FENGARDE captures no packets), Siemens SCALANCE and RUGGEDCOM RX1400 network-component security syslog (written from Siemens doc 109805218 V1.0; reached through the ws1 syslog listener, where WS-2 claims a SCALANCE line only on facility local0 with a documented interface word, not over HTTP ingest; tested on synthetic lines only, no device capture yet), Siemens RUGGEDCOM ROS switch security syslog (logon, logoff, failed logon, password change and account delete, written from the ROS v5.5 Configuration Manual C79000-G8976-1472-01; ws1 syslog listener only, not HTTP ingest; tested on synthetic lines only, no device capture yet); all to OCSF |
| **Live syslog routing** (console rebuild) | ✅ Works | A forwarded sshd, Cisco ASA or CEF line (also behind a syslog header) reaches its own parser, not the generic one; proven by a real UDP burst that raised the brute-force alarm |
| **Detection rules (60)** | ✅ Works (53 stable; 7 experimental: `common_impossible_travel` (cannot fire on production traffic until a deployment supplies real egress prefixes or a GeoIP resolver), `common_credential_stuffing_sustained`, `ot_opcua_write_unauthorized_node`, `common_large_outbound_flow` and `ot_write_unlisted_source` (these two ship with an empty allowlist; the latter is off by default), `ot_netdevice_failed_logon_burst` and `ot_netdevice_default_credential_logon` (their producer lines are synthetic, written from the Siemens document; no device capture. Both fire end to end from the ws1 syslog listener in a zero-infra test. The second flags a login by the device's default account, which Siemens calls a hint that the default setup may be unchanged, not proof the factory password works). 57 of the 60 rules carry a MITRE tag. Counted from `contracts/rules/*.yml` on 2026-12-08. Four rules (`common_large_outbound_flow`, `ot_write_unlisted_source` and the two `ot_netdevice_*` rules) are named in no twin storyline oracle: they are proven by unit tests and fire checks only. The Sysmon process-creation rules and the Suricata/Zeek flow rules rest on hand-written or derived producer fixtures, not on a real sensor capture) | Brute-force, port-scan, lateral movement, password spray, privileged-group grant, after-hours admin, impossible travel, bank DB privilege escalation, mass VM delete, AI-agent rules (credential files, tool-call burst, prompt injection, destructive command, non-allowlisted egress), OT rules (write outside maintenance, new engineering connection, config change, Modbus unauthorized write, new device on segment), n8n, DNS exfiltration, privileged container, cloud root login, mass DB read, rapid account churn, beaconing, Sysmon process-creation command lines (encoded PowerShell, LSASS dump, log clear, shadow-copy delete and others), Suricata/Zeek flow records (high-severity IDS alert, large outbound flow, OT write from an unlisted source), Siemens network devices (failed-login burst per device, default-account logon). The full list is on the [project page](https://supermhel.github.io/fengarde/) |
| Rule grammar and prefilter | ✅ Works | Boolean logic, comparisons, allowlist suppression (CIDR and exact), time of day; fails closed on malformed input; rules bucketed by `class_uid` |
| Anti-dormancy and rule-boundary guardrails | ✅ Works | CI proves every rule is satisfiable by a real parser's output and that declared thresholds are enforced (`python eval/attack/fire_check.py`, re-run 2026-12-08: 22 stateful and 27 stateless rules held; all 57 MITRE-tagged rules fire on their own producer fixture; 8 tagged rules and 2 of the 3 untagged rules are not negatively verified, and the script says so): engine-versus-declaration agreement, not a claim that thresholds are well chosen |
| **Cross-alert correlation** (WS-8) | ✅ Works | Promotes an incident once an entity shows two or more distinct MITRE tactics; deterministic `incident_id`; bounded memory |
| **Causal incident graph** | ⚠️ Partial | Typed DAG per incident, each edge grounded in one alert's own evidence, never a transitive inference. "Causal" holds only for key-linked links on Sysmon process trees and Suricata/Zeek flows with ws1 directly reachable, proven on synthetic data only (ADR-012 gate: 61 gradable links, 9 storylines, shuffled-key control collapses; coverage: 161 of 297 attack alerts, ~54%, carry a causal key, 143, ~48%, one ws8 can link, 17 of them an agent key the agent declares, which never makes a link causal); all other edges are entity- or time-linked |
| **Sender identity by credential** (ADR-012 S2) | ✅ Works in code, opt-in (ADR amendment proposed) | A causal key reads `observed` only when ws1 verified a per-sender HTTP ingest token (`FENGARDE_INGEST_SENDER_TOKENS_FILE`); a peer address (Docker gateway, NAT, spoofed UDP source) or the shared ingest token never does. Under a token the flow scope, the idempotent `ingest_id` and the rate bucket are per sender, and the sender id is signed (next row). Gate-tested on the real listeners with mutants; the accept path also runs live on every PR (required CI job `hardened-boot`: a per-sender token's event is indexed with its signed sender id). A ws1-verified client certificate (HTTPS mTLS or syslog over TLS, opt-in overlay) names a sender the same way: gate-tested only, not yet booted live. Next: observed keys measured on a live stack |
| **Signed sender id** (ADR-012 S2) | ✅ Works in code, opt-in | ws1 signs each record's sender id (HMAC-SHA256 under `FENGARDE_SENDER_AUTH_KEY`) and WS-2 copies it only with a valid signature. A record written straight onto `raw.events`, signed with another key, or carrying a signature moved from another record keeps `asserted` keys, and WS-2 counts the drop (`sender_auth_rejected`). The signature covers the sender and the record, not the other meta fields. Gate-tested end to end (ws1, WS-2, ws4) with a WS-2 mutant that skips the check. The accept path runs live on every PR: the hardened profile requires `FENGARDE_SENDER_AUTH_KEY`, and the required CI job `hardened-boot` checks that the signed sender id is indexed; forgery on the bus is gate-tested only. Next: a live-stack run that forges a record on the bus |
| **Agent session links** (ADR-012 S12) | ✅ Works (key-linked, never causal) | An MCP agent's session becomes an `agent` key (`scope_trust: declared`) on its alerts, and two alerts of one session link in the incident graph as key-linked, never causal, even under the strongest sender binding the code knows. The key includes the agent runtime and the sender, so the same session id from another runtime or host does not link. Tested end to end in the gate (`tools/test_agent_session_keys.py`) |
| Entity resolution (WS-9) | ✅ Works | Deterministic entity ids, idempotent under redelivery |
| Chaos-tested delivery | ✅ Works | `make chaos`: 40 scenarios, every pipeline service SIGKILLed mid-replay, zero lost and zero duplicate alerts |
| HA profile (Redis Sentinel and 3-node OpenSearch) | ✅ Works, opt-in | `make ha-up`; Sentinel failover (promotion under 8 s, CI-enforced: measured 6.2-6.3 s in CI run 49611876435; no acked message lost, though one recorded run saw 420 writes refused with `NOREPLICAS` while replicas re-attached, all later reclaimed) and OpenSearch write round-robin, both live-kill-tested in CI job `ha-live` |

**Analyst workflow**

| Capability | Status | Notes |
|---|---|---|
| **Console (React)** (console rebuild) | ✅ Works | Eleven views, DE/EN, light/dark, phone widths, MFA sign-in. `check.mjs` (90 checks across three roles) and `mfa.mjs` pass against the live stack |
| **Static console demo** (console rebuild) | ✅ Works | `npm run build:demo`: the real console on a recording of a lab run (`docs/console/`), with an attack replay; labelled as recorded data |
| Triage workflow | ✅ Works | Status and note per alert; concurrent writes protected (lock plus OpenSearch optimistic concurrency) |
| AI triage (local Ollama) | ⚠️ Wired and local-only; verdict quality poor in the three models measured | `OLLAMA_URL` enables it (no default; unset means the stub), `OLLAMA_MODEL` picks the model (default `qwen2.5`); unset or unreachable degrades to a deterministic offline stub with no network calls; per-rule `llm_gate: false` opt-out; bounded concurrency. Measured so far (54 labelled alerts, 2026-10-28, no stub fallback in the model runs): with the shipped prompt `qwen2.5:3b` was right on 1 of 54 and `qwen2.5:7b` on 7 of 54 (13%), both mostly answering `suspicious`, against 24% for the offline stub and 81.5% for always answering malicious. `llama3.1:8b` (2026-12-02, same prompt, stub share 0) was right on 7 and 9 of 54 in two runs (production / `--direct`): it called 35 and 38 of the 44 real attacks benign and none malicious. A rewritten prompt that forces benign/malicious reached 29-33% (3B) and 48% (7B) on 21 held-out alerts, still below always-malicious (86%) with most real attacks called benign; the 3B and 7B intervals overlap at that size, and some labels cannot be decided from one event ([`eval/llm_triage/RESULTS.md`](eval/llm_triage/RESULTS.md)) |
| Alert and incident reports | ✅ Works | Generic markdown draft and a deterministic German/English NIS2 Art. 23 / §32 BSIG draft (3 stages, 2 languages); entity-specific facts are explicit `[ANALYST MUST PROVIDE]` placeholders, never fabricated; incident-level draft built from the verified evidence package |
| Evidence package | ✅ Works | Merkle hash chain over an incident's alerts, events and graph; the route verifies before serving (409 on failure, never a silent unverified 200) |
| Evidence sealing (ADR-013) | ⚠️ Sealed at ingest and cited by evidence packages (gate-tested, not run live) | The hash and Merkle library (`services/shared/sealing.py`: RFC 9162 tree hash, inclusion and consistency proofs, checked against the Certificate Transparency reference roots) and the `ws10-sealer` service (a per-tenant append-only log, Ed25519-signed checkpoints, nothing signed for a log before it is verified in full, tenants limited to an allow-list) are gate-tested, and ws3 publishes a leaf for every event and alert it stores and indexes the signed checkpoints and receipts (WP-3). On the memory bus the gate runs ws3 to ws10 and back: every stored event and alert has a receipt and a signed checkpoint whose inclusion proof verifies, an analyst's triage does not change that, and a document changed in the store afterwards to content no sealed version had has no receipt. A receipt shows the content was sealed at some point, not that it is the newest version: a rollback to an earlier sealed version (the normalized copy of a scored event, an earlier emission of an alert) still has one, and the verifier reports it as superseded. The sealer keeps its tree on disk, so its memory stays flat as the log grows (gate-tested). Evidence package v2 (WP-4) gives each sealed alert and event block an inclusion proof against a signed checkpoint, and `fengarde-verify --trusted-key HEX` checks the signature against the pinned key and every proof offline: an alert or event changed in the store after sealing fails. Only blocks the package marks sealed are covered: incident and graph blocks are listed, not verified, and with a pinned key blocks stored before sealing (unsealed) and leaves after the last checkpoint (pending) fail unless `--allow-unsealed` is given; a v1 package fails with a pinned key. A package WS-3 builds after a rollback to an earlier sealed version marks that block superseded (exit 3), but superseded is not signed: whoever holds the file can relabel it sealed, and a rollback whose newer receipt was deleted from the store reads sealed too, so sealed means a version FENGARDE recorded, not the newest one (pinned by tests; next: the signed checkpoint committing to each document's latest leaf). A document changed together with all its receipts deleted reads unsealed, so it fails with a pinned key. Not run on a live stack yet. The log is local, not write-once: it detects changes made through OpenSearch, not by the host admin. Next: consistency proofs against a later checkpoint, a signed key revocation list, raw-record leaves (WP-5) and write-once storage (WP-6) |
| OT business context and exposure scoring | ✅ Works, opt-in | `contracts/ot-points/*.yml` adds plant, line, owner and criticality to OT alerts and real points to their score |

**Operating it**

| Capability | Status | Notes |
|---|---|---|
| Opt-in auth, RBAC, MFA/TOTP, audit log | ✅ Works, opt-in | API key, basic-auth, Redis `AUTH`; per-user roles with tenant scoping, session cookies, CSRF; RFC 6238 TOTP; append-only audit trail. Unset stays open |
| Redis-backed sessions | ✅ Works, opt-in | Every session row HMAC-signed; `FENGARDE_SESSION_SECRET` required |
| Multi-tenancy | ✅ Works | `tenant_id` end to end; per-tenant indices, rule enablement and fair consume ordering |
| **Admin APIs** (console rebuild) | ✅ Works, opt-in (RBAC) | `/users`, `/webhooks` (redacted), `PUT /rules/{id}/enabled` (WS-4 picks it up on its next rule reload, every 5 s in the compose stack, no restart), `POST /inventory/assets`; admin only, CSRF, audited |
| Versioned REST API | ✅ Works | OpenAPI 3.1 (`contracts/triage-api.yaml`), bare or `/api/v1/...`; spec-versus-code drift is CI-tested |
| Outbound webhooks | ✅ Works, opt-in | HMAC-SHA256 signed; see [`docs/guides/webhooks.md`](docs/guides/webhooks.md) |
| Parser and rule plugins | ✅ Works | Entry-point packages, no fork needed; see [`docs/guides/plugin-development.md`](docs/guides/plugin-development.md) |
| Prometheus health panel with data | ✅ Works, opt-in (`observability` profile) | Proven live 2026-12-02 ([`docs/reports/live-verification-2026-12-02.md`](docs/reports/live-verification-2026-12-02.md) §4, `prom.mjs` 3/3 twice): the Operations panel lists the seven scrape targets, all up, with last-scrape age and per-target bus events/s. No CPU or memory: the services export no `process_*` metrics, so those columns stay hidden |
| **Hardened profile** (`make up-hardened`) | ✅ Works, opt-in; booted in CI on every PR | No open surface in the configuration check (`tools/check_open_surfaces.py`). CI job `hardened-boot`, a required check, boots it on fresh volumes and checks it from outside (`tools/hardened_live_check.py`): OpenSearch security, console login over a Caddy TLS edge, HTTP ingest token. The profile also runs OpenSearch on FENGARDE's own TLS CA, makes admins enrol TOTP (wrong codes count toward the login lockout), signs Dashboards cookies with their own key, refuses volumes that hold demo data, and has `make rotate-hardened` for secret rotation (tested against a fake stack, live runs by hand). Secrets come from `tools/hardened_env.py`: an owner-only file on Linux and Windows, no value starting with `-`. Not in CI: Dashboards login, the Grafana guard, Docker Desktop on Windows (recorded hand runs in [docs/guides/hardened-profile.md](docs/guides/hardened-profile.md)) |
| **Per-sender ingest tokens in the hardened profile** | ✅ Works, opt-in; checked in CI on every PR | `tools/hardened_env.py --add-sender <id>` issues a token and `--revoke-sender <id>` removes it. Only a one-shot renderer container holds the tokens: it writes ws1's tokens file (owner-only, mounted read-only) and refuses a bad list, which also stops `make up-hardened`. CI job `hardened-boot` issues two senders and checks the running stack: the tokens file and its mode, no token in ws1's environment, a sender's token accepted with its sender id indexed, shared-token events without one. Not in CI yet: revoking a sender on a running stack, and rotation by `make rotate-hardened` |
| Index retention (ISM) | ✅ Works (a decision for every index) | Every OpenSearch index WS-3 writes is matched by an ISM policy that `infra/provision.sh` installs, or listed as an exemption with its reason; a stale exemption fails the test (`tools/test_ism_coverage.py`, gate). Since S7b no index is exempt (next row) |
| Date-bucketed entities and incident graphs (S7b) | ✅ Works; the delete itself not yet exercised | `entities` and `incident-graphs` are day buckets by first-seen time with 365-day ISM policies, so they no longer grow without bound. One id stays one document: a record is updated where it lives, and moved to today's bucket when its own bucket nears retention. Tested without infrastructure (`services/ws3-indexer/test_canonical_bucketing.py`) and in the live OpenSearch CI job (policies attach to the buckets, lookup across buckets). Not exercised yet: the ISM delete itself, and moving pre-S7b flat indices, which keep no policy (steps in [docs/guides/sizing.md](docs/guides/sizing.md)). Next: a CI run that ages a bucket past retention |

**Validation**

| Capability | Status | Notes |
|---|---|---|
| AI-to-OT digital twin (`eval/twin/`) | ✅ Works | Offline harness (PLC simulator, attack scenario, oracle, negative controls); every number harness-measured, honest `null` where nothing exists to measure |
| Adversarial mutation validation (`eval/adversarial/`) | ✅ Works | Blocking mutation matrix (8 axes), curated corpus, and an advisory nightly LLM-composed adversary that never blocks CI |
| `eval/trend.jsonl` viewer | ✅ Works | Static render of the nightly detection-quality and twin scorecard history |
| **Release signature and provenance check** | ✅ Works (v0.13.0) | `.github/workflows/verify-release.yml` verifies a published release as a consumer would: cosign signatures on the source tarball and every service image, and the SLSA provenance, each pinned to this repository and the exact tag. It runs on demand for any tag, and on pull requests that edit it or the release workflow, where a self-test calls it the way the release workflow does, against the latest release. v0.13.0 was verified by a manual run (48035839289), because the automatic trigger after the tag push did not fire. The release workflow now calls the check as its last job; only that job's own conditions are untested until the next tag. The commands are in [SECURITY.md](SECURITY.md); checking an exported evidence package offline is the `fengarde-verify` row in [Try it](#try-it) |

**Not done**

| Capability | Status | Notes |
|---|---|---|
| SNMP, NetFlow, custom-JSON, proxy parsers | 🚧 Planned | SNMP/NetFlow read mock files today; [good first issue](CONTRIBUTING.md) |
| TLS syslog (RFC 5425), RFC 5424 | 🚧 Planned | Plaintext TCP syslog (RFC 6587 framing, port 5515, unauthenticated) ships and is gate-tested, see [docs/guides/syslog-tcp.md](docs/guides/syslog-tcp.md); TLS is planned. UDP is RFC 3164 only; RFC 5424 on the live listener is not verified |
| S7/PROFINET parser | 🚧 Deferred | No fixed vocabulary to parse: S7-1200/1500 messages are defined in each PLC program (LSyslog library, Siemens doc 51929235). Siemens network components are covered instead: SCALANCE and RUGGEDCOM RX1400 by the `siemens_netsyslog` parser, RUGGEDCOM ROS switches by the `ruggedcom_ros` parser (both tested on synthetic lines written from Siemens documents, not on a real device) |

> **No AI required.** The pipeline produces real alerts with zero infra and no LLM;
> Ollama triage is an optional layer that degrades gracefully to a stub.

---

## Architecture

```
WS-1 Collectors ─raw.events─▶ WS-2 Normalization ─normalized.events─┬─▶ WS-3 Indexer ─▶ OpenSearch
   (Cisco ASA / AD /          (parsers → OCSF)                      └─▶ WS-4 Detection ─scored.events─▶ WS-3
    VMware / Linux SSH)                                                  │  alerts ─▶ WS-3, WS-8, WS-9
   ─assets.updates─▶ WS-6 Inventory (IP/MAC) ─raw.events─▶ (new device -> WS-2, feedback loop)
                                                                          └─ai.requests─▶ WS-5 AI (real local
                                                                                Ollama triage, stub fallback)
                                                                                ─ai.results/alerts─▶ WS-3
WS-8 Correlation ◀─alerts (2nd consumer group)── multi-tactic entity tracks ─incidents─▶ WS-3
                    └─ incident.graph (typed causal DAG, v2) ─▶ WS-3 (persists + serves; dashboard renders it)
WS-9 Resolver ◀─alerts (3rd consumer group, entity extraction)── entity.updates ─▶ WS-3 (persists + serves `GET /entities/{id}`)
WS-7 Dashboard ◀── HTTP only (nginx → WS-3's triage/report/rules/incidents/entities/evidence API + WS-6's inventory API), never the bus
```

The **only** coupling between backend services is the message bus — no
service calls another's code or API directly. Everything else is a frozen
contract under [`contracts/`](contracts/). All source-format heterogeneity is
absorbed at the edge (one parser per source in WS-2); the interior of the
system handles a single schema (OCSF). WS-7 is the one exception by
necessity: a browser UI, so it reaches WS-3/WS-6 over HTTP via nginx — it
never touches the bus, and no backend service depends on it.

| WS | Service | Role |
|----|---------|------|
| 1 | `services/ws1-collectors` | Collect logs → `raw.events` |
| 2 | `services/ws2-normalization` | Parsers → validated OCSF events (23 parsers) |
| 3 | `services/ws3-indexer` | Routing + OpenSearch indexing; entity/incident-graph/evidence read routes |
| 4 | `services/ws4-detection` | Correlation rules + scoring + windowing (60 rules) |
| 5 | `services/ws5-ai` | Triage — real local-LLM (Ollama), stub fallback, bounded concurrency |
| 6 | `services/ws6-inventory` | IP/MAC inventory API (SQLite); stores sector and type; thread-safe reads |
| 7 | `services/ws7-dashboard` | Console (React); a static demo build for the project page |
| 8 | `services/ws8-correlation` | Cross-alert correlation + causal incident graph |
| 9 | `services/ws9-resolver` | Deterministic entity resolution (`entity.updates`) |

For current status and the forward roadmap, see **[SSOT.md](SSOT.md)** (read that first).
For historical design context: [`docs/archive/PHASE0_README.md`](docs/archive/PHASE0_README.md).

---

## Performance

Measured 2026-10-28 on one laptop (Intel i5-8365U, 4C/8T, 15 GB, Windows 11,
Docker Desktop 8 vCPU / 7.9 GB), shared with other running Docker projects.
Full method, tables, raw outputs and limits: **[`benchmark/loadtest.md`](benchmark/loadtest.md)**.

```sh
python tools/fengarde_loadtest.py --repeat 3 --max-events 20000   # zero-infra, no Docker
python tools/fengarde_bench.py --events 20000 --mixed             # older one-shot batch baseline
```

| Zero-infra (measured 2026-10-28 on the 46-rule build, in-memory bus, realistic mix, median of 3; not re-measured on the 60-rule set) | Value |
|---|---|
| WS-2 normalize, events/s (p50 / p95 per event) | ~2,100 (0.34 ms / 1.1 ms) |
| WS-4 detect, events/s (p50 / p95 per event) | ~4,500 (0.08 ms / 0.6 ms) |
| End to end, paced: highest rate sustained | 500 events/s (p50 3.5 ms, p95 22 ms); 1,000 events/s was not sustained |
| End to end, unpaced ceiling | ~1,160 events/s (range 870-1,460) |
| Alert-heavy stress mix (~1.3 alerts per event), unpaced ceiling | ~250 events/s |
| Peak resident memory, 20,000 events | <100 MB |

These are CPU-bound single-process ceilings for this host (no Redis or OpenSearch
I/O). The previous rows (~985 / ~2,500 events/s, ~114 MB) did not reproduce and
are retired.

```sh
# live stack: isolated compose project, procedure in benchmark/loadtest.md
python tools/fengarde_loadtest_live.py --rates 25 50 75 100 150 200 --step-s 60 --out benchmark/raw/live-ramp
```

| Live stack (Redis streams + OpenSearch) | Held for 12 min | Falls behind | Limiting stage |
|---|---|---|---|
| Original: ws3 writes one document per HTTP request | 20 events/s | ~25 events/s | `ws3-indexer` (~50 docs/s per OpenSearch single PUT vs ~4,700 via `_bulk`) |
| + ws3 bulk writes, 1 WS-4 replica | 60 events/s (alert backlog drifted up) | ~100 events/s | WS-4 consume path: Redis window-counter round trips (~78% of its per-event time) |
| + batched alert writes, **3 WS-4 replicas** | **100 events/s, alert backlog flat** | not found; 200 events/s kept pace, 300-400 inconclusive (neighbour load) | not reached |
| + single-EVALSHA window ops, capped alert evidence, **1 WS-4 replica** | 150 events/s (lag flat 6 of 12 min, then grew on a busier host) | ~170-215 events/s; 3 replicas kept pace at 300 | WS-2 / Redis near 190-255 events/s with 3 replicas (contended host) |
| + one pipelined Redis call per event for all window ops, WS-4 x3, WS-2 x1 / x2 | (ramps only) | 1 WS-2 replica: keeps pace at 400, behind at 500 (394/s); 2 WS-2 replicas: keeps pace at 500 | Redis (78-88% of a core at 500 events/s), not run above 500; host not verified idle |
| same, 300-800 events/s run (host CPU mean 78%: **contended**), WS-2 x2, WS-4 x3 | **500 events/s for 12 min on the event path, no loss; WS-8 falls behind (lag +1,150/min)** | WS-4 x1: ~330-350 events/s; x3: between 500 and 600 | Redis (94% of a core at 500), WS-8 on `alerts` |

`index_failed` on the OpenSearch node counted create-only 409 conflicts (by
design, not failures); evidence in `benchmark/loadtest.md` section 3c. Scaling
WS-4 is `docker compose up -d --scale ws4-detection=3` (the window counter is
global in Redis for exactly this); it trades strict per-source event order for
throughput.

**CI runner envelope (not server hardware).** The same live harness on a GitHub-hosted
4-vCPU runner (`.github/workflows/capacity-envelope.yml`, started by hand; two runs on
2026-12-03, [`benchmark/loadtest.md`](benchmark/loadtest.md) section 8): one run held its
whole 100-800 events/s ramp, the other held through 1,200 events/s and fell behind at
1,600 (WS-4 x3 first). A 12-minute soak at 500 events/s held on both, with the WS-8
backlog flat. A shared virtual machine, so these are runner numbers, not a server envelope.

**This is a laptop-scale result, not SIEM-scale.** One laptop shared with other
Docker projects, one replica per service, 512 MB OpenSearch heap. The live stack
holds on the order of 100 events/s with three WS-4 replicas (tested for 12
minutes), not thousands. Nothing above 400 events/s offered, no multi-node
OpenSearch, ran under other Docker projects' load, and nothing longer than 12
minutes was tested. The older `tools/fengarde_bench_live.py` (~43.9 events/s,
5,000-event drain, pre-bulk) remains a manual one-shot.

**Next:** re-measure the live stack on an idle host with the current rule set,
with this table and the prose above in agreement (the exit of register row
`perf-live` in [CLAIMS.md](docs/CLAIMS.md)), then record a run on server hardware.

---

## Evaluation & detection quality

"A rule passes CI" and "a rule actually fires on real attack traffic" are
different claims — this repo keeps them separate across three eval lanes
under `eval/`:

| Command | What it proves | Needs |
|---|---|---|
| `make attack-scorecard` | Declared MITRE ATT&CK/ATT&CK-ICS/ATLAS coverage, an empirical check that every tagged rule fires on its own real producer fixture, and a boundary check that stateful rules stay silent under-threshold/past-window — three distinct claims | Zero infra |
| `make eval-detection` | Independent-oracle replay: real Windows Security/Sysmon attack corpora (EVTX-ATTACK-SAMPLES, splunk/attack_data) through the live pipeline, checked against a ground truth computed separately from the engine's own logic. See [`eval/detection_accuracy/README.md`](eval/detection_accuracy/README.md) for licensing/setup (both corpora are third-party, not vendored) | Real datasets fetched separately |
| `make nis2-demo` | A real alert becomes a structurally-compliant NIS2 draft, across 12 synthetic scenarios × 3 stages × 2 languages | Zero infra |
| `python tools/detection_quality_eval.py` | Precision/recall/F1 regression trip-wire against a small hand-labeled corpus, including adversarial labels that keep it honest — engine-vs-labels agreement, not a real-world quality bar | Zero infra |

`attack-scorecard`, the report-generator eval, and the detection-quality
canary all run in `run_all_tests.sh`; `eval-detection` is dataset-gated so
it's excluded from the zero-infra gate, but it's the harness that has
actually caught real false negatives in shipped rules.

---

## Contributing

The fastest way to contribute is to **add a parser** — no Docker or OpenSearch needed:

```sh
cd services/ws2-normalization && python test_contract.py
```

See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the contribution workflow and
**[docs/guides/adding-a-parser.md](docs/guides/adding-a-parser.md)** for a step-by-step walkthrough
(copy `linux_ssh.py`, make three small edits, verify). The parsers marked
🚧 Planned above are the obvious first PRs — or propose a new detection rule via the
[rule request template](.github/ISSUE_TEMPLATE/rule_request.md).

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

Monitoring AI agents/MCP servers? See **[docs/guides/agent-monitoring.md](docs/guides/agent-monitoring.md)**.

Running FENGARDE for multiple customers as an MSSP? See
**[docs/guides/mssp-quickstart.md](docs/guides/mssp-quickstart.md)** — and the
**[partner registration](https://github.com/supermhel/fengarde/issues/new?template=mssp_partner_registration.md)**
if you'd like to be listed.

---

## Security

FENGARDE services are designed for a **localhost / Docker-Compose network only**
and are **not** hardened for internet exposure. `make up` and the zero-infra
paths are the **demo profile**: authentication off (`FENGARDE_API_KEY`, RBAC,
Redis `AUTH`), OpenSearch security off, Grafana `admin`/`admin`. For anything
that is not a demo, use the **hardened profile** (`make up-hardened`,
**[docs/guides/hardened-profile.md](docs/guides/hardened-profile.md)**): TLS at a Caddy edge,
console login (RBAC), OpenSearch and Dashboards security on, prod start-up gate.
The hardened profile has no open surface in the configuration check
(`tools/check_open_surfaces.py`); it was booted by hand on 2026-12-02, twice (results in
the doc), and CI boots it on every PR (Linux, job `hardened-boot`, checked from
outside by `tools/hardened_live_check.py`). The
RBAC session store is single-process, not yet HA (see `SSOT.md` §2). The
detection engine executes rule files — only run rules you trust.
See **[SECURITY.md](SECURITY.md)** for the full threat boundary and how to
report a vulnerability.

---

## Open core — what's free, what's paid

**This repository is free and open source forever, under Apache-2.0.**
Everything in it — the pipeline, every parser, every detection rule, the
dashboard, the triage API, the generic and NIS2 report templates — is the
complete product, not a crippled trial.

There is a separate, closed companion product, **FENGARDE-Sec**: a paid
layer for regulated deployments (legally-validated report content and
model-assisted compliance tooling). It plugs in only through one frozen,
documented seam — the report-backend contract in
[`contracts/reporting.md`](contracts/reporting.md) (`REPORT_BACKEND=http`).
Nothing in this repo requires it, phones home to it, or degrades without it.
New capability that fits the seam ships here, open; only the regulated/legal
content layer is paid.

---

## License

FENGARDE is licensed under the **Apache License 2.0**. See [LICENSE](LICENSE).
