<p align="center"><img src="docs/img/logo.svg" alt="FENGARDE" width="84"></p>

<h1 align="center">FENGARDE</h1>

<p align="center"><a href="https://www.bestpractices.dev/projects/14443"><img src="https://www.bestpractices.dev/projects/14443/badge" alt="OpenSSF Best Practices"></a></p>

<p align="center"><b>Security evidence pipeline for IT, OT and AI agents.</b><br>
An open-source SIEM alternative that keeps going after the alert: raw logs to an incident with a hash-chained
evidence package and a draft NIS2 notification (NIS2: the EU directive on network and information
security).</p>

<p align="center">
<a href="https://supermhel.github.io/fengarde/"><b>Project page and live demo</b></a> ·
<a href="#try-it">Try it</a> ·
<a href="#quickstart">Quickstart</a> ·
<a href="#what-is-real">What is real</a> ·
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

> Badges reflect the latest real run on `main`, not a promise. Every Scorecard check below 10, and every gap
> against OpenSSF Baseline levels 1 and 2 (neither is fully met yet), is listed with its path to yes or the
> reason it is accepted, in [docs/security/openssf-baseline-gap.md](docs/security/openssf-baseline-gap.md)
> (dated snapshot).

**FENGARDE connects security telemetry across IT, AI and OT to show what happened, who or what acted, what was
affected, how the events relate, and what evidence supports the conclusion.**

Built for the European industrial Mittelstand: open source, self-hosted, Apache-2.0, with a draft NIS2
incident-notification path, a deterministic German/English report generator, opt-in
RBAC/MFA/audit-log/multi-tenancy for MSP-style deployments, an opt-in HA profile (live-kill-tested, not just
wired), and AI triage that never leaves your network.

Logs are collected, normalized to one schema ([OCSF](https://schema.ocsf.io/); the events name OCSF 1.10.0 but do not yet
validate against it, see the FENGARDE mapping in [`contracts/ocsf-classes.md`](contracts/ocsf-classes.md#fengarde-mapping-deviations)),
run through correlation rules over a sliding window, grouped into incidents with a typed graph and a hash-chained evidence package, and
indexed in OpenSearch. Every service is independent and talks to the rest only through a message bus, so any
piece can be scaled or replaced without rewriting the others.

Where it stands against a SIEM: it does the same job (collect, normalize, correlate, alert, index, show it in
a console) and then carries on to the incident, its evidence and the notification draft. Throughput is
measured at laptop scale, not yet on server hardware, and the detection content is the 60 rules this repo
ships, not a vendor library of hundreds. Next for throughput: a re-measure on an idle host with the current
rules, then a run on server hardware (see the "Next" line under
[Performance](docs/guides/sizing.md#performance-summary) and row `perf-live` in [CLAIMS.md](docs/CLAIMS.md)).
Next for rules: more of them, each with a sample log that makes it fire; CI already checks that every
MITRE-tagged rule fires on its own sample (`eval/attack/fire_check.py`).

## Why FENGARDE

- **OCSF-native, not retrofitted.** Every source normalizes to the same open schema from day one (the events name OCSF 1.10.0
  but do not yet validate against it; the FENGARDE mapping is in
  [`contracts/ocsf-classes.md`](contracts/ocsf-classes.md#fengarde-mapping-deviations)), so one rule
  covers every source that emits the event: an SSH login, a Windows login and an Active Directory login are
  one brute-force detection, not three. No vendor log-format lock-in.
- **OT and IT in one pipeline.** OPC UA and Modbus/TCP normalize into the same schema as Active Directory,
  Windows and your firewall, so the plant floor runs through the same detection engine, console and report
  path as the office network, not a second toolchain.
- **AI triage that never leaves your network.** Local Ollama when `OLLAMA_URL` is set; otherwise a labelled
  deterministic stub. Alert data is never piped through a third-party LLM API, and the console names which
  engine actually ran. Verdict quality is poor in the three models measured (`qwen2.5:3b` 1 of 54 labelled
  alerts correct, `qwen2.5:7b` 7 of 54, mostly `suspicious` answers; `llama3.1:8b` 7 and 9 of 54 in two runs
  (production / `--direct`), calling most real attacks benign); see
  [`eval/llm_triage/RESULTS.md`](eval/llm_triage/RESULTS.md). **AI triage is a seam, not a feature** until a
  model clears the stated bar (defined in `eval/llm_triage/README.md`, § The bar): on the committed 54-case
  evaluation it must beat BOTH the always-malicious baseline AND the score-driven stub in accuracy, keep
  abstain under 20 % and error under 5 %, and carry 0 % stub share when measured `--direct`. Until then the
  console and the alert report name the engine (`stub` vs `ollama/<model>`) on every verdict so nothing is
  silently attributed to a model that did not run.
- **Evidence, not just alerts.** Incidents carry a typed graph and a Merkle hash-chain evidence package that
  the API verifies before serving it. Links are *causal* only where an id the source itself assigned backs
  them: Sysmon process trees (ProcessGuid) and Suricata/Zeek flows within one sensor, and only when the sender
  is identified by its own ingest token, never by its address (ADR-012 amendment S2, proposed; or, opt-in, by
  a client certificate ws1 verified itself, gate-tested only). Measured on synthetic, builder-authored data
  (61 of 61 links; a shuffled-key control collapses it); keyed coverage is 161 of 297 attack alerts (~54%),
  143 (~48%) with a key ws8 can link (17 of them an agent key the agent declares, never causal); no real
  capture yet. Everything else is entity- or time-linked, not causal (see SSOT.md).
- **Honest status.** What is proven, what is claimed and what is stubbed is written down in [SSOT.md](SSOT.md)
  and enforced by tests; this README only summarizes it.

> **OpenSearch, not Elastic:** no license asterisk on the storage engine
> ([ADR 003](docs/design/adr/003-opensearch-not-elasticsearch.md)). Worth knowing, but not a differentiator
> against Wazuh (its indexer is an OpenSearch fork too).

## Try it

| Way | Needs | What you get |
|---|---|---|
| **`pip install -e .` then `fengarde-demo`** (in a venv, see Quickstart) | Python 3.11+ and a clone; installs only PyYAML | One command, a few seconds: 32 raw log lines (**synthetic**, written by the script: a Cisco ASA port scan and an SSH brute force from one IP) become OCSF events, two alerts, one WS-8 incident (two MITRE tactics), a hash-chained evidence package that is built and then verified, and a German and an English NIS2 incident draft. AI triage is the offline **stub**; no model runs. No Docker, Redis or OpenSearch. A test fails if any stage is skipped ([`tools/fengarde_demo.py`](tools/fengarde_demo.py)). |
| **[The project page](https://supermhel.github.io/fengarde/)** | A browser | The real console on a *recording* of a lab run with two replays (a recorded attack and a generated AI-to-OT chain), pages for technical evaluators, Mittelstand IT/OT and MSSPs, every claim with its register status, the architecture, the rule list generated from the rule files (all 60 rules the repo ships today) and four recorded walkthroughs. Static; writes stay in your browser ([`docs/guides/console-demo.md`](docs/guides/console-demo.md) says exactly what is real). |
| **`fengarde-verify FILE`** (installed with the line above) | Python 3.11+ and a clone | Checks an exported evidence package offline: every block hash, link and the chain head recompute, or it names the block that does not. **Internal consistency only, not proof the stored data is unchanged since ingest** (nothing is signed or anchored yet), and the top-level metadata (`tenant_id`, `built_at_ms`, `provenance`, ...) is not hashed at all. See [Checking an evidence package offline](docs/guides/reproduce.md#checking-an-evidence-package-offline). |
| **`make e2e`** | Python 3 | SSH brute-force to a real alert, idempotent under replay. No Docker, Redis or OpenSearch. |
| **`make demo`** | Docker | The full live stack; a real brute-force alert appears in the console within about a minute. |

Ran one of these? Tell us how it went, **failed runs included**: [TESTING.md](docs/guides/testing.md) lists
the paths and the [run report](https://github.com/supermhel/fengarde/issues/new?template=run_report.yml)
template asks for OS, Python, Docker or not, and what happened.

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

Debian/Ubuntu: `sudo apt install python3-venv` before `python3 -m venv`. macOS: use a Python 3.11+ from
Homebrew or python.org; the one from Apple's command-line tools can be older than the 3.11 that
`pip install -e .` requires.

**What you're seeing:** 10 failed logins from one IP within 60 seconds (SSH `Failed password` or Windows
`EventID 4625` — both normalize to the same OCSF Authentication event) trip
[`common_bruteforce.yml`](contracts/rules/common_bruteforce.yml) (`threshold: 10`, `window_seconds: 60`,
grouped by source IP), and the alert lands in the dashboard's alert list, idempotent under redelivery.

Needs Docker with ≥4 GB RAM; on Linux/WSL2 OpenSearch also needs `vm.max_map_count` raised first
(`make preflight` checks both and prints the fix). Prerequisites, the other `make` targets (`make test`,
`make up-hardened`, `make ha-up`, ...), Windows without `make`, the published ports and a tour of the
console's views are in **[docs/guides/running-the-stack.md](docs/guides/running-the-stack.md)**.

## What is real

Summary of `main` (last tagged release: `v0.13.0`). The itemized history is [CHANGELOG.md](CHANGELOG.md); the
authoritative, continuously updated status is [SSOT.md](SSOT.md). If they disagree with this table, SSOT wins.
Measured, externally-usable detection numbers (macro-F1, per-rule TP/FP/FN/TN, twin scorecard, with units,
methodology and the honest limits): **[`benchmark/`](benchmark/)**.

Every capability row, "Why FENGARDE" bullet, callout and "Try it" row below has a row in
**[CLAIMS.md](docs/CLAIMS.md)** with its status, evidence and exit condition (generated from
[`docs/claims.yml`](docs/claims.yml)); CI fails when one of those has no row or its wording changes without
the register, and checks the performance and evaluation claims the same way on the pages they moved to. Prose
elsewhere (the tagline, quickstart timings, the architecture text) is not enforced row by row. To rerun the
checks yourself and read the limits, see **[REPRODUCE.md](docs/guides/reproduce.md)**. Rows marked **(console
rebuild)** came with [PR #100](https://github.com/supermhel/fengarde/pull/100), released in v0.11.0.

**Pipeline and detection**

| Capability | Status | Notes |
|---|---|---|
| Detection pipeline (collect, normalize, detect, index, console) | ✅ Works | End-to-end since v0.1 |
| **Parsers (23)** | ✅ Works | Cisco ASA, Active Directory, VMware vSphere, Linux SSH, generic syslog, Windows Event Log, DB audit, MCP/AI-agent tool-call audit, OPC UA/OT audit, n8n audit, DNS query log, Kubernetes audit, CEF, AWS CloudTrail, Sysmon, Modbus/TCP anomaly detector, inventory-diff OT device detector, mail gateway, M365 audit, Suricata EVE JSON, Zeek JSON logs (these two read the logs of a sensor you run; FENGARDE captures no packets), Siemens SCALANCE and RUGGEDCOM RX1400 network-component security syslog (written from Siemens doc 109805218 V1.0; reached through the ws1 syslog listener, where WS-2 claims a SCALANCE line only on facility local0 with a documented interface word, not over HTTP ingest; tested on synthetic lines only, no device capture yet), Siemens RUGGEDCOM ROS switch security syslog (logon, logoff, failed logon, password change and account delete, written from the ROS v5.5 Configuration Manual C79000-G8976-1472-01; ws1 syslog listener only, not HTTP ingest; tested on synthetic lines only, no device capture yet); all to OCSF: the events name OCSF 1.10.0 but do not yet validate against it (FENGARDE mapping and gaps in `contracts/ocsf-classes.md`) |
| **Live syslog routing** (console rebuild) | ✅ Works | A forwarded sshd, Cisco ASA or CEF line (also behind a syslog header) reaches its own parser, not the generic one; proven by a real UDP burst that raised the brute-force alarm |
| **Detection rules (60)** | ✅ Works (53 stable; 7 experimental: `common_impossible_travel` (cannot fire on production traffic until a deployment supplies real egress prefixes or a GeoIP resolver), `common_credential_stuffing_sustained`, `ot_opcua_write_unauthorized_node`, `common_large_outbound_flow` and `ot_write_unlisted_source` (these two ship with an empty allowlist; the latter is off by default), `ot_netdevice_failed_logon_burst` and `ot_netdevice_default_credential_logon` (their producer lines are synthetic, written from the Siemens documents; no device capture. The first also counts RUGGEDCOM ROS failed logons. Both fire end to end from the ws1 syslog listener in a zero-infra test. The second flags a login by the device's default account, which Siemens calls a hint that the default setup may be unchanged, not proof the factory password works). 57 of the 60 rules carry a MITRE tag. Counted from `contracts/rules/*.yml` on 2026-12-08. Four rules (`common_large_outbound_flow`, `ot_write_unlisted_source` and the two `ot_netdevice_*` rules) are named in no twin storyline oracle: they are proven by unit tests and fire checks only. The Sysmon process-creation rules and the Suricata/Zeek flow rules rest on hand-written or derived producer fixtures, not on a real sensor capture) | Brute-force, port-scan, lateral movement, password spray, privileged-group grant, after-hours admin, impossible travel, bank DB privilege escalation, mass VM delete, AI-agent rules (credential files, tool-call burst, prompt injection, destructive command, non-allowlisted egress), OT rules (write outside maintenance, new engineering connection, config change, Modbus unauthorized write, new device on segment), n8n, DNS exfiltration, privileged container, cloud root login, mass DB read, rapid account churn, beaconing, Sysmon process-creation command lines (encoded PowerShell, LSASS dump, log clear, shadow-copy delete and others), Suricata/Zeek flow records (high-severity IDS alert, large outbound flow, OT write from an unlisted source), Siemens network devices (failed-login burst per device, default-account logon). The full list is on the [project page](https://supermhel.github.io/fengarde/) |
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
| Evidence sealing (ADR-013) | ⚠️ Sealed at ingest and cited by evidence packages (gate-tested, not run live) | The hash and Merkle library (`services/shared/sealing.py`: RFC 9162 tree hash, inclusion and consistency proofs, checked against the Certificate Transparency reference roots) and the `ws10-sealer` service (a per-tenant append-only log, Ed25519-signed checkpoints, nothing signed for a log before it is verified in full, tenants limited to an allow-list) are gate-tested, and ws3 publishes a leaf for every event and alert it stores and indexes the signed checkpoints and receipts (WP-3). On the memory bus the gate runs ws3 to ws10 and back: every stored event and alert has a receipt and a signed checkpoint whose inclusion proof verifies, an analyst's triage does not change that, and a document changed in the store afterwards to content no sealed version had has no receipt. A receipt shows the content was sealed at some point, not that it is the newest version: a rollback to an earlier sealed version (the normalized copy of a scored event, an earlier emission of an alert) still has one, and the verifier reports it as superseded. The sealer keeps its tree on disk, so its memory stays flat as the log grows (gate-tested). Evidence package v2 (WP-4) gives each sealed alert and event block an inclusion proof against a signed checkpoint, and `fengarde-verify --trusted-key HEX` checks the signature against the pinned key and every proof offline: an alert or event changed in the store after sealing fails. Only blocks the package marks sealed are covered: incident and graph blocks are listed, not verified, and with a pinned key blocks stored before sealing (unsealed) and leaves after the last checkpoint (pending) fail unless `--allow-unsealed` is given; a v1 package fails with a pinned key. Since ADR-013 Amendment 1 (package v3) each checkpoint also signs a per-document map, so a sealed block is proven the newest version as of that checkpoint: a rollback reads superseded (exit 3) even with the newer receipt deleted from the store, a superseded block relabelled sealed in the file fails, and a document changed together with all its receipts deleted reads mismatch (409, fails). Documents sealed before the map existed are proven newest only after the opt-in, gap-free catch-up (`services/ws3-indexer/seal_catchup.py`); until then, and for any v2 package, a pinned key fails them unless `--allow-unsealed` is given. The map file grows by path copies, so compaction is the next step (measured in ADR-013). Not run on a live stack yet. The log is local, not write-once: it detects changes made through OpenSearch, not by the host admin. Next: consistency proofs against a later checkpoint, a signed key revocation list, raw-record leaves (WP-5) and write-once storage (WP-6) |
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

> **No AI required.** The pipeline produces real alerts with zero infra and no LLM; Ollama triage is an
> optional layer that degrades gracefully to a stub.

## Architecture

Services WS-1 to WS-9 (collect, normalize to OCSF, index, detect, AI triage, inventory, console, correlate,
entities), plus `ws10-sealer` for evidence sealing. The **only** coupling between backend services is the
message bus; every source format is absorbed at the edge (one parser per source in WS-2), so the interior
handles a single schema (OCSF). The console (WS-7) reaches WS-3/WS-6 over HTTP via nginx and never touches the
bus. The full diagram with bus topics, and each service's role:
**[docs/design/architecture.md](docs/design/architecture.md)**. Current status and roadmap:
**[SSOT.md](SSOT.md)** (read that first).

## Contributing

The fastest way to contribute is to **add a parser**, no Docker or OpenSearch needed
(`cd services/ws2-normalization && python test_contract.py`). See **[CONTRIBUTING.md](CONTRIBUTING.md)** and
**[docs/guides/adding-a-parser.md](docs/guides/adding-a-parser.md)** (copy `linux_ssh.py`, make three small
edits, verify). The parsers marked 🚧 Planned above are the obvious first PRs, or propose a new detection rule
via the [rule request template](.github/ISSUE_TEMPLATE/rule_request.md). Participation is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md) and [GOVERNANCE.md](GOVERNANCE.md).

## Security

FENGARDE services are designed for a **localhost / Docker-Compose network only** and are **not** hardened for
internet exposure. `make up` and the zero-infra paths are the **demo profile**: authentication off
(`FENGARDE_API_KEY`, RBAC, Redis `AUTH`), OpenSearch security off, Grafana `admin`/`admin`. For anything that
is not a demo, use the **hardened profile** (`make up-hardened`,
**[docs/guides/hardened-profile.md](docs/guides/hardened-profile.md)**): TLS at a Caddy edge, console login
(RBAC), OpenSearch and Dashboards security on, prod start-up gate. The hardened profile has no open surface in
the configuration check (`tools/check_open_surfaces.py`); it was booted by hand on 2026-12-02, twice, and CI
boots it on every PR (job `hardened-boot`). The RBAC session store is single-process, not yet HA. The
detection engine executes rule files — only run rules you trust. Threat boundary and how to report a
vulnerability: **[SECURITY.md](SECURITY.md)**.

## Open core — what's free, what's paid

**This repository is free and open source forever, under Apache-2.0.** Everything in it — the pipeline, every
parser, every detection rule, the dashboard, the triage API, the generic and NIS2 report templates — is the
complete product, not a crippled trial. A separate, closed companion product, **FENGARDE-Sec** (a paid layer
for regulated deployments: legally-validated report content and model-assisted compliance tooling), plugs in
only through one frozen, documented seam, the report-backend contract in
[`contracts/reporting.md`](contracts/reporting.md) (`REPORT_BACKEND=http`). Nothing in this repo requires it,
phones home to it, or degrades without it. New capability that fits the seam ships here, open; only the
regulated/legal content layer is paid.

## Links

| Topic | Pages |
|---|---|
| Status | [SSOT.md](SSOT.md) (read first), [claim register](docs/CLAIMS.md), [CHANGELOG.md](CHANGELOG.md), [OpenSSF Baseline gaps](docs/security/openssf-baseline-gap.md) |
| Run it | [Running the stack](docs/guides/running-the-stack.md) (prerequisites, `make` targets, Windows without `make`, ports, the console), [hardened profile](docs/guides/hardened-profile.md), [homelab](docs/guides/homelab.md), [sizing and retention](docs/guides/sizing.md), [upgrade](docs/guides/upgrade.md), [sending your logs](docs/guides/shipping/README.md) |
| Check it | [Reproduce the results](docs/guides/reproduce.md), [performance](docs/guides/sizing.md#performance-summary), [evaluation lanes](docs/guides/detection-quality.md#evaluation--detection-quality), [testing and run reports](docs/guides/testing.md), [console demo: what is real](docs/guides/console-demo.md) |
| Design and extend | [Architecture](docs/design/architecture.md), [ADRs](docs/design/adr/README.md), [bus topics](contracts/bus-topics.md), [parser and rule plugins](docs/guides/plugin-development.md), [webhooks](docs/guides/webhooks.md) |
| Monitoring AI agents/MCP servers | [docs/guides/agent-monitoring.md](docs/guides/agent-monitoring.md) |
| Running FENGARDE for multiple customers as an MSSP | [docs/guides/mssp-quickstart.md](docs/guides/mssp-quickstart.md), and the [partner registration](https://github.com/supermhel/fengarde/issues/new?template=mssp_partner_registration.md) if you'd like to be listed |

## License

FENGARDE is licensed under the **Apache License 2.0**. See [LICENSE](LICENSE).
