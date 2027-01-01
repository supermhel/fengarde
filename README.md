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
wired), and an optional AI triage helper that never leaves your network and whose quality is not proven.

Logs are collected, normalized to one schema ([OCSF](https://schema.ocsf.io/); the events name OCSF 1.10.0 but do not yet
validate against it, see the FENGARDE mapping in [`contracts/ocsf-classes.md`](contracts/ocsf-classes.md#fengarde-mapping-deviations)),
run through correlation rules over a sliding window, grouped into incidents with a typed graph and a hash-chained evidence package, and
indexed in OpenSearch. Every service is independent and talks to the rest only through a message bus, so any
piece can be scaled or replaced without rewriting the others.

Where it stands against a SIEM: it does the same job (collect, normalize, correlate, alert, index, show it in
a console) and then carries on to the incident, its evidence and the notification draft. Throughput is
measured at laptop scale, not yet on server hardware, and the detection content is the 60 rules this repo
ships, not a vendor library of hundreds. Next for throughput: a run on server hardware (see the "Next" line under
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
- **AI triage that never leaves your network.** An optional helper: local Ollama when `OLLAMA_URL` is set;
  otherwise a labelled deterministic stub. Alert data is never piped through a third-party LLM API, and the
  console names which engine actually ran. **Its quality is not proven: all four models measured, from 3B to
  14B, miss the bar.** Of 54 labelled alerts `qwen2.5:3b` got 1 right, `qwen2.5:7b` 7, `llama3.1:8b` 7 and 9
  and `qwen2.5:14b` 5 and 6 (two passes: production / `--direct`). The stub gets 13, always answering malicious
  gets 44. `qwen2.5:14b` abstained on 46 of the 54 (`--direct`); `llama3.1:8b` called most real attacks benign.
  See [`eval/llm_triage/RESULTS.md`](eval/llm_triage/RESULTS.md). **AI triage is a seam, not a feature** until a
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
  (61 of 61 links; a shuffled-key control collapses it) and, for Sysmon and Zeek, on recordings from our own lab
  and cloud lab (not independent, made-up attacks, sender token set by the grader): 82 of 82 process links
  (Sysmon) and 36 of 36 network links (Zeek). Suricata links are drawn too, but no counted real recording backs
  them. On the recordings 102 of 222 Windows alerts (45.9 %) carry a process key and 222 of 222 Zeek alerts a flow
  key; on the synthetic data keyed coverage is 161 of 299 attack alerts (~54%), 143 (~48%) with a key ws8 can link
  (17 of them an agent key the agent declares, never causal). Everything else is entity- or time-linked, not
  causal (see SSOT.md).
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
| **`fengarde-verify FILE`** (installed with the line above) | Python 3.11+ and a clone | Checks an exported evidence package offline: every block hash, link and the chain head recompute, or it names the block that does not. **Internal consistency only, not proof the stored data is unchanged since ingest**, unless you give `--trusted-key` and the package carries seals from a running stack: then the signature and each sealed alert and event block are checked too. In an old v1 package the top-level metadata (`tenant_id`, `built_at_ms`, `provenance`, ...) is not hashed at all. See [Checking an evidence package offline](docs/guides/reproduce.md#checking-an-evidence-package-offline). |
| **`make e2e`** | Python 3 with PyYAML | SSH brute-force to a real alert, idempotent under replay. No Docker, Redis or OpenSearch. |
| **`make demo`** | Docker | The full live stack. With the images built and the machine not overloaded, a real brute-force alert was on a console page opened once it existed 42 to 61 seconds after the start of the demo on a quiet Windows laptop and 20 to 22 seconds after it on a cloud machine; on a page that was already open it took 47 to 68 and 20 to 31 seconds. One of 18 starts on the cloud machine took 51 seconds ([first start, busy machine, conditions](docs/guides/running-the-stack.md#how-long-the-demo-takes)). |

Ran one of these? Tell us how it went, **failed runs included**: [TESTING.md](docs/guides/testing.md) lists
the paths and the [run report](https://github.com/supermhel/fengarde/issues/new?template=run_report.yml)
template asks for OS, Python, Docker or not, and what happened.

## Quickstart

```sh
git clone https://github.com/supermhel/fengarde.git && cd fengarde
make preflight   # doctor: checks vm.max_map_count, Docker RAM, free ports
make demo        # docker compose up -- a real SSH brute-force alert appears in the
                 # console, no manual step (how long: see the table above)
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

Summary of `main` (last tagged release: `v0.13.0`). Every capability and its limits are in the
**[capability table](docs/guides/capabilities.md)**; if it disagrees with [SSOT.md](SSOT.md), SSOT wins. CI checks the
quoted wording of each row, and of the performance and evaluation claims on their own pages, against the claim
register (what else is checked: end of this section). Detection numbers: **[`benchmark/`](benchmark/)**.

**Works and is checked by tests in CI** (each row says how far):

- [Pipeline and detection](docs/guides/capabilities.md#pipeline-and-detection): collect to alert to incident. Some rules are
  experimental, and several parsers and rules rest on synthetic or hand-written samples, not real captures.
- [Analyst workflow](docs/guides/capabilities.md#analyst-workflow): console, triage, NIS2 drafts (German and English), evidence
  packages.
- [Operating it](docs/guides/capabilities.md#operating-it): opt-in login, roles, MFA and multi-tenancy, hardened profile, REST API.

**Partial, or tested only so far:**

- [Causal links](docs/guides/capabilities.md#pipeline-and-detection) hold only for Sysmon process trees and Suricata/Zeek flows from an
  identified sender. Recordings from our own labs (not independent) back Sysmon and Zeek, not Suricata. All other
  links are entity- or time-linked.
- [Evidence sealing](docs/guides/capabilities.md#analyst-workflow) has run on a live stack only by hand
  ([2026-12-24](docs/reports/sealer-upgrade-live-2026-12-24.md)), and its log is not write-once.
- [TLS syslog](docs/guides/capabilities.md#pipeline-and-detection) with client certificates is opt-in and not booted live.
- The [date-bucket retention delete](docs/guides/capabilities.md#operating-it) has run only with the age set to 5 minutes
  ([2026-12-24](docs/reports/live-checks-2026-12-24-correlation-cloud.md)), not at the real 365 days. Installs first
  started with v0.13.0 or older on the base or HA compose can have indices without a policy, kept until you add it
  ([sizing](docs/guides/sizing.md)).

**Fails its bar, or not done:**

- [AI triage quality](docs/guides/capabilities.md#analyst-workflow) **fails its bar**: all four models measured do worse than always
  answering malicious, and the largest, `qwen2.5:14b`, abstained on 46 of 54 alerts (`--direct`). It is an
  optional helper whose quality is not proven. Treat it as a seam, not a feature.
- [Not done](docs/guides/capabilities.md#not-done): SNMP, NetFlow, custom-JSON, proxy and S7/PROFINET parsers, and a live run of RFC 5424 syslog.
- Throughput is measured at laptop scale only, and nothing is hardened for internet exposure
  ([Security](#security)).

The capability table rows, "Why FENGARDE" bullets, callouts and "Try it" rows each have a row in
**[CLAIMS.md](docs/CLAIMS.md)**; CI fails when one has no row or its quoted wording changes without the
register. This summary and other prose are not checked row by row. To rerun the checks, see
**[REPRODUCE.md](docs/guides/reproduce.md)**.

> **No AI required.** The pipeline produces real alerts with zero infra and no LLM; Ollama triage is an
> optional layer that degrades gracefully to a stub.

## Architecture

Services WS-1 to WS-9 (collect, normalize to OCSF, index, detect, AI triage, inventory, console, correlate,
entities), plus `ws10-sealer` for evidence sealing. The **only** coupling between backend services is the
message bus; every source format is absorbed at the edge (one parser per source in WS-2), so the interior
handles a single schema (OCSF). The console (WS-7) reaches WS-3/WS-6 over HTTP via nginx and never touches the
bus. The full diagram with bus topics, and each service's role:
**[docs/design/architecture.md](docs/design/architecture.md)**. Current status:
**[SSOT.md](SSOT.md)** (read that first). Plan for the next 12 months: **[ROADMAP.md](ROADMAP.md)**.

## Contributing

The fastest way to contribute is to **add a parser**, no Docker or OpenSearch needed
(`cd services/ws2-normalization && python test_contract.py`). See **[CONTRIBUTING.md](CONTRIBUTING.md)** and
**[docs/guides/adding-a-parser.md](docs/guides/adding-a-parser.md)** (copy `linux_ssh.py`, make three small
edits, verify). The parsers marked 🚧 Planned in the [capability table](docs/guides/capabilities.md#not-done) are the obvious first PRs, or propose a new detection rule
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
boots it on every PR (job `hardened-boot`). RBAC sessions live in the WS-3 process by default; several replicas
need the Redis session backend ([SECURITY.md](SECURITY.md) §2). The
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
| Status | [SSOT.md](SSOT.md) (read first), [capability table](docs/guides/capabilities.md), [claim register](docs/CLAIMS.md), [CHANGELOG.md](CHANGELOG.md), [OpenSSF Baseline gaps](docs/security/openssf-baseline-gap.md) |
| Run it | [Running the stack](docs/guides/running-the-stack.md) (prerequisites, `make` targets, Windows without `make`, ports, the console), [hardened profile](docs/guides/hardened-profile.md), [homelab](docs/guides/homelab.md), [sizing and retention](docs/guides/sizing.md), [upgrade](docs/guides/upgrade.md), [sending your logs](docs/guides/shipping/README.md) |
| Check it | [Reproduce the results](docs/guides/reproduce.md), [performance](docs/guides/sizing.md#performance-summary), [evaluation lanes](docs/guides/detection-quality.md#evaluation--detection-quality), [testing and run reports](docs/guides/testing.md), [console demo: what is real](docs/guides/console-demo.md) |
| Design and extend | [Architecture](docs/design/architecture.md), [ADRs](docs/design/adr/README.md), [bus topics](contracts/bus-topics.md), [parser and rule plugins](docs/guides/plugin-development.md), [webhooks](docs/guides/webhooks.md) |
| Monitoring AI agents/MCP servers | [docs/guides/agent-monitoring.md](docs/guides/agent-monitoring.md) |
| Running FENGARDE for multiple customers as an MSSP | [docs/guides/mssp-quickstart.md](docs/guides/mssp-quickstart.md), and the [partner registration](https://github.com/supermhel/fengarde/issues/new?template=mssp_partner_registration.md) if you'd like to be listed |

## License

FENGARDE is licensed under the **Apache License 2.0**. See [LICENSE](LICENSE).
