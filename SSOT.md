# FENGARDE — Single Source of Truth

**This file is the canonical status pointer for BOTH repos** (the plan of `fengarde` for the next 12 months is in
[ROADMAP.md](ROADMAP.md))**:**
- `fengarde` (this repo, public, Apache-2.0) — the shipped security evidence pipeline (positioned as an open-source SIEM alternative; owner decision (d), 2026-12-01)
- `fengarde-sec` (private, closed) — the proprietary LLM layer, see its own `docs/STATUS.md`

Every other doc below is historical detail, not competing truth. If a doc disagrees
with this file, **this file wins** — go fix the doc, don't trust it standalone.
Update this file whenever status changes; it's a living index, not an archive.

---

## 1. Current state (as of 2026-12-25, `origin/main` = `fd7e75b1` (PR #415))

One row per claim area (the `areas:` list in `docs/claims.yml`). **State** says what is true on `main` now. Each of its
sentences is one row of the claim register, named in brackets with where it is proven (`gate`: on every pull request;
CI: a job with the live parts; recorded run: by hand, with its output kept) or, when it is not proven, with its status
in capitals. State is not typed here: it comes from the `state` of the rows in `docs/claims.yml`, and
`python tools/ssot.py --write` sets it. **Claims** are the area's other rows; [`docs/CLAIMS.md`](docs/CLAIMS.md)
gives each claim's status and evidence and tallies the statuses per area. **Newest log entry** is the area's
newest entry in [`docs/status/log/`](docs/status/log/README.md) (by date, then by the highest PR number on the same
day), and **History** links it; a pull request that added no entry does not show there, so the area's claim rows can
be newer. `python tools/ssot.py --print` lists every entry by area and by date.

A row describes `main`: unmerged work is described in its pull request. When a change lands, update its area's row
and add a log entry in the same pull request. The dated rows this section held before the split (2026-12-16) are log
entries now, each moved word for word with `migrated: true`.

| Area | State | Claims | Newest log entry | History |
|---|---|---|---|---|
| Pipeline core (`pipeline-core`) | SIGKILL of every service but ws10-sealer: zero lost or duplicate alerts (`cap-chaos`: CI). Every index WS-3 writes is matched by an ISM policy, no exemption; first indices of v0.13.0 or older installs can lack it (`ops-ism-retention`: gate). Kafka is not implemented (`notdone-kafka`: gate). | `hero`, `hero-siem-anchor`, `intro-pipeline`, `intro-built-for`, `callout-opensearch`, `callout-no-ai`, `cap-pipeline`, `cap-syslog-tls`, `cap-rest-api`, `cap-webhooks`, `ops-s7b-buckets`, `notdone-syslog`, `ops-bucket-age`, `upgrade-persistence`, `ops-ism-policies`, `homelab-retention`, `stack-ports`, `homelab-ports`, `homelab-volumes` | 2026-12-23 | [2026-12-23-rfc5424-syslog-headers](docs/status/log/2026-12-23-rfc5424-syslog-headers.md); 39 entries |
| Parsers (`parsers`) | One schema for every source; events name OCSF 1.10.0 but do not yet validate (`why-ocsf`: gate). SNMP, NetFlow, custom-JSON and proxy are planned (`notdone-parsers`: gate). | `cap-parsers`, `cap-live-syslog`, `cap-plugins`, `notdone-s7`, `ocsf-strict-structural`, `ocsf-upstream-semantics`, `ocsf-fengarde-extension`, `ingest-http-status-codes`, `ingest-counts`, `syslog-tcp-limits`, `input-adapters-table`, `shipping-recipes-parsers`, `shipping-sample-provenance`, `shipping-outage-delivery`, `shipping-live-runs`, `shipping-second-pass`, `shipping-network-gear`, `ros-dropped`, `shipping-windows-channels`, `shipping-windows-dst`, `shipping-windows-utc` | 2026-12-23 | [2026-12-23-rfc5424-syslog-headers](docs/status/log/2026-12-23-rfc5424-syslog-headers.md); 19 entries |
| Detection rules and scoring (`detection`) | 60 detection rules (53 stable, 7 experimental) (`cap-rules`: gate). Rule grammar with boolean logic, allowlists and time of day; fails closed (`cap-rule-grammar`: gate). Every rule is satisfiable by a real parser's output and thresholds are enforced (`cap-anti-dormancy`: gate). Each tagged rule fires on its own fixture (`eval-attack-scorecard`: gate). | `agent-rules-table`, `line-dates`, `failed-logon-false-alarms` | 2026-12-08 | [2026-12-08-siemens-netsyslog](docs/status/log/2026-12-08-siemens-netsyslog.md); 24 entries |
| Correlation and incidents (`correlation`) | WS-8 promotes an incident once an entity shows two or more distinct MITRE tactics; an incident keeps its id. Alerts that leave its list are recorded (incident.members), not yet in reports (`cap-ws8`: gate). | none | 2026-12-25 | [2026-12-25-one-document-per-incident](docs/status/log/2026-12-25-one-document-per-incident.md); 18 entries |
| Causal evidence keys (`causal-keys`) | Causal only on Sysmon and Suricata/Zeek (synthetic and own-lab data, not independent), never an agent key (`causal-key-linked`: recorded run). Links hold on one real Sysmon and one real Zeek recording (own lab, not independent) (`causal-real-capture`: recorded run). Reconstructed process links (4688 / 4689 without Sysmon) pass on a synthetic estate and are never causal (`reconstructed-synthetic`: gate). | `cap-causal-graph`, `cap-agent-session`, `sender-auth-signed`, `sender-identity-by-credential`, `sender-identity-client-cert`, `causal-keyed-coverage`, `reconstructed-real-capture` | 2026-12-25 | [2026-12-25-windows-recording](docs/status/log/2026-12-25-windows-recording.md); 23 entries |
| Entity resolution (`entity-resolution`) | Deterministic entity ids, idempotent under redelivery (`cap-ws9`: gate). | none | 2026-09-04, PR #92 | [2026-09-04-phase-5](docs/status/log/2026-09-04-phase-5.md); 3 entries |
| AI triage (`ai-triage`) | Local Ollama when OLLAMA_URL is set, otherwise a labelled offline stub; triage never leaves your network (`why-ai-local`: gate). Optional helper, quality not proven: all four models measured miss the bar (`cap-ai-triage`: FAIL). | `why-ai-quality` | 2026-12-24 | [2026-12-24-ws-5-triage-with-qwen2-5-14b](docs/status/log/2026-12-24-ws-5-triage-with-qwen2-5-14b.md); 12 entries |
| Console (`console`) | React console, eleven views, DE/EN, MFA sign-in (`cap-console`: CI). Static demo on a recording of a lab run, labelled as recorded data (`cap-static-demo`: gate). Triage with status and note per alert; concurrent writes protected (`cap-triage`: gate). | `notdone-prometheus`, `console-views` | 2026-12-01, PR #222 | [2026-12-01-console-edge-link-evidence-panel-2](docs/status/log/2026-12-01-console-edge-link-evidence-panel-2.md); 18 entries |
| Inventory and OT (`inventory-ot`) | OPC UA and Modbus/TCP normalize into the same schema and run through the same engine (`why-ot-it`: gate). OT business context and exposure scoring from contracts/ot-points/*.yml (`cap-ot-context`: gate). | none | 2026-12-24 | [2026-12-24-ha-recovery-live](docs/status/log/2026-12-24-ha-recovery-live.md); 11 entries |
| Evidence package and sealing (`evidence`) | Merkle hash chain over an incident's alerts, events and graph (`cap-evidence-package`: gate). With a pinned --trusted-key, fengarde-verify detects a change made after sealing to an alert or event block a package marks sealed; unsealed blocks fail unless --allow-unsealed is given, incident and graph blocks are not verified (`evidence-tamper-evident`: gate). | `why-evidence`, `try-verify-evidence`, `sealing-core`, `sealer-verify-time`, `sealer-verify-time-linux` | 2026-12-25 | [2026-12-25-measured-claims](docs/status/log/2026-12-25-measured-claims.md); 14 entries |
| NIS2 draft and reports (`nis2`) | Deterministic German/English NIS2 Art. 23 / §32 BSIG draft; placeholders, never fabricated facts (`cap-reports`: gate). `make nis2-demo`: a real alert becomes a structurally-compliant draft across 12 synthetic scenarios (`eval-nis2-demo`: gate). | `nis2-draft-causal-heading` | 2026-12-01, PR #226 | [2026-12-01-nis2-incident-draft-timeline-wording](docs/status/log/2026-12-01-nis2-incident-draft-timeline-wording.md); 6 entries |
| Hardened profile and access (`hardened-access`) | Opt-in auth, RBAC, MFA/TOTP and audit log (`cap-auth`: gate). `make up-hardened` has no open surface in the configuration check (`hardened-profile-config`: gate). The hardened profile boots with console login over the TLS edge (`hardened-profile-live`: CI). | `redis-user-per-service`, `cap-sessions`, `cap-admin-api`, `hardened-sender-tokens`, `hardened-profile-surfaces`, `prod-gate-entrypoints` | 2026-12-25 | [2026-12-25-one-redis-user-per-service](docs/status/log/2026-12-25-one-redis-user-per-service.md); 20 entries |
| Multi-tenancy (`multi-tenancy`) | tenant_id end to end; per-tenant indices, rule enablement and fair consume ordering (`cap-tenancy`: gate). | none | 2026-11-13, PR #165 | [2026-11-13-gh-2-wp-6-2](docs/status/log/2026-11-13-gh-2-wp-6-2.md); 9 entries |
| High availability (`ha`) | HA profile: Sentinel promotion under 8 s with all three Sentinels up, live-kill-tested. A killed Redis master can lose writes it just acknowledged (`cap-ha`: CI). | `homelab-outage-buffer` | 2026-12-29 | [2026-12-29-sentinel-split-vote](docs/status/log/2026-12-29-sentinel-split-vote.md); 13 entries |
| Eval harness, twin, scorecard (`eval-harness`) | AI-to-OT digital twin, offline, every number harness-measured, honest null where nothing exists (`cap-twin`: gate). A viewer renders the nightly history (`cap-trend-viewer`: gate). | none | 2026-12-03, PR #268 | [2026-12-03-twin-logon-ids-for-windows-4624-4672](docs/status/log/2026-12-03-twin-logon-ids-for-windows-4624-4672.md); 21 entries |
| Detection-accuracy corpora (`accuracy-corpora`) | `make eval-detection`: independent-oracle replay of real Windows Security/Sysmon attack corpora (`eval-detection`: CI). A precision/recall trip-wire against a small hand-labelled corpus (`eval-detection-quality`: gate). | `labelling-word-answers`, `labelling-not-listed` | 2026-12-04, PR #241 | [2026-12-04-truth-pass-accuracy-corpora](docs/status/log/2026-12-04-truth-pass-accuracy-corpora.md); 7 entries |
| Adversarial and evasion lanes (`adversarial`) | Blocking 8-axis matrix, curated corpus, advisory nightly adversary (`cap-adversarial`: gate). | none | 2026-10-22, PR #119 | [2026-10-22-evasion-findings-f4-f2](docs/status/log/2026-10-22-evasion-findings-f4-f2.md); 3 entries |
| Performance and benchmarks (`performance`) | Throughput is measured at laptop scale, not yet on server hardware (`intro-limits`: gate). On a CI runner, not server hardware, a 12-minute 500 events/s soak held (`perf-ci-envelope`: recorded run). Live stack, synthetic mix, OpenSearch without its memory lock: 100 events/s held for 12 minutes on shared cloud machines, 500 did not hold; not SIEM-scale (`perf-live`: INSUFFICIENT). | `perf-zero-infra`, `perf-measured-capacity` | 2026-12-25 | [2026-12-25-measured-claims](docs/status/log/2026-12-25-measured-claims.md); 10 entries |
| Supply chain (`supply-chain`) | A workflow verifies a published release: cosign signatures and SLSA provenance, green against v0.13.0 by a manual run; release.yml's own run after a tag push is not yet proven (`release-verify`: CI). | none | 2026-12-24 | [2026-12-24-scorecard-wording](docs/status/log/2026-12-24-scorecard-wording.md); 14 entries |
| One-minute path and demo (`demo`) | `fengarde-demo`: synthetic raw lines to an incident, evidence package, NIS2 drafts in a few seconds, stub AI, no Docker (`try-one-minute`: gate). `make e2e`: real alert, idempotent under replay, no Docker (`try-make-e2e`: gate). `make demo`, images built, not overloaded: console alert in 42 to 68 seconds, quiet laptop; one of 18 cloud starts 51 (`try-make-demo`: recorded run). | `testing-paths` | 2026-12-25 | [2026-12-25-demo-claim](docs/status/log/2026-12-25-demo-claim.md); 7 entries |
| Project site and docs (`site-docs`) | The project page shows the console on a recording of a lab run and every claim with its status (`try-project-page`: gate). Rule, MITRE-tag and parser counts on the project site equal the repository's (`page-rule-count`: gate). | `visit-counter-cookies` | 2026-12-25 | [2026-12-25-measured-claims](docs/status/log/2026-12-25-measured-claims.md); 12 entries |
| Governance, community, launch (`governance`) | What is claimed and stubbed is written down in SSOT.md (`why-honest`: INSUFFICIENT). Every required CI check was seen to fail on a defect planted for it, hardened-boot only at its static check, container-smoke through its panel test (`ci-gates-required`: recorded run). | `ssot-area-state`, `ssot-doc-trust`, `ci-gates-other`, `ci-gates-weak-spots` | 2026-12-25 | [2026-12-25-ssot-state-and-trust](docs/status/log/2026-12-25-ssot-state-and-trust.md); 49 entries |

## 2. What's proven vs. what's still a claim

Read this before trusting any status word ("done", "proven", "resolved") in an older doc —
those words get reused loosely across specs written weeks apart.

- **Proven** = ran against real infra (real Redis, real Docker, a real adversarial subagent
  review with independent re-derivation) and the evidence is in a commit or a doc section
  with actual command output, not just a status label.
- **Design/claim** = written down as intent, not yet executed or verified. Treat as a plan,
  not a fact.

The claim register [`docs/claims.yml`](docs/claims.yml), rendered as [`docs/CLAIMS.md`](docs/CLAIMS.md), does this
section's job claim by claim: each public claim, its status, where it runs and its evidence, checked by
`python tools/claims.py --check`. The claim table that stood here before the split is in the log, one
`migrated: true` entry per row titled "Proven vs. claim: ..."; its rows are dated and several are superseded.

The main open proof gaps, each a claim row that is not PASS (`docs/CLAIMS.md` has them all; `tools/ssot.py` compares
each status here with the register):

- Reconstructed links on real data: `reconstructed-real-capture` (INSUFFICIENT; one machine, two are needed);
  they are proven on synthetic data.
- AI triage verdict quality: `why-ai-quality` (FAIL), `cap-ai-triage` (FAIL); all four models measured miss the bar
  (qwen2.5:3b 1/54, :7b 7/54, :14b 6/54 with 46 abstentions, llama3.1:8b 9/54). The labels cap it too: 9 of 33
  signatures are mixed, so (rule, source) alone reaches at most 44/54 = 81.5%.
- This file's own promise: `why-honest` (INSUFFICIENT).

Design only, with no claim row: the 3-tier edge/local/central deployment topology (nothing built, per the pre-split
claim table; not re-checked in the split).

## 3. Doc index — what each file is for, and its trust level

**Read `SSOT.md` (this file) first. Then only open a doc below if you need its specific detail.**

**Current** names either the check that fails when the document drifts, or the day it was last read against the code and
the commit of `main` it was read at. `tools/ssot.py` turns red when a reviewed document has changed by more than 30 % of
its words since then: read it again, correct it, then set the new date and commit. It cannot see code that changed under
a document that did not.

| File | Purpose | Trust level |
|---|---|---|
| `README.md` | Public-facing intro | Current, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `docs/CLAIMS.md` (from `docs/claims.yml`) | Every public claim: status, where it runs, evidence; per-area tally | **Current**, generated; `tools/claims.py --check` fails when it drifts |
| `docs/status/log/` | Status history behind section 1, one file per change; index: `python tools/ssot.py --print` | **Historical by definition** — append-only, a correction is a new entry |
| `docs/archive/` | Point-in-time records (reviews, audits, gap-hunt tracker, `superpowers/specs/` design records); read only for the history behind log entries that cite them | **Historical** - not updated |
| `CHANGELOG.md` | Version history | Current, authoritative for "what shipped when"; `tools/changelog.py --check` fails when it drifts from its format and fragments. The entries themselves were not re-read against the code |
| `SECURITY.md` | Threat boundary | Current, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `CONTRIBUTING.md` | How to add a parser/rule | Current, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `contracts/*.md` (bus-topics, ocsf-classes, sigma-convention) | Frozen Phase-0 contracts (A/B/D) | Current, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878), `bus-topics.md` reviewed 2026-12-30 at [`8cf63c17`](https://github.com/supermhel/fengarde/commit/8cf63c17324531b143d30f21ee535d5aff0e27c0). These are the schema source of truth, don't restate them elsewhere |
| `docs/guides/` | Contributor and operator guides: adding a parser, agent monitoring, ops lifecycle, plugins, webhooks, NIS2 generator, sizing, shipping | Current, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878), `agent-monitoring.md` reviewed 2026-12-25 at [`a27545ff`](https://github.com/supermhel/fengarde/commit/a27545ff22a0a996f8de417f1fec51dd9c60319a), `upgrade.md` reviewed 2027-01-01 at [`3439658a`](https://github.com/supermhel/fengarde/commit/3439658a5609471d3669d21d5af3d1765cdf297a), `secure-defaults.md` reviewed 2027-01-01 at [`843c77f6`](https://github.com/supermhel/fengarde/commit/843c77f65e70c0c16d71695e250a9ca32754bc80); `capabilities.md` in part: its rows are claims with evidence in the register |
| `docs/guides/ingest-http.md`, `docs/guides/redis-users.md`, `docs/guides/sizing.md`, `docs/guides/syslog-tcp.md` | HTTP and TCP intake, one Redis user per service, sizing | Current, reviewed 2026-12-30 at [`8cf63c17`](https://github.com/supermhel/fengarde/commit/8cf63c17324531b143d30f21ee535d5aff0e27c0); `sizing.md` reviewed 2026-12-30 at [`b454b035`](https://github.com/supermhel/fengarde/commit/b454b035140133cd5afdfb1b92dcfc655982ae31) |
| `docs/guides/input-adapters.md`, `docs/guides/shipping/README.md`, `docs/guides/shipping/windows.md` | Shipper adapters and recipes | Current, reviewed 2027-01-01 at [`39a52c0c`](https://github.com/supermhel/fengarde/commit/39a52c0c9179eda9ffa654178b63ac5a9c2dd707) |
| `docs/guides/homelab.md` | A persistent install at home | Current, reviewed 2026-12-29 at [`d5f0b481`](https://github.com/supermhel/fengarde/commit/d5f0b481805eae26dc06300b672d4a912d686750) |
| `docs/guides/running-the-stack.md` | Running the stack | Current, reviewed 2026-12-31 at [`ea38644a`](https://github.com/supermhel/fengarde/commit/ea38644a22fb96e0792c3a9d519b0f9185a723b1) |
| `docs/guides/labelling.md`, `docs/guides/console-debugging.md` | Labelling alerts, a readable console build | Current, reviewed 2026-12-29 at [`c055a3c3`](https://github.com/supermhel/fengarde/commit/c055a3c342225875e4f8eb64163e88e1158270ca) |
| `docs/reports/degradation-matrix.md` | Dependency-by-dependency failure/recovery table | Current, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `services/*/INTERFACE.md` | Per-workstream contract | Dated: last re-verified 2026-08-07 (ws9 not re-verified); read as the contract, not as what is implemented: cross-check the code |
| `contracts/reporting.md` | Frozen cross-repo contract: incident-report hook request/response schema, incl. M5's additive NIS2 template-mode query params | **Current**, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878). The seam to the paid layer's report backend |
| `contracts/triage-api.yaml` | OpenAPI 3.1 spec for WS-3's versioned REST API (M4.3) | **Current**; `services/ws3-indexer/test_api_v1.py` fails when it drifts |
| `contracts/nis2-de-schema.json` | Field schema for the NIS2/§32 BSIG report generator (M5) | **Current**, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `eval/adversarial/README.md` | Phase 4: the three-layer adversarial mutation engine, how to run it, the honesty contract | **Current**, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878). Code files in `eval/adversarial/` are the artifact; this is the operator's index into them |
| `eval/SCORECARD.md` | The generated evaluation scorecard: every metric per storyline and per ATT&CK technique, with its blind spot and negative control | **Current**, a render of the artifacts, not a hand-authored claim; `tools/generate_scorecard.py --check` fails when it drifts |
| `contracts/tenants/README.md`, `contracts/webhooks/README.md` | Config-file conventions for per-tenant rule enablement (M4.1) and outbound webhooks (M4.4); both ship empty | **Current**, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `docs/guides/ops-lifecycle.md` | M4.6: schema migration, backup/restore, disk guardrails | **Current**, reviewed 2026-12-29 at [`d5f0b481`](https://github.com/supermhel/fengarde/commit/d5f0b481805eae26dc06300b672d4a912d686750) |
| `eval/twin/` | AI-to-OT attack-chain twin: simulated PLC, attack chain in raw source formats through the real parsers, oracle, negative controls, report | **Current**, code and the grading target for any "AI-to-OT detection" claim; `eval/twin/ratchet.py check` fails when it drifts |
| `docs/guides/plugin-development.md` | M4.5: writing an external parser/rule-pack plugin (entry points) | **Current**, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `docs/guides/webhooks.md` | M4.4: configuring + verifying outbound alert webhooks | **Current**, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `docs/guides/nis2-report-generator.md` | M5: NIS2 report generator scope/limits, leads with the NIS2-vs-DORA caveat | **Current**, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878) |
| `docs/design/adr/` (ADRs + index) | Architecture decision records, from the Redis bus (001) to who is calling WS-6 (014) | Current, reviewed 2026-12-25 at [`311db01e`](https://github.com/supermhel/fengarde/commit/311db01e530e5d9273ec660f594cb8086b07a878), `014-ws6-asks-ws3-who-is-calling.md` reviewed 2027-01-01 at [`843c77f6`](https://github.com/supermhel/fengarde/commit/843c77f65e70c0c16d71695e250a9ca32754bc80). Each cites the code or doc proving the decision is live, not aspirational |
| `AGENTS.md` | Not tracked on `main` (local Codex copy of CLAUDE.md) | Ignore |

## 4. Known doc debt (don't fix silently, flag before touching)

**Before repeating an item's existing framing, re-derive it from current code
first (2026-08-20, added after the P1-4 remainder turned out to be
mis-filed as a perf item when it was a silent correctness bug for a
month).** An item sitting here unfixed does not mean its label is still
accurate — nothing forces a re-check on a cadence, so debt gets re-copied
forward, not re-verified. Before touching or re-describing an item: read the
actual current code it points at, don't trust the stored description.
Especially distrust a "perf"/"inefficiency"/"wasted work" label on anything
involving two writers converging on the same stored key — ask whether the
LOSING write could differ in *content* from the winner's, not just whether
a write was wasted. If yes, it's a correctness bug regardless of how it was
originally filed.

**Phase-completion doc checklist (added 2026-09-04, after README + the GitHub
Pages tour page both went 6+ days stale across Phases 2/3/3.5/4 with nobody
catching it until the owner did).** Before marking any roadmap phase SHIPPED
in this file, verify these public-facing surfaces are still accurate against
what actually landed — a doc going stale is not itself the failure; nobody
checking it at the phase boundary is:
- `README.md` — "What is real" summary, architecture section, version (last tagged release).
- `docs/guides/capabilities.md` — the capability table and its version header.
- `docs/index.html` (the GitHub Pages tour) — architecture step count/cards,
  hero positioning copy.
- `SECURITY.md` — release-artifact verification section, if the release
  workflow or its image list changed.
- Positioning/identity claims specifically — cross-check against whatever the
  current founder-ratified vision doc says (`fengarde-sec/docs/2026-07-30-cto-vision-plan.md`
  §2 as of 2026-09-04; a newer doc may supersede it — check `docs/STATUS.md`'s
  own index first) before reusing an existing headline verbatim. Don't assume
  prior copy was already checked against it.
This is a checklist, not a guard — nothing enforces it mechanically. If that
turns out not to be good enough, the next fix is a real freshness check (e.g.
extending `tools/check_lane_coverage.py`), not another paragraph here.

- **Scorecard alerts, current state (2026-12-24):** score 8.7/10 at `d44b1581` (public API). The checks below 10
  are not written off as a block: each has its own status and path in
  [`docs/security/openssf-baseline-gap.md`](docs/security/openssf-baseline-gap.md) (snapshot 2026-12-09), and the
  Silver badge criteria in
  [`docs/security/best-practices-silver-review.md`](docs/security/best-practices-silver-review.md). History: the
  July entry [`2026-07-19-ci`](docs/status/log/2026-07-19-ci.md) calls the then 19 alerts "accepted, not open
  work"; that no longer holds. The entry stays as written (the log is append-only) and is corrected by
  [`2026-12-24-scorecard-wording`](docs/status/log/2026-12-24-scorecard-wording.md).
- **Open decision, not made:** whether to rewrite git history to purge the strategy review removed in `b037962`
  (2026-07-29); rewriting shared history needs explicit sign-off. Detail in the log entry
  `2026-07-29-doc-debt-strategy-review-near-miss`.

Closed and historical items of this section moved to the log with the split (titles "Doc debt closed: ...").

---

*Update this file, don't create a new status doc, whenever a fact in §1/§2 changes. If a
new spec doc is added under `docs/archive/superpowers/specs/`, add one line to §3 immediately.*
