# FENGARDE — Single Source of Truth

**This file is the canonical status pointer for BOTH repos** (the plan of `fengarde` for the next 12 months is in
[ROADMAP.md](ROADMAP.md))**:**
- `fengarde` (this repo, public, Apache-2.0) — the shipped security evidence pipeline (positioned as an open-source SIEM alternative; owner decision (d), 2026-12-01)
- `fengarde-sec` (private, closed) — the proprietary LLM layer, see its own `docs/STATUS.md`

Every other doc below is historical detail, not competing truth. If a doc disagrees
with this file, **this file wins** — go fix the doc, don't trust it standalone.
Update this file whenever status changes; it's a living index, not an archive.

---

## 1. Current state (as of 2026-12-16, `origin/main` = `801ecd22` (PR #338))

One row per claim area (the `areas:` list in `docs/claims.yml`). **State** says what is true on `main` now, at the
proven level only, in at most 300 characters. **Claims** are the area's rows in [`docs/CLAIMS.md`](docs/CLAIMS.md),
which gives each claim's status and evidence and tallies the statuses per area. **Newest log entry** is the area's
newest entry in [`docs/status/log/`](docs/status/log/README.md) (by date, then by the highest PR number on the same
day), and **History** links it; a pull request that added no entry does not show there, so the area's claim rows can
be newer. `python tools/ssot.py --print` lists every entry by area and by date.

A row describes `main`: unmerged work is described in its pull request. When a change lands, update its area's row
and add a log entry in the same pull request. The dated rows this section held before the split (2026-12-16) are log
entries now, each moved word for word with `migrated: true`.

| Area | State | Claims | Newest log entry | History |
|---|---|---|---|---|
| Pipeline core (`pipeline-core`) | WS-1 to WS-4 run end to end zero-infra (gate) and live (CI); at-least-once, with idempotent ids; `make chaos` SIGKILLs every pipeline service but ws10-sealer mid-replay, losing or duplicating no alert (CI); every WS-3 index has an ISM policy. Kafka is not implemented. | `hero`, `hero-siem-anchor`, `intro-pipeline`, `intro-built-for`, `callout-opensearch`, `callout-no-ai`, `cap-pipeline`, `cap-chaos`, `cap-rest-api`, `cap-webhooks`, `ops-ism-retention`, `ops-s7b-buckets`, `notdone-syslog`, `ops-bucket-age`, `ops-ism-policies`, `upgrade-persistence`, `homelab-retention`, `stack-ports`, `homelab-ports`, `homelab-volumes` | 2026-12-11, PR #260 | [2026-12-11-live-checks-pipeline-core](docs/status/log/2026-12-11-live-checks-pipeline-core.md); 38 entries |
| Parsers and normalization (`parsers`) | Sources normalize to OCSF 1.10.0 names, not strict-valid; syslog (RFC 5424 headers tested in process, no syslog-ng) and HTTP/JSON ship; Siemens parsers: synthetic lines only; S7/PROFINET deferred; SNMP, NetFlow, custom-JSON, proxy planned. | `why-ocsf`, `cap-parsers`, `cap-live-syslog`, `cap-plugins`, `notdone-parsers`, `notdone-s7`, `input-adapters-table`, `shipping-recipes-parsers`, `shipping-sample-provenance`, `shipping-outage-delivery`, `shipping-live-runs`, `shipping-second-pass`, `shipping-network-gear`, `ros-dropped`, `shipping-windows-channels`, `shipping-windows-dst`, `ingest-http-status-codes`, `syslog-tcp-limits` | 2026-12-23 | [2026-12-23-rfc5424-syslog-headers](docs/status/log/2026-12-23-rfc5424-syslog-headers.md); 19 entries |
| Detection rules and scoring (`detection`) | The repo's own rule set (not a vendor library): boolean grammar, allowlists and time of day, failing closed; the gate proves every rule has a real producer, every MITRE-tagged rule fires on its fixture and stateful rules hold their thresholds. | `cap-rules`, `cap-rule-grammar`, `cap-anti-dormancy`, `eval-attack-scorecard`, `agent-rules-table`, `failed-logon-harmless-alerts`, `labelling-word-answers`, `labelling-not-listed` | 2026-12-08 | [2026-12-08-siemens-netsyslog](docs/status/log/2026-12-08-siemens-netsyslog.md); 24 entries |
| Correlation and incidents (`correlation`) | WS-8 promotes an incident once an entity shows two or more distinct MITRE tactics, with a deterministic incident_id and a typed incident graph (v2); which links are causal: causal-keys row. Alerts that leave its list are recorded (`incident.members`), not yet in reports. | `cap-ws8` | 2026-12-24 | [2026-12-24-incident-member-records](docs/status/log/2026-12-24-incident-member-records.md); 16 entries |
| Causal evidence keys (`causal-keys`) | ADR-012 key-linked links (Sysmon process trees, Suricata/Zeek flows, sender identified by credential) pass the gate on synthetic twin data only; the first real capture graded (RD1) was insufficient_n. Reconstructed 4688/4689 links pass on synthetic data and are never causal. | `cap-causal-graph`, `cap-agent-session`, `sender-auth-signed`, `causal-key-linked`, `sender-identity-by-credential`, `sender-identity-client-cert`, `causal-keyed-coverage`, `causal-real-capture`, `reconstructed-synthetic`, `reconstructed-real-capture` | 2026-12-22, PR #348 | [2026-12-22-lab-dst-logonguid](docs/status/log/2026-12-22-lab-dst-logonguid.md); 22 entries |
| Entity resolution (`entity-resolution`) | WS-9 gives deterministic entity ids, idempotent under redelivery (gate). | `cap-ws9` | 2026-09-04, PR #92 | [2026-09-04-phase-5](docs/status/log/2026-09-04-phase-5.md); 3 entries |
| AI triage (`ai-triage`) | Optional helper, local only: Ollama when OLLAMA_URL is set, else a labelled stub. Quality not proven: all four models measured miss the bar (qwen2.5:3b 1/54, :7b 7/54, :14b 6/54 with 46 abstentions, llama3.1:8b 9/54). Label ceiling: 9 of 33 signatures mixed, (rule, source) caps at 44/54 = 81.5%. | `why-ai-local`, `why-ai-quality`, `cap-ai-triage` | 2026-12-24 | [2026-12-24-ws-5-triage-with-qwen2-5-14b](docs/status/log/2026-12-24-ws-5-triage-with-qwen2-5-14b.md); 12 entries |
| Console (`console`) | React console (DE/EN, MFA sign-in, triage with protected concurrent writes, operations panel); its live browser checks pass in CI. The static demo replays a recorded lab run and is labelled as recorded data. | `cap-console`, `cap-static-demo`, `cap-triage`, `notdone-prometheus`, `console-views` | 2026-12-01, PR #222 | [2026-12-01-console-edge-link-evidence-panel-2](docs/status/log/2026-12-01-console-edge-link-evidence-panel-2.md); 18 entries |
| Inventory and OT (`inventory-ot`) | WS-6 inventory; OPC UA and Modbus/TCP normalize into the same schema and engine as IT logs; OT business context and exposure scoring come from `contracts/ot-points/` (gate). | `why-ot-it`, `cap-ot-context` | 2026-12-24 | [2026-12-24-ha-recovery-live](docs/status/log/2026-12-24-ha-recovery-live.md); 11 entries |
| Evidence package and sealing (`evidence`) | Package v3: with a pinned key, `fengarde-verify` detects a changed sealed field of an alert or event (triage is unsealed) and proves the block newest as of the signed checkpoint (from map_from on). Incident/graph blocks unsealed; seal log not write-once (host admin not covered); no live-stack run. | `why-evidence`, `try-verify-evidence`, `cap-evidence-package`, `sealing-core`, `evidence-tamper-evident`, `sealer-verify-time`, `sealer-verify-time-linux` | 2026-12-16, PR #340 | [2026-12-16-wp4b-newest-version-pr](docs/status/log/2026-12-16-wp4b-newest-version-pr.md); 13 entries |
| NIS2 draft and reports (`nis2`) | Deterministic German/English NIS2 Art. 23 / BSIG drafts for alerts and incidents, with placeholders instead of invented facts; `make nis2-demo` passes on synthetic scenarios (gate). Drafts only; nothing is filed. | `cap-reports`, `eval-nis2-demo`, `nis2-draft-causal-heading` | 2026-12-01, PR #226 | [2026-12-01-nis2-incident-draft-timeline-wording](docs/status/log/2026-12-01-nis2-incident-draft-timeline-wording.md); 6 entries |
| Hardened profile and access (`hardened-access`) | `make up-hardened`: TLS edge, RBAC console login, OpenSearch security, prod gate, admin MFA and per-sender ingest tokens; CI boots it on fresh volumes. Secret and sender-token rotation proven by one recorded run each. Outside this profile auth is opt-in. | `cap-auth`, `cap-sessions`, `cap-admin-api`, `hardened-sender-tokens`, `hardened-profile-config`, `hardened-profile-live`, `hardened-profile-surfaces`, `prod-gate-entrypoints` | 2026-12-15, PR #322 | [2026-12-15-sender-identity-client-cert](docs/status/log/2026-12-15-sender-identity-client-cert.md); 19 entries |
| Multi-tenancy (`multi-tenancy`) | tenant_id end to end, with per-tenant indices, rule enablement and fair consume ordering (gate). | `cap-tenancy` | 2026-11-13, PR #165 | [2026-11-13-gh-2-wp-6-2](docs/status/log/2026-11-13-gh-2-wp-6-2.md); 9 entries |
| High availability (`ha`) | Opt-in profile: Redis Sentinel and 3-node OpenSearch. CI kills the primary and enforces promotion under 8 s with no acked message lost (live CI). Every service resumes after a kill and after a full restart (recorded run, all nodes on one machine). | `cap-ha`, `homelab-outage-buffer` | 2026-12-24 | [2026-12-24-ha-recovery-live](docs/status/log/2026-12-24-ha-recovery-live.md); 10 entries |
| Eval harness, twin, scorecard (`eval-harness`) | The AI-to-OT digital twin and the generated scorecard run offline in the gate; every number is harness-measured, with an honest null where nothing exists; the nightly trend file has a viewer. | `cap-twin`, `cap-trend-viewer` | 2026-12-03, PR #268 | [2026-12-03-twin-logon-ids-for-windows-4624-4672](docs/status/log/2026-12-03-twin-logon-ids-for-windows-4624-4672.md); 21 entries |
| Detection-accuracy corpora (`accuracy-corpora`) | `make eval-detection` replays real Windows Security and Sysmon attack corpora against an independent oracle (nightly CI); a small hand-labelled corpus is a precision and recall trip-wire (gate). | `eval-detection`, `eval-detection-quality` | 2026-12-04, PR #241 | [2026-12-04-truth-pass-accuracy-corpora](docs/status/log/2026-12-04-truth-pass-accuracy-corpora.md); 7 entries |
| Adversarial and evasion lanes (`adversarial`) | The blocking 8-axis mutation matrix and the curated evasion corpus run in the gate; the nightly LLM adversary is advisory only. | `cap-adversarial` | 2026-10-22, PR #119 | [2026-10-22-evasion-findings-f4-f2](docs/status/log/2026-10-22-evasion-findings-f4-f2.md); 3 entries |
| Performance and benchmarks (`performance`) | Laptop, CI-runner and shared-cloud-machine scale only, not server hardware: the CI envelope and the zero-infra figures (shared cloud machine, idle inside the guest) are recorded runs, the live-stack figures are INSUFFICIENT (see the claim rows); `benchmark/` holds the public snapshot. | `intro-limits`, `perf-ci-envelope`, `perf-zero-infra`, `perf-live`, `perf-measured-capacity` | 2026-12-04, PR #263 | [2026-12-04-truth-pass-performance](docs/status/log/2026-12-04-truth-pass-performance.md); 9 entries |
| Supply chain (`supply-chain`) | Releases are cosign-signed with SLSA provenance; v0.13.0 was verified by a run started by hand. The release workflow's own verify job has not run on a tag yet. Tool-lock markers are checked in CI. | `release-verify` | 2026-12-08, PR #247, #273, #274, #276, #277, #278, #280, #289, #292 | [2026-12-08-release-verify-v0-13-0](docs/status/log/2026-12-08-release-verify-v0-13-0.md); 13 entries |
| One-minute path and demo (`demo`) | `fengarde-demo` and `make e2e` run with no infrastructure in seconds (gate). `make demo` reached its first alert in 45-55 s on a quiet host with prebuilt images, but stays FAIL until the console and a cold build are timed. | `try-one-minute`, `try-make-e2e`, `try-make-demo`, `testing-paths` | 2026-12-11 | [2026-12-11-live-checks-demo](docs/status/log/2026-12-11-live-checks-demo.md); 6 entries |
| Project site and docs (`site-docs`) | The GitHub Pages site (EN/DE) is generated from the repo and `docs/claims.yml`; its rule, tag and parser counts are checked in the gate. `docs/CLAIMS.md` lists every public claim with its status and a per-area tally. | `try-project-page`, `page-rule-count`, `visit-counter-cookies` | 2026-12-04, PR #232, #286, #233 | [2026-12-04-truth-pass-site-docs](docs/status/log/2026-12-04-truth-pass-site-docs.md); 11 entries |
| Governance, community, launch (`governance`) | SSOT.md says what is true on main, `docs/status/log/` how it got there (append-only), `docs/CLAIMS.md` what backs each public claim. `why-honest` stays INSUFFICIENT: most history is prose that no test reads. | `why-honest`, `ssot-area-state`, `ssot-doc-trust`, `ci-gates-required`, `ci-gates-other`, `ci-gates-weak-spots` | 2026-12-25 | [2026-12-25-ssot-size-limits](docs/status/log/2026-12-25-ssot-size-limits.md); 48 entries |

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

Open proof gaps on `main` (2026-12-16), each a claim row that is not PASS:

- Causal links on real data: `cap-causal-graph`, `causal-key-linked`, `causal-real-capture` and
  `reconstructed-real-capture` are INSUFFICIENT; key-linked and reconstructed links are proven on synthetic data.
- Evidence: `why-evidence` is INSUFFICIENT and `evidence-tamper-evident` is NOT TESTED; the package checks its own
  consistency, not that the store is unchanged.
- AI triage verdict quality: `why-ai-quality` and `cap-ai-triage` FAIL; all four models measured miss the bar.
- Throughput: `perf-live` is INSUFFICIENT.
- Live demo: `try-make-demo` FAILS.
- This file's own promise: `why-honest` is INSUFFICIENT.

Design only, with no claim row: the 3-tier edge/local/central deployment topology (nothing built, per the pre-split
claim table; not re-checked in the split), and Kafka as a bus (not implemented: `services/shared/bus.py` has Redis
Streams and an in-memory bus).

## 3. Doc index — what each file is for, and its trust level

**Read `SSOT.md` (this file) first. Then only open a doc below if you need its specific detail.**

| File | Purpose | Trust level |
|---|---|---|
| `README.md` | Public-facing intro | Current |
| `docs/CLAIMS.md` (from `docs/claims.yml`) | Every public claim: status, where it runs, evidence; per-area tally | **Current** — generated; `tools/claims.py --check` fails on drift |
| `docs/status/log/` | Status history behind section 1, one file per change; index: `python tools/ssot.py --print` | **Historical by definition** — append-only, a correction is a new entry |
| `docs/archive/` | Point-in-time records (reviews, audits, gap-hunt tracker, `superpowers/specs/` design records); read only for the history behind log entries that cite them | **Historical** - not updated |
| `CHANGELOG.md` | Version history | Current, authoritative for "what shipped when" |
| `SECURITY.md` | Threat boundary | Current |
| `CONTRIBUTING.md` | How to add a parser/rule | Current |
| `contracts/*.md` (bus-topics, ocsf-classes, sigma-convention) | Frozen Phase-0 contracts (A/B/D) | Current — these are the schema source of truth, don't restate them elsewhere |
| `docs/guides/` | Contributor and operator guides: adding a parser, agent monitoring, ops lifecycle, plugins, webhooks, NIS2 generator, sizing, shipping | Current; `adding-a-parser.md` and `agent-monitoring.md` last re-checked 2026-08 |
| `docs/reports/degradation-matrix.md` | Dependency-by-dependency failure/recovery table | **Mostly current, one row dated** (re-checked 2026-08-06; see the moved doc-index row in the log) |
| `services/*/INTERFACE.md` | Per-workstream contract | Last re-verified 2026-08-07 (ws9 not re-verified); read as the contract, not as what is implemented: cross-check the code |
| `contracts/reporting.md` | Frozen cross-repo contract: incident-report hook request/response schema, incl. M5's additive NIS2 template-mode query params | **Current** — the seam to the paid layer's report backend |
| `contracts/triage-api.yaml` | OpenAPI 3.1 spec for WS-3's versioned REST API (M4.3) | **Current** — spec-vs-code drift is CI-tested (`test_api_v1.py`) |
| `contracts/nis2-de-schema.json` | Field schema for the NIS2/§32 BSIG report generator (M5) | **Current** |
| `eval/adversarial/README.md` | Phase 4: the three-layer adversarial mutation engine, how to run it, the honesty contract | **Current** — code files in `eval/adversarial/` are the artifact; this is the operator's index into them |
| `eval/SCORECARD.md` | The generated evaluation scorecard: every metric per storyline and per ATT&CK technique, with its blind spot and negative control | **Current** — a render of the artifacts, not a hand-authored claim: `run_all_tests.sh` re-renders it and fails on any difference, so it cannot go stale silently |
| `contracts/tenants/README.md`, `contracts/webhooks/README.md` | Config-file conventions for per-tenant rule enablement (M4.1) and outbound webhooks (M4.4); both ship empty | **Current** |
| `docs/guides/ops-lifecycle.md` | M4.6: schema migration, backup/restore, disk guardrails | **Current** |
| `eval/twin/` | AI-to-OT attack-chain twin: simulated PLC, attack chain in raw source formats through the real parsers, oracle, negative controls, report | **Current** — the grading target + harness for any downstream "AI-to-OT detection" claim |
| `docs/guides/plugin-development.md` | M4.5: writing an external parser/rule-pack plugin (entry points) | **Current** |
| `docs/guides/webhooks.md` | M4.4: configuring + verifying outbound alert webhooks | **Current** |
| `docs/guides/nis2-report-generator.md` | M5: NIS2 report generator scope/limits, leads with the NIS2-vs-DORA caveat | **Current** |
| `docs/design/adr/` (ADRs + index) | Architecture decision records, from the Redis bus (001) to evidence sealing (013) | Current — each cites the code/doc proving the decision is live, not aspirational |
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
