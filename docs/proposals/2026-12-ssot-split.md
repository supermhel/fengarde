# Proposal: splitting SSOT.md into current state, an append-only log and a generated index

**Status (2026-12-02): proposal only. The owner decides before anything moves.** This PR adds this file and
nothing else: `SSOT.md` and every file that refers to it are unchanged.
**Measured on:** `origin/main` = `e35f74f9` (PR #235). Every number below was taken with the command next to it.

## The problem, measured

| Measure | Value | How |
|---|---|---|
| Size | 439,508 bytes, 556 lines | `wc -c SSOT.md; wc -l SSOT.md` |
| Lines over 3,000 characters | 40; the longest is 13,088 | `awk 'length($0)>3000' SSOT.md \| wc -l` |
| §1 "Current state" | 348,048 bytes (79 % of the file) in 137 lines; 56 table rows, median row 1,845 characters | per-section byte count with `awk` on `^## ` headings |
| §2 "Proven vs. claim" | 55,829 bytes, 64 lines | same |
| §4 "Known doc debt" | 19,294 bytes, 238 lines | same |
| §3 doc index / §5 M6 launch | 9,170 / 6,645 bytes | same |
| §1 rows that say "not merged" although a second row for the same work says "merged as PR #…" | 5 of 56 (R1, R2, B5, W3b, W3c) | `grep -c 'not merged'` over the §1 rows, then read |
| Files outside SSOT.md that mention it | 133 (46 code/config, 33 current docs, 54 historical) | `git grep -c SSOT -- . ':!SSOT.md'` (full list in the appendix) |
| Places in code that read SSOT.md at run time | 5 (listed below) | `git grep -n SSOT -- '*.py' '*.sh' '*.yml' …`, then read |

What goes wrong in practice:

1. **Rows are never retired.** A PR adds a "not merged" row; the merge adds a second "merged as" row and the first
   stays. Readers (people, and AI sessions, which `CLAUDE.md` tells to read this file first) find both.
2. **"Current state" is mostly history.** A median §1 row (1,845 characters) carries the full story of one PR: what
   was measured, review findings, follow-ups. The current state of one capability is spread over several dated rows.
3. **Nothing reads most of it.** Only §2 and §3 are linted (by the scorecard doc lint), plus three label-ceiling
   figures. The register (`docs/claims.yml`, R1) now holds the test-backed status of every public claim, and SSOT
   restates many of the same facts in prose that no check compares.
4. **Every PR edits one file.** Nearly every PR adds a row to the same table, so open PRs conflict on SSOT.md as
   soon as one of them merges.
5. **It is too big to read.** 440 KB is on the order of 110,000 tokens. An AI session that follows `CLAUDE.md`
   spends a large part of its context on history before it starts.

## Proposed structure

Three parts, one job each. `SSOT.md` keeps its name, so the 133 inbound references and the common "SSOT.md §2"
comments stay valid.

### 1. `SSOT.md`: current state, hard cap 30 KB

| Section | Content | Budget |
|---|---|---|
| Header | what the file is, the two repos, "this file wins", how to update it (one paragraph) | 1 KB |
| §1 Current state | **one row per capability or claim area**, about 22 rows (list below). Columns: area · register tally (generated from `docs/claims.yml`) · state in one sentence (at most 300 characters, written by hand) · claim ids (links into `CLAIMS.md`) · last change (date, PR) · history (link to the log index, filtered to the area) | 15 KB |
| §2 Proven vs. claim | the definitions (kept verbatim; they are what code comments point at) and one line per open proof gap, each linking its log entry or claim row | 6 KB |
| §3 Doc index | as today, trimmed to current docs; historical docs collapse into one "see the log index" line | 5 KB |
| §4 Open doc debt | open items only, one line each, with a link to the log entry that holds the detail; resolved items move to the log | 3 KB |

Areas for §1, taken from today's §1 topics (the owner may merge or split them):
pipeline core (WS-1..WS-4, bus, delivery) · parsers and normalization · detection rules and scoring · correlation and
incidents (WS-8, ADR-011/012 causal graph) · entity resolution (WS-9) · AI triage (WS-5 and its eval) · console
(WS-7) · inventory and OT (WS-6) · evidence package and verifier · NIS2 draft · auth, sessions, MFA · multi-tenancy ·
HA (Redis Sentinel, OpenSearch) · TLS and prod gate · eval harness, twin, scorecard · detection-accuracy corpora ·
adversarial and evasion lanes · performance and benchmarks · supply chain (release, cosign, SLSA, SBOM) · one-minute
path and demo · project site and docs · governance, community, launch (today's §5).

**Rule for §1:** a row describes `main`. Unmerged work is described in its PR, not in SSOT. The check fails on
"not merged" or "branch `wp/…`" in a §1 row.

**Link to the register:** the tally column is a generated block, filled the way `tools/build_site.py` fills the
project site, counting the area's claims by status (for example "PASS 6 · INSUFFICIENT 2 · NOT TESTED 1"). For that,
each row in `docs/claims.yml` gets one new field, `area:`, whose values are the slugs of the §1 rows. `claims.py
--check` then fails on a claim with no area or an unknown one. An area with nothing public to claim says so in its
row.

### 2. `docs/status/log/`: append-only history, one file per entry

- One Markdown file per event, for example `docs/status/log/2026-12-01-r1-claim-register.md`. Front matter:
  `date`, `area` (one or more §1 slugs), `prs`, `claims` (ids, optional), `supersedes` (optional, an earlier entry).
  The body is free prose, lines wrapped at 120 characters (tables, URLs and code exempt).
- **Append-only, enforced:** in a PR, the check compares against the merge base and fails if any existing file under
  `docs/status/log/` was changed or deleted. A correction is a new entry whose `supersedes:` names the old one; the
  index marks the old entry as superseded. One file per entry is what makes this checkable, and it ends merge
  conflicts between PRs: each PR adds its own file.
- The scorecard doc lint does not scan the log (everything in it is historical by definition, which is what the
  `HISTORICAL_TAG` marker does row by row today), and `tools/rule_cascade.py` does not count rule totals in it.

### 3. `docs/status/INDEX.md`: generated index

Generated by a new `tools/ssot.py` from the front matter: one table by area (newest first), one by date, superseded
entries marked. `python tools/ssot.py --check` (run_all_tests.sh tier fast, so in CI) fails when:

- `INDEX.md` is not what the generator produces (the `CLAIMS.md` pattern);
- `SSOT.md` is over 30,720 bytes, or has a line over 600 characters;
- a §1 row names a claim id that is not in `docs/claims.yml`, uses an area slug the register does not, or says
  "not merged";
- a log file lacks front matter, names an unknown area, or `supersedes` an entry that does not exist;
- with `--base REF` (used in CI on PRs): a log file that exists at `REF` was changed or deleted.

`tools/test_ssot.py` plants each of these defects in a copy of the tree and asserts the failure, the way
`tools/test_claims.py` and `tools/test_build_site.py` do.

## Every reference to SSOT.md and how it changes

### Code that reads SSOT.md at run time

These must change in the same PR as the content move, or the gate breaks.

| Where | What it does today | Change |
|---|---|---|
| `eval/llm_triage/test_llm_triage_eval.py:271` and `:288` | asserts SSOT.md contains the computed label-ceiling figures (`"{mixed} of {signatures}"`, `"{ceiling}/{n} = {pct}"`) and the qwen2.5:3b `k/n` | The AI-triage §1 row carries those figures in its one sentence, so the test keeps reading `SSOT.md` unchanged. If the owner prefers a shorter row, the test reads the newest log entry with `area: ai-triage` instead. |
| `eval/scorecard_registry.py:123-125` (`DOC_LINT_FILES`, `SSOT_SCANNED_SECTIONS = ("2", "3")`) and `tools/generate_scorecard.py:961-977` (`_ssot_scanned_lines`) | the doc lint scans only SSOT §2 and §3 for scorecard numbers | Scan all of the new SSOT.md (it is current state only): drop the section filter, or set it to `("1", "2", "3", "4")`. The log is not added to `DOC_LINT_FILES`. |
| `tools/test_generate_scorecard.py:683`, `:719-726`, `:730` | three cases write a fake SSOT with `## 2.` headings and assert which lines are scanned | Rewritten to the new scan rule (the case "section 1 is not scanned" inverts). |
| `tools/rule_cascade.py:54` (`COUNT_FILES`) | `count_mentions` lists every rule-total-looking number in SSOT.md that differs from the real total | Unchanged. It gets quieter, because old totals in historical rows leave the file. |
| `docs/claims.yml:493` (row `console-react`) and `:876` (the causal-gate row) | `evidence: - path: SSOT.md`, checked to exist by `claims.py --check` | Point at the log entry that holds the cited run (the 2026-10-16 90/90 run; the W3b/W3c gate rows). The note at `:498` changes "the SSOT.md row dated 2026-10-16" to that entry's path. |

### Checks and CI

| Where | Change |
|---|---|
| `run_all_tests.sh:832` (header "README/SSOT quote only numbers the card holds") | Text unchanged. A new stanza runs `tools/ssot.py --check` and `tools/test_ssot.py` (tier fast). |
| `tools/check_test_wiring.py` | No code change; it will require `tools/test_ssot.py` to be wired, which the stanza does. |
| `tools/ci_eval_filter.py:31` (changed paths that trigger the eval lint) | Unchanged: `SSOT.md` stays the linted file and the log is not linted. |
| `.github/workflows/ci.yml` fast-gate job | Passes the PR's base to `tools/ssot.py --check --base` for the append-only rule; on pushes to `main` the rule is skipped. |
| `.github/workflows/ci.yml:500`, `:503`, `:554` | Comments only (they cite the 2026-08-21 triage-row correction). Optional rewrite to the log entry path in M3. |
| `SECURITY-INSIGHTS.yml:4`, `:86`, `:88` | Stay valid: the evidence URL is the file, and "SSOT.md section 2 (proven vs. claim)" keeps its number and title. |

### Current docs that point readers at SSOT.md (33 files)

Links stay valid because the file name stays. What changes is what some of them promise.

| Where | Change |
|---|---|
| `CLAUDE.md:9`, `:74` | "Read `SSOT.md` first" stays; one added sentence: the history is in `docs/status/INDEX.md`, read it only for the story behind a row. |
| `CONTRIBUTING.md:128`, `:142`, `:145`, `:169` | Add "how to record status": at merge, update the area row's sentence and add one log entry; never edit an old entry. The §3 and §4 references stay valid. |
| `README.md:15`, `:29`, `:75`, `:77`, `:272`, `:387`, `:497` | No edit needed: §1 and §2 keep their numbers. Line 77 ("written down in SSOT.md and enforced by tests") is register row `why-honest` (`docs/claims.yml:174-188`), whose note says most SSOT rows are prose no test reads. After the split that row's evidence gains `tools/ssot.py --check`, and its status is judged again then, not in this proposal. |
| `REPRODUCE.md:151` ("SSOT.md says which fixtures are real captures and which are derived") | The parsers-and-normalization §1 row must keep that statement, or this line points at the log entry that does. |
| `TESTING.md:69`, `GOVERNANCE.md:110`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/bug_report.md:10`, `.github/ISSUE_TEMPLATE/feature_request.md:14` | No change (they link the file as the status page). |
| `docs/index.html` (4 links) and, once PR #232 merges, `docs/site/strings.json` | No change (links to the file). |
| ADRs `001`-`004`, `006`-`008`, `011`, `012`, `docs/adr/README.md`; the `INTERFACE.md` of ws4, ws6, ws8, ws9; `docs/deployment.md`, `docs/degradation-matrix.md`, `docs/false-correlation-findings.md`, `docs/mssp-quickstart.md`, `docs/ocsf-version-assessment.md`, `contracts/detection-coverage.md`, `benchmark/reproduction.md`, `CLAIMS.md` (generated) | References to "§2" or to the file stay valid. References to a dated row ("SSOT.md's 2026-08-05 rows", "the M7 Track Y rows") are found through `INDEX.md` by date; M3 may rewrite them to the entry path. |

### Code comments (46 code, config and data files)

Apart from the five readers above, every hit is a comment or docstring ("see SSOT.md §2", "SSOT.md's 2026-08-05
rows", "SSOT F4"). "§2" stays valid; dated-row references resolve through `INDEX.md`. No code change is required; M3
may rewrite them to entry paths in one mechanical commit.

### Historical files (54)

`CHANGELOG.md`, `docs/archive/`, `docs/handoff/`, `docs/superpowers/`, `docs/releases/`,
`docs/integration-2026-11-19.md` and the comments in `eval/twin/oracle*.yaml`: unchanged. They describe the file as
it was, and the log keeps that content.

### Outside this repo

The header names SSOT.md as the canonical pointer for the private `fengarde-sec` repo too; that sentence stays.
Links from the private repo to SSOT heading anchors should be checked once the headings settle. This proposal cannot
see that repo.

## Migration plan

Each step is one PR with its own owner OK. Nothing in M2 is reworded: content moves verbatim, so a script can check
the move instead of a person reading 440 KB.

| Step | What | Done when |
|---|---|---|
| M0 | Owner decides this proposal and the open questions below. | Decision recorded in this file's status line. |
| M1 | Tooling first: `tools/ssot.py` (index generator and `--check`), `tools/test_ssot.py`, the `area:` field in `docs/claims.yml` with `claims.py --check` support, wiring in `run_all_tests.sh`. Size and line caps run report-only against today's SSOT.md. | Gate green; the report lists today's size and line violations. |
| M2 | Content move, one PR, at an announced quiet moment (every open PR that adds an SSOT row conflicts once). A one-off script turns each §1 row, each §2 detail item, each resolved §4 item and §5 into a log entry, taking date and PR from the row's own text (rows with no date get the date of the commit that added them, from `git log -L`). The new SSOT.md is written by hand, one row per area, and reviewed. The five code readers change in the same PR. Proof of no loss: the script asserts that every non-blank line of the old SSOT.md appears verbatim in some log entry or in the new SSOT.md, and prints the count. | Gate green with caps still report-only; the no-loss assertion passes; `INDEX.md` generated. |
| M3 | Docs pass: `CLAUDE.md`, `CONTRIBUTING.md` (how to record status), `REPRODUCE.md:151` if needed; optional rewrite of dated-row comments to entry paths. | Gate green. |
| M4 | Caps become hard failures; the append-only rule turns on in CI. | Gate green on a PR that adds a log entry, and red on a planted edit to an existing entry. |

Rollback: reverting M2 restores the old SSOT.md. The log and the tooling are additive.

Size of the work: M1 and M2 carry it (a generator and check about the size of `tools/claims.py`, one migration
script, and the hand-written area rows). M3 and M4 are small.

## Open questions for the owner

1. **Keep the name `SSOT.md`?** Recommended: yes (133 inbound references, "§2" in code comments). The alternative,
   `STATUS.md` plus a stub SSOT.md, breaks nothing but leaves two names for one thing.
2. **Caps:** 30 KB and 600 characters per line, as proposed? 300 characters for the one-sentence state?
3. **One log file per entry, or one per month?** Recommended: per entry (append-only becomes checkable and PRs stop
   conflicting). Per month means fewer files but brings the conflicts back.
4. **Generated tally column from `docs/claims.yml`:** wanted? It adds the `area:` field to all 59 rows.
5. **The area list:** merge or split any of the 22?
6. **When to run M2:** it conflicts with every open PR that touches SSOT.md. After the current queue (#233, #234,
   #238, #239, #240, then #232) merges is the natural point.

## Appendix: every file that mentions SSOT

From `git grep -c SSOT -- . ':!SSOT.md'` on `e35f74f9`. Category: **code** = a code, config or data file (only the
five readers above parse SSOT.md; every other hit is a comment); **doc** = a current document; **hist** = historical,
unchanged.

| Category | Hits | File |
|---|---|---|
| code | 3 | `.github/workflows/ci.yml` |
| code | 3 | `SECURITY-INSIGHTS.yml` |
| code | 1 | `contracts/opensearch-mappings/ism-events-common-90d.json` |
| code | 1 | `contracts/rules/ot_new_device_on_segment.yml` |
| code | 1 | `contracts/triage-api.yaml` |
| code | 6 | `docs/claims.yml` |
| code | 2 | `eval/adversarial/layer_a.py` |
| code | 1 | `eval/adversarial/mutate.py` |
| code | 1 | `eval/adversarial/test_layer_a.py` |
| code | 1 | `eval/detection_accuracy/corpus_manifest.json` |
| code | 1 | `eval/llm_triage/stats.py` |
| code | 3 | `eval/llm_triage/test_llm_triage_eval.py` |
| code | 3 | `eval/scorecard_registry.py` |
| code | 1 | `eval/twin/baseline.json` |
| code | 1 | `eval/twin/causal_order.py` |
| code | 1 | `infra/docker-compose.ha.yml` |
| code | 1 | `infra/redis-sentinel-entrypoint.sh` |
| code | 1 | `pyproject.toml` |
| code | 1 | `run_all_tests.sh` |
| code | 1 | `services/shared/fairness.py` |
| code | 1 | `services/ws1-collectors/collectors/syslog_collector.py` |
| code | 1 | `services/ws2-normalization/enrichment/__init__.py` |
| code | 1 | `services/ws3-indexer/storage/opensearch.py` |
| code | 2 | `services/ws3-indexer/storage/test_opensearch_cas_concurrency_live.py` |
| code | 1 | `services/ws3-indexer/test_api_v1.py` |
| code | 1 | `services/ws3-indexer/test_list_alerts_correlation.py` |
| code | 1 | `services/ws3-indexer/test_mfa_live_e2e.py` |
| code | 1 | `services/ws4-detection/test_window_sentinel_failover_live.py` |
| code | 1 | `services/ws6-inventory/app.py` |
| code | 1 | `services/ws8-correlation/test_it_ot_chain.py` |
| code | 3 | `tools/backpressure_load_test.py` |
| code | 1 | `tools/chaos_failover_probe.py` |
| code | 1 | `tools/chaos_failover_test.py` |
| code | 1 | `tools/chaos_test.py` |
| code | 1 | `tools/ci_eval_filter.py` |
| code | 1 | `tools/coverage_gate.py` |
| code | 1 | `tools/fengarde_bench_live.py` |
| code | 1 | `tools/generate_benchmark.py` |
| code | 5 | `tools/generate_scorecard.py` |
| code | 1 | `tools/generate_trend_viewer.py` |
| code | 1 | `tools/ot_new_device_e2e.py` |
| code | 1 | `tools/rule_cascade.py` |
| code | 6 | `tools/test_generate_scorecard.py` |
| code | 1 | `tools/test_multi_tenant_isolation.py` |
| code | 1 | `tools/test_mutmut_shared.py` |
| code | 1 | `tools/test_mutmut_window.py` |
| doc | 1 | `.github/ISSUE_TEMPLATE/bug_report.md` |
| doc | 1 | `.github/ISSUE_TEMPLATE/feature_request.md` |
| doc | 3 | `CLAIMS.md` |
| doc | 2 | `CLAUDE.md` |
| doc | 4 | `CONTRIBUTING.md` |
| doc | 1 | `GOVERNANCE.md` |
| doc | 7 | `README.md` |
| doc | 1 | `REPRODUCE.md` |
| doc | 1 | `SECURITY.md` |
| doc | 1 | `TESTING.md` |
| doc | 1 | `benchmark/reproduction.md` |
| doc | 1 | `contracts/detection-coverage.md` |
| doc | 1 | `docs/adr/001-redis-streams-as-the-bus.md` |
| doc | 1 | `docs/adr/002-ocsf-as-the-only-normalized-shape.md` |
| doc | 1 | `docs/adr/003-opensearch-not-elasticsearch.md` |
| doc | 1 | `docs/adr/004-microservice-split-bus-only-coupling.md` |
| doc | 1 | `docs/adr/006-local-first-llm-triage.md` |
| doc | 2 | `docs/adr/007-cross-alert-correlation-separate-service.md` |
| doc | 2 | `docs/adr/008-no-pydantic-shared-schema-package.md` |
| doc | 2 | `docs/adr/011-ws8-edge-time-direction.md` |
| doc | 2 | `docs/adr/012-causal-evidence-keys.md` |
| doc | 1 | `docs/adr/README.md` |
| doc | 3 | `docs/degradation-matrix.md` |
| doc | 1 | `docs/deployment.md` |
| doc | 1 | `docs/false-correlation-findings.md` |
| doc | 4 | `docs/index.html` |
| doc | 1 | `docs/mssp-quickstart.md` |
| doc | 2 | `docs/ocsf-version-assessment.md` |
| doc | 1 | `eval/trend.jsonl` |
| doc | 1 | `services/ws4-detection/INTERFACE.md` |
| doc | 1 | `services/ws6-inventory/INTERFACE.md` |
| doc | 1 | `services/ws8-correlation/INTERFACE.md` |
| doc | 2 | `services/ws9-resolver/INTERFACE.md` |
| hist | 26 | `CHANGELOG.md` |
| hist | 1 | `docs/archive/2026-06-28-T3-loop-ownership-decision.md` |
| hist | 14 | `docs/archive/audit-2026-08-13.md` |
| hist | 10 | `docs/archive/reality-map-2026-08-07.md` |
| hist | 2 | `docs/archive/reviews/fixes_summary.md` |
| hist | 5 | `docs/archive/reviews/gap_hunt_full_report_2026-08-26.md` |
| hist | 4 | `docs/archive/reviews/independent_review_of_fixes.md` |
| hist | 1 | `docs/archive/reviews/independent_review_of_fixes_round2.md` |
| hist | 2 | `docs/archive/reviews/independent_security_audit_2026-08-06.md` |
| hist | 1 | `docs/archive/reviews/report_comparison_and_enhancements_2026-08-06.md` |
| hist | 1 | `docs/archive/reviews/review_adversarial_security.md` |
| hist | 7 | `docs/archive/reviews/review_architecture.md` |
| hist | 10 | `docs/archive/reviews/review_architecture_ha_audit.md` |
| hist | 4 | `docs/archive/reviews/review_code_quality.md` |
| hist | 6 | `docs/archive/reviews/review_design_decisions.md` |
| hist | 2 | `docs/archive/reviews/swarm_review_report.md` |
| hist | 1 | `docs/archive/reviews/unified_fix_plan_2026-08-06.md` |
| hist | 2 | `docs/handoff/2026-10-08-eval-harness-handoff.md` |
| hist | 1 | `docs/handoff/2026-10-22-session-log.md` |
| hist | 8 | `docs/handoff/design-specs/plan.json` |
| hist | 4 | `docs/handoff/design-specs/step1_external-corpus.json` |
| hist | 4 | `docs/handoff/design-specs/step2_storyline-coverage.json` |
| hist | 4 | `docs/handoff/design-specs/step3_causal-order.json` |
| hist | 7 | `docs/handoff/design-specs/step4_oracle-cross-check.json` |
| hist | 3 | `docs/handoff/design-specs/step5_adaptive-evasion.json` |
| hist | 5 | `docs/handoff/design-specs/step6_ratchet-ci.json` |
| hist | 7 | `docs/handoff/design-specs/step7_scorecard.json` |
| hist | 2 | `docs/handoff/review-areas.js` |
| hist | 29 | `docs/integration-2026-11-19.md` |
| hist | 2 | `docs/releases/v0.5.0.md` |
| hist | 2 | `docs/superpowers/specs/2026-07-02-fengarde-architecture-review.md` |
| hist | 6 | `docs/superpowers/specs/2026-07-21-audit-fix-plan.md` |
| hist | 2 | `docs/superpowers/specs/2026-07-21-s7-profinet-decision-gate.md` |
| hist | 2 | `docs/superpowers/specs/2026-07-22-mitre-fire-check.md` |
| hist | 1 | `docs/superpowers/specs/2026-07-22-modbus-anomaly-scope.md` |
| hist | 4 | `eval/twin/oracle.yaml` |
| hist | 5 | `eval/twin/oracle_endpoint_macro_c2.yaml` |
| hist | 5 | `eval/twin/oracle_excel_loader_domain_abuse.yaml` |
| hist | 6 | `eval/twin/oracle_flow_suricata_c2_exfil.yaml` |
| hist | 6 | `eval/twin/oracle_flow_suricata_ci_runner_tunnels.yaml` |
| hist | 6 | `eval/twin/oracle_flow_suricata_modbus_sabotage.yaml` |
| hist | 6 | `eval/twin/oracle_flow_zeek_ot_pivot.yaml` |
| hist | 3 | `eval/twin/oracle_infra_takeover.yaml` |
| hist | 3 | `eval/twin/oracle_insider_exfil.yaml` |
| hist | 4 | `eval/twin/oracle_it_intrusion.yaml` |
| hist | 1 | `eval/twin/oracle_network_credential_abuse.yaml` |
| hist | 4 | `eval/twin/oracle_ot_opcua_sabotage.yaml` |
| hist | 5 | `eval/twin/oracle_outlook_script_backdoor.yaml` |
| hist | 5 | `eval/twin/oracle_pdf_exploit_lateral.yaml` |
| hist | 4 | `eval/twin/oracle_phishing_bec.yaml` |
| hist | 4 | `eval/twin/oracle_ransomware.yaml` |
| hist | 5 | `eval/twin/oracle_reader_staged_loader.yaml` |
| hist | 3 | `eval/twin/oracle_supply_chain_ci.yaml` |
| hist | 1 | `eval/twin/oracle_win_credential_theft.yaml` |
