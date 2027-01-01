#!/usr/bin/env bash
# CI gate: Phase 0 contract validator + every workstream's contract test.
# Zero infrastructure required (memory bus, in-memory stores, stub LLM).
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
PY="${PYTHON:-python3}"
fail=0
FAILED=""; LAST_HEADER=""

# Reject positional args (R4-#127): this script takes none; an arg used to be
# silently ignored, so `./run_all_tests.sh --help` (or a typo) ran the WHOLE
# suite invisible to the caller. Unknown/extra args now fail fast with usage.
if [ "$#" -gt 0 ]; then
  echo "usage: $0   (no arguments; the zero-infra CI gate has no options)" >&2
  exit 64
fi

# CI tiers (docs: CONTRIBUTING.md "CI layout"). Unset GATE_TIER = the FULL gate: every
# block below runs, exactly as before the split. GATE_TIER=<a>,<b> runs only the blocks
# wrapped in `if tier_on <name>; then ... fi`. tools/test_gate_tiers.py proves every
# stanza sits in exactly one tier, so the tiers together are the full gate.
GATE_TIERS="fast eval-twin eval-layers eval-matrix eval-report eval-gates"
tier_on() {
  [ -z "${GATE_TIER:-}" ] && return 0
  case ",${GATE_TIER}," in *",$1,"*) return 0 ;; esac
  return 1
}
if [ -n "${GATE_TIER:-}" ]; then
  for t in $(echo "$GATE_TIER" | tr ',' ' '); do
    case " $GATE_TIERS " in *" $t "*) ;; *) echo "unknown GATE_TIER '$t' (valid: $GATE_TIERS)" >&2; exit 64 ;; esac
  done
fi

if tier_on fast; then  # tier: fast
echo "== Phase 0: contract validator =="; LAST_HEADER="== Phase 0: contract validator =="
$PY tools/validate_contract.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_validate_contract.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_homelab_compose.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_published_ports.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_indexer_waits_for_setup.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== S6: OCSF profile (metadata.version 1.10.0, declared class/activity pairs, deviations recomputed from captions, doc wording) =="; LAST_HEADER="== S6: OCSF profile =="
$PY tools/test_ocsf_profile.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== R1: claim register (docs/claims.yml -> docs/CLAIMS.md) + README/page/rules count agreement =="; LAST_HEADER="== R1: claim register + count agreement =="
$PY tools/claims.py --check || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/check_counts.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_claims.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
# H1: repo facts behind rows callout-opensearch, notdone-parsers, notdone-s7, cap-static-demo, intro-limits.
$PY tools/test_claim_guards.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_failed_logon_page.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_measured_figures.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }  # speed, outage and visit-counter figures
echo
echo "== P1: project site generated from the repo (strings EN+DE complete, counts, no third-party loads) =="; LAST_HEADER="== P1: project site generator =="
$PY tools/build_site.py --check || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_build_site.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Doc links: every repo-internal link in the docs resolves (relative, repo URLs, site {gh}/ links) =="; LAST_HEADER="== Doc links =="
$PY tools/check_doc_links.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_check_doc_links.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== CHANGELOG fragments (changelog.d/ names and format, release fold, CI guard) =="; LAST_HEADER="== CHANGELOG fragments =="
$PY tools/changelog.py --check || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_changelog.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== SSOT split: SSOT.md headings, append-only status log (docs/status/log/), size limits =="; LAST_HEADER="== SSOT split: SSOT.md + status log =="
$PY tools/ssot.py --check || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_ssot.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== R6: governance files (CODEOWNERS owners in MAINTAINERS.md, merge policy and ladder stated) =="; LAST_HEADER="== R6: governance files =="
$PY tools/test_governance.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== OSPS-LE-03.02: every service Dockerfile sets the licence label and copies LICENSE (read, not built) =="; LAST_HEADER="== OSPS-LE-03.02: image licence =="
$PY tools/test_image_licence.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== R4: issue forms + docs/guides/testing.md (forms parse, links resolve) =="; LAST_HEADER="== R4: issue forms + testing guide =="
$PY tools/test_issue_templates.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== A6: anti-dormancy check (rules must be satisfiable by a real parser) =="; LAST_HEADER="== A6: anti-dormancy check (rules must be satisfiable by a real parser) =="
$PY tools/check_rule_producers.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-0.1-A: lane-coverage meta-guard (services/parsers/rules/live-tests/HTTP-surface/pin-consistency) =="; LAST_HEADER="== WP-0.1-A: lane-coverage meta-guard (services/parsers/rules/live-tests/HTTP-surface/pin-consistency) =="
$PY tools/check_lane_coverage.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/check_lane_coverage.py --self-test || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/check_lock_markers.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_check_lock_markers.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/check_ha_min_replicas.py --self-test && $PY tools/check_ha_min_replicas.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/check_ha_restart.py --self-test && $PY tools/check_ha_restart.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/check_ha_sentinel_timing.py --self-test && $PY tools/check_ha_sentinel_timing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== flake policy: every quarantined flake (.github/flaky-quarantine.yml) is owned, evidenced and inside its 14-day expiry =="; LAST_HEADER="== flake policy: quarantine register =="
$PY tools/check_flaky_quarantine.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_check_flaky_quarantine.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== CI gate self-checks: the failure summary names whole sections; container-smoke counts every Prometheus target; the timing wrapper keeps the exit code =="; LAST_HEADER="== CI gate self-checks =="
$PY tools/test_gate_summary.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_gate_timing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_check_npm_audit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_prometheus_target_count.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== B4: rule validation gate (schema, condition parse, operator safety) =="; LAST_HEADER="== B4: rule validation gate (schema, condition parse, operator safety) =="
$PY tools/validate_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_validate_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== tools: dns_cardinality_report (measures the UNVERIFIED DNS allowlist; never edits it) =="; LAST_HEADER="== tools: dns_cardinality_report (measures the UNVERIFIED DNS allowlist; never edits it) =="
$PY tools/test_dns_cardinality_report.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== tools: alert_fp_report (WP-2.3: alerts per rule per day + top noisy sources, from a JSONL dump) =="; LAST_HEADER="== tools: alert_fp_report =="
$PY tools/test_alert_fp_report.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-2.2 labelling lane: export->label->scrub->publish refusal + eval/real per-rule precision =="; LAST_HEADER="== WP-2.2 labelling lane =="
$PY tools/test_alert_labeller.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_label_words.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== RD1 lab sandbox kit: wsb isolation, sandbox-only guard, no network or host access (static) =="; LAST_HEADER="== RD1 lab sandbox kit =="
$PY tools/test_lab_sandbox.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== RD1 capture scrubber: fabricated records, planted identifiers gone, fail-closed, never writes into a work tree =="; LAST_HEADER="== RD1 capture scrubber =="
$PY tools/test_scrub_capture.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== RD1 capture kit plan: warm-up past the guard, storylines and churn grade on simulated captures, old design says no =="; LAST_HEADER="== RD1 capture kit plan =="
$PY lab/windows/test_capture_kit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== S7 ISM coverage: every index WS-3 writes has a retention policy (or a reasoned exemption), one index template and a hardened role pattern =="; LAST_HEADER="== S7 ISM coverage =="
$PY tools/test_ism_coverage.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws3-indexer/test_canonical_bucketing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws3-indexer/test_canonical_locate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3.1 TLS profile: plaintext publishes removed, caddy 443/local-CA only =="; LAST_HEADER="== WP-3.1 TLS profile =="
$PY tools/test_tls_profile.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3.2 prod gate: FENGARDE_PROFILE=prod refuses insecure starts, first-boot file =="; LAST_HEADER="== WP-3.2 prod gate =="
$PY tools/test_prodcheck.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_ws3_prod_ordering.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_compose_prod_env.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== tools: fengarde_loadtest harness (percentiles + realistic profile stays alert-light) =="; LAST_HEADER="== tools: fengarde_loadtest harness (percentiles + realistic profile stays alert-light) =="
$PY tools/test_fengarde_loadtest.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== tools: capacity_envelope (CI runner envelope table + WS-8 soak verdict, S4) =="; LAST_HEADER="== tools: capacity_envelope (CI runner envelope table + WS-8 soak verdict, S4) =="
$PY tools/test_capacity_envelope.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 window counter: single-EVALSHA dispatch (live parity vs pipeline runs in CI redis-integration) =="; LAST_HEADER="== ws4 window counter: single-EVALSHA dispatch (live parity vs pipeline runs in CI redis-integration) =="
$PY services/ws4-detection/test_window_lua.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 per-event batched window ops: verdicts == sequential, one hit_many per event =="; LAST_HEADER="== ws4 per-event batched window ops: verdicts == sequential, one hit_many per event =="
$PY services/ws4-detection/test_window_pipeline.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== coverage gate floor/buffer tests (was orphaned -- only run directly) =="; LAST_HEADER="== coverage gate floor/buffer tests (was orphaned -- only run directly) =="
$PY tools/test_coverage_gate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== R4-#123: every test_*.py must be wired (or a documented live-only orphan) =="; LAST_HEADER="== R4-#123: every test_*.py must be wired (or a documented live-only orphan) =="
$PY tools/check_test_wiring.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3-E: ot-points business_context schema (additive optional block, yaml.safe_load-validated) =="; LAST_HEADER="== WP-3-E: ot-points business_context schema (additive optional block, yaml.safe_load-validated) =="
$PY tools/test_ot_points_business_context.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Sigma import: regex->glob translation + rule sanitization =="; LAST_HEADER="== Sigma import: regex->glob translation + rule sanitization =="
$PY tools/test_fix_m18_sigma_glob.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_import_sigma_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

for ws in ws1-collectors ws2-normalization ws3-indexer ws4-detection ws5-ai ws6-inventory ws7-dashboard ws8-correlation ws9-resolver; do
  echo
  echo "== $ws =="; LAST_HEADER="== $ws =="
  ( cd "services/$ws" && $PY test_contract.py ) || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
done

echo
echo "== ws8 sensitivity: promotion trigger + no-transitive-merge guarantees actually break under mutation =="; LAST_HEADER="== ws8 sensitivity: promotion trigger + no-transitive-merge guarantees actually break under mutation =="
$PY services/ws8-correlation/test_correlator_sensitivity.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-2-C: incident.graph provenance edges (no transitive inference) =="; LAST_HEADER="== WP-2-C: incident.graph provenance edges (no transitive inference) =="
$PY services/ws8-correlation/test_incident_graph.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3-A: incident.graph v2 typed causal DAG (canonical entity_id nodes, typed kinds, v1 builder byte-for-byte) =="; LAST_HEADER="== WP-3-A: incident.graph v2 typed causal DAG (canonical entity_id nodes, typed kinds, v1 builder byte-for-byte) =="
$PY services/ws8-correlation/test_incident_graph_v2.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-011: incident.graph v2 edge evidence intervals (first/last_ts_ms, counts; additive, ts_ms unchanged) =="; LAST_HEADER="== ADR-011 edge intervals =="
$PY services/ws8-correlation/test_edge_intervals.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-012: incident.graph v2 links[] from causal keys (cap 1000 + truncated, no cross-incident link, trust, order) =="; LAST_HEADER="== ADR-012 incident links =="
$PY services/ws8-correlation/test_incident_links.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-012 hop condition: a path through an entity edge or a tactic label is never causal, 8-hop cap, every-hop rule mutation-tested on the real ws8 =="; LAST_HEADER="== ADR-012 hop condition =="
$PY services/ws8-correlation/test_causal_hops.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-012 S13: ws8 reconstructed process links (nearest alerted ancestor, never causal, tier_leak mutant, cross-incident suppressed) =="; LAST_HEADER="== ADR-012 S13: ws8 reconstructed process links (nearest alerted ancestor, never causal, tier_leak mutant, cross-incident suppressed) =="
$PY services/ws8-correlation/test_reconstructed_links.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws8 NEW-hunt regression: flat prometheus skip keys + skew-future/NaN time rejected + fully-anonymous deterministic member id + oldest-by-time member-cap eviction =="; LAST_HEADER="== ws8 NEW-hunt regression: flat prometheus skip keys + skew-future/NaN time rejected + fully-anonymous deterministic member id + oldest-by-time member-cap eviction =="
$PY services/ws8-correlation/test_correlator_new_hunt.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws8 campaign view: shared-alert linking, tenant isolation, no entity-only merge =="; LAST_HEADER="== ws8 campaign view =="
$PY services/ws8-correlation/test_campaigns.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws8 window backend: redis-sentinel/redis select the Redis-backed counter (ws8:corr), memory the deque, state survives re-instantiation =="; LAST_HEADER="== ws8 window backend =="
$PY services/ws8-correlation/test_window_backend.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws8 shared correlator state: tactics/scores/members survive a restart and converge across replicas (one incident id, no double-mint) =="; LAST_HEADER="== ws8 shared correlator state =="
$PY services/ws8-correlation/test_shared_state.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws8 track bounds: entries and calls per alert stay flat past the member cap; redelivery, late alerts and two interleaved replicas give the same incident =="; LAST_HEADER="== ws8 track bounds =="
$PY services/ws8-correlation/test_track_bounds.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws8 member records: every alert that leaves an incident is recorded before it leaves (crash, second replica, replay, old tracks) =="; LAST_HEADER="== ws8 member records =="
$PY services/ws8-correlation/test_member_records.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws8 incident ids: an attack that returns after its track expired gets an id of its own; redelivery, crash and replicas keep the id =="; LAST_HEADER="== ws8 incident ids =="
$PY services/ws8-correlation/test_incident_id.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo "== ws8 timeline (owner decision WS-8 B, 2026-10-14): read-side time order of an incident's member alerts =="; LAST_HEADER="== ws8 timeline (owner decision WS-8 B, 2026-10-14): read-side time order of an incident's member alerts =="
$PY services/ws8-correlation/test_timeline.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws8 IT->OT chain: SSH brute force + Modbus write from one IP is one incident (real parsers, rules, correlator); a different writer is not linked =="; LAST_HEADER="== ws8 IT->OT chain =="
$PY services/ws8-correlation/test_it_ot_chain.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 WS-8 wiring: incident routing (day-stable across growth), storage list_incidents, OpenSearch wire format =="; LAST_HEADER="== ws3 WS-8 wiring: incident routing (day-stable across growth), storage list_incidents, OpenSearch wire format =="
$PY services/ws3-indexer/test_ws8_incidents_routing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws3 incident members: records stored once, never over an incident, per tenant, kept on the bus until read =="; LAST_HEADER="== ws3 incident members =="
$PY services/ws3-indexer/test_incident_members.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== ws3 v0.3 (C1): triage API (persistence, tolerant defaults, malformed input) =="; LAST_HEADER="== ws3 v0.3 (C1): triage API (persistence, tolerant defaults, malformed input) =="
$PY services/ws3-indexer/test_triage_api.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 read-plane (2026-08-27 gap-hunt): list_alerts/events/incidents default-tenant parity =="; LAST_HEADER="== ws3 read-plane (2026-08-27 gap-hunt): list_alerts/events/incidents default-tenant parity =="
$PY services/ws3-indexer/test_opensearch_list_default_filters.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 MemoryStore (R4-#4): find_report returns the NEWEST across a daily rollover =="; LAST_HEADER="== ws3 MemoryStore (R4-#4): find_report returns the NEWEST across a daily rollover =="
$PY services/ws3-indexer/test_find_report_newest.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 _emit funnel key (R4-#27: present-but-None ingest_id falls back to src-ip) =="; LAST_HEADER="== ws4 _emit funnel key (R4-#27: present-but-None ingest_id falls back to src-ip) =="
$PY services/ws3-indexer/test_ws4_emit_ingest_key.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 optimistic concurrency (CAS) for multi-replica triage writes =="; LAST_HEADER="== ws3 optimistic concurrency (CAS) for multi-replica triage writes =="
$PY services/ws3-indexer/test_storage_cas.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-2-I: triage_api.py make_handler decomposition (per-route testability) =="; LAST_HEADER="== WP-2-I: triage_api.py make_handler decomposition (per-route testability) =="
$PY services/ws3-indexer/test_route_decomposition.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3-B: evidence package (hash-chained, tamper-evident, reporting.md seam) =="; LAST_HEADER="== WP-3-B: evidence package (hash-chained, tamper-evident, reporting.md seam) =="
$PY services/ws3-indexer/test_evidence_package.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 5 (2026-09-04): entity/causal-graph/evidence read path =="; LAST_HEADER="== Phase 5 (2026-09-04): entity/causal-graph/evidence read path =="
$PY services/ws3-indexer/test_phase5_read_path.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3: an id in a path may hold any character (slash, percent, dot segment, UTF-8) =="; LAST_HEADER="== ws3: an id in a path may hold any character (slash, percent, dot segment, UTF-8) =="
$PY services/ws3-indexer/test_ids_in_path.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-012 WP 9: graph route names the hashed keys behind each link (response-only) =="; LAST_HEADER="== ADR-012 WP 9: graph route names the hashed keys behind each link (response-only) =="
$PY services/ws3-indexer/test_graph_links.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 (P1.3): OpenSearch index transient-retry / permanent-surface =="; LAST_HEADER="== ws3 (P1.3): OpenSearch index transient-retry / permanent-surface =="
$PY services/ws3-indexer/test_opensearch_retry.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 HA kill test order: no node killed before the index is green with a replica; a lost pre-kill write fails (CI ha-live flake, 2026-12-16) =="; LAST_HEADER="== ws3 HA kill test order =="
$PY services/ws3-indexer/storage/test_opensearch_ha_failover_order.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 (S3): OpenSearch basic auth when OPENSEARCH_USERNAME is set, none when unset =="; LAST_HEADER="== ws3 (S3): OpenSearch basic auth =="
$PY services/ws3-indexer/test_opensearch_auth.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 (S3b d): OpenSearch HTTPS verified against OPENSEARCH_CA_FILE =="; LAST_HEADER="== ws3 (S3b d): OpenSearch TLS =="
$PY services/ws3-indexer/test_opensearch_tls.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 P1-4 (2026-07-21 audit): OpenSearch _bulk API (NDJSON, partial-failure parsing) =="; LAST_HEADER="== ws3 P1-4 (2026-07-21 audit): OpenSearch _bulk API (NDJSON, partial-failure parsing) =="
$PY services/ws3-indexer/test_bulk_index.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3-indexer daemon bulk writes (ack order, partial failure, redelivery, 409, CAS alerts) =="; LAST_HEADER="== ws3-indexer daemon bulk writes (ack order, partial failure, redelivery, 409, CAS alerts) =="
$PY services/ws3-indexer/test_bulk_handler.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 P1-4 remainder: normalized/scored double-index is order-independent =="; LAST_HEADER="== ws3 P1-4 remainder: normalized/scored double-index is order-independent =="
$PY services/ws3-indexer/test_double_index_order.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 M4.3: rule-summary read model (list_rule_summaries, tenant disable, _contracts_dir) =="; LAST_HEADER="== ws3 M4.3: rule-summary read model (list_rule_summaries, tenant disable, _contracts_dir) =="
$PY services/ws3-indexer/test_rules_view.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3: StorageAdapter legacy CAS/versioning default methods =="; LAST_HEADER="== ws3: StorageAdapter legacy CAS/versioning default methods =="
$PY services/ws3-indexer/test_adapter_defaults.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3: redelivered alerts preserve analyst triage (CAS guard against clobber) =="; LAST_HEADER="== ws3: redelivered alerts preserve analyst triage (CAS guard against clobber) =="
$PY services/ws3-indexer/test_alert_triage_clobber.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== v0.4 (S1): opt-in API-key auth (ws3 triage, ws6 inventory) =="; LAST_HEADER="== v0.4 (S1): opt-in API-key auth (ws3 triage, ws6 inventory) =="
$PY services/ws3-indexer/test_auth.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws6-inventory/test_auth.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 login sessions (C11): role and customer per route, shared login with ws3 =="; LAST_HEADER="== ws6 login sessions (C11): role and customer per route, shared login with ws3 =="
$PY services/ws6-inventory/test_session_roles.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_shared_login.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo "== services talk only through the bus (ADR-004, ADR-014) =="; LAST_HEADER="== services talk only through the bus (ADR-004, ADR-014) =="
$PY tools/test_bus_only_coupling.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo "== ws6 tenant isolation (F1, 2026-07-29 audit): schema/route/migration scoping =="; LAST_HEADER="== ws6 tenant isolation (F1, 2026-07-29 audit): schema/route/migration scoping =="
$PY services/ws6-inventory/test_tenant_isolation.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 stores: concurrent reads on the shared SQLite connection (console parallel GETs) =="; LAST_HEADER="== ws6 stores: concurrent reads on the shared SQLite connection (console parallel GETs) =="
$PY services/ws6-inventory/test_store_threading.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws6-inventory/test_shared_write_lock.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 upsert persists sector + type (admin add-device dropped both) =="; LAST_HEADER="== ws6 upsert persists sector + type (admin add-device dropped both) =="
$PY services/ws6-inventory/test_upsert_attrs.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 one canonical MAC key per device (three spellings, stored-key migration) =="; LAST_HEADER="== ws6 one canonical MAC key per device (three spellings, stored-key migration) =="
$PY services/ws6-inventory/test_mac_canonical.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 per-tenant API keys, hashed at rest (F1 2nd follow-up, 2026-07-30 audit) =="; LAST_HEADER="== ws6 per-tenant API keys, hashed at rest (F1 2nd follow-up, 2026-07-30 audit) =="
$PY services/ws6-inventory/test_keystore.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 manage_keys.py operator CLI (provision/revoke/list) =="; LAST_HEADER="== ws6 manage_keys.py operator CLI (provision/revoke/list) =="
$PY services/ws6-inventory/test_manage_keys.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 new-device diff (M7 Track Y): baseline, per-tenant state, restart durability =="; LAST_HEADER="== ws6 new-device diff (M7 Track Y): baseline, per-tenant state, restart durability =="
$PY services/ws6-inventory/test_new_device_diff.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 bus consumer (M7 Track Y follow-up): assets.updates -> raw.events, real parser round-trip =="; LAST_HEADER="== ws6 bus consumer (M7 Track Y follow-up): assets.updates -> raw.events, real parser round-trip =="
$PY services/ws6-inventory/test_bus_consumer.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 bus supervisor (R3-1): dead consumer restarted with capped back-off, /health down meanwhile, give-up exits =="; LAST_HEADER="== ws6 bus supervisor (R3-1) =="
$PY services/ws6-inventory/test_bus_supervisor.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 bus stall (D4): hung consumer -> /health 503 then exit; quiet and slow are not hangs =="; LAST_HEADER="== ws6 bus stall (D4): hung consumer -> /health 503 then exit; quiet and slow are not hangs =="
$PY services/ws6-inventory/test_bus_stall.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws6 tenant allow-list (C15): unlisted tenants refused on assets.updates =="; LAST_HEADER="== ws6 tenant allow-list (C15): unlisted tenants refused on assets.updates =="
$PY services/ws6-inventory/test_tenant_allowlist_gate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.2 RBAC: users/sessions/roles (unit) =="; LAST_HEADER="== M4.2 RBAC: users/sessions/roles (unit) =="
$PY services/shared/test_rbac.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== session-store lifecycle (memory; redis half is opt-in via make test-live) =="; LAST_HEADER="== session-store lifecycle (memory; redis half is opt-in via make test-live) =="
$PY services/shared/test_sessions.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.2 RBAC: login/logout/roles/tenant isolation (real HTTP) =="; LAST_HEADER="== M4.2 RBAC: login/logout/roles/tenant isolation (real HTTP) =="
$PY services/ws3-indexer/test_rbac_api.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-6.2 dashboard tenant scoping: /dashboard/* + /auth/check-admin (real HTTP) =="; LAST_HEADER="== WP-6.2 dashboard tenant scoping: /dashboard/* + /auth/check-admin (real HTTP) =="
$PY services/ws3-indexer/test_dashboard_scope.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== admin API: users CRUD + last-admin guard + session revocation, redacted webhooks, rule on/off (real HTTP) =="; LAST_HEADER="== admin API: users CRUD + last-admin guard + session revocation, redacted webhooks, rule on/off (real HTTP) =="
$PY services/ws3-indexer/test_admin_api.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== account changes end the open sessions, both session stores (real HTTP) =="; LAST_HEADER="== account changes end the open sessions, both session stores (real HTTP) =="
$PY services/ws3-indexer/test_session_end.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WS-3 checks access again when the body of a write has arrived (real HTTP) =="; LAST_HEADER="== WS-3 checks access again when the body of a write has arrived (real HTTP) =="
$PY services/ws3-indexer/test_late_write.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== admin add-device: POST /inventory/assets -> fake WS-6 (MAC normalise, 400/502, admin-only, audit) =="; LAST_HEADER="== admin add-device: POST /inventory/assets -> fake WS-6 (MAC normalise, 400/502, admin-only, audit) =="
$PY services/ws3-indexer/test_inventory_write.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.3 versioned REST API: GET /alerts, /events, /rules (+/api/v1 aliases), spec-vs-code =="; LAST_HEADER="== M4.3 versioned REST API: GET /alerts, /events, /rules (+/api/v1 aliases), spec-vs-code =="
$PY services/ws3-indexer/test_api_v1.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WS-3 routes vs contracts/triage-api.yaml, both directions (in memory, no network) =="; LAST_HEADER="== WS-3 routes vs contracts/triage-api.yaml, both directions (in memory, no network) =="
$PY services/ws3-indexer/test_route_contract.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Design-C (2026-07-29 audit): list_alerts actor/src_ip manual correlation filters =="; LAST_HEADER="== Design-C (2026-07-29 audit): list_alerts actor/src_ip manual correlation filters =="
$PY services/ws3-indexer/test_list_alerts_correlation.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.4 outbound webhooks: HMAC sign/verify, delivery, retry policy, tenant/score filtering =="; LAST_HEADER="== M4.4 outbound webhooks: HMAC sign/verify, delivery, retry policy, tenant/score filtering =="
$PY services/ws3-indexer/test_webhooks.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== v0.4 (R): incident-report hook (template backend, contract, HTTP fallback) =="; LAST_HEADER="== v0.4 (R): incident-report hook (template backend, contract, HTTP fallback) =="
$PY services/ws3-indexer/test_reporting.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws3-indexer/test_report_ai_http.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== F3: router.py rejects (never normalizes) a malformed tenant_id in index names =="; LAST_HEADER="== F3: router.py rejects (never normalizes) a malformed tenant_id in index names =="
$PY services/ws3-indexer/test_router.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

# Extended zero-infra suite (runner, window counters, boolean evaluator, e2e).
# Still no Docker/Redis/OpenSearch — all on the memory bus + in-memory store.
echo
echo "== shared runner =="; LAST_HEADER="== shared runner =="
$PY services/shared/test_runner.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== a requeued dead letter reaches the consumer that failed (dlq_peek, runner, ws3) =="; LAST_HEADER="== requeued dead letters =="
$PY tools/test_dlq_peek.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== a dependency that is down uses up no redeliveries (runner, bus) =="; LAST_HEADER="== dependency outage =="
$PY services/shared/test_dependency_outage.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== an OpenSearch outage makes no dead letters of valid messages (ws3) =="; LAST_HEADER="== store outage =="
$PY services/ws3-indexer/test_store_outage.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== gate concurrency: every port-binding suite passes with two copies at once (OS-assigned ports, no fixed-port collision) =="; LAST_HEADER="== gate concurrency =="
$PY tools/test_gate_concurrency.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared runner P1-8 remainder: XACK batching in the real consume loop =="; LAST_HEADER="== shared runner P1-8 remainder: XACK batching in the real consume loop =="
$PY services/shared/test_ack_batching.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared runner acknowledgement through serve(), no spy (RedisBus half runs in CI redis-integration) =="; LAST_HEADER="== shared runner acknowledgement through serve() =="
$PY services/shared/test_ack_daemon_path.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared envelope v1 (M1) =="; LAST_HEADER="== shared envelope v1 (M1) =="
$PY services/shared/test_envelope.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared ocsf helpers (P0-1: IPv4-mapped-IPv6 normalization) =="; LAST_HEADER="== shared ocsf helpers (P0-1: IPv4-mapped-IPv6 normalization) =="
$PY services/shared/test_ocsf.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared causal_keys (ADR-012 WP2: canonicalisers, dropped none-values, injective key hash) =="; LAST_HEADER="== shared causal_keys (ADR-012 WP2) =="
$PY services/shared/test_causal_keys.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared sealing (ADR-013 WP-1: RFC 9162 Merkle log, CT reference roots, inclusion/consistency proofs, leaf encodings) =="; LAST_HEADER="== shared sealing (ADR-013 WP-1) =="
$PY services/shared/test_sealing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared seal state (ADR-013 Amendment 4: which of two tail records counts, an earlier state of the log, where a record goes) =="; LAST_HEADER="== shared seal state (ADR-013 Amendment 4) =="
$PY services/shared/test_seal_state.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo "== ws10 sealer core (ADR-013 WP-2a: append-only per-tenant log, checkpoint policy, tamper refusal at startup, crash repair) =="; LAST_HEADER="== ws10 sealer core (ADR-013 WP-2a) =="
$PY services/ws10-sealer/test_sealer_core.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 Ed25519 signer (ADR-013: RFC 8032 vector, real-signer sealer without the test flag) =="; LAST_HEADER="== ws10 Ed25519 signer =="
$PY services/ws10-sealer/test_ed25519_signer.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 service e2e (ADR-013 WP-2b: seal.leaves in on the memory bus -> signed seal.checkpoints out, inclusion proof from leaves.bin, receipts, dedupe) =="; LAST_HEADER="== ws10 service e2e (ADR-013 WP-2b) =="
$PY services/ws10-sealer/test_service_e2e.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 poison/restart (ADR-013 WP-2b: poisoned log reopened, fatal on a changed log, restart, one writer, allow-list, key file) =="; LAST_HEADER="== ws10 poison/restart (ADR-013 WP-2b) =="
$PY services/ws10-sealer/test_poison_restart.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 tile store (ADR-013: tree and checkpoints on disk, restart restores, nodes.bin rebuilt at open, bounded memory) =="; LAST_HEADER="== ws10 tile store (ADR-013) =="
$PY services/ws10-sealer/test_tile_store.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 checkpoint limit: a backlog is signed in steps (ADR-013 Part 6) =="; LAST_HEADER="== ws10 checkpoint limit =="
$PY services/ws10-sealer/test_checkpoint_limit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 deferred verify + tenant allow-list (owner decisions 2026-12-15: fast open, nothing signed before the full verify, periodic re-check halts, unknown tenants dead-lettered) =="; LAST_HEADER="== ws10 deferred verify + tenant allow-list =="
$PY services/ws10-sealer/test_deferred_verify.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 a damaged or unreadable log stops its own tenant only (start, running, crash remnants, catch-up) =="; LAST_HEADER="== ws10 damaged log stops its own tenant only =="
$PY services/ws10-sealer/test_damaged_log.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 seal index (ADR-013 Amendment 1: per-document map on disk = reference, replay + tamper refusal, crash cuts, gap-free catch-up) =="; LAST_HEADER="== ws10 seal index (ADR-013 Amendment 1) =="
$PY services/ws10-sealer/test_seal_index.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 tail record (ADR-013 Amendment 3: signed bytes, slot states, newer record, no checkpoint passes as one) =="; LAST_HEADER="== ws10 tail record (ADR-013 Amendment 3) =="
$PY services/ws10-sealer/test_tail_record.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 signed tail: starts and tampering =="; LAST_HEADER="== ws10 signed tail: starts and tampering =="
$PY services/ws10-sealer/test_tail_start.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 signed tail: accepting an existing store =="; LAST_HEADER="== ws10 signed tail: accepting an existing store =="
$PY services/ws10-sealer/test_tail_command.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 signed tail: a crash at every call =="; LAST_HEADER="== ws10 signed tail: a crash at every call =="
$PY services/ws10-sealer/test_tail_crash.py --part steps || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 signed tail: disk errors and random runs =="; LAST_HEADER="== ws10 signed tail: disk errors and random runs =="
$PY services/ws10-sealer/test_tail_crash.py --part errors || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 second copy of the tail records: what a start does (ADR-013 Amendment 4) =="; LAST_HEADER="== ws10 second copy: starts =="
$PY services/ws10-sealer/test_copy_start.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 second copy: a crash or an error at the calls to both places (all ways: nightly-sealer.yml) =="; LAST_HEADER="== ws10 second copy: a crash at every call =="
$PY services/ws10-sealer/test_copy_run.py --part crashes || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 second copy: it fails, hangs or is slow while running (random runs: nightly-sealer.yml) =="; LAST_HEADER="== ws10 second copy: failures while running =="
$PY services/ws10-sealer/test_copy_run.py --part failures || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws10 second copy: set-up, stop, and accepting a log that lacks entries =="; LAST_HEADER="== ws10 second copy: commands =="
$PY services/ws10-sealer/test_copy_command.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== shared tenant allow-list (FENGARDE_TENANTS, allowed-tenants.txt, default + TENANT_ID; refusals; reload) =="; LAST_HEADER="== shared tenant allow-list =="
$PY services/shared/test_tenant_allowlist.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws3 + ws4 tenant allow-list: unlisted tenants dead-lettered before scoring or indexing; off without a list; reload; requeue; bounded under made-up ids =="; LAST_HEADER="== ws3 + ws4 tenant allow-list =="
$PY services/ws3-indexer/test_tenant_allowlist_gate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws4-detection/test_tenant_allowlist_gate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws3 sealing (ADR-013 WP-3: seal.leaves after the write and before the ack, triage unsealed, checkpoints/receipts indexed per tenant, end to end with WS-10) =="; LAST_HEADER="== ws3 sealing (ADR-013 WP-3) =="
$PY services/ws3-indexer/test_seal.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws3 evidence package v2 + fengarde-verify v2 (ADR-013 WP-4: proofs from the tile store, Ed25519 checkpoint with a pinned key, tamper cases fail, superseded, mutants) =="; LAST_HEADER="== ws3 evidence package v2 (ADR-013 WP-4) =="
$PY services/ws3-indexer/test_evidence_v2.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws3 seal status (roadmap C4: sealed only after the proof and the signature were checked; forged receipts, changed checkpoints, damaged tiles, no key) =="; LAST_HEADER="== ws3 seal status (roadmap C4) =="
$PY services/ws3-indexer/test_seal_status.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo "== shared bus trim_acked (P0-5: acked-stream reaper; RedisBus half is opt-in via make test-live) =="; LAST_HEADER="== shared bus trim_acked (P0-5: acked-stream reaper; RedisBus half is opt-in via make test-live) =="
$PY services/shared/test_bus_trim_acked.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared bus lag (P1-7: real backlog signal; RedisBus half is opt-in via make test-live) =="; LAST_HEADER="== shared bus lag (P1-7: real backlog signal; RedisBus half is opt-in via make test-live) =="
$PY services/shared/test_bus_lag.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared bus fan-out (multi-consumer-group fan-out + ack independence) =="; LAST_HEADER="== shared bus fan-out (multi-consumer-group fan-out + ack independence) =="
$PY services/shared/test_bus_groups.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== bus wire parity: memory backend rejects what Redis rejects and never shares a payload dict =="; LAST_HEADER="== bus wire parity =="
$PY services/shared/test_bus_wire_parity.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared bus PEL-cap in-flight eviction (2026-08-27 gap-hunt #1: at-least-once) =="; LAST_HEADER="== shared bus PEL-cap in-flight eviction (2026-08-27 gap-hunt #1: at-least-once) =="
$PY services/shared/test_bus_pel_cap.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared runner metrics provider error logging (2026-08-27 gap-hunt #3) =="; LAST_HEADER="== shared runner metrics provider error logging (2026-08-27 gap-hunt #3) =="
$PY services/shared/test_runner_metrics.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared outbound_http SSRF guard + pinned opener (2026-08-27 gap-hunt #5/#9, R3-58/65) =="; LAST_HEADER="== shared outbound_http SSRF guard + pinned opener (2026-08-27 gap-hunt #5/#9, R3-58/65) =="
$PY services/shared/test_outbound_http.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared window redelivery timestamp-refresh parity (2026-08-27 gap-hunt #6, R3-61) =="; LAST_HEADER="== shared window redelivery timestamp-refresh parity (2026-08-27 gap-hunt #6, R3-61) =="
$PY services/shared/test_window.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared bus read count (P1-8: XREADGROUP batch size; RedisBus-only, opt-in via make test-live) =="; LAST_HEADER="== shared bus read count (P1-8: XREADGROUP batch size; RedisBus-only, opt-in via make test-live) =="
$PY services/shared/test_bus_read_count.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared bus redis-fallback exception narrowing (code-quality #1, 2026-07-29 audit) =="; LAST_HEADER="== shared bus redis-fallback exception narrowing (code-quality #1, 2026-07-29 audit) =="
$PY services/shared/test_bus_redis_fallback.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared bus Sentinel failover on the generator methods (2026-08-05) =="; LAST_HEADER="== shared bus Sentinel failover on the generator methods (2026-08-05) =="
$PY services/shared/test_sentinel_failover.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared log level gate (P2-3, 2026-07-21 audit) =="; LAST_HEADER="== shared log level gate (P2-3, 2026-07-21 audit) =="
$PY services/shared/test_log.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared runner traceback throttle (P2-4, 2026-07-21 audit) =="; LAST_HEADER="== shared runner traceback throttle (P2-4, 2026-07-21 audit) =="
$PY services/shared/test_runner_throttle.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared MemoryBus produce/consume race (L1/L2, 2026-07-30/2026-08-06 audits) =="; LAST_HEADER="== shared MemoryBus produce/consume race (L1/L2, 2026-07-30/2026-08-06 audits) =="
$PY services/shared/test_bus_memory_race.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared per-tenant fair consume ordering (Task M / Finding F4, 2026-08-07) =="; LAST_HEADER="== shared per-tenant fair consume ordering (Task M / Finding F4, 2026-08-07) =="
$PY services/shared/test_fairness.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shared allowlist (moved from ws4-detection 2026-08-18 for WS-8 reuse): CIDR/exact match, fail-closed load =="; LAST_HEADER="== shared allowlist (moved from ws4-detection 2026-08-18 for WS-8 reuse): CIDR/exact match, fail-closed load =="
$PY services/shared/test_allowlist.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 property-based parser hardening (M1, Hypothesis) =="; LAST_HEADER="== ws2 property-based parser hardening (M1, Hypothesis) =="
$PY services/ws2-normalization/parsers/test_property_hardening.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 log-injection defense (M1, ANSI/control-char sanitize) =="; LAST_HEADER="== ws2 log-injection defense (M1, ANSI/control-char sanitize) =="
$PY services/ws2-normalization/test_sanitize.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 chaos-ws8 gap-hunt findings (#4 _int_env degrade-not-crash, #5 unmapped top-level LIST wildcard) =="; LAST_HEADER="== ws2 chaos-ws8 gap-hunt findings (#4 _int_env degrade-not-crash, #5 unmapped top-level LIST wildcard) =="
$PY services/ws2-normalization/test_fix_chaos_gap_hunt.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws2 modbus changeTicketId trust boundary (PR #80 finding 1: meta-only ticket, shape check) =="; LAST_HEADER="== ws2 modbus changeTicketId trust boundary (PR #80 finding 1: meta-only ticket, shape check) =="
$PY services/ws2-normalization/test_fix_modbus_ticket_boundary.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 window counters (T6) =="; LAST_HEADER="== ws4 window counters (T6) =="
$PY services/ws4-detection/test_window.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 v0.5 (A3): periodicity/beaconing window primitive (deque + redis-fake parity) =="; LAST_HEADER="== ws4 v0.5 (A3): periodicity/beaconing window primitive (deque + redis-fake parity) =="
$PY services/ws4-detection/test_window_periodic.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 P1-5 (2026-07-21 audit): window dedup O(1) not O(n) (perf regression trip-wire) =="; LAST_HEADER="== ws4 P1-5 (2026-07-21 audit): window dedup O(1) not O(n) (perf regression trip-wire) =="
$PY services/ws4-detection/test_window_perf.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 boolean evaluator + alert id (T4/T7) =="; LAST_HEADER="== ws4 boolean evaluator + alert id (T4/T7) =="
$PY services/ws4-detection/test_engine_boolean.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 detect hot path (2026-12-08 perf regression): compiled short-circuit conditions = parser, no per-event allowlist resolve() =="; LAST_HEADER="== ws4 detect hot path (2026-12-08 perf regression): compiled short-circuit conditions = parser, no per-event allowlist resolve() =="
$PY services/ws4-detection/test_detect_hot_path.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 P0 hardening: time-guard (poison/future) + alert-id collapse =="; LAST_HEADER="== ws4 P0 hardening: time-guard (poison/future) + alert-id collapse =="
$PY services/ws4-detection/test_engine_hardening.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 P1-1 (2026-07-21 audit): non-stateful alert_key tenant isolation =="; LAST_HEADER="== ws4 P1-1 (2026-07-21 audit): non-stateful alert_key tenant isolation =="
$PY services/ws4-detection/test_p1_1_alert_key_tenant.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 stateful alert_id: a group over 128 chars is hashed, shorter ids unchanged (review of #340, M1) =="; LAST_HEADER="== ws4 stateful alert_id: a group over 128 chars is hashed, shorter ids unchanged (review of #340, M1) =="
$PY services/ws4-detection/test_alert_id_long_group.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 ADR-012 WP 5: alert causal_keys (trigger event only, sender binding, size bound) =="; LAST_HEADER="== ws4 ADR-012 WP 5: alert causal_keys (trigger event only, sender binding, size bound) =="
$PY services/ws4-detection/test_causal_keys_alert.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-012 S13: ws4 lineage tracker (PID reuse after 4689 never links, no bare-PID guess, clock step, eviction, 8-hop chain, alert lineage) =="; LAST_HEADER="== ADR-012 S13: ws4 lineage tracker (PID reuse after 4689 never links, no bare-PID guess, clock step, eviction, 8-hop chain, alert lineage) =="
$PY services/ws4-detection/test_lineage.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 F2 (2026-10-14 owner decision): account group keys are the ADR-009 canonical actor =="; LAST_HEADER="== ws4 F2 (2026-10-14 owner decision): account group keys are the ADR-009 canonical actor =="
$PY services/ws4-detection/test_group_canonical.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 Design-A (2026-07-29 audit): make_alert() records all contributing event ids =="; LAST_HEADER="== ws4 Design-A (2026-07-29 audit): make_alert() records all contributing event ids =="
$PY services/ws4-detection/test_design_a_event_ids.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 Design-B (2026-07-29 audit): siem.llm_gate decouples funnel routing from severity_floor =="; LAST_HEADER="== ws4 Design-B (2026-07-29 audit): siem.llm_gate decouples funnel routing from severity_floor =="
$PY services/ws4-detection/test_design_b_llm_gate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4/ws5 P1-2 (2026-07-21 audit): 20-59 classifier band now routes to WS-5 =="; LAST_HEADER="== ws4/ws5 P1-2 (2026-07-21 audit): 20-59 classifier band now routes to WS-5 =="
$PY services/ws4-detection/test_p1_2_classifier_band.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 distinct-count window + port-scan/lateral-movement rules (v0.2) =="; LAST_HEADER="== ws4 distinct-count window + port-scan/lateral-movement rules (v0.2) =="
$PY services/ws4-detection/test_window_distinct.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws4-detection/test_engine_distinct_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws4-detection/test_refused_connection_scan.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws4-detection/test_flow_record_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws4-detection/test_process_creation_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws4-detection/test_siemens_netdevice_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4: a failed logon is counted whichever form the parser wrote (every parser, real rules) =="; LAST_HEADER="== ws4 failed-logon sources =="
$PY services/ws4-detection/test_failed_logon_sources.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 v0.3: password-spray + priv-grant fire on REAL parser output =="; LAST_HEADER="== ws4 v0.3: password-spray + priv-grant fire on REAL parser output =="
$PY services/ws4-detection/test_v03_new_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 v0.4 (P4): impossible-travel fires on REAL parser + enrichment output =="; LAST_HEADER="== ws4 v0.4 (P4): impossible-travel fires on REAL parser + enrichment output =="
$PY services/ws4-detection/test_v04_new_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== companion rules: each closes one measured evasion (fires on the split attack its sibling cannot see) =="; LAST_HEADER="== companion rules =="
$PY services/ws4-detection/test_companion_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 window poisoning: a forged near-future timestamp must not wipe a stateful window =="; LAST_HEADER="== ws4 window poisoning =="
$PY services/ws4-detection/test_window_poisoning.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 v0.5 (A3): common_beaconing.yml fires on regular cadence, not on irregular =="; LAST_HEADER="== ws4 v0.5 (A3): common_beaconing.yml fires on regular cadence, not on irregular =="
$PY services/ws4-detection/test_v05_beaconing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 OT inventory-diff rule (new OT device on segment) =="; LAST_HEADER="== ws4 OT inventory-diff rule (new OT device on segment) =="
$PY services/ws4-detection/test_ot_inventory_diff_rule.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo

echo "== ws4 agent rule pack (PLAN_A P3 R1/R3/R4/R5): fire on REAL parser output =="; LAST_HEADER="== ws4 agent rule pack (PLAN_A P3 R1/R3/R4/R5): fire on REAL parser output =="
$PY services/ws4-detection/test_v05_agent_rules.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 P0-2 (2026-07-21 audit): sourceless brute-force fires on REAL parser output =="; LAST_HEADER="== ws4 P0-2 (2026-07-21 audit): sourceless brute-force fires on REAL parser output =="
$PY services/ws4-detection/test_p0_2_sourceless_bruteforce.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 v0.3 (A3): rule grammar (comparison ops + allowlist), fail-closed =="; LAST_HEADER="== ws4 v0.3 (A3): rule grammar (comparison ops + allowlist), fail-closed =="
$PY services/ws4-detection/test_v03_rule_grammar.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 v0.3 (A3): time-of-day predicate (outside_hours) + after-hours rule =="; LAST_HEADER="== ws4 v0.3 (A3): time-of-day predicate (outside_hours) + after-hours rule =="
$PY services/ws4-detection/test_v03_time_predicate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 v0.4 (P1.7): rule tuning (after-hours service-account allowlist) =="; LAST_HEADER="== ws4 v0.4 (P1.7): rule tuning (after-hours service-account allowlist) =="
$PY services/ws4-detection/test_v04_rule_tuning.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.5 rule-pack plugin discovery (entry points) + Detector merge/collision =="; LAST_HEADER="== M4.5 rule-pack plugin discovery (entry points) + Detector merge/collision =="
$PY services/ws4-detection/test_plugins.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 B4: rule hot-reload (mtime poll, fail-closed on malformed edit) =="; LAST_HEADER="== ws4 B4: rule hot-reload (mtime poll, fail-closed on malformed edit) =="
$PY services/ws4-detection/test_hot_reload.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws4-detection/test_poison_pill_image_layout.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== F3: tenants.py::load_disabled_rules fails open on a malformed/path-traversal tenant_id; changed tenant file re-read without restart =="; LAST_HEADER="== F3: tenants.py::load_disabled_rules fails open on a malformed/path-traversal tenant_id; changed tenant file re-read without restart =="
$PY services/ws4-detection/test_tenants.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M7 follow-up: rule-health watchdog (last-fired timestamp per rule on /metrics/prom) =="; LAST_HEADER="== M7 follow-up: rule-health watchdog (last-fired timestamp per rule on /metrics/prom) =="
$PY services/ws4-detection/test_rule_health.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-2-F: exposure-aware risk scoring extension (schema-additive, inert) =="; LAST_HEADER="== WP-2-F: exposure-aware risk scoring extension (schema-additive, inert) =="
$PY services/ws4-detection/test_exposure_scoring.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-2-D: behavioral baselines (learn/detect, bounded, DequeWindowCounter reuse) =="; LAST_HEADER="== WP-2-D: behavioral baselines (learn/detect, bounded, DequeWindowCounter reuse) =="
$PY services/ws4-detection/test_behavioral_baseline.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 FIX 1/2/13/14/22/L1 regression: Sentinel HA wiring, poison-pill rejection, clock-skew warn =="; LAST_HEADER="== ws4 FIX 1/2/13/14/22/L1 regression: Sentinel HA wiring, poison-pill rejection, clock-skew warn =="
$PY services/ws4-detection/test_fix_detection_engine.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws4 R4-30/F7/F8 regression: Detector owns ITS rule dirs, plugin packs hot-reload via fingerprint, ai_enqueued counts LLM tier only =="; LAST_HEADER="== ws4 R4-30/F7/F8 regression: Detector owns ITS rule dirs, plugin packs hot-reload via fingerprint, ai_enqueued counts LLM tier only =="
$PY services/ws4-detection/test_fix_plugin_reload_and_llm_metrics.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: generic syslog + windows event log (v0.2) =="; LAST_HEADER="== ws2 parsers: generic syslog + windows event log (v0.2) =="
$PY services/ws2-normalization/parsers/test_generic_syslog.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws2-normalization/parsers/test_windows_eventlog.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-012 S13: ws2 4688/4689 lineage fields (no hand-set uid, fail closed, DST, FILETIME) =="; LAST_HEADER="== ADR-012 S13: ws2 4688/4689 lineage fields (no hand-set uid, fail closed, DST, FILETIME) =="
$PY services/ws2-normalization/test_lineage_fields.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: active_directory (F6: wrong-typed ip/mac/uid fields must drop, not crash) =="; LAST_HEADER="== ws2 parsers: active_directory (F6: wrong-typed ip/mac/uid fields must drop, not crash) =="
$PY services/ws2-normalization/parsers/test_active_directory.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 registry routing (P0.4: non-shadowing content-sniff) =="; LAST_HEADER="== ws2 registry routing (P0.4: non-shadowing content-sniff) =="
$PY services/ws2-normalization/parsers/test_registry_routing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 log type from the syslog header (the writing program decides) =="; LAST_HEADER="== ws2 log type from the syslog header (the writing program decides) =="
$PY services/ws2-normalization/parsers/test_log_type_from_header.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 live UDP syslog routing (generic_syslog label -> content-sniffed specific parser; sshd burst -> brute-force alert) =="; LAST_HEADER="== ws2 live UDP syslog routing (generic_syslog label -> content-sniffed specific parser; sshd burst -> brute-force alert) =="
$PY services/ws2-normalization/test_syslog_udp_routing.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws2-normalization/test_siemens_syslog_e2e.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws2 RFC 5424 syslog headers (shared reader; same brute-force alert as RFC 3164) =="; LAST_HEADER="== ws2 RFC 5424 syslog headers =="
$PY services/ws2-normalization/test_rfc5424.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws2 event time without a year or a readable date (RFC 3164 over New Year, 29 February; receipt time, never the parser's clock) =="; LAST_HEADER="== ws2 event time without a year or a readable date =="
$PY services/ws2-normalization/test_syslog_new_year.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws2-normalization/test_date_in_the_line.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_alert_time_of_line_date.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws2-normalization/test_no_clock_in_parsers.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.5 parser plugin discovery (entry points, additive, collision-safe) =="; LAST_HEADER="== M4.5 parser plugin discovery (entry points, additive, collision-safe) =="
$PY services/ws2-normalization/parsers/test_plugins.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parser hardening (P0.5-7: port guard, IP bounds, status-from-outcome) =="; LAST_HEADER="== ws2 parser hardening (P0.5-7: port guard, IP bounds, status-from-outcome) =="
$PY services/ws2-normalization/parsers/test_parser_hardening.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 severity rubric + sector override (P2.2) =="; LAST_HEADER="== ws2 severity rubric + sector override (P2.2) =="
$PY services/ws2-normalization/parsers/test_v05_severity_sector.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 A5 enrichment (reputation + geo, additive/offline/fail-open) =="; LAST_HEADER="== ws2 A5 enrichment (reputation + geo, additive/offline/fail-open) =="
$PY services/ws2-normalization/enrichment/test_enrichment.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 timeutil (P1.6: epoch/ISO/FILETIME normalization) =="; LAST_HEADER="== ws2 timeutil (P1.6: epoch/ISO/FILETIME normalization) =="
$PY services/ws2-normalization/parsers/test_timeutil.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 extreme-value sweep (every parser's real fixtures, every field set to huge/inf/nan/NUL) =="; LAST_HEADER="== ws2 extreme-value sweep =="
$PY services/ws2-normalization/parsers/test_extreme_values.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 shipper adapters (WP-1.3: fluentbit-winevtlog / winlogbeat / fluentbit-journald / docker-json real shapes) =="; LAST_HEADER="== ws2 shipper adapters =="
$PY services/ws2-normalization/test_adapters.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 siem.sender stamp (ADR-012 WP2: meta.shipper_ip/source -> siem.sender; new optional Contract A fields) =="; LAST_HEADER="== ws2 siem.sender stamp =="
$PY services/ws2-normalization/test_sender_stamp.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== shipping recipes (WP-1.4: every docs/guides/shipping sample through the real WS-2 path; configs NOT linted) =="; LAST_HEADER="== shipping recipes =="
$PY tools/test_shipping_recipes.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== recorded shipping runs (docs/reports/shipping-proof: configs unchanged since the run, records through today's WS-2, counts = pages) =="; LAST_HEADER="== recorded shipping runs =="
$PY tools/test_shipping_proof.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: db_audit (v0.3, un-dormants bank_db_priv_esc.yml) =="; LAST_HEADER="== ws2 parsers: db_audit (v0.3, un-dormants bank_db_priv_esc.yml) =="
$PY services/ws2-normalization/parsers/test_db_audit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: mcp_agent (v0.4 P1, agent/MCP tool-call audit rules) =="; LAST_HEADER="== ws2 parsers: mcp_agent (v0.4 P1, agent/MCP tool-call audit rules) =="
$PY services/ws2-normalization/parsers/test_mcp_agent.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: opcua_audit (v0.4 P2, OT/industrial control-system rules) =="; LAST_HEADER="== ws2 parsers: opcua_audit (v0.4 P2, OT/industrial control-system rules) =="
$PY services/ws2-normalization/parsers/test_opcua_audit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: n8n_audit (v0.4 P3, automation-platform rules) =="; LAST_HEADER="== ws2 parsers: n8n_audit (v0.4 P3, automation-platform rules) =="
$PY services/ws2-normalization/parsers/test_n8n_audit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: dns_query (v0.5 A4, un-dormants common_dns_exfil.yml) =="; LAST_HEADER="== ws2 parsers: dns_query (v0.5 A4, un-dormants common_dns_exfil.yml) =="
$PY services/ws2-normalization/parsers/test_dns_query.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: k8s_audit (v0.5 A4, un-dormants dc_privileged_container.yml) =="; LAST_HEADER="== ws2 parsers: k8s_audit (v0.5 A4, un-dormants dc_privileged_container.yml) =="
$PY services/ws2-normalization/parsers/test_k8s_audit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: cef (v0.5 A4, feeds existing common_* rules from any CEF source) =="; LAST_HEADER="== ws2 parsers: cef (v0.5 A4, feeds existing common_* rules from any CEF source) =="
$PY services/ws2-normalization/parsers/test_cef.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: cloudtrail (v0.5 A4, un-dormants cloud_root_console_login.yml) =="; LAST_HEADER="== ws2 parsers: cloudtrail (v0.5 A4, un-dormants cloud_root_console_login.yml) =="
$PY services/ws2-normalization/parsers/test_cloudtrail.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: mail_gateway (OCSF 4009) + m365_audit, and the F4 clock-skew stamp (2026-10-14) =="; LAST_HEADER="== ws2 parsers: mail_gateway (OCSF 4009) + m365_audit, and the F4 clock-skew stamp (2026-10-14) =="
$PY services/ws2-normalization/parsers/test_mail_m365.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: sysmon (P0-3, 2026-07-21 audit: first class-1001 producer) =="; LAST_HEADER="== ws2 parsers: sysmon (P0-3, 2026-07-21 audit: first class-1001 producer) =="
$PY services/ws2-normalization/parsers/test_sysmon.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== recall work (2026-10-20): service install / log cleared / lsass access parse + rules =="; LAST_HEADER="== recall events =="
$PY services/ws2-normalization/parsers/test_recall_events.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== PR #153 review: AD 4625 edge cases =="; LAST_HEADER="== AD 4625 edges =="
$PY services/ws2-normalization/parsers/test_ad_4625_edges.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== Windows 4648 explicit-credential logon =="; LAST_HEADER="== Windows 4648 =="
$PY services/ws2-normalization/parsers/test_windows_4648.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== Cisco ASA: outcome and addresses by message number =="; LAST_HEADER="== ASA message numbers =="
$PY services/ws2-normalization/parsers/test_asa_message_numbers.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== fuzz findings (2026-10-20): parser bugs found by the repaired atheris harnesses =="; LAST_HEADER="== fuzz findings =="
$PY services/ws2-normalization/parsers/test_fuzz_findings.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: modbus_anomaly (M7 Track X, 2026-07-22: OT protocol-anomaly detector, not a vendor-log parser -- un-dormants ot_modbus_unauthorized_write.yml) =="; LAST_HEADER="== ws2 parsers: modbus_anomaly (M7 Track X, 2026-07-22: OT protocol-anomaly detector, not a vendor-log parser -- un-dormants ot_modbus_unauthorized_write.yml) =="
$PY services/ws2-normalization/parsers/test_modbus_anomaly.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: suricata_eve + zeek_json (WP-1.5: normalise the logs of packet-capturing sensors; real-capture fixtures) =="; LAST_HEADER="== ws2 parsers: suricata_eve + zeek_json (WP-1.5: normalise the logs of packet-capturing sensors; real-capture fixtures) =="
$PY services/ws2-normalization/parsers/test_suricata_zeek.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: siemens_netsyslog (SCALANCE/RUGGEDCOM security syslog; synthetic lines from Siemens doc 109805218 V1.0) =="; LAST_HEADER="== ws2 parsers: siemens_netsyslog (SCALANCE/RUGGEDCOM security syslog; synthetic lines from Siemens doc 109805218 V1.0) =="
$PY services/ws2-normalization/parsers/test_siemens_netsyslog.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parsers: ruggedcom_ros (RUGGEDCOM ROS security syslog; synthetic lines from ROS v5.5 manual C79000-G8976-1472-01) =="; LAST_HEADER="== ws2 parsers: ruggedcom_ros (RUGGEDCOM ROS security syslog; synthetic lines from ROS v5.5 manual C79000-G8976-1472-01) =="
$PY services/ws2-normalization/parsers/test_ruggedcom_ros.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 ruggedcom_ros end to end: ws1 syslog dispatcher -> WS-2 -> WS-4 (synthetic ROS lines) =="; LAST_HEADER="== ws2 ruggedcom_ros end to end: ws1 syslog dispatcher -> WS-2 -> WS-4 (synthetic ROS lines) =="
$PY services/ws2-normalization/test_ruggedcom_ros_e2e.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 inventory_diff parser (M7 Track Y): OCSF shape + edge rejection =="; LAST_HEADER="== ws2 inventory_diff parser (M7 Track Y): OCSF shape + edge rejection =="
$PY services/ws2-normalization/parsers/test_inventory_diff.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws2 parser-integrity fix regressions (non-string operation fields, VM undeploy/remove, GRANT SELECT, IPv4-mapped IPv6, inventory epoch seconds, MCP short-word false positives, OPC UA/n8n routing edges) =="; LAST_HEADER="== ws2 parser-integrity fix regressions (non-string operation fields, VM undeploy/remove, GRANT SELECT, IPv4-mapped IPv6, inventory epoch seconds, MCP short-word false positives, OPC UA/n8n routing edges) =="
$PY services/ws2-normalization/parsers/test_fix_parser_integrity.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 ollama adapter + fallback (v0.2) =="; LAST_HEADER="== ws5 ollama adapter + fallback (v0.2) =="
$PY services/ws5-ai/test_llm_adapter.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 LLM dedup fix regression =="; LAST_HEADER="== ws5 LLM dedup fix regression =="
$PY services/ws5-ai/test_fix_llm_dedup.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 ai_triage engine-mix metrics (was orphaned -- never wired) =="; LAST_HEADER="== ws5 ai_triage engine-mix metrics (was orphaned -- never wired) =="
$PY services/ws5-ai/test_ai_engine_metrics.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 gap-hunt fixes (siem:null poison-pill + id-less event ids) =="; LAST_HEADER="== ws5 gap-hunt fixes (siem:null poison-pill + id-less event ids) =="
$PY services/ws5-ai/test_fix_ws5_gap_hunt.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3-D: ws5 bounded-LLM concurrency (pool overlap, admission bound, dedup under concurrency) =="; LAST_HEADER="== WP-3-D: ws5 bounded-LLM concurrency (pool overlap, admission bound, dedup under concurrency) =="
$PY services/ws5-ai/test_concurrency.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 triage verdict-quality harness (labelled set, scoring, stub baseline, silent-fallback measurement) =="; LAST_HEADER="== ws5 triage verdict-quality harness =="
$PY eval/llm_triage/test_llm_triage_eval.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 triage window-context experiment (protocol statistics, prompts, pinned cases, runner) =="; LAST_HEADER="== ws5 triage window-context experiment =="
$PY eval/llm_triage/context/test_context_eval.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 triage unseen set (frozen hash, raw input replayed, leak and distance checks, one-run guard) =="; LAST_HEADER="== ws5 triage unseen set =="
$PY eval/llm_triage/unseen/test_unseen_set.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 syslog UDP listener (v0.2) =="; LAST_HEADER="== ws1 syslog UDP listener (v0.2) =="
$PY services/ws1-collectors/test_syslog_udp.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws1 syslog TCP listener (WP-1.2): RFC 6587 newline + octet-counting framing, partial reads, oversize reject, concurrency, shared dispatch =="; LAST_HEADER="== ws1 syslog TCP listener (WP-1.2): RFC 6587 newline + octet-counting framing, partial reads, oversize reject, concurrency, shared dispatch =="
$PY services/ws1-collectors/test_syslog_tcp.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws1-collectors/test_syslog_tcp_hardening.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== ws1 HTTP/JSON ingest (WP-1.1): auth, 400/413/429, malformed-line skip, idempotent redelivery, spool fallback =="; LAST_HEADER="== ws1 HTTP/JSON ingest (WP-1.1): auth, 400/413/429, malformed-line skip, idempotent redelivery, spool fallback =="
$PY services/ws1-collectors/test_http_json_ingest.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws1-collectors/test_http_json_ingest_hardening.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws1-collectors/test_http_batch_answer.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws1-collectors/test_http_json_ingest_source_identity.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws1-collectors/test_seed_switch.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 per-port source_type (SYSLOG_EXTRA_LISTENERS) + HTTP text-line ingest + WS-2 declared-type fallback =="; LAST_HEADER="== ws1 per-port source_type (SYSLOG_EXTRA_LISTENERS) + HTTP text-line ingest + WS-2 declared-type fallback =="
$PY services/ws1-collectors/test_port_source_type.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 ADR-012 S2: per-sender ingest tokens (file format, rotation, refused maps, only a sender token writes meta.sender_auth) =="; LAST_HEADER="== ws1 ADR-012 S2: per-sender ingest tokens (file format, rotation, refused maps, only a sender token writes meta.sender_auth) =="
$PY services/ws1-collectors/test_http_json_sender_tokens.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 ADR-012 S2-M: client-certificate identity (mTLS HTTP ingest, syslog over TLS; no cert / wrong CA / expired / revoked / bad CN / spoofed address never write sender_auth; real daemon exits 2 on a bad config) =="; LAST_HEADER="== ws1 ADR-012 S2-M: client-certificate identity =="
$PY services/ws1-collectors/test_client_cert_identity.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ADR-012 S2: observed only for a credential-identified sender (real ws1 -> WS-2 -> ws4; spoofed UDP, gateway HTTP, mutants) =="; LAST_HEADER="== ADR-012 S2: observed only for a credential-identified sender (real ws1 -> WS-2 -> ws4; spoofed UDP, gateway HTTP, mutants) =="
$PY tools/test_sender_trust_s2.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
$PY services/ws1-collectors/test_http_spool_drain.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 health/metrics (gap-hunt #70/#71/#76: /health 503 on bus outage, flat gauges) =="; LAST_HEADER="== ws1 health/metrics (gap-hunt #70/#71/#76: /health 503 on bus outage, flat gauges) =="
$PY services/ws1-collectors/test_main_health_metrics.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 P1-6 (2026-07-21 audit): spool drain O(n) + lock released across produce() =="; LAST_HEADER="== ws1 P1-6 (2026-07-21 audit): spool drain O(n) + lock released across produce() =="
$PY services/ws1-collectors/test_spool_perf.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 asset observations: only MAC-bearing observations reach assets.updates (2026-08-05) =="; LAST_HEADER="== ws1 asset observations: only MAC-bearing observations reach assets.updates (2026-08-05) =="
$PY services/ws1-collectors/test_asset_observations.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== integration e2e (WS-1->2->4->3) =="; LAST_HEADER="== integration e2e (WS-1->2->4->3) =="
$PY tools/integration_e2e.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== acceptance e2e (brute-force -> alert, idempotent) =="; LAST_HEADER="== acceptance e2e (brute-force -> alert, idempotent) =="
$PY tools/demo_e2e.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== demo feeder (current burst, one alert, fixed dates on request) =="; LAST_HEADER="== demo feeder =="
$PY services/devkit-feeder/test_feed.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== R2 one-minute path (raw -> incident -> verified evidence -> NIS2 DE+EN; every stage required) =="; LAST_HEADER="== R2 one-minute path =="
$PY tools/fengarde_demo.py > /dev/null || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_fengarde_demo.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== R3 offline evidence verifier (sample passes, one-byte tamper fails naming the block, stdlib only) =="; LAST_HEADER="== R3 offline evidence verifier =="
$PY tools/test_verify_evidence.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== R5: docs/guides/reproduce.md stays runnable (links, anchors, scripts, make targets, claim rows) =="; LAST_HEADER="== R5: REPRODUCE.md =="
$PY tools/test_reproduce_doc.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== S3 hardened profile: open-surface check (demo 12 OPEN, hardened 0, missing secrets refuse to render) =="; LAST_HEADER="== S3 hardened profile =="
$PY tools/test_check_open_surfaces.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== S3b e: make rotate-hardened (services first, rollback, no value on a command line) =="; LAST_HEADER="== S3b e: rotate_hardened =="
$PY tools/test_rotate_hardened.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== S3b g hardened live check: a healthy fake stack passes, each regression fails (the real boot is CI job hardened-boot) =="; LAST_HEADER="== S3b g hardened live check =="
$PY tools/test_hardened_live_check.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== S3b f hardened.env owner-only from creation (fake Win32 API here; the real one on Windows) =="; LAST_HEADER="== S3b f hardened.env =="
$PY tools/test_hardened_env.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== S3b h per-sender ingest tokens: only the renderer sees them, add/revoke owner-only, no token printed =="; LAST_HEADER="== S3b h per-sender ingest tokens =="
$PY tools/test_sender_tokens_hardened.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== HA live lane host side: promotion timed on the daemon clock (fails at 8 s or more), 2 online replicas before a kill, strict skips fail (the real run is CI job ha-live) =="; LAST_HEADER="== HA live lane host side =="
$PY tools/test_ha_promotion.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== HA recovery test, Docker-free half: each planted loss or doubling fails the verdict, the traffic alerts as expected (live: make ha-recovery) =="; LAST_HEADER="== HA recovery test, Docker-free half =="
$PY tools/test_ha_recovery.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== HA Redis node entrypoint: a restarted node keeps the role Sentinel gave it =="; LAST_HEADER="== HA Redis node entrypoint =="
$PY tools/test_redis_node_entrypoint.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Redis users: every topic, group and command in the code has a right, every right is used =="; LAST_HEADER="== Redis users: rights table =="
$PY tools/test_redis_rights.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Redis users on a real redis-server: refused exactly what the table does not grant (skips without one) =="; LAST_HEADER="== Redis users: real server =="
$PY tools/test_redis_rights_live.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== demo console AI-to-OT fixture (real WS-2/4/5/8/9/3 on the twin chain; not stale) =="; LAST_HEADER="== demo console AI-to-OT fixture (real WS-2/4/5/8/9/3 on the twin chain; not stale) =="
$PY tools/test_build_ai_ot_fixtures.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== demo console key-linked fixture (real pipeline on a keyed twin storyline; links asserted, not stale) =="; LAST_HEADER="== demo console key-linked fixture (real pipeline on a keyed twin storyline; links asserted, not stale) =="
$PY tools/test_build_keyed_fixtures.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== S12 ADR-012 agent_session: MCP agent key reaches the alert (declared), link key-linked, never causal =="; LAST_HEADER="== S12 ADR-012 agent_session: MCP agent key reaches the alert (declared), link key-linked, never causal =="
$PY tools/test_agent_session_keys.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== agent_log_shipper e2e (JSONL file -> raw.events -> R1+R3 alerts) =="; LAST_HEADER="== agent_log_shipper e2e (JSONL file -> raw.events -> R1+R3 alerts) =="
$PY tools/test_agent_log_shipper.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4 gate: two-tenant isolation (separate indices, per-tenant rule enablement) =="; LAST_HEADER="== M4 gate: two-tenant isolation (separate indices, per-tenant rule enablement) =="
$PY tools/test_multi_tenant_isolation.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.6 ops lifecycle: users.db schema migration (upgrade with data intact) =="; LAST_HEADER="== M4.6 ops lifecycle: users.db schema migration (upgrade with data intact) =="
$PY services/shared/test_users_migration.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== RBAC: UserStore reads are thread-safe (account re-check runs on every request) =="; LAST_HEADER="== RBAC: UserStore reads are thread-safe (account re-check runs on every request) =="
$PY services/shared/test_users_threading.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== RBAC: concurrent first start on a fresh users.db must not crash in migrate() =="; LAST_HEADER="== RBAC: concurrent first start migrate() =="
$PY services/shared/test_users_migrate_race.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.6 ops lifecycle: disk-headroom guardrail (real shutil.disk_usage) =="; LAST_HEADER="== M4.6 ops lifecycle: disk-headroom guardrail (real shutil.disk_usage) =="
$PY services/shared/test_diskguard.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.6 ops lifecycle: backup/restore (real SQLite + contracts/, checksum-verified) =="; LAST_HEADER="== M4.6 ops lifecycle: backup/restore (real SQLite + contracts/, checksum-verified) =="
$PY tools/test_backup_restore.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M4.6 ops lifecycle: OpenSearch template migration (versioned, plan-then-apply) =="; LAST_HEADER="== M4.6 ops lifecycle: OpenSearch template migration (versioned, plan-then-apply) =="
$PY tools/test_migrate_opensearch.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M5 NIS2 template: DE/EN renderer, stage cumulativeness, HTTP wiring =="; LAST_HEADER="== M5 NIS2 template: DE/EN renderer, stage cumulativeness, HTTP wiring =="
$PY services/ws3-indexer/test_nis2_template.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== roadmap S10: NIS2 incident draft says causal only for an ADR-012-causal link; every member alert listed =="; LAST_HEADER="== roadmap S10: NIS2 incident draft says causal only for an ADR-012-causal link; every member alert listed =="
$PY services/ws3-indexer/test_nis2_timeline_kinds.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M5 eval: >=10 synthetic incidents -> NIS2 drafts -> checklist (CI-runnable) =="; LAST_HEADER="== M5 eval: >=10 synthetic incidents -> NIS2 drafts -> checklist (CI-runnable) =="
$PY eval/report_generator/run_eval.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M5 demo: bank-DB priv-esc -> real alert -> German NIS2 draft, zero infra =="; LAST_HEADER="== M5 demo: bank-DB priv-esc -> real alert -> German NIS2 draft, zero infra =="
$PY tools/demo_nis2.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== P3-2 (2026-07-21 audit): declared ATT&CK/ATLAS coverage scorecard =="; LAST_HEADER="== P3-2 (2026-07-21 audit): declared ATT&CK/ATLAS coverage scorecard =="
$PY eval/attack/test_coverage_layer.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M7 (2026-07-22): MITRE empirical firing check -- tagged rules fire on their own real fixture =="; LAST_HEADER="== M7 (2026-07-22): MITRE empirical firing check -- tagged rules fire on their own real fixture =="
$PY eval/attack/fire_check.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== M7 follow-up: fire_check boundary probes are sensitive (a green negative must be able to go red) =="; LAST_HEADER="== M7 follow-up: fire_check boundary probes are sensitive (a green negative must be able to go red) =="
$PY eval/attack/test_fire_check.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== action-pin gate: every workflow SHA-pinned, incl. workflows with no pull_request trigger =="; LAST_HEADER="== action-pin gate: every workflow SHA-pinned, incl. workflows with no pull_request trigger =="
$PY tools/test_verify_action_pins.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/verify_action_pins.py --offline || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

# == roadmap D13/D14: the nightly rule-health and determinism checks can go red; corpus pins ==
echo
echo "== D13/D14: nightly checks can go red (rule health, determinism, corpus pin) =="; LAST_HEADER="== D13/D14: nightly checks can go red =="
$PY tools/test_nightly_checks.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

# == Detection quality canary (docs/guides/detection-quality.md): engine-vs-labels ==
echo
echo "== detection-quality: precision/recall/F1 canary over the labeled corpus (real engine + real rules) =="; LAST_HEADER="== detection-quality: precision/recall/F1 canary over the labeled corpus (real engine + real rules) =="
$PY tools/test_detection_quality.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/detection_quality_eval.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== Phase 5 item 6 (2026-09-04): eval/trend.jsonl viewer generator =="; LAST_HEADER="== Phase 5 item 6 (2026-09-04): eval/trend.jsonl viewer generator =="
$PY tools/test_generate_trend_viewer.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== Phase 5 item 8 (2026-10-14): public benchmark generator (latest-row selection + schema) =="; LAST_HEADER="== Phase 5 item 8 (2026-10-14): public benchmark generator (latest-row selection + schema) =="
$PY tools/test_generate_benchmark.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_bench_gates.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_append_trend_row.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/generate_benchmark.py --check >/dev/null || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== Phase 5 item 10 (2026-10-14): DCO check (per-commit, author-matched, fail-closed) =="; LAST_HEADER="== Phase 5 item 10 (2026-10-14): DCO check (per-commit, author-matched, fail-closed) =="
$PY tools/test_check_dco.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== CI layout: tiers cover every stanza, eval path filter, fuzz matrix filter, new-rule cascade helper =="; LAST_HEADER="== CI layout: tiers cover every stanza, eval path filter, fuzz matrix filter, new-rule cascade helper =="
$PY tools/test_gate_tiers.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_ci_eval_filter.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_ci_fuzz_matrix.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_ci_concurrency.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY tools/test_rule_cascade.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== make chaos re-runnability: alert query scoped to this run's window (zero-infra) =="; LAST_HEADER="== make chaos re-runnability: alert query scoped to this run's window (zero-infra) =="
$PY tools/test_chaos_query.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== infra/preflight.sh: Git Bash/MSYS/Cygwin recognised, unknown OS still fails closed =="; LAST_HEADER="== infra/preflight.sh: Git Bash/MSYS/Cygwin recognised, unknown OS still fails closed =="
$PY tools/test_preflight_os.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== infra/preflight.sh: port check (netstat/ss/lsof formats, busy ports found, failing tool fails) =="; LAST_HEADER="== infra/preflight.sh: port check (netstat/ss/lsof formats, busy ports found, failing tool fails) =="
$PY tools/test_preflight_ports.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== React console: typecheck + unit tests (services/ws7-dashboard/app) =="; LAST_HEADER="== React console: typecheck + unit tests (services/ws7-dashboard/app) =="
# node is required: a console that cannot be typechecked must not pass the gate silently (R4-#69 stance).
if command -v npm >/dev/null 2>&1; then
  ( cd services/ws7-dashboard/app && { [ -d node_modules ] || npm ci --no-audit --no-fund >/dev/null; } && npx tsc --noEmit && npx vitest run ) || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
else
  echo "FAIL: npm not found -- the console cannot be checked"; fail=1; FAILED="${FAILED} ${LAST_HEADER}"
fi

echo
echo "== Console demo: docs/console matches its recorded build of services/ws7-dashboard/app (no silent drift) =="; LAST_HEADER="== Console demo: docs/console matches its recorded build of services/ws7-dashboard/app (no silent drift) =="
$PY tools/test_check_console_build.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== Console without the demo: the normal build carries no recorded data and none of the demo's code =="; LAST_HEADER="== Console without the demo: the normal build carries no recorded data and none of the demo's code =="
$PY tools/test_console_without_demo.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }

echo
echo "== Console readable build: source maps for developers, none in what ships =="; LAST_HEADER="== Console readable build: source maps for developers, none in what ships =="
$PY tools/test_console_readable_build.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: fast

# == AI-to-OT twin (WP-1-A..F): PLC sim, attack chain, degradation rig, FPR ==
if tier_on eval-twin; then  # tier: eval-twin
echo
echo "== twin: telemetry-degradation rig self-check (delay/duplicate/reorder/loss determinism + loss-subset proof) =="; LAST_HEADER="== twin: telemetry-degradation rig self-check (delay/duplicate/reorder/loss determinism + loss-subset proof) =="
$PY eval/twin/degradation.py --selfcheck || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: attack-chain scenario self-check (real-parser integrity + determinism + loud-failure negative control) =="; LAST_HEADER="== twin: attack-chain scenario self-check (real-parser integrity + determinism + loud-failure negative control) =="
$PY eval/twin/scenario.py --selfcheck || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: PLC Modbus/TCP server over real loopback on an OS-assigned port (FC 1/3/5/6, exception 0x02, defaults kept) =="; LAST_HEADER="== twin: PLC Modbus server =="
$PY eval/twin/test_plc_server.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: negative controls (FPR source) -- four benign scenarios, all must yield zero incidents =="; LAST_HEADER="== twin: negative controls (FPR source) -- four benign scenarios, all must yield zero incidents =="
$PY eval/twin/negative_controls.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: oracle <-> reality reconciliation (the answer key is self-authored; drift must not be silent) =="; LAST_HEADER="== twin: oracle <-> reality reconciliation (the answer key is self-authored; drift must not be silent) =="
$PY eval/twin/oracle_consistency.py --out eval/twin/out/oracle_consistency.latest.json || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: flow_* storylines (network_flow keys minted by the builder, derived causal_links, scope controls, F4 forbidden pairs) =="; LAST_HEADER="== twin: flow_* storylines (network_flow keys, derived causal_links, scope controls, F4 forbidden pairs) =="
$PY eval/twin/test_flow_storylines.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: causal-link grader + gate (precision/recall/direction/coverage with Wilson intervals, insufficient_n below the ADR-012 bar, mutation-proved) =="; LAST_HEADER="== twin: causal-link grader + gate (precision/recall/direction/coverage with Wilson intervals, insufficient_n below the ADR-012 bar, mutation-proved) =="
$PY eval/twin/test_causal_links.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: ADR-012 key controls (key_shuffle/key_drop/key_collide/key_forge through the real ws8, each with a deliberately broken control that must fail) =="; LAST_HEADER="== twin: ADR-012 key controls (key_shuffle/key_drop/key_collide/key_forge through the real ws8, each with a deliberately broken control that must fail) =="
$PY eval/twin/test_key_controls.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: ADR-012 S13 reconstructed-link gate and controls can say no (tier_leak, farther-ancestor, skip-hop mutants; pid_shuffle collapse) =="; LAST_HEADER="== twin: ADR-012 S13 reconstructed-link gate and controls can say no (tier_leak, farther-ancestor, skip-hop mutants; pid_shuffle collapse) =="
$PY eval/twin/test_reconstructed_links.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== RD1 real-capture grader: Sysmon-paired truth, record-order audit truth, both gates say insufficient_n on thin or one-host data, scrub refuses a leak (fabricated capture; the real one stays local) =="; LAST_HEADER="== RD1 real-capture grader =="
$PY eval/real/test_rd1_capture_grade.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Storyline split and network_flow truth for real captures: forged flow keys grade wrong, shuffled keys collapse, missing/ambiguous/unlisted truth never counts as correct (SIMULATED captures) =="; LAST_HEADER="== storyline split and network_flow truth (simulated captures) =="
$PY eval/real/test_storyline_gate.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Order controls on real captures: a linker that ignores keys, takes the earlier event as cause or drops direction turns them red, equal times are not testable, network_flow is no evidence for direction (SIMULATED captures) =="; LAST_HEADER="== order controls on captures (simulated captures) =="
$PY eval/real/test_storyline_order_controls.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== process link gaps, D9 and D10: one process with several alerts stays unlinked, clones under one host name can link across machines (KNOWN GAPS pinned on made-up records) =="; LAST_HEADER="== process link gaps (D9, D10) =="
$PY eval/real/test_process_link_gaps.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Network capture lab: strict packet reader, simulated planned run graded, trial never counts, compose has no way out (no Docker) =="; LAST_HEADER="== network capture lab (no Docker) =="
$PY lab/network/test_network_lab.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: ADR-012 order controls on causal links (mirror/swap/shift_1h through the real ws8; a ws8 ignoring time and a frozen clock each turn a control red) =="; LAST_HEADER="== twin: ADR-012 order controls on causal links =="
$PY eval/twin/test_link_order_controls.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: ADR-012 keyed coverage by source / rule family with the reason per unkeyed alert (B4; a ws4 that drops process keys moves it and regresses the ratchet) =="; LAST_HEADER="== twin: ADR-012 keyed coverage split =="
$PY eval/twin/test_keyed_coverage.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY eval/twin/test_key_shuffle_rng_shift.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: ADR-012 pooled causal-link gate wiring (real storylines -> real parsers/ws4/ws8 -> gate; controls hold; thin data, a non-collapsing shuffle and a broken control each say no) =="; LAST_HEADER="== twin: ADR-012 pooled causal-link gate wiring (real storylines -> real parsers/ws4/ws8 -> gate; controls hold; thin data, a non-collapsing shuffle and a broken control each say no) =="
$PY eval/twin/test_causal_gate_wiring.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-twin

# == Phase 4 adversarial system-level validation (WP-4-A) ==
# Layer A is DETERMINISTIC and BLOCKING (determinism is what licenses
# blocking); Layer B curated corpus is deterministic + blocking; the
# stochastic Layer C (adaptive LLM adversary) NEVER runs in this gate --
# it lives only in .github/workflows/nightly-adversary.yml.
if tier_on eval-layers; then  # tier: eval-layers
echo
echo "== Phase 4: mutation engine self-check (8 axes, every variant byte-changes, deterministic catalogue) =="; LAST_HEADER="== Phase 4: mutation engine self-check (8 axes, every variant byte-changes, deterministic catalogue) =="
$PY eval/adversarial/mutate.py --selfcheck || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 Layer A: deterministic BLOCKING mutation matrix (every catalogue variant vs the real WS-2->WS-4->WS-8 path) =="; LAST_HEADER="== Phase 4 Layer A: deterministic BLOCKING mutation matrix (every catalogue variant vs the real WS-2->WS-4->WS-8 path) =="
$PY eval/adversarial/layer_a.py --seed 7 || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 Layer B: curated attack corpus replayed through the real path (hard positives must fire; cross-case merge check) =="; LAST_HEADER="== Phase 4 Layer B: curated attack corpus replayed through the real path (hard positives must fire; cross-case merge check) =="
$PY eval/adversarial/corpus_b.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 Layer A acceptance: determinism double-run, sensitivity both ways, causal-join-break = FAILURE, weakened-rule drop =="; LAST_HEADER="== Phase 4 Layer A acceptance: determinism double-run, sensitivity both ways, causal-join-break = FAILURE, weakened-rule drop =="
$PY eval/adversarial/test_layer_a.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 multi-storyline: instruments pass positive+negative controls (directional discrimination, order, decoys, operators, search) =="; LAST_HEADER="== Phase 4 multi-storyline: instruments pass positive+negative controls =="
$PY eval/adversarial/test_scenario_harness.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-layers
if tier_on eval-twin; then  # tier: eval-twin
echo
echo "== twin: oracle cross-check (mutation testing + independent derived oracle + triangulation) =="; LAST_HEADER="== twin: oracle cross-check (mutation testing + independent derived oracle + triangulation) =="
$PY eval/twin/test_oracle_crosscheck.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: oracle-declared gaps (known_gaps): undeclared / wrong-kind / stale each turn the guard red =="; LAST_HEADER="== twin: oracle-declared gaps (known_gaps) =="
$PY eval/twin/test_known_gaps.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: the oracle mutation instrument ITSELF (waiver table + inert-key table + ratchet over every storyline) =="; LAST_HEADER="== twin: the oracle mutation instrument itself =="
$PY eval/twin/oracle_mutate.py --seed 7 || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: ADR-011/012 process-tree-keyed storylines (determinism, real parsers, raw ProcessGuid keys, sender scope, oracle provenance, causal_links == derivation from the raw keys) =="; LAST_HEADER="== twin: keyed storylines (ADR-011/012) =="
$PY eval/twin/test_storyline_endpoint_macro_c2.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY eval/twin/test_storyline_excel_loader_domain_abuse.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY eval/twin/test_storyline_pdf_exploit_lateral.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY eval/twin/test_storyline_outlook_script_backdoor.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY eval/twin/test_storyline_reader_staged_loader.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws5 triage eval: committed labelled set still equals what the current rules/parsers/storylines produce =="; LAST_HEADER="== ws5 triage eval: labelled set not stale =="
$PY eval/llm_triage/build_labelled_set.py --check || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-twin
if tier_on eval-matrix; then  # tier: eval-matrix
echo
echo "== Phase 4 multi-storyline: mutation lane over EVERY attack shape (AI-to-OT, IT intrusion, infra takeover) =="; LAST_HEADER="== Phase 4 multi-storyline: mutation lane over every attack shape =="
$PY eval/adversarial/scenario_matrix.py --seed 7 || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 reversed-order metric control (mirror/swap/shift: order metrics must say no, legacy join metrics must not move) =="; LAST_HEADER="== Phase 4 reversed-order metric control (mirror/swap/shift: order metrics must say no, legacy join metrics must not move) =="
$PY eval/adversarial/test_order_controls.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 wave 2: mutation adapters move the PARSED field; business-hours / night / period-jitter / hostname-rotation variants pass their controls =="; LAST_HEADER="== Phase 4 wave 2: mutation adapters move the PARSED field; business-hours / night / period-jitter / hostname-rotation variants pass their controls =="
$PY eval/adversarial/test_mutation_adapters.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 wave 2: storyline registry, oracle provenance, reconciler kinds, negative twins, step dependencies, phishing_bec =="; LAST_HEADER="== Phase 4 wave 2: storyline registry, oracle provenance, reconciler kinds, negative twins, step dependencies, phishing_bec =="
$PY eval/twin/test_storylines_wide.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 wave 2: ATT&CK technique matrix logic (cells, gate branches, register) =="; LAST_HEADER="== Phase 4 wave 2: ATT&CK technique matrix logic (cells, gate branches, register) =="
$PY eval/adversarial/test_technique_matrix.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 wave 2: ATT&CK technique matrix gate (every rule exercised by a storyline or dated-waived; runs AFTER scenario_matrix) =="; LAST_HEADER="== Phase 4 wave 2: ATT&CK technique matrix gate (every rule exercised by a storyline or dated-waived; runs AFTER scenario_matrix) =="
$PY eval/adversarial/technique_matrix.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 evasion-boundary search: measured boundary of each volume rule == its declared threshold/window/group_by =="; LAST_HEADER="== Phase 4 evasion-boundary search =="
$PY eval/adversarial/evasion_search.py --seed 7 || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 adaptive evasion: FastProbe parity + axes + findings register controls =="; LAST_HEADER="== Phase 4 adaptive evasion: FastProbe parity + axes + findings register controls =="
$PY eval/adversarial/test_evasion_axes.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 adaptive evasion: per-rule evasion cost vector vs committed floor =="; LAST_HEADER="== Phase 4 adaptive evasion: per-rule evasion cost vector vs committed floor =="
$PY eval/adversarial/evasion_cost.py --seed 7 || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 4 adaptive evasion: benign-noise dilution (F1 sweep), blocking subset =="; LAST_HEADER="== Phase 4 adaptive evasion: benign-noise dilution (F1 sweep), blocking subset =="
$PY eval/adversarial/noise_dilution.py --blocking-subset || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-matrix
if tier_on eval-report; then  # tier: eval-report
echo
echo "== twin: full scorecard smoke run (report.py must complete without error on the real cascade) =="; LAST_HEADER="== twin: full scorecard smoke run (report.py must complete without error on the real cascade) =="
# PR #80 finding 10: write to a GITIGNORED last-run path, NOT the committed
# eval/twin/report.json -- a gate run must not dirty a tracked artifact.
$PY eval/twin/report.py --no-trend --out eval/twin/report.latest.json || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3-C: twin chain-fidelity graded against the real v2 incident graph (determinism + mutation-soundness) =="; LAST_HEADER="== WP-3-C: twin chain-fidelity graded against the real v2 incident graph (determinism + mutation-soundness) =="
$PY eval/twin/test_chain_fidelity.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== twin: causal-order grading (per-incident min ts_ms, DAG pairs, typed-kind winner; order_concordance is a timestamp invariant) =="; LAST_HEADER="== twin: causal-order grading (per-incident min ts_ms, DAG pairs, typed-kind winner; order_concordance is a timestamp invariant) =="
$PY eval/twin/test_causal_order.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== twin: timeline_order_ok -- WS-8 read-side timeline graded for oracle order (+ mirrored-clock negative control) =="; LAST_HEADER="== twin: timeline_order_ok -- WS-8 read-side timeline graded for oracle order (+ mirrored-clock negative control) =="
$PY eval/twin/test_timeline_order.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== twin: P4 blind-oracle grader (technique-level register with owner-decision column; controls) =="; LAST_HEADER="== twin: P4 blind-oracle grader (technique-level register with owner-decision column; controls) =="
$PY eval/twin/test_blind_grader.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== WP-3.5-A: twin Phase 3.5 operational outcome metrics (alert reduction, false correlation, reconstruction, investigation, severity confusion -- determinism + mutation-soundness) =="; LAST_HEADER="== WP-3.5-A: twin Phase 3.5 operational outcome metrics (alert reduction, false correlation, reconstruction, investigation, severity confusion -- determinism + mutation-soundness) =="
$PY eval/twin/test_phase3_5.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 6: atom-level ratchet acceptance tests (positive/negative controls, masking, fingerprints) =="; LAST_HEADER="== Phase 6: atom-level ratchet acceptance tests =="
$PY eval/twin/test_ratchet.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-report
if tier_on eval-gates; then  # tier: eval-gates
echo
echo "== Phase 6: deterministic baseline/current ratchet gate =="; LAST_HEADER="== Phase 6: deterministic baseline/current ratchet gate =="
$PY eval/twin/ratchet.py check || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== Phase 6: baseline tamper/weakening guard =="; LAST_HEADER="== Phase 6: baseline tamper/weakening guard =="
RATCHET_BASE="${RATCHET_GUARD_BASE:-origin/main}"
if ! git rev-parse --verify "$RATCHET_BASE" >/dev/null 2>&1; then
  echo "[NOTICE] ratchet guard base $RATCHET_BASE is unavailable in this shallow/local checkout; CI integrity job supplies it."
elif [ "$(git rev-parse "$RATCHET_BASE")" = "$(git rev-parse HEAD)" ]; then
  # push-to-main / a branch sitting on its base: the baseline would be compared with itself, a vacuous [OK].
  echo "[NOTICE] ratchet guard skipped: $RATCHET_BASE is HEAD, so there is nothing to compare against; the PR-time guard (ratchet-integrity job) ran on the change."
else
  $PY eval/twin/ratchet.py guard --base "$RATCHET_BASE" || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi
echo
echo "== scorecard: eval/SCORECARD.md must match a render of the artifacts THIS run produced =="; LAST_HEADER="== scorecard: eval/SCORECARD.md must match a render of the artifacts THIS run produced =="
# MUST run AFTER every instrument stanza above (report.py, scenario_matrix,
# evasion_search, layer_a, corpus_b, oracle_consistency, fire_check): it renders
# the card from the artifacts the gate just wrote and fails on any difference.
# The order is asserted by tools/test_generate_scorecard.py; a new instrument
# added BELOW this stanza must be added to the test's instrument list too.
$PY tools/generate_scorecard.py --check || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== scorecard: README/SSOT quote only numbers the card holds (doc-consistency lint) =="; LAST_HEADER="== scorecard: README/SSOT quote only numbers the card holds (doc-consistency lint) =="
$PY tools/generate_scorecard.py --lint-docs || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== scorecard: the registry/generator/controls themselves (positive + negative controls) =="; LAST_HEADER="== scorecard: the registry/generator/controls themselves (positive + negative controls) =="
$PY tools/test_generate_scorecard.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-gates

# == Phase 4 (2026-08-06) enhancement + fix regression tests ==
if tier_on fast; then  # tier: fast
echo
echo "== ws3 FIX H6: OpenSearch multi-node writer failover (2026-08-06) =="; LAST_HEADER="== ws3 FIX H6: OpenSearch multi-node writer failover (2026-08-06) =="
$PY services/ws3-indexer/test_fix_h6_opensearch_failover.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 E1: audit log (append-only, admin-scoped, fail-open, capacity cap) =="; LAST_HEADER="== ws3 E1: audit log (append-only, admin-scoped, fail-open, capacity cap) =="
$PY services/ws3-indexer/test_fix_audit.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 E3: opt-in MFA/TOTP (stdlib generate+verify, login gating, backward compat) =="; LAST_HEADER="== ws3 E3: opt-in MFA/TOTP (stdlib generate+verify, login gating, backward compat) =="
$PY services/ws3-indexer/test_fix_mfa.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 S3b: admin MFA enforcement (FENGARDE_REQUIRE_ADMIN_MFA, enrolment-only session) =="; LAST_HEADER="== ws3 S3b: admin MFA enforcement (FENGARDE_REQUIRE_ADMIN_MFA, enrolment-only session) =="
$PY services/ws3-indexer/test_admin_mfa_required.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws3 FIX-4/5/6/L4: no-redirect SSRF hardening, session signing, require_auth_or_die, rate limiter =="; LAST_HEADER="== ws3 FIX-4/5/6/L4: no-redirect SSRF hardening, session signing, require_auth_or_die, rate limiter =="
$PY services/ws3-indexer/test_fix_security.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1 E6: per-source syslog metrics (bounded, thread-safe) =="; LAST_HEADER="== ws1 E6: per-source syslog metrics (bounded, thread-safe) =="
$PY services/ws1-collectors/test_fix_metric_sources.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo
echo "== ws1: fix-counters determinism (no double-count/race under concurrent produce) =="; LAST_HEADER="== ws1: fix-counters determinism (no double-count/race under concurrent produce) =="
$PY services/ws1-collectors/test_fix_counters_deterministic.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== F2: per-tenant identity alias map (collapse, absent = unchanged, fail closed) =="; LAST_HEADER="== F2 identity alias map =="
$PY services/ws4-detection/test_identity_aliases.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws8-correlation/test_identity_aliases.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
$PY services/ws9-resolver/test_identity_aliases.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: fast
if tier_on eval-twin; then  # tier: eval-twin
echo
echo "== H7 regression: EVTX business-hours boundary (oracle vs real engine at 18:00:00) =="; LAST_HEADER="== H7 regression: EVTX business-hours boundary (oracle vs real engine at 18:00:00) =="
$PY eval/detection_accuracy/test_evtx_eval.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== splunk_eval guard: Q13 subset fetch leaves LFS pointers by design, only a zero-pull fetch fails =="; LAST_HEADER="== splunk_eval guard =="
$PY eval/detection_accuracy/test_splunk_eval_guard.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-twin
if tier_on fast; then  # tier: fast
echo "== Q2: evasion floor may not be lowered without a recorded reason =="; LAST_HEADER="== Q2 floor-lowering guard =="
$PY tools/test_check_floor_lowering.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
echo "== F4/Q12: WS-4 window time source (clamp default, event opt-out, ingest opt-in) =="; LAST_HEADER="== Q12 window time source =="
$PY services/ws4-detection/test_window_time_source.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: fast
if tier_on eval-twin; then  # tier: eval-twin

echo
echo "== blind-recall lane: synthetic controls (label from the dataset, never from FENGARDE; NOT a third-party measurement) =="; LAST_HEADER="== blind-recall lane: synthetic controls (label from the dataset, never from FENGARDE; NOT a third-party measurement) =="
$PY eval/detection_accuracy/test_blind_recall.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: eval-twin
if tier_on fast; then  # tier: fast
echo
echo
echo "== ws7 read-plane regression: LIVE ownership, outage marker, config.js gate, badge copy =="; LAST_HEADER="== ws7 read-plane regression: LIVE ownership, outage marker, config.js gate, badge copy =="
$PY services/ws7-dashboard/test_fix_read_plane.py || { fail=1; FAILED="${FAILED} ${LAST_HEADER}"; }
fi  # tier: fast
echo
echo
echo

echo
if [ "$fail" -eq 0 ]; then
  echo "ALL TESTS PASS"
else
  echo "SOME TESTS FAILED"
  echo "failed invocations (by last section header):"
  # Every header is "== ... ==" and FAILED joins them with spaces, so " == == " is exactly a boundary. (Splitting on
  # every space printed single sorted words -- "S3", "h", "hardened" -- that named no section; CI audit 2026-12-16,
  # tools/test_gate_summary.py.)
  printf '%s\n' "$FAILED" | awk '{ s = $0; gsub(/ == == /, " ==\n== ", s); print s }' | sed 's/^ *//' | grep -v '^$' | sort -u
fi
exit $fail
