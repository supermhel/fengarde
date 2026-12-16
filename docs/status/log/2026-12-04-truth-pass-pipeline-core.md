---
date: 2026-12-04
area: [pipeline-core]
prs: [271, 272, 236, 260]
claims: [cap-pipeline, ops-ism-retention, ops-s7b-buckets]
---
# Truth pass 2026-12-04: pipeline core

State on main `f83662fd`. "CI run 47411476305" is the CI run on `063bc3d4`, the main just before #286 (a
README, docs and docstring pass); its `full-gate` job runs the whole `run_all_tests.sh`, and every job named here
passed in it.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #271 | ws1 `/health` answers 503 `degraded` with the reason while a required listener (syslog UDP or TCP, HTTP/JSON when requested) is not running, including a dead receive or worker thread | `services/ws1-collectors/test_main_health_metrics.py`, fourteen mutants (gate, `full-gate`) | PROVEN |
| #272 (S2 L4) | Under a per-sender token the idempotent `ingest_id` also hashes the sender, and the rate bucket is keyed by (sender, label); shared-token and unauthenticated ids and buckets are unchanged | `services/ws1-collectors/test_http_json_sender_tokens.py` section 9 (gate, `full-gate`) | PROVEN |
| #236 (S7) | Every index WS-3 can write is matched by exactly one ISM policy or a reasoned exemption | `tools/test_ism_coverage.py`, derived from `router.route()` (gate, `full-gate`) | PROVEN (policy coverage) |
| #260 (S7b) | `entities` and `incident-graphs` are day-bucketed by first-seen time with 365-day ISM policies (the exemption #236 recorded is gone); one id stays one document, moved to today's bucket before its own bucket expires | `services/ws3-indexer/test_canonical_bucketing.py`, `tools/test_ism_coverage.py` (gate); `services/ws3-indexer/storage/test_opensearch_live.py` in CI job `opensearch-integration` (CI run 47411476305): the patterns attach to day buckets, lookup across buckets | PROVEN |
| #236, #260 | ISM deleting an index by age on a live cluster, and the migration of existing flat indices (`docs/sizing.md`) | not exercised | ASSUMED |

The upgrade notes for #272 (flow keys and `ingest_id` change under a per-sender token) are in CHANGELOG.md.
