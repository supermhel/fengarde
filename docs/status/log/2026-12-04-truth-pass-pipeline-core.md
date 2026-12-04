---
date: 2026-12-04
area: [pipeline-core]
prs: [271, 272, 236]
claims: [cap-pipeline]
---
# Truth pass 2026-12-04: pipeline core

State on main `3664cd0c`; "CI run 47344555255" is the CI run on that commit (`full-gate` = the whole
`run_all_tests.sh`).

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #271 | ws1 `/health` answers 503 `degraded` with the reason while a required listener (syslog UDP or TCP, HTTP/JSON when requested) is not running, including a dead receive or worker thread | `services/ws1-collectors/test_main_health_metrics.py`, fourteen mutants (gate, `full-gate`) | PROVEN |
| #272 (S2 L4) | Under a per-sender token the idempotent `ingest_id` also hashes the sender, and the rate bucket is keyed by (sender, label); shared-token and unauthenticated ids and buckets are unchanged | `services/ws1-collectors/test_http_json_sender_tokens.py` section 9 (gate, `full-gate`) | PROVEN |
| #236 (S7) | Every index WS-3 can write is matched by exactly one ISM policy or a reasoned exemption (`incident-graphs*` and `entities*` are flat and updated in place, so deleting by age would remove live documents) | `tools/test_ism_coverage.py`, derived from `router.route()` (gate, `full-gate`) | PROVEN (policy coverage) |
| #236 | The policies attach and delete by age on a live cluster | not run in CI | ASSUMED |

The upgrade notes for #272 (flow keys and `ingest_id` change under a per-sender token) are in CHANGELOG.md.
