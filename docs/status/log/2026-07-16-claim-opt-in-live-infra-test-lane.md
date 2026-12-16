---
date: 2026-07-16
area: [pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: Opt-in live-infra test lane (make test-live, v0.4 P2.6)

Moved verbatim from `SSOT.md` section 2 (old line 209) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Opt-in live-infra test lane (`make test-live`, v0.4 P2.6) | **Proven (2026-07-16)** | `services/ws3-indexer/storage/test_opensearch_live.py` + redis-parametrized `services/shared/test_runner.py` run against a real Docker stack (Redis 7 + OpenSearch 2.13): idempotent-upsert confirmed, real 409 on stale OCC `if_seq_no`, permanent-4xx not retried, real XAUTOCLAIM/XPENDING PEL/DLQ round-trip on both memory and redis backends — both PASS, not just skip. |
