---
date: 2026-07-04
area: [console]
prs: []
migrated: true
---
# Triage workflow

Moved verbatim from `SSOT.md` section 1 (old line 130) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Triage workflow | Status + note per alert (WS-3 triage API port 8013 + dashboard UI). Concurrent writes protected at two layers: in-process lock (single replica) + OpenSearch `_seq_no`/`_primary_term` OCC (`find_alert_versioned`/`index_cas`, bounded retry, honest 409 on exhaustion). ~~CAS wire format unit-tested via fake transport (`test_storage_cas.py`); not yet exercised against a live cluster.~~ **Corrected 2026-08-21 — this line was stale, caught via a cross-repo check**: `services/ws3-indexer/storage/test_opensearch_cas_concurrency_live.py` exists specifically to close this gap (its own docstring names this exact row) — N concurrent real writers, each appending a unique marker under `index_cas`'s retry, asserting all N survive; independently confirmed to fail if the `if_seq_no`/`if_primary_term` guard is dropped. `fengarde-sec`'s WS-8 design doc already cited this as "concurrency-proven live as of 2026-08-11," which is what caught this row not having been updated to match. Was opt-in-only (`make test-live`), never in automatic CI — added to the `opensearch-integration` job below so this can't go stale the same way twice. Container nginx path still validated by config review only — live-stack smoke test still pending |
