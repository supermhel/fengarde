---
date: 2026-08-11
area: [pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: Triage OCC/CAS prevents lost updates under REAL concurrent writers

Moved verbatim from `SSOT.md` section 2 (old line 208) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Triage OCC/CAS prevents lost updates under REAL concurrent writers | **Proven live (2026-08-11)** | `services/ws3-indexer/storage/test_opensearch_cas_concurrency_live.py` (in `make test-live`): 8 threads, each its own `OpenSearchStore`, race read-modify-write (`find_alert_versioned` → `index_cas`, bounded retry on 409) against one alert on a real 3-node cluster; all 8 triage notes survive, zero lost updates. Supersedes this row's previous "unproven at scale: OCC/CAS unit-tested against a fake transport only". **Sensitivity-verified, not just observed green**: re-running with `index_cas` monkeypatched to write unconditionally (the pre-OCC behavior) loses 7 of 8 notes — so the test measures concurrency control rather than passing by construction. Honest scope: exercises the STORAGE layer's CAS directly, not the triage HTTP endpoint end-to-end under load (that path adds an in-process lock the storage layer knows nothing about). Found and worked around in the same pass: `OpenSearchStore` holds a non-thread-safe urllib opener, so sharing one across threads raises `URLError(Idle)` and reads exactly like an OCC failure — each writer gets its own client, which is also the honest shape of two analysts on two replicas. |
