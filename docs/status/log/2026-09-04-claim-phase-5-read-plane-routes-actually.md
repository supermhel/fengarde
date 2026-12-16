---
date: 2026-09-04
area: [correlation, evidence, multi-tenancy]
prs: [92]
migrated: true
---
# Proven vs. claim: Phase 5 read-plane routes (GET /entities/{id}, GET /incidents/{id}/graph, GET /incidents/{id}/evidence) actually serve real persisted state, tenant-isolated, evidence verify-before-serve

Moved verbatim from `SSOT.md` section 2 (old line 222) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Phase 5 read-plane routes (`GET /entities/{id}`, `GET /incidents/{id}/graph`, `GET /incidents/{id}/evidence`) actually serve real persisted state, tenant-isolated, evidence verify-before-serve | **Proven (zero-infra), shipped 2026-09-04, PR #92 MERGED 2026-09-10** | `services/ws3-indexer/test_phase5_read_path.py` (wired). `router.py` recognizes `incident.graph`/`entity.updates` payloads by shape and routes them to flat last-write-wins indices; `main.py` added both to the real consumed `TOPICS` list (were reaper-only before). The evidence route mutation-verifies its own 409: forcing `verify_evidence_package()` to fail returns 409 with real reasons, restoring it returns 200 again — never a silently-unverified serve. Cross-tenant 404s confirmed live (a different-tenant RBAC session cannot fetch another tenant's entity/graph/evidence). `test_route_decomposition.py`'s frozen pre-refactor baseline stays untouched; new routes checked via a separate `ROUTES_ADDED_SINCE_REFACTOR` list so the historical-proof test can't be defeated by growing it. |
