---
date: 2026-08-05
area: [multi-tenancy, pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: F4 per-tenant throughput isolation at WS-1 ingest edge

Moved verbatim from `SSOT.md` section 2 (old line 199) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| F4 per-tenant throughput isolation at WS-1 ingest edge | **Proven** | `services/ws1-collectors/collectors/syslog_udp_server.py::TenantTokenBuckets` gives each tenant an independent token bucket; new tests in `services/ws1-collectors/test_syslog_udp.py` (`test_per_tenant_token_bucket_isolates_at_edge`, `TestTenantTokenBuckets`) verify isolation + bounded map growth, and the full zero-infra suite passes. Bus-level per-tenant stream isolation was attempted in the same pass but shipped with a real gap (`consume()` never read back from the per-tenant streams `produce()` wrote to, silently losing messages when enabled) and was reverted rather than shipped half-finished; edge-level rate limiting is the complete fix for this finding. |
