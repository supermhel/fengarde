---
date: 2026-08-28
area: [pipeline-core, hardened-access]
prs: []
migrated: true
---
# Proven vs. claim: /metrics + /metrics/prom posture is a recorded decision

Moved verbatim from `SSOT.md` section 2 (old line 191) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| `/metrics` + `/metrics/prom` posture is a recorded decision | **Proven** | **ACCEPTED OPEN SURFACE** (WP-0.1-B folded into WP-0.1-A assertion #5): `FENGARDE-OPEN-BY-DESIGN` marker in `services/shared/runner.py` + `SECURITY.md` §11; unauthenticated by design — aggregate counters/gauges only, no tenant data/write surface; the health/metrics server binds **all interfaces (0.0.0.0)** so Prometheus and other containers on the Compose network can scrape it (corrected from a false "loopback-bound" claim in the third review-fix round — the real protection is the aggregate-only payload + Compose-network confinement, per the updated §11). |
