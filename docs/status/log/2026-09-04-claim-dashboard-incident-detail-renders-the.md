---
date: 2026-09-04
area: [console, correlation, evidence]
prs: [92]
migrated: true
---
# Proven vs. claim: Dashboard incident detail renders the real causal DAG + evidence package, not a flat id list

Moved verbatim from `SSOT.md` section 2 (old line 223) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Dashboard incident detail renders the real causal DAG + evidence package, not a flat id list | **Proven (browser-verified live), shipped 2026-09-04, PR #92 MERGED 2026-09-10** | `services/ws7-dashboard/index.html` (retired 2026-10-20; the React console in `services/ws7-dashboard/app/` replaced it) + `test_phase5_incident_graph_evidence.py`. `renderCausalGraphSvg()` is a from-scratch layered-DAG layout (depth = 1 + max(predecessor depth), no chart library, iteration-capped against a malformed/cyclic graph) — live-verified against a real 3-node/2-edge graph rendering the right box/edge-label counts. Evidence panel is build-on-click (not fetched per list row) and live-verified in all three states (verified w/ package_id + block count, tampered/409 w/ real failure reasons, unavailable). New nginx `location /api/incidents/` and `/api/entities/` prefix blocks were syntax-checked against the real `nginx:alpine` entrypoint (`nginx -t`), not assumed correct — and were built as new prefix blocks specifically because the existing `/api/incidents` block is an exact-match list route that adding sub-paths to would have broken. |
