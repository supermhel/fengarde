---
date: 2026-09-04
area: [nis2]
prs: [92]
migrated: true
---
# Proven vs. claim: Incident-level NIS2 draft (POST /incidents/{id}/report) is a genuinely separate seam from the alert-scoped one, not a collapse of it

Moved verbatim from `SSOT.md` section 2 (old line 226) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Incident-level NIS2 draft (`POST /incidents/{id}/report`) is a genuinely separate seam from the alert-scoped one, not a collapse of it | **Proven (zero-infra), shipped 2026-09-04, PR #92 MERGED 2026-09-10** | `services/ws3-indexer/nis2_template.py::build_incident_report()` + `test_phase5_read_path.py`. Deliberately does NOT go through `evidence_package.py::to_reporting_payload()`, which collapses a package to its `primary_alert_id` by design (that seam is alert-scoped, frozen, a real cross-repo schema `fengarde-sec`'s paid backend also implements) — reads the evidence package's raw blocks directly instead. `report_id: "{incident_id}:incident-report"` proven never to collide with the alert-scoped route's `"{alert_id}:report"` even when the raw id is shared between an alert and an incident (tested). The causal-order claim is proven directly, not asserted: two alerts seeded with `time` fields in the OPPOSITE order their graph edges' `ts_ms` implies, and the rendered report's timeline is confirmed (by string position in the real markdown body) to follow the edges, not arrival order; falls back to alert-arrival order only when no graph exists. Same never-fabricate `[ANALYST MUST PROVIDE]` discipline as the alert-level template; a causal claim the graph doesn't make renders as "no typed causal relationship," never invented. 409 verify-before-serve mutation-verified (force+restore), matching the evidence route's own discipline. |
