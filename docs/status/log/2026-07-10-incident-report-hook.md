---
date: 2026-07-10
area: [nis2]
prs: []
migrated: true
---
# Incident-report hook (v0.4 Track R)

Moved verbatim from `SSOT.md` section 1 (old line 131) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Incident-report hook (v0.4 Track R) | `POST/GET /alerts/{id}/report` on the WS-3 triage port (`services/ws3-indexer/reporting.py`). Builtin generic-template backend (open, zero AI/network dependency); optional `REPORT_BACKEND=http` seam for a paid backend (fengarde-sec) — frozen contract in `contracts/reporting.md`. Every report is `status: "draft"` with a mandatory disclaimer, enforced structurally (schema-validated, not by convention); citations optional (additive-field discipline). Dashboard has a "Rapport" button per alert row, renders as text (no innerHTML). |
