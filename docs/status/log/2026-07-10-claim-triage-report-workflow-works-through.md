---
date: 2026-07-10
area: [console, nis2]
prs: []
migrated: true
---
# Proven vs. claim: Triage + report workflow works through the live Docker/nginx stack

Moved verbatim from `SSOT.md` section 2 (old line 207) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Triage + report workflow works through the live Docker/nginx stack | **Proven (2026-07-10, `38341ce`)** | Live run on real Docker/Redis/OpenSearch/nginx: dashboard nginx `/api/triage` + `/api/report` proxy → `ws3-indexer:8013` works; report lands in `reports-*` (status=draft+disclaimer); auth 401/200 correct; nginx injects the key server-side. |
