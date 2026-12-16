---
date: 2026-07-03
area: [pipeline-core]
prs: []
migrated: true
---
# Proven live

Moved verbatim from `SSOT.md` section 1 (old line 133) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Proven live | Full 7-workstream stack on real Docker/Redis/OpenSearch (not just zero-infra) — see build plan §"Docker — RESOLVED". **v0.4 S + R verified live 2026-07-10** (`38341ce`): with `FENGARDE_API_KEY` set, the pipeline produces alerts end-to-end; report generation through the dashboard nginx proxy → ws3 lands in `reports-*` with `status=draft`+disclaimer; ws3/ws6 return 401 without the key / 200 with it; nginx injects the key server-side. The container-to-container triage/report path is no longer config-review-only. That live run also caught + fixed two blockers the zero-infra gate can't see (a flow-style compose YAML break from the `${REDIS_PASSWORD}` interpolation, and ws2 missing PyYAML for the A5 enrichment import). |
