---
date: 2026-07-16
area: [nis2]
prs: []
migrated: true
---
# NIS2 public template layer (M5, done 2026-07-16)

Moved verbatim from `SSOT.md` section 1 (old line 145) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| NIS2 public template layer (M5, done 2026-07-16) | `contracts/nis2-de-schema.json` + `services/ws3-indexer/nis2_template.py` — deterministic German/English NIS2 Art. 23 / §32 BSIG draft generator, additive on the existing `/alerts/{id}/report` route (`?template=nis2`). States its own NIS2-vs-DORA scope caveat inline (financial entities are typically DORA-governed, not NIS2). Zero LLM, zero paid dependency — the paid, legally-validated layer stays `fengarde-sec`'s via the existing `REPORT_BACKEND=http` seam, untouched. `docs/guides/nis2-report-generator.md` has the full honest scope/limits. |
