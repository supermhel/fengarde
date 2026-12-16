---
date: 2026-07-16
area: [detection, pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: P0-P2 detection-integrity fixes hold on real infra

Moved verbatim from `SSOT.md` section 2 (old line 210) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| P0-P2 detection-integrity fixes hold on real infra | **Proven (2026-07-16)** | Live Docker stack, devkit-feeder produced a 12-event SSH brute-force burst against `198.51.100.23`; real alert (score 70, rule `Authentication brute-force from single source`) landed in `alerts-*` with AI triage summary attached; feeder rerun deduped via the same deterministic `alert_id` (idempotent redelivery holds on real Redis Streams, not just the memory-bus test double). |
