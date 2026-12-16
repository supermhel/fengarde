---
date: 2026-07-21
area: [pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: Kafka as central-tier bus

Moved verbatim from `SSOT.md` section 2 (old line 201) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Kafka as central-tier bus | **Design only, contradicted by code** | No `_KafkaBus` exists; `bus.py`'s docstring and the frozen `contracts/bus-topics.md` contract both corrected (2026-07-21 — the contract had been missed in the earlier docstring fix) |
