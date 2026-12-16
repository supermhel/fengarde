---
date: 2026-07-21
area: [pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: Deterministic alert_id (T7, dedup under redelivery)

Moved verbatim from `SSOT.md` section 2 (old line 196) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Deterministic `alert_id` (T7, dedup under redelivery) | **Proven** | `services/ws4-detection/engine.py`'s `Rule.alert_key()`, tested live; both branches now tenant-namespaced (P1-1, 2026-07-21) |
