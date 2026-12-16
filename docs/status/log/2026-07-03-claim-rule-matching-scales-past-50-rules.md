---
date: 2026-07-03
area: [detection]
prs: []
migrated: true
---
# Proven vs. claim: Rule matching scales past ~50 rules

Moved verbatim from `SSOT.md` section 2 (old line 202) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Rule matching scales past ~50 rules | **Fixed (v0.3 B1)** | Detector buckets rules by class_uid equality selection, only candidate bucket evaluated per event (`services/ws4-detection/main.py`); byte-identical firing behavior verified |
