---
date: 2026-09-03
area: [inventory-ot]
prs: []
migrated: true
---
# Proven vs. claim: business_context on contracts/ot-points/ (WP-3-E) is a valid, optional, config-not-inference schema extension

Moved verbatim from `SSOT.md` section 2 (old line 187) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| `business_context` on `contracts/ot-points/` (WP-3-E) is a valid, optional, config-not-inference schema extension | **Proven (zero-infra)** | `contracts/ot-points/` + `tools/test_ot_points_business_context.py` (wired). Optional per-device `business_context` block (`plant`/`production_line`/`business_service`/`owner`/`operational_state`/`safety_relevance`) — absent = no claim (ship-safe); enums documented; README field-obligations table + sample `plc-line3.yml` block with honest SAMPLE labels; `yaml.safe_load` validates every file; mutation-sound (deleting the block reds the test). No loader/parser/rule reads it yet — schema-only, honest label, same sequencing `ot-points` itself used. |
