---
date: 2026-08-13
area: [pipeline-core]
prs: [58]
migrated: true
---
# Proven vs. claim: Bus-only coupling (zero cross-workstream imports)

Moved verbatim from `SSOT.md` section 2 (old line 194) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Bus-only coupling (zero cross-workstream imports) | **Proven** | An audit (2026-08-13) found the "zero hits" grep had been wrong since 2026-08-07: `services/shared/users.py` reached into `services/ws6-inventory/mfa.py` via `sys.path`. Independently, PR #58 ("MFA inert in every deployed container") relocated the TOTP primitive to `services/shared/mfa.py` as a sibling module the same day, for an unrelated reason (the old cross-tree path resolved fine in a source checkout but not inside ws3-indexer's deployed container image, since its Dockerfile copies `services/shared` and not `services/ws6-inventory` — MFA was silently inert in every real deployment). Re-verified after merging that PR into this branch: `grep -rn "ws6-inventory\|ws[0-9]-" services/shared/*.py` now returns zero real imports, only doc-comment path mentions. Genuinely zero cross-workstream imports as of this merge. |
