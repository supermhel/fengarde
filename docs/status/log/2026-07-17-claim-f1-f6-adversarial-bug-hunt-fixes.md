---
date: 2026-07-17
area: [governance]
prs: []
migrated: true
---
# Proven vs. claim: F1-F6 adversarial bug-hunt fixes (6e3fbe4) actually close the described holes

Moved verbatim from `SSOT.md` section 2 (old line 219) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| F1-F6 adversarial bug-hunt fixes (`6e3fbe4`) actually close the described holes | **Proven, zero-infra** | Each fix's regression test independently confirmed via `git apply -R`-then-run-then-restore against the fix's own diff: every test genuinely fails without its fix and passes with it restored (not just "passes today"). Full suite + ruff clean with all six applied together. Not yet run against a live Docker/Redis/OpenSearch stack — same standing zero-infra-only caveat as the rest of this table. |
