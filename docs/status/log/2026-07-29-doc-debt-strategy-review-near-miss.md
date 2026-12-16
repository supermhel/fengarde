---
date: 2026-07-29
area: [governance]
prs: []
migrated: true
---
# Near-miss: a strategy review committed and removed the same day (b037962)

Moved verbatim from `SSOT.md` section 4 (old lines 460-468) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

- **Near-miss of the same mistake (2026-07-29):** a sourced strategy/marketing review
  (`strategy_marketing_review.md`) was briefly committed to `docs/archive/superpowers/specs/` and pushed
  to `main` (commit `b037962`) before being caught as the same category the 2026-07-21 move
  above exists to keep out — removed from the tree the same day. Its objective, factual
  recommendations (not the strategic analysis itself) were already applied to `docs/vs.md` and
  `docs/guides/nis2-report-generator.md` before removal and those edits stand. The review content
  itself is still recoverable from git history (`git show b037962:docs/archive/superpowers/specs/2026-07-29-fengarde-strategy-marketing-review.md`)
  unless/until a history rewrite purges it — that's a separate, not-yet-made decision, since
  rewriting shared history needs explicit sign-off the same way the 2026-07-21 move declined it.
