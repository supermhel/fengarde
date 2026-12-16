---
date: 2026-07-31
area: [governance]
prs: []
migrated: true
---
# Founder override: the stricter rule for docs kept in the public repo

Moved verbatim from `SSOT.md` section 4 (old lines 480-507) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

- **Founder override + full public-repo doc audit, stricter rule (2026-07-31):** the founder set
  an explicit narrower bar for what stays in the public repo — only (1) contributor-need docs
  (deploy/setup/contract/API/plugin references, ADRs explaining a shipped decision's WHY,
  operational docs a self-hoster needs) and (2) trust-signal/audit-trail artifacts (the
  `docs/archive/reviews/review_*.md` reports, `fixes_summary*.md`, `independent_review_of_*.md` —
  moved to `docs/archive/reviews/` 2026-08-20 to declutter root, still tracked and public, not gitignored
  (deliberate trust signal, not clutter) — proof-of-rigor per
  the Plan C "numbers and badges convert skeptics" strategy). This explicitly overrides the
  2026-07-31 (earlier same-day) "flagged, not moved" call above: `2026-07-02-fengarde-
  v0.3-improvement-plan.md` and `2026-07-10-fengarde-v0.4-build-plan.md` are phase-by-phase
  build/roadmap plans under the stricter rule, so they moved. Moved to `fengarde-sec`'s
  `docs/from-public-repo/specs/` (verbatim, same filenames): the v0.1 build plan, the v0.3
  improvement plan, the v0.4 build plan, and `2026-07-21-ha-design.md` (B5 central-tier HA — an
  unbuilt recommendation, not an after-the-fact decision explanation; the most ambiguous call of
  this batch, flagged as such). Moved to `docs/from-public-repo/posts/`: the three
  `docs/posts/*.md` write-ups (`ocsf-native.md`, `opensearch-not-elastic.md`,
  `local-ai-triage.md`) plus their shared `fengarde-architecture.png` diagram — all three were
  already labeled "Draft, not published" in this file's own §3 index, same category as the
  already-moved launch-checklist/launch-drafts/publish-pack. **Kept public** after the same
  judgment pass: `2026-06-28-T3-loop-ownership-decision.md`, `2026-07-02-fengarde-architecture-
  review.md`, `2026-07-21-s7-profinet-decision-gate.md`, `2026-07-21-periodicity-primitive.md`,
  `2026-07-22-mitre-fire-check.md`, `2026-07-22-modbus-anomaly-scope.md`, and
  `2026-07-21-audit-fix-plan.md` (a completed remediation log with re-verified evidence, not a
  forward plan, despite the filename) — each explains WHY a shipped decision/scope-cut was made
  or documents completed, evidenced work, not a build/roadmap plan. Links fixed in README.md,
  CONTRIBUTING.md, `docs/design/adr/{README,002,003,006}.md`, and this file's own §3 table (§1's
  forward-roadmap prose references left as historical text, same convention as every other
  already-shipped item in that section). Going-forward split only, no history rewrite.
