---
date: 2026-08-18
area: [governance]
prs: []
migrated: true
---
# Doc debt closed: shared pydantic schema package declined (ADR-008)

Moved verbatim from `SSOT.md` section 4 (old lines 440-446) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

- ~~**Open thread, not yet resolved either way**: the v0.5 combined-plan
  doc's §B.4 deferred "shared pydantic schema package" to "the M2 PR that
  would introduce it" — grepped the repo 2026-07-23, zero pydantic usage
  anywhere. No PR ever made this decision either way.~~ **Resolved
  2026-08-18** — declined. `docs/design/adr/008-no-pydantic-shared-schema-package.md`:
  contracts stay JSON Schema + hand-rolled tolerant-reader validation, no
  new runtime dependency across 8 services for no proven gain.
