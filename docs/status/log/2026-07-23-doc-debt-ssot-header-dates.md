---
date: 2026-07-23
area: [governance]
prs: [24]
migrated: true
---
# Doc debt closed: SSOT.md section 1 header and section 5 dates

Moved verbatim from `SSOT.md` section 4 (old lines 431-439) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

- ~~SSOT.md's own §1 header said "as of 2026-07-18" and §5 was dated `8b3f450`/
  2026-07-16 with M2 badges marked "wired, not yet fired" — both had drifted
  behind the document's own body, which already recorded CI going green
  2026-07-19 and M2 closing 2026-07-22 (PR#24). A reader trusting the section
  headers over the table rows would have under-stated progress by 5 days.~~
  **Fixed 2026-07-23** — header/§5 dates and gate statuses now match the
  latest recorded row (PR#24); parser/rule shipped-counts in §1 (15→16, 26→27)
  updated to include PR#24's Modbus addition, which had landed in its own
  dedicated row (line 48) without the summary counts being bumped to match.
