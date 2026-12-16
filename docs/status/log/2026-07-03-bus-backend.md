---
date: 2026-07-03
area: [pipeline-core]
prs: []
migrated: true
---
# Bus backend

Moved verbatim from `SSOT.md` section 1 (old line 137) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Bus backend | Redis Streams (real) + in-memory (tests). **Kafka is NOT implemented** despite older docs mentioning it as a "prod backend" — see architecture review §3 R-A. |
