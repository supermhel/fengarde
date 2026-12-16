---
date: 2026-08-05
area: [pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: Bus xautoclaim RESP3 "incompatibility" (redis-py 8.x)

Moved verbatim from `SSOT.md` section 2 (old line 198) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Bus xautoclaim RESP3 "incompatibility" (redis-py 8.x) | **Investigated, not real** | An adversarial review claimed redis-py 8.x under RESP3 changes `xautoclaim`'s return shape (cursor no longer at index 0), which would break PEL redelivery. Live-verified 2026-08-05 against real Redis (redis:7-alpine, redis-py 8.0.1, both RESP2 and explicit `protocol=3`): return shape is unchanged, `[next_cursor, entries, deleted_ids]`, cursor correctly at index 0 under both protocols. The original code was already correct; no fix was needed or applied. Recorded here so the same false lead isn't re-investigated. |
