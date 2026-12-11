---
date: 2026-12-11
area: [pipeline-core]
prs: [260]
claims: [ops-s7b-buckets]
---
# Live checks 2026-12-11: flat-index migration with the bucket lookup, entities and incident graphs

Recorded run: `docs/reports/live-checks-2026-12-11.md` section 3, main `5004f333`, the hardened profile on fresh
volumes. It adds to `2026-12-08-live-checks-pipeline-core` and corrects none of its rows: that entry left the lookup
step and `incident-graphs` as not covered.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #260 | `docs/guides/sizing.md` option 2 in full, including the lookup of the flat ids in every day bucket, for `entities` and `incident-graphs`: the lookup found exactly the one id seeded into today's bucket, which was deleted from the flat index; `_reindex` with `op_type: create` then created 5 of 5 with 0 version conflicts and 0 failures; the bucket's own record kept; ws3 healthy after restart; the buckets under `entities-365d` and `incident-graphs-365d` | recorded run 2026-12-11, section 3 | PROVEN (recorded run, synthetic records) |

Not covered: tenant-scoped flat indices (same steps, not run); the shipped policies' own ages (as in the 2026-12-08
entry).
