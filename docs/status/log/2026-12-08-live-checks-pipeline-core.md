---
date: 2026-12-08
area: [pipeline-core]
prs: [236, 260]
claims: [ops-ism-retention, ops-s7b-buckets]
supersedes: 2026-12-04-truth-pass-pipeline-core
---
# Live checks 2026-12-08: ISM delete by age and the flat-index migration

Recorded run: `docs/live-checks-2026-12-08.md` section 2c, main `e2f87ad3`, the hardened profile on fresh
volumes. It replaces the ASSUMED row "#236, #260: ISM deleting an index by age on a live cluster, and the
migration of existing flat indices" of `2026-12-04-truth-pass-pipeline-core`; every other row of that entry
stands as written there.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #236, #260 | ISM deletes an index by age on a live cluster through a policy attached by `ism_template`: a TEST policy (delete at `min_index_age` 3m, job interval 1 min for the test) deleted its index about 5 min after creation; the shipped `events-common-90d` was attached to the live `events-common-*` index | recorded run 2026-12-08, section 2c (policy text and timeline there) | PROVEN (recorded run, test policy) |
| #236, #260 | The shipped policies' own ages (90 to 400 days) on a live cluster | not run | ASSUMED |
| #260 | Moving a flat `entities` index into today's bucket (`docs/sizing.md` option 2): with `op_type: create` all records copied, a record already in the bucket kept, counts reconciled, ws3 healthy after restart, the bucket under `entities-365d` | recorded run 2026-12-08, section 2c | PROVEN (recorded run, `entities` only) |
| #260 | The plain `_reindex` that `docs/sizing.md` described overwrote a newer bucket record with the older flat copy; the doc now gives the `op_type: create` form | same run; `docs/sizing.md` corrected in the same PR | PROVEN (recorded run) |

Not covered: `incident-graphs` and tenant-scoped flat indices (same steps, not run).
