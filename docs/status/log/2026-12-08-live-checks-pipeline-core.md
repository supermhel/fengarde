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
| #260 | Moving a flat `entities` index into today's bucket (`docs/sizing.md` option 2): with `op_type: create` all records copied, a record already in today's bucket (seeded by hand in the rehearsal) kept, counts reconciled, ws3 healthy after restart, the bucket under `entities-365d` | recorded run 2026-12-08, section 2c | PROVEN (recorded run, `entities` only) |
| #260 | The plain `_reindex` that `docs/sizing.md` described overwrote a record already in today's bucket (seeded by hand in the rehearsal) with the older flat copy; the doc now gives the `op_type: create` form, the safe default either way | same run; `docs/sizing.md` corrected in the same PR | PROVEN (recorded run) |

Not covered: `incident-graphs` and tenant-scoped flat indices (same steps, not run); the lookup of flat ids
across older day buckets that `docs/sizing.md` now asks for before the reindex (added after review, not run).

Rows of `2026-12-04-truth-pass-pipeline-core` that this entry does not correct stand as recorded there, and so do
its upgrade notes for #272 (in CHANGELOG.md):

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #271 | ws1 `/health` answers 503 `degraded` with the reason while a required listener (syslog UDP or TCP, HTTP/JSON when requested) is not running, including a dead receive or worker thread | as in the superseded entry | PROVEN |
| #272 (S2 L4) | Under a per-sender token the idempotent `ingest_id` also hashes the sender, and the rate bucket is keyed by (sender, label); shared-token and unauthenticated ids and buckets are unchanged | as in the superseded entry | PROVEN |
| #236 (S7) | Every index WS-3 can write is matched by exactly one ISM policy or a reasoned exemption | as in the superseded entry | PROVEN (policy coverage) |
| #260 (S7b) | `entities` and `incident-graphs` are day-bucketed by first-seen time with 365-day ISM policies (the exemption #236 recorded is gone); one id stays one document, moved to today's bucket before its own bucket expires | as in the superseded entry | PROVEN |
