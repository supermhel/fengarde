---
date: 2026-12-25
area: [correlation]
prs: []
claims: [cap-ws8, ops-s7b-buckets]
---
# One incident, one document

**Fault:** ws3 filed an incident by the day of `first_seen` at every update. An alert that arrives a day late lowers
`first_seen`, so the next update went into the index of the earlier day and the older document stayed. Every look-up by
id (evidence package, report, graph check) then read the older one, for good.

**Now:** an incident stays in the index it was first stored in, by the rule that entities and incident graphs already
had (`services/ws3-indexer/canonical.py`). Reads by id take the same document that updates go to. The change is the
incident part of the branch `fix/event-date-index-2`, in the same words.

**Tested:** `services/ws3-indexer/test_canonical_bucketing.py` with the real ws8 handler, on the per-document path, the
batch path and `run()`, with a restart of ws3 after every message; on a real OpenSearch 2.13
(`services/ws3-indexer/storage/test_opensearch_live.py`). All of them fail on the code before.

**Run live on 2026-12-25** (Redis 7.4.12, OpenSearch 2.13.0, three ws8 replicas, one ws3; made-up alerts put on the
bus, `tools/ws8_member_records_live.py --late`):

| ws3 | Alerts | Disturbance | Result |
|---|---|---|---|
| the version before | 5 actors x 300, the 100th a day late | none | 5 of 5 incidents stored twice, newest state in the earlier day |
| this one | the same | none | 5 of 5 stored once, newest state |
| this one | the same | ws3 restarted and one ws8 replica killed on the way | the same |
| this one | 20 actors x 60 from 20 addresses, the 30th a day late | none | 40 of 40 stored once, newest state |

An incident that the version before had stored twice got its next alert after the upgrade: the later index has the
newest state, the earlier one stays as it was.

The first three rows were run again on 2026-12-30 on the main that gives every service its own Redis user, passwords on:
the same results.

**Not solved:** documents stored twice before the upgrade stay (`docs/guides/upgrade.md`, "One document per incident").
Several ws3 replicas can still store one incident twice when two messages with different days are written within the
second before a search sees the first one, as for entities and graphs.
