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

**Two ws3 replicas** still stored an incident twice when a late alert came within a second of the one before it, because
a search does not find a write of the last second. Found in review. ws8 now puts the day in the incident id into the
incident and its graph (`incident_day`, as in the member records), and ws3 takes the index from it. So both replicas
write to one index, whatever `first_seen` says. An incident made from old logs is filed under the day they arrived.

**Tested:** `services/ws3-indexer/test_canonical_bucketing.py` with the real ws8 handler, on the per-document path, the
batch path and `run()`, with a restart of ws3 after every message; on a real OpenSearch 2.13
(`services/ws3-indexer/storage/test_opensearch_live.py`). All of them fail on the code before. The look-ups of an
incident are tested beside its graph, which has the same id, so a search pattern that is too wide turns a test red.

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

**Two ws3 replicas live on 2027-01-01** (three ws8 replicas, one Redis user per service; 20 actors with an address each
per run, three alerts a third of a second apart, the last one a day late):

| Code | Runs | Incidents stored twice | Graphs stored twice |
|---|---|---|---|
| without `incident_day` | 5 | 72 of 200; a look-up by id returned the older state of all 72 | 79 of 200 |
| with it, horizon one day | 5 | 0 of 200 | 0 of 200 |
| with it, horizon 60 s | 3 | 0 of 120 | 0 of 120 |

Also once with one ws3 and one ws8 replica killed on the way (5 actors x 300 alerts): each incident stored once, newest
state. And an upgrade from the code without `incident_day`, with 40 open incidents, 18 of them stored twice: the next
alert reached the document that reads by id return for all 40, and no third one appeared.

**Not solved:**

- Documents stored twice before the upgrade stay (`docs/guides/upgrade.md`, "One document per incident").
- An incident that still gets alerts 330 days after its day goes on in today's index, and its old document stays for up
  to about 35 days. The console lists both until then (`docs/guides/sizing.md`).
- Two ws3 replicas can still write two messages of one incident in the wrong order.
- Entities have the first-seen day only, so two ws3 replicas can store one twice as before.
