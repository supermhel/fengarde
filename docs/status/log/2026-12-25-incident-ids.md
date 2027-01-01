---
date: 2026-12-25
area: [correlation]
prs: []
claims: [cap-ws8]
---
# An attack that comes back gets an incident of its own

**Loss:** an incident id ended with the day of the first event. When the track had expired (a day without an alert) and
alerts of the same person, address or device came later with times of that same day, the new incident got the old id and
replaced the old one in the store, with its graph and its report. That happens with a log uploaded in parts and with a
device whose clock stands still. Closes the open point of `2026-12-24-incident-member-records`.

**Now:** where an earlier track may have had the id, it ends with the time the track began. Every other id looks as
before. The time is stored once per track, in the atomic step that creates it, so replicas, a second delivery and a
crash give the same id. The rules: `contracts/bus-topics.md`, "Incident ids"; what to watch: `docs/guides/upgrade.md`.

**A second fault on the way:** in Redis the id of an expired track lived a few milliseconds longer than the track, and a
track that began in that gap took it over. The step that creates a track now deletes it.

**An incident has no status and no notes of its own:** triage is stored on its alerts, which ws8 does not touch.

**Tested** in memory and on a Redis stand-in (`services/ws8-correlation/test_incident_id.py`,
`services/ws3-indexer/test_incident_members.py`): 4,160 pairs of tracks around midnight, a crash before every call to
Redis, another replica for every alert, tracks of an older ws8, long and hostile names. Since 2027-01-01 also the margin
of 10 minutes at the end of a day, to the millisecond and with two replicas whose clocks are 5 minutes apart.

**Run live on 2026-12-25** with `tools/ws8_returning_attack_live.py` (Redis 7.4.12, OpenSearch 2.13.0, three ws8
replicas; 300 made-up alerts per part, put on the bus and not made from raw logs):

| ws8 | Horizon | Killed replica | Result |
|---|---|---|---|
| the version before (`b26d95fd`) | 60 s | none | the second incident has the first one's id; incident and graph replaced |
| this one | 60 s | none | two ids; first incident, graph and 100 records unchanged; second delivery adds nothing |
| this one | 60 s | one, in both parts | the same |
| this one | 1,200 s | one, in both parts | the first id has the old form (`…:1498498`), the second one ends with its time; the rest the same |

Also live: two incidents opened by the older ws8, one with current events and one with events of the day before, kept
their id when the new ws8 took over.

**Run again on 2026-12-30** on the main that gives every service its own Redis user (passwords on, 60 s horizon, three
ws8 replicas), without and with a killed replica: the same results. The deletion above uses `EXPIRE` with 0 seconds,
because the user of ws8 has no right to `DEL`. The long run and the upgrade from an older ws8 were not repeated there.

**Not run:** a whole day of waiting (the horizon was shortened), the hardened and HA profiles.

**Still open:** after lost Redis state an attack that goes on gets its short id again and replaces its incident; if the
id ends with a creation time, before or after the loss, it becomes a second incident. An older ws8 beside a new one can
still give an id twice. Old alerts sent again after their track expired now make a second incident.
