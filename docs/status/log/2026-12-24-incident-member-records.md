---
date: 2026-12-24
area: [correlation]
prs: []
claims: [cap-ws8]
---
# Every alert that leaves an incident is recorded

**Loss:** an incident lists its newest 200 alerts of the last 24 hours. In a script on synthetic alerts, 800 of 1,000
could no longer be tied to their incident, and with one alert an hour 47 of 72, without any sign.

**Now:** ws8 sends a record to `incident.members` before it drops an alert, also before an incident exists, and ws3
stores it once for 365 days (`incident-members-*`). List plus records are all alerts. `members_left` and
`members_recorded` on the incident say whether alerts left and whether each is certain to have a record.

**Open:** a track that expired and a later one with event times of the same day get the same incident id, and the later
incident replaces the older document. That is older than this change; `members_recorded` is false in that case.

**Tested** in memory and on a Redis stand-in: replay, a crash before every call, two replicas interleaved at every
call, open tracks of an older ws8, two tenants with the same alert ids, a ws3 that learns the topic later.
**Run live on 2026-12-25** (Redis, OpenSearch, three ws8 replicas; alerts put on the bus, not made from raw logs): each
alert that left had exactly one record, also with a replica killed in the middle of its work, and no incident waited
for a pause in the alerts: `docs/reports/incident-members-live-2026-12-25.md`.
**Not run:** an upgrade, the hardened and HA profiles, several ws3 replicas.

**Not built:** reports and evidence packages do not use the records yet (steps 2 and 3 of
`docs/design/proposals/2026-12-incident-members.md`, accepted by the owner on 2026-12-24).
