---
date: 2026-12-25
area: [correlation]
prs: []
claims: [cap-ws8]
---
# An opened incident lists its related incidents

`GET /incidents/{id}` returns the incident and those that share an alert with it, directly or over a chain. The
console shows them. Owner decision of 2026-12-25: worked out on each read, nothing stored, no severity changed, no
cause claimed. Only incidents of the same tenant are searched. An alert that left an incident's list still links it,
through its `incident.members` record. The answer says when a limit cut it or when alerts were lost without a certain
record.

**Tested** in memory, and on the full Compose stack behind nginx: 262 alerts through the bus and WS-8 for one address,
the shared alert gone from its list, the link shown from both sides; a user name with a slash. Then load with 10,400
incidents: 0.1 to 0.5 s in the usual cases, 1.5 s in the slowest shape; 30 users with one incident every 10 s each,
slowest 2.2 s. With 30 users who never pause no request failed, but about 40 % of the answers were cut for time, and
said so.
**Fixed on the way:** nginx decoded an id before it passed it on, so an incident, alert or entity id with a slash
(user `CORP/bob`) answered 404.
**Not run:** a larger cluster, several ws3 replicas.

**Known gap:** a record that never reached the store, and incidents from before the records that lost alerts by age
only.
