---
date: 2026-12-25
area: [correlation]
prs: []
claims: [cap-ws8]
---
# An opened incident lists its related incidents

`GET /incidents/{id}` returns the incident and those that share an alert with it, directly or over a chain. The
console shows them. Owner decision of 2026-12-25: worked out on each read, nothing stored, no severity changed, no
cause claimed. Only incidents of the same tenant are searched. At most 100 incidents and 20 searches; the answer says
when one cut it.

**Tested** in memory and on one OpenSearch 2.13 node with 10,000 incidents (0.1 to 0.2 s in the usual cases, 1.8 s in
the slowest shape measured).
**Not run:** the full stack behind nginx, a larger cluster.

**Known gap:** an alert that left an incident's list links nothing any more. The answer says so for the incidents it
reads: `member_list_cut` for the cap, `member_list_aged` when an incident spans more than the correlation horizon (a
guess from the stored times). When the other incident dropped the alert, nothing it reads shows that, so it cannot say
so.
