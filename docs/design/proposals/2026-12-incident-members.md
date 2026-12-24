# Proposal: an incident keeps the list of all its alerts

**Status: proposed, 2026-12-24.** Nothing is built. Code facts cite `4399cdaa` (PR #395). The numbers come from a
throwaway script that ran the real `Correlator`, WS-3's index handler, its in-memory store and the package builder on
synthetic alerts. Redis, OpenSearch and a live stack were not used.

## The loss, measured

WS-8 keeps the newest `CORRELATION_MEMBER_CAP` (200) alerts of an incident. An alert that leaves stays stored, but
nothing records which incident it belonged to.

| Case | Alerts | Tied to the incident | First alert listed | `truncated` |
|---|---|---|---|---|
| 1. One reconnaissance alert, then 999 brute-force alerts, one a minute | 1,000 | 200 | no | yes |
| 2. 999 alerts of one tactic, then the second tactic (incident forms at the end) | 1,000 | 200 | no | yes |
| 3. One alert an hour for 72 hours (cap never reached) | 72 | 25 | no | **no** |

- In cases 1 and 3 the incident names two tactics, but every listed alert shows the same one: the evidence for the
  other tactic is what was dropped.
- Case 3 is a second loss, without the cap: an alert also leaves after `CORRELATION_HORIZON_SECONDS` (24 h), and the
  incident does not say so.

**Reading the incident messages is not enough.** In case 2, 800 alerts were never in any incident message. A late, old
alert is evicted before its message is built, so it is never in one either. WS-3 also writes only the last version of
an incident per read pass (500 messages became one document).

## Options

| | A. One record per alert that leaves (recommended) | B. Field on the stored alert | C. Closed lists of 200 per incident |
|---|---|---|---|
| Who writes | WS-8 sends it before it drops the alert, WS-3 stores it | WS-3 updates the alert | WS-8 collects ids in Redis, sends full lists |
| Delivered twice, two replicas | same id, stored once | update races with WS-4's re-sent alert, which replaces the document (only `triage` survives) | replicas can close different lists; needs a lock or a second dedupe |
| Missed or merged incident message | no effect, own topic | no effect if WS-8 sends its own message | no effect, own topic |
| Retention | own index, 365 days, day taken from the incident id | ends with the alert | as A |
| Tenants | tenant in index name, id, record and query | as the alert | as A |
| Cost per alert | at most one small record per track in steady state, three tracks at most | one read and one conditional write | about 1/200 of A's documents, plus Redis writes |
| Sealing | alerts unchanged | **breaks it:** only `triage` is unsealed, so the alert would read "changed after sealing" (409) | alerts unchanged |
| Contracts | new topic, new index and policy, two incident fields | alert mapping, ADR-013 | as A |

Searching the alerts by entity and time needs no writes, but only finds candidates (aliases, the allowlist and track
restarts change membership). It is useful for old incidents, see step 3.

## Recommendation: A

**Rule.** All members = the incident's live list plus the records of those that left.

- New topic `incident.members`, key `incident_id`, payload `{v, incident_id, tenant_id, alert_id, alert_time,
  incident_day, reason: cap|horizon}` (about 230 bytes; an incident message with 200 members has about 2,500).
- WS-8 publishes **before** it takes the alert out of the window and the member table. If publishing fails, the alert
  message is tried again; a crash in between only sends the record twice.
- WS-3 stores it create-only in `incident-members[-{tenant}]-YYYY.MM.DD` under
  `sha256(tenant, incident_id, alert_id)`. `incident_day` is the day of the time bucket in the incident id, so a
  repeat reaches the same index. The router must test this shape first: it has an `incident_id` and would otherwise
  overwrite the incident document.
- An alert can leave before the incident exists (case 2). WS-8 then binds the incident id at the first departure
  instead of at promotion. If no incident ever forms, those records point to nothing and expire.
- The incident gets `members_recorded`, true only if its track began under this version (set when the track's Redis
  entry is created). Old replicas must be stopped before the upgrade, or they drop alerts unrecorded.
  `members_left` says that alerts left for either reason; `truncated` keeps its meaning.

In the script, live list plus departures gave 1,000 of 1,000 (cases 1 and 2) and 72 of 72 (case 3). A full replay gave
1,600 departures with 800 distinct ids, so 800 records.

**Report and package.** WS-3 reads records and alerts in pages and adds the ids to the incident block as
`former_member_alert_ids`. The package schema stays; today's verifier accepted such a package. With 1,000 alerts of one
tiny event each it grew from 0.28 to 1.4 MB, and real alerts are larger, so a limit is needed (decision 2).

**Sealing and `evidence_verified`** (on `main` it only means the hash chain is intact; the C4 branch makes it strict).
Alerts that left are sealed like all others; the list is not, as the incident is not today. For an incident that lost members `evidence_verified` may be
true only if `members_recorded` is true, every listed alert and its events are in the package and sealed, one alert has
the incident's `first_seen`, and every tactic has an alert. Until step 2 ships it must read "not verified", also in
case 3, which `truncated` does not show.

**Frozen contracts to amend:** `bus-topics.md` (topic), `opensearch-mappings/` (new index and 365-day policy; two
fields in `incidents.json`), `triage-api.yaml` (response). Not touched: alert and event schema, ADR-013, package schema.

## Steps

1. **Smallest first step:** WS-8 publishes, WS-3 stores, the two incident fields. No report change. It stops
   the loss; everything later builds on it.
2. Package and report use the full list; the `evidence_verified` rule above; `GET /incidents/{id}/members` in pages.
3. Old incidents: no records can be made up for them. The report may list search results as "possibly related, found by
   search", never as members and never verified.

**Tests that would prove it:** the three cases and a late alert, each complete; a replay adds no record; two replicas
interleaved at every Redis call; a crash between publish and removal; at most one record per track and alert at the
cap; a record never overwrites an incident; two tenants with equal alert ids; an old incident is never
`evidence_verified`; one live run on Redis and OpenSearch with 1,000 alerts.

## What stays impossible or open

- Members dropped before the upgrade cannot be restored with certainty.
- Events are deleted earlier than alerts (90 days, banking 400), so an old incident can list alerts without events.
- A record in the dead-letter queue, or deleted by someone who can write to OpenSearch, is missing without a sign,
  unless the `first_seen` or tactic check notices. Sealing the records would be a separate step.
- With two replicas the older of two incident messages can land last: in the script two of three alerts were listed
  until the next alert. Lost Redis state has a similar effect. Recording each alert on arrival too would close both,
  for about one more record per alert and track.
- The graph and the severity still cover only the live members.

## Decisions for the owner

1. **Record alerts that leave before an incident exists?** *Yes (recommended):* case 2 is complete, but a noisy source
   that never becomes an incident also writes up to one record per alert and track. *No:* cheaper, but 800 of the
   1,000 alerts in case 2 stay lost.
2. **How much goes into one package?** *Full content up to 2,000 alerts, the rest as a list of ids (recommended; the
   number is a proposal, not measured):* size stays bounded, but a larger incident is never `evidence_verified`.
   *Everything:* always complete, but the size and build time of a package have no limit.
