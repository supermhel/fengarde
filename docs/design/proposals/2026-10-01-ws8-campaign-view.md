# Proposal: a campaign view over WS-8 incidents

**Status:** **decided by the owner on 2026-12-25: option 1, "show, don't store".** Built: `GET /incidents/{id}` returns the related incidents, worked out on the read, and the console lists them. Options 2 (persist `campaign_id`) and 3 (a `campaigns` topic) are not taken.
**Date:** 2026-10-01 · **Touches:** `services/shared/campaigns.py` (new, pure; until 2026-12-25 in `services/ws8-correlation/`), the evaluation harness. **Does not touch:** promotion logic, incident ids, the `incidents` / `incident.graph` topics, any index mapping.

## The problem, measured

WS-8 promotes one incident per entity track (actor / ip / device) and, by ratified design (ADR-009, ADR-010), never merges tracks: no compound key, no transitive join across a shared entity. That is the right default. It is what stops a shared NAT address from pulling unrelated people into a false incident.

The cost showed up the first time the harness ran an attack that *pivots*. `it_intrusion` (scan → SSH brute force → login → lateral movement → privilege grant → DNS exfil) is carried by three entities that overlap pairwise: the attacker's address, the stolen account, the internal foothold address. No single entity spans it, so WS-8 reports it as several incidents (3 promoted at seed 7), and the oracle's "one campaign = one incident" expectation fails (`incident_membership_ok=False`). `ai_to_ot` is reported as 2 incidents for the same reason (an `actor:` and an `ip:` track).

## What was built (safe, read-side)

`link_campaigns(incidents)` groups incidents that **share at least one member alert**.

Why shared *alert*, not shared *entity*: one alert carries its own actor, source address and device together. An alert that sits in both the `actor:deploy` track and the `ip:10.50.0.46` track *is* the observation "deploy was seen at 10.50.0.46" — a single-event fact, the same standard the `incident.graph` edges already hold themselves to ("a typed kind is a label on a single-alert-evidenced edge, NEVER a transitive join"). Two unrelated users behind one NAT share the NAT's `ip:` track but **no alert**, so they do not link. That case is a unit test (`test_campaigns.py`), and the harness has a control showing a decoy that genuinely shares the attacker's address *is* absorbed, so the check can go red.

Measured on the three storylines (seed 7):

| storyline | incidents (as emitted) | campaigns (shared-alert view) | one campaign covers the whole attack |
|---|---|---|---|
| `ai_to_ot` | 2 | 1 | yes |
| `it_intrusion` | 3 | 1 | **yes** (per-incident membership fails) |
| `infra_takeover` | 1 | 1 | yes |

Benign decoys on disjoint entities stay out of the campaign (contamination 0.0 on both decoy-bearing storylines).

## What was built for option 1 (2026-12-25)

- **One function, two users.** `link_campaigns` moved to `services/shared`, so WS-3 can use it without importing WS-8. A second copy kept in step by a test was the alternative; one copy cannot drift, and both service images already hold `services/shared`.
- **Only on the single incident**, not on the list: every row would need its own searches, and links worked out from one page would look complete without being it.
- **No `campaign_id` in the answer.** It moves when an incident joins (see *Campaign id stability*), and a list that a limit cut would give another id than the full one. Each related incident is named by its own id, with the shared alerts and, in a chain, the incident between.
- **WS-3 does not load all incidents.** It searches for the opened incident's alerts, then for those of the incidents it found. Limits, how the answer says that one cut the list, and measured times: `services/ws3-indexer/INTERFACE.md`.
- **Known gap:** an alert that WS-8 dropped from an incident's list cannot link it any more. At the member cap the answer says so (`member_list_cut`); when an incident spans more than the correlation horizon it says that old alerts have probably gone (`member_list_aged`). Neither is visible from the other incident, the one that still lists the alert: the link is missing there without a sign.

## Decision needed from the owner (answered: option 1)

Nothing above changes what WS-8 emits. To make the campaign visible to an analyst it has to be *carried* somewhere, and each option is a contract change:

1. **Compute on read** in WS-3's incident API (`GET /incidents`, `/incidents/{id}`): `related_incident_ids` / `campaign_id` derived at query time from the stored incidents. No schema change if returned as a computed field; no index mapping change. *Recommended first step.*
2. **Persist `campaign_id` on the incident document.** Requires an `incidents.json` mapping bump (the index is `dynamic: false`, so an unmapped field is stored but not searchable). The id-stability question is answered in the code (see *Campaign id stability* below): the id is derived from the smallest member `incident_id`, not from the member list, so it survives growth ONLY while no joining incident sorts below the current root. With real ids (`tenant:type:value:bucket`) it moves often (about a third of joins in a simulation of random pivot chains), so whoever persists it must follow `merged_from` rather than assume stability.
3. **Emit a `campaigns` topic.** New bus contract (`contracts/bus-topics.md` is frozen); only worth it if a second consumer needs it.

## Campaign id stability

`campaign_id` is `campaign:<tenant>:<sha256(smallest member incident_id)[:16]>`. It is derived from the union-find root (the lexicographically smallest member `incident_id`), **not** from the whole member list, so it does not change when a pivoting attack gains an incident whose id sorts after the root. That is a condition, not the common case: ids are `tenant:type:value:bucket`, so a pivot to another entity type or value sorts below the root about as readily as above it. (An earlier draft hashed every member id, which changed the id on every join and made it unusable as a persisted handle.)

Residual cases, all reported rather than hidden:

1. **Two campaigns merge** (a new incident bridges them). The survivor keeps the id of the smaller root; the other campaign's id disappears.
2. **A joining incident sorts below the current root.** It becomes the new root and the id moves. Incident ids are `tenant:type:value:bucket`, so they are not time-ordered and this can happen.

`link_campaigns` is stateless, so it cannot know the past by itself. Pass `previous=` (an earlier result, or any list of `{campaign_id, incident_ids}`) and every returned campaign carries `merged_from`: the previous campaign ids of the same tenant now contained in it, excluding its own (lineage is scoped by tenant: another tenant's or an untenanted campaign is never named, even if it shares an `incident_id`). A persisted handle can be re-pointed from that. Without `previous`, `merged_from` is `[]`. `previous` is lineage only and never changes an id. Whoever persists the id (option 2 above) owns storing the previous view.

## Tenancy and caps

- **No silent caps.** Every well-formed incident is processed and lands in exactly one campaign. The old 50,000-incident slice was removed: union-find over an alert-to-owner inverted index is near-linear, so the cap guarded nothing and could only drop incidents without a signal. Incidents with no usable `incident_id` are skipped, and a re-emitted duplicate of an `incident_id` (the correlator re-emits an incident under the same id as it grows) is collapsed deterministically: the version with the larger `member_alert_ids` set is kept, ties go to the greater SHA-256 of its canonical JSON, so the result does not depend on input order, and the discarded versions are counted in `duplicate_incidents_dropped` on the campaign that holds the kept one. Callers wanting the union of versions merge them first.
- **Tenant-less incidents never link.** An incident whose `tenant_id` is missing, empty, blank or not a string has no tenant boundary, so it is returned as its own singleton campaign (`tenant_id == ""`, `untenanted == true`) and is never pooled with other tenant-less incidents or linked to a tenanted one, even when they share an alert. Real WS-8 incidents always carry a tenant; this is the fail-safe for input that does not.

## Risks to weigh

- **Transitive chains.** Linking is transitive across a chain of shared alerts, which is the point (a pivot *is* a chain), but a long chain through a busy shared host could in principle grow a campaign larger than the real attack. Mitigation already in the code: tenant-scoped, linear (inverted-index) cost; and the existing `shared_infrastructure` allowlist already keeps allowlisted addresses from opening `ip:` tracks at all, so they cannot be the bridge.
- **Display, not detection.** A campaign must not change severity, scoring or triage routing unless that is decided separately; ADR-005 (deterministic controls decide, LLMs explain) is unaffected.
- **No claim of causality.** "Same campaign" means "linked by shared direct evidence", not "A caused B". The harness's `directional_discrimination` finding (the WS-8 graph cannot encode causal order) stands and is a separate question.
