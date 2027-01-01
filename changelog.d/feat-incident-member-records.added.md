- An alert that leaves an incident is no longer forgotten. ws8 keeps the newest 200 alerts of the last 24 hours per
  incident; before one drops out it now sends a small record to the new topic `incident.members`, and ws3 stores it for
  365 days in `incident-members-*`. The incident's own list plus its records are all its alerts. Incidents get two
  fields: `members_left` (alerts left the list) and `members_recorded` (it is certain that each of them has a record;
  events that arrive a day late read false). Run on a live stack with three ws8 replicas,
  one of them killed at work: one record per alert that left, none lost
  (`docs/reports/incident-members-live-2026-12-25.md`). Reports and evidence packages do not use the records yet, and
  alerts that dropped out before the upgrade stay lost.
- **Upgrade notes:** stop every old ws8 replica before the first new one starts, and let `provision` finish before ws3
  writes. The hardened profile needs one more index pattern on existing volumes. Steps:
  `docs/guides/upgrade.md`, "Incident member records".
