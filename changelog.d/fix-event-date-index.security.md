- **WS-3: the date a sender puts on a log can no longer open any number of daily indices.** A document gets the index of
  its own date only if that lies between 7 days before and 1 day after its receipt; otherwise it goes into the index of
  the day it arrived. This is one rule in `services/ws3-indexer/router.py` for events, alerts, incidents, incident graphs
  and entities, so every source is covered: at most 9 daily indices per family and tenant on the first day of receipt
  and one more per further day. Incidents and graphs that carry `incident_day` keep that day as it is: WS-8 takes it from
  the incident id, not from a sender. The rule drops nothing, and `time` stays the sender's date: a search finds the event
  under its own date as before.
- WS-3: a redelivery days later stays one document, and so does a late record that its sender repeats under the same
  idempotency key, also when the repeats lie on two sides of the 7-day line or of midnight. Exceptions are listed in
  `services/ws3-indexer/INTERFACE.md`, "Which day"; the one to expect, a record that gets its receipt time as
  its date (no date of its own, or a source such as OpenSSH or Cisco ASA whose parser does not use it) resent on another day,
  is not new and is now documented in `docs/guides/ingest-http.md`.
- WS-3: an incident whose `first_seen` moves to an earlier day, and an alert whose later version carries another day, are
  now updated where they are. Before, the incident was stored twice, and the alert was stored twice or not updated.
- WS-3: when OpenSearch answers a lookup without some of its shards, the message now waits for a complete answer instead of
  being stored as new. When such answers have kept coming for 2 minutes, WS-3 logs a warning and goes on with them, so a
  lost shard does not stop alerts. The wait uses up none of the message's redeliveries.
  **What you can lose then:** a new version of an alert on the missing shard is stored as a new alert without its triage,
  so an alert that an analyst closed is open again while the shard is away. The old copy keeps the triage. When the shard is
  back, look-ups by id and later versions use the triaged copy again, but lists show both, the second as `new`, until you
  delete it. How to find and remove such copies: `services/ws3-indexer/INTERFACE.md`, "What a missing shard means for a
  triaged alert".
- WS-3: an alert found under another day than expected is now updated there. Before, the new version was skipped with
  only a warning, and for up to 5 minutes so was every later one.
- New setting `WS3_INDEX_PAST_DAYS` (default 7, 1 to 400) on `ws3-indexer`. **Importing old logs:** with the default they all
  go into the index of the day they arrive; raise the setting for the import if you want one index per day. Do not raise it
  for bank events: `events-bank-*` indices become read-only after 30 days and refuse them. Existing indices are not changed.
- WS-3 no longer drops an event because its `time` is a number no calendar can name: it goes to the index of the day it
  arrived. A `time` that is not a number (text, NaN, infinity) is still dropped. OpenSearch can still reject a number outside its own date range.
- WS-3: new read-only command `services/ws3-indexer/alerts_twice.py` lists every alert that is stored more than once and
  which copy WS-3 uses. It reads all alert ids page by page, so none is missed when there are many.
- WS-4: a new alert always starts with triage `new`. Before, a `triage` field in the event that fired the rule was copied
  into the alert.
- Proven by `services/ws3-indexer/test_index_window.py` (in-memory store and the OpenSearch request),
  `services/ws3-indexer/test_store_outage.py` (the wait uses up no redelivery) and two runs on a real OpenSearch 2.13
  with one node, a missing shard included: `docs/reports/index-window-2026-12-25-cloud.md`.
