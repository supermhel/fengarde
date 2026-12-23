- **WS-3: the date a sender puts on a log can no longer open any number of daily indices.** A document gets the index of
  its own date only if that lies between 7 days before and 1 day after its receipt; otherwise it goes into the index of
  the day it arrived. This is one rule in `services/ws3-indexer/router.py` for events, alerts, incidents, incident graphs
  and entities, so every source is covered: at most 9 daily indices per family and tenant on the first day of receipt
  and one more per further day. The rule drops nothing, and `time` stays the sender's date: a search finds the event
  under its own date as before.
- WS-3: a redelivery days later, or a record its sender repeats under the same idempotency key, stays one document. An
  incident whose `first_seen` moves to an earlier day is now updated where it is instead of being stored twice.
- New setting `WS3_INDEX_PAST_DAYS` (default 7, 1 to 400) on `ws3-indexer`. **Importing old logs:** with the default they all
  go into the index of the day they arrive; raise the setting for the import if you want one index per day. Indices
  that already exist are not changed.
- WS-3 no longer drops an event because its `time` is a number no calendar can name: it goes to the index of the day it
  arrived. OpenSearch can still reject a number outside its own date range.
- Proven by `services/ws3-indexer/test_index_window.py` on the in-memory store and on the OpenSearch request; the check on
  a real cluster (`storage/test_opensearch_live.py`) has not run yet. The remaining cases that can store one record twice
  are listed in `services/ws3-indexer/INTERFACE.md`, "Which day".
