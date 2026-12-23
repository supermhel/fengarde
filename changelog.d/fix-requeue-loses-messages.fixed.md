- **`tools/dlq_peek.py --requeue` lost messages.** A message that a service gave up on is stored in the
  dead letters inside a wrapper. The command put the wrapper back on the topic, and no service opened it:
  `ws3-indexer` dropped it as unroutable without an error (events, alerts, incidents and the other topics it
  stores), and the command had already deleted the only other copy. This was so since `--requeue` was
  introduced (v0.6.0). The services now open the wrapper, and only the consumer group that had failed on the
  message gets it: the others have already processed it, so no webhook is sent and no event is scored a
  second time.
  - **If you have used `--requeue`:** entries that a service had given up on after the redelivery cap were not
    processed by it, and their copy is gone, on every topic except `raw.events`. For events, look in the
    source's own logs; nothing in FENGARDE brings them back. Not lost: `raw.events.deadletter` (WS-2 takes its
    own dead letters as they are, and put a wrapper back into the dead letters, from where it can be requeued
    now), `seal.leaves.deadletter`, and messages refused by the tenant allow-list.
  - **Update the services before you requeue.** A service of an older version still drops the wrapper.
  - The command now writes an entry to its topic before it deletes the dead letter, stops at the first write
    Redis refuses (a full Redis, for example), leaves entries that arrive while it runs, and leaves and names
    entries no service could process (not JSON when they arrived, an unknown shape, or a consumer group that
    does not exist). Its exit code is 1 when something stays or it had to stop.
  - Tested with the real bus code against an in-process stand-in for Redis (`tools/test_dlq_peek.py`), not
    against a Redis server.
