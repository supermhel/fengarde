- **An OpenSearch outage of more than about five minutes turned valid messages into dead letters.** Every
  failed write counted as one of a message's five redeliveries, one a minute, so waiting events and alerts were
  given up on although nothing was wrong with them. This was so since v0.1.0. They were still in `<topic>.deadletter`; anyone who then ran `tools/dlq_peek.py --requeue` lost them (see the entry
  about `--requeue`).
  - **If you had such an outage:** look at `tools/dlq_peek.py normalized.events.deadletter`, and the same for
    `scored.events` and `alerts`. After updating the services, `--requeue` brings the entries back.
  - The messages now wait on the bus and are not counted: when OpenSearch does not answer, refuses the login,
    is read-only after the disk mark, has no shard to write to, or has reached its shard limit.
    `ws3-indexer` tries again after 1, 2, 4 ... 30 seconds. A document that is itself refused is still
    dead-lettered after the cap. So is one whose index alone is blocked while others are written.
  - The same holds in every service when Redis is gone or full while a message is being processed.
  - You see it on the new route `/ready` of every service (503 while messages wait, with topic, duration and
    reason), in the metric `<topic>.waiting_s`, and in one error line a minute. `/health` stays 200.
  - How long the messages can wait depends on the memory of Redis. If Redis is full when OpenSearch comes
    back, it needs more memory before the indexer can go on: `docs/guides/homelab.md`, "Redis memory cap".
  - Tested with the real runner, bus and store code against in-process stand-ins for Redis and OpenSearch, not
    against real servers.
