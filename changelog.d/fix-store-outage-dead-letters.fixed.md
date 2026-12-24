- **An OpenSearch outage of more than about five minutes turned valid messages into dead letters.** Every
  failed write counted as one of a message's five redeliveries, one a minute, so waiting events and alerts were
  given up on although nothing was wrong with them. This was so since v0.1.0. They were still in
  `<topic>.deadletter`; anyone who then ran `tools/dlq_peek.py --requeue` lost them (see the entry about
  `--requeue`).
  - **If you had such an outage:** `tools/dlq_peek.py --show 3` lists every dead-letter queue with its newest
    entries. After updating the services, `tools/dlq_peek.py --requeue normalized.events.deadletter` brings
    the events back, and the same works for the other queues it lists.
  - **When nothing can get through** (nobody listens, the name does not resolve, the login is refused, Redis is
    gone or full), the service stops the topic, tries the oldest message again after 1, 2, 4 ... 30 seconds,
    and gives up on nothing, however long it takes.
  - **When OpenSearch refuses single messages** (read-only index, too many requests, 502 to 504, no answer in
    time, shard limit), those wait and the others go on. The waiting ones are tried again and again, with
    pauses of up to 30 seconds.
    A refused message goes to the dead letters only after 30 to 60 minutes in which others got through, and only
    if those were more than are waiting. The reason for the limit: a waiting message keeps everything behind it
    in Redis. `BUS_REFUSED_MAX_WAIT_HOURS` changes the hour; 0 means never.
    While OpenSearch catches up after an outage and fewer and fewer messages wait, that time starts again, so
    valid messages are not given up only because their turn comes late. After an outage in which a few still got
    through, a small number can still end there; `services/ws3-indexer/INTERFACE.md` has the numbers.
  - **One index without a working shard no longer fails the whole request.** OpenSearch waited a minute for the
    shard, longer than the indexer waits for an answer, so documents that had been written counted as failed.
    The indexer now tells it to answer after a third of its own time limit.
  - A document that is itself wrong is still dead-lettered after five redeliveries.
  - An older version of an alert, incident, entity or incident graph that had to wait is dropped when a newer
    one has been stored meanwhile. The check does not see a second indexer that stores a newer one at that moment.
  - You see it on the new route `/ready` of every service: it names topic, duration and reason, and answers 503
    when nothing of a topic has got through for a minute. There is also the metric `<topic>.waiting_s` and one
    error line a minute. `/health` stays 200.
  - How long the messages can wait depends on the memory of Redis. If Redis is full when OpenSearch comes
    back, it needs more memory before the indexer can go on: `docs/guides/homelab.md`, "Redis memory cap".
  - Tested with the real runner, bus and store code against in-process stand-ins for Redis and OpenSearch, not
    against real servers.
