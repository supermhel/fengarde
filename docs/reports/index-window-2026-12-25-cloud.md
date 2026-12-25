# Which daily index a log goes into, on a real OpenSearch, 2026-12-25

One run of the rule in `services/ws3-indexer/INTERFACE.md`, "Which day", with the real WS-2 and WS-3 images, Redis 7
and OpenSearch 2.13.0 (one node) on a cloud machine. All times UTC. Script, output and overlay:
`benchmark/raw/cloud-2026-12-25-index-window/`.

## Result

Received on 2026-12-25 unless the table says otherwise. Every row has a tenant of its own.

| Sent | Documents | Daily indices |
|---|---|---|
| An event dated 30 days ago | 1 | 1: 2026.12.25, the day it arrived; its `time` stays 2026-11-25 |
| An event dated 2 days ahead | 1 | 1: 2026.12.25; its `time` stays 2026-12-27 |
| An event dated 9 days ago, received 3 days ago (inside the 7 days) and again today (outside) | 1 | 1: 2026.12.16, its own date, both times |
| An event dated 30 days ago, received at 23:59 and again at 00:01 | 1 | 1: 2026.12.24, the first day of receipt |
| An alert in two versions, dated 23:59 and 00:01 | 1, the second version | 1: 2026.12.24 |
| An event **without a date of its own**, received at 23:59 and again at 00:01 | **2** | **2**: 2026.12.24 and 2026.12.25 |
| Three alerts, one of them in two versions; the shard with its first version is missing and comes back | 3, the second version in the place of the first | 3 |
| The same, and the shard stays away | 3 in the answers (**4** once the shard is back: both versions of one alert) | 2 (3) |

18 messages became 14 documents in 13 indices. No message went to the dead letters. In the last two rows the bus's own
delivery count, read once a second, never rose above 1 while the alerts waited.

The two rows with a second document are known and listed in the INTERFACE as "Still possible as two documents".

## The missing shard

The first version of an alert was in an index whose only shard was then taken away, so OpenSearch answered the lookup
with 1 of 2 shards. After that came the second version and one new alert.

- **Shard back:** WS-3 let both alerts wait (`waiting_for: OpenSearch: no answer (PartialAnswer)`). The shard's files
  were put back after 50 s. OpenSearch had to be restarted to see them, so the wait went through a refused connection
  and HTTP 503 as well. The shard ran again after 73 s, and both alerts were stored after 104 s.
- **Shard gone:** both alerts were stored after 128 s, with the warning "answers without some shards for 120 s, going on
  without them; a record may be stored twice".

## How

- WS-1 did not run. The script wrote to `raw.events` and `alerts` itself and set the receipt time (`meta.received_at`),
  because nobody waits for midnight. The clock of the machine was not changed.
- Differences from the shipped Compose file: `bootstrap.memory_lock=false`, and image builds that trust the machine's
  CA. `vm.max_map_count` was 262144.
- WS-3 was restarted before each shard was taken away, so that it had to ask OpenSearch and not its own memory.
- `services/ws3-indexer/storage/test_opensearch_live.py` passed on the same OpenSearch, with its new check of a late
  event that is sent again.
- Two earlier tries of the last two rows do not count: in the first the shard never went away, in the second it did not
  come back. Both were faults of the script. The six rows above came out the same in all three tries.

## Not checked

Several OpenSearch nodes or WS-3 processes, `WS3_BULK=0`, incidents, graphs and entities, a shard that answers only now and then,
load, WS-1's own receipt time, and other values of `WS3_INDEX_PAST_DAYS`.
