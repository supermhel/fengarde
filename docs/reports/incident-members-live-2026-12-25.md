# Incident member records on a live stack, 2026-12-25

Step 1 of `docs/design/proposals/2026-12-incident-members.md`: ws8 records every alert that leaves an incident on
`incident.members`, ws3 stores it. Until now this was tested in memory and on a Redis stand-in only. Here it ran on real
Redis and OpenSearch, with three ws8 replicas. ws8 and ws3 ran the code of `42e33b83` (`81b90e1e` with main merged). The
product code was not changed.

## Verdict

**It holds.** In every run each alert that left had exactly one record, the stored incident was the newest state, and
every alert sent an incident message. 17 runs, ten of them with a replica killed (the tables show a selection).

**One guide was wrong and is corrected:** records that OpenSearch refuses do not always go to the dead letters (section 4).

| Question | Result |
|---|---|
| Exactly one record per alert that left? | Yes, in all runs. On the bus up to 1.5 per alert (repeats), stored once |
| Last stored incident = newest state? | Yes: equal to the last message on the bus, and it lists what Redis holds |
| Does an incident wait while alerts keep coming? | No. Longest silence between two messages of a track: 0.2 s |
| Does a killed replica lose a record? | No, in ten kills. In at least six of them it held 94 to 100 unfinished alerts |

## 1. Setup

Cloud virtual machine, Linux 6.18.44, 4 CPUs, 15.7 GiB RAM, Docker Engine 29.10.2. `infra/docker-compose.yml`, `provision`
first, then all services, with `ws8-correlation` three times. Redis 7.4.12, OpenSearch 2.13.0, one ws3. An overlay that is
not in the repository was needed for this machine only: its CA certificate in the build images, and OpenSearch without
memory lock.

`tools/ws8_member_records_live.py` puts alerts on the topic `alerts`, as ws4 does, waits until ws8 and ws3 have read
everything, and compares the alerts sent, the messages on the bus, Redis and OpenSearch. **The alerts are made up and
do not come from raw logs.** "Both" means that each alert has an actor and an ip, so it is on two tracks. The cap is
the default, 200.

## 2. Steady load and backlog

| Run | Alerts | Left per track | Records stored per track | Incident messages per alert | Time from alert to incident message, median / longest |
|---|---|---|---|---|---|
| 20 a second, actor | 600 | 400 | 400 | 1.0 | 9 ms / 20 ms |
| 40 a second, both | 1,200 | 1,000 | 1,000 | 1.20, 1.17 | 21 ms / 108 ms |
| 100 a second, both | 2,000 | 1,800 | 1,800 | 1.40, 1.46 | 6.9 s / 13.4 s |
| all at once, both | 2,000 | 1,800 | 1,800 | 1.42, 1.47 | 13.6 s / 27.1 s |
| all at once, both, 40 actors | 1,200 | 0 (30 each) | 0 | 0.93 to 1.0 | not the subject |

At 100 a second and all at once the time is the queue: on this machine three replicas got through about 70 such alerts a
second when all of them hit the same two tracks. In between, the messages still came: longest silence 69 ms.

```
$ python tools/ws8_member_records_live.py --alerts 2000 --rate 100 --ip
   sent 2000 alerts in 20.0 s
   actor: alerts 2000, listed 200, left 1800, records stored 1800, records on the bus 2627, messages 2796, messages per alert 1.4, wait ms p50 6896, p99 13116, max 13405, longest silence ms 69
   ip: alerts 2000, listed 200, left 1800, records stored 1800, records on the bus 2664, messages 2916, messages per alert 1.46, wait ms p50 6907, p99 13118, max 13406, longest silence ms 66
[OK] 2 track(s): one record for every alert that left, nothing lost, the stored incident is the newest state
```

(The check "every alert sends a message" was added to the script after this run; the numbers above satisfy it.)

## 3. A killed replica

`docker kill` (SIGKILL) while alerts were waiting, two rounds over the three replicas, 1,500 alerts on two tracks each.
The dead replica's alerts go to the others after 60 seconds, and the script waits for that.

```
$ python tools/ws8_member_records_live.py --alerts 1500 --rate 0 --ip --kill ws8members-ws8-correlation-1 --kill-at 1499
   killed ws8members-ws8-correlation-1 after 1500 alerts
   sent 1500 alerts in 0.7 s
   10 s later the dead replica still holds 100 alerts it had not finished
   default:actor:live1798181964-u0: 85 alerts were in no incident message
   default:ip:198.18.142.20: 85 alerts were in no incident message
   actor: alerts 1500, listed 200, left 1300, records stored 1300, records on the bus 1578, messages 1965, ...
   ip: alerts 1500, listed 200, left 1300, records stored 1300, records on the bus 1598, messages 2031, ...
[OK] 2 track(s): one record for every alert that left, nothing lost, the stored incident is the newest state, no message held back
```

The other five: 100, 100, 100, 100 and 94 alerts in the dead replica's hands, 1,300 records per track each time.
"In no incident message": when these alerts were handled a minute later, 200 newer ones were already in the list. They
left at once, with a record. Four earlier kills lost nothing either. In two of them, at
40 and 55 alerts a second, at most one alert was in work, so they show little; the other two were with a backlog, before
the script could count what the dead replica held.

## 4. Records that OpenSearch refuses

Forced with a write block on the index `incident-members-*`, which answers 403. `BUS_REFUSED_MAX_WAIT_HOURS` was 0.02
(72 seconds) for this part, instead of 1 hour.

- **All refused:** 100 records waited for more than 8 minutes, seven times the setting. None went to the dead letters;
  `/ready` answered 503. After the block was removed all 100 were stored without any command.
- **20 refused while 2,400 for another index got through:** the 20 went to `incident.members.deadletter`.
  `tools/dlq_peek.py --requeue` brought all 20 back into the index.
- A message without an `alert_id` went to the dead letters.

This is the rule of `services/shared/runner.py`: the time counts only while others get through. ws3's `INTERFACE.md` says
so. `docs/guides/hardened-profile.md` said that all records go to the dead letters after an hour; corrected.

## 5. Can the check fail?

The same script against two older versions of ws8, mounted into the three containers:

```
ws8 of main (0ccc81dd), 600 alerts:
   - default:actor:live1798180794-u0: 400 alerts left without a record: [...]
   - default:actor:live1798180794-u0: members_recorded None, members_left None
ws8 before 81b90e1e (77ff4111), 2,000 alerts at once:
   - default:actor:live1798180826-u0: 147 incident messages for 2000 alerts: incidents were held back
   - default:ip:198.18.110.246: 776 incident messages for 2000 alerts: incidents were held back
```

The older version was through with the 2,000 alerts in 15 to 19 seconds, the present one in 27 to 30: that is the price
of a message for every alert on a track that all replicas work on.

Also run against this stack: `services/ws8-correlation/test_track_state_redis_live.py` and
`services/ws3-indexer/storage/test_opensearch_live.py`, both passed.

## 6. Not covered

- Alerts made from raw logs by ws1, ws2 and ws4. The alerts were put on the bus directly.
- An upgrade of a running older version; the hardened profile (the 403 came from a write block, not from a missing
  role pattern); the HA profile; more than one ws3; a killed ws3; a Redis that fails.
- Longer than a few minutes, more than one tenant at a time, the 24-hour horizon and the deletion after 365 days (the
  policy was attached to the index, nothing was deleted).
- Another machine: the times above are from this one, with the whole stack on 4 CPUs.
