# HA recovery, measured live (2026-12-24)

**Question.** The HA profile promotes a new Redis master in about 6 s, and CI proves that. Does every FENGARDE *service*
recover too, and is anything lost or counted twice: (1) in the WS-6 inventory after a failover, (2) when the whole
cluster is restarted after a failover?

**Answer.**

1. **After a failover: yes.** WS-6 and all other services resumed by themselves in every round, WS-6 about 20 s after
   the master was killed. No acknowledged sighting or event was lost and none was counted twice (5 of 5 rounds before
   the fixes, 5 of 5 after). One weakness showed up elsewhere: a redelivered new-device notification gave two alerts, in
   1 of 11 failover rounds on the old code (a trial round, not in the tables) and in 3 of 3 forced redeliveries. It is
   fixed.
2. **After a full restart that follows a failover: no, until this branch.** `redis-1` came back as master with its old
   data. Redis refused writes for 25 to 33 s, about 26 s of that with read-only errors, so all 20 rounds failed. What was
   lost depended on `redis-1` at the restart. Still down (15 rounds): every event acknowledged since the failover was gone
   from the bus, 174 to 240 a round. If the services had not processed them yet, they were gone everywhere, inventory
   included. Already back as a replica (5 rounds): it had copied the new data, and 1 of 4638 events was lost.
   With the fix the nodes keep their role: no read-only errors, and writes are accepted again after 5.6 to 9.0 s. In the
   20 restart rounds no acknowledged message was missing from the bus and no event or alert from OpenSearch, but 5 of
   them (restart 2 s after the failover) lost one address interval each in the inventory. Every service resumes by itself.
3. **One gap stays open**, and it is where those 5 intervals went. If the restart comes while WS-6 is announcing a new
   device, one old address can be missing from that device's history (5 of 5 rounds with a 2 s gap, 0 of the 20 others).
   See "Described, not changed", item 1.

"Nothing lost" is a measurement over these rounds on one machine, not a guarantee. Redis copies to its replicas
asynchronously, so a write that was acknowledged in the last moment before a crash can still be lost.

The record of every counted round is in [data/ha-recovery-2026-12-24](data/ha-recovery-2026-12-24/README.md).

## Machine and setup

- A cloud container: 4 vCPU (Intel Xeon 2.30 GHz), 15.7 GiB RAM, Linux 6.18.44, Docker 29.10.2, Compose 5.8.1.
- **Before** = the code of `main` at `d44b1581`. **After** = this branch: `main` at `a53149d1` and the three fixes
  below. The commits of `main` in between do not touch the bus, the HA profile, WS-6 or the runner. Redis 7.4.12
  (`redis:7-alpine`), OpenSearch 2.13.0, all ten service images built from the tree.
- Everything ran from `infra/docker-compose.yml` and `infra/docker-compose.ha.yml`, with `INVENTORY_BASELINE_SECONDS=0`
  (otherwise a first sighting raises no notification in the first hour) and a throwaway password.
- **One deviation, OpenSearch only.** This container may not raise the memory-lock and open-file limits the profile asks
  for, and OpenSearch refuses to form a cluster over a network without them. So the three real nodes shared one network
  namespace and clustered over 127.0.0.1. WS-3 used three addresses as usual. The numbers for WS-3 and OpenSearch come
  from this slightly different setup, and nothing about the loss of an OpenSearch node is claimed here.
- The image builds used base images that also trust this machine's outgoing proxy. The Dockerfiles are unchanged.
- **The machine was paused once and came back rebooted**, during round 4 of `cluster-restart` "before". That round is
  not used; two more were run afterwards to make five. All containers came back by themselves through their restart
  policies.
- Documentation edits and short type checks ran on the machine during some rounds. No image was built during a round.

## How it is measured

`make ha-recovery` runs `tools/ha_recovery_live.py`. It is built on the two `make ha-verify` tools: container names,
master discovery and strict skips come from `chaos_failover_test.py`, the promotion timing from `ha_promotion.py`.

```sh
export REDIS_PASSWORD=$(openssl rand -hex 16)
INVENTORY_BASELINE_SECONDS=0 make ha-up
python tools/ha_recovery_live.py --scenario failover --rounds 5 --out results/
python tools/ha_recovery_live.py --scenario cluster-restart --rounds 5 --out results/
python tools/ha_recovery_live.py --scenario restart-node-down --rounds 5 --out results/
python tools/ha_recovery_live.py --scenario restart-node-down --after-s 2 --rounds 5 --out results-early/
python tools/ha_recovery_live.py --scenario stack-restart --rounds 5 --out results/
```

A probe container on the HA network sends numbered traffic through the services' own bus client (`shared.bus.Bus`), and
retries each message until the bus acknowledges it. So "sent" below means "acknowledged by Redis":

- **Events**: pairs of raw events from one address, which must give two alerts and one incident that holds both.
- **Sightings**: two per device, 15 s apart, on two addresses. They must give one asset, two address intervals, one
  new-device notification and one alert.
- **Direct writes**: one numbered write every 100 ms to the master the Sentinels name, one attempt each. They time the
  outage of the cluster itself, apart from how fast an application follows.
- **Syslog**: five numbered UDP lines a second to WS-1.

After each round the test waits until every consumer group is empty. Then it counts, by id, at every stage: on the bus,
normalized (WS-2), alerts (WS-4), triage results (WS-5), inventory rows and address intervals (WS-6, read from its
database), incidents (WS-8), entities (WS-9), seal receipts (WS-10) and documents in OpenSearch (WS-3). One missing or
doubled item fails the round, and so does an outage of more than 15 s. Syslog losses are counted but do not fail a
round. A service has recovered when its own output appears again; `/health` alone does not count as proof.

| Scenario | What happens under traffic |
|---|---|
| `failover` | `docker kill` of the master; the old master is started again after 8 s of flowing traffic |
| `cluster-restart` | the same, then all three Redis nodes and all three Sentinels are stopped and started together |
| `restart-node-down` | the same restart while the old master is still down, so it comes back together with the others |
| `restart-node-down --after-s 2` | the restart comes 2 s after the traffic flows again, while the services still catch up |
| `stack-restart` | like `restart-node-down`, but every container of the stack restarts, as after a host reboot |

Each round starts with `redis-1` as master and two replicas attached, as after a fresh `make ha-up`.

## Results

Each cell with three numbers is lowest / median / highest, in seconds. "Before" and "after" are defined above; five
rounds each.

### How long

| Scenario | Code | Rounds clean | New master after | No write accepted after the kill | No write accepted after the restart | of it read-only |
|---|---|---|---|---|---|---|
| `failover` | before | 5 of 5 | 6.0 / 6.2 / 6.3 | 5.8 / 6.2 / 6.5 | - | - |
| `failover` | after | 5 of 5 | 5.5 / 5.8 / 6.5 | 5.5 / 5.8 / 6.2 | - | - |
| `cluster-restart` | before | 0 of 5 | 5.5 / 6.2 / 6.2 | 5.6 / 5.9 / 6.2 | 26.2 / 26.4 / 33.4 | 26.1 / 26.2 / 27.1 |
| `cluster-restart` | after | 5 of 5 | 5.5 / 6.1 / 6.4 | 5.2 / 5.8 / 6.5 | 6.5 / 6.5 / 6.7 | 0.0 / 0.0 / 0.0 |
| `restart-node-down` | before | 0 of 5 | 5.4 / 5.8 / 6.3 | 5.2 / 5.5 / 6.1 | 26.2 / 26.3 / 32.7 | 26.0 / 26.1 / 27.1 |
| `restart-node-down` | after | 5 of 5 | 5.7 / 6.2 / 6.3 | 5.5 / 6.1 / 6.2 | 6.4 / 6.5 / 6.5 | 0.0 / 0.0 / 0.0 |
| `restart-node-down` `--after-s 2` | before | 0 of 5 | 5.4 / 5.9 / 6.3 | 5.2 / 5.9 / 6.3 | 26.2 / 32.4 / 33.3 | 26.1 / 27.0 / 27.1 |
| `restart-node-down` `--after-s 2` | after | 0 of 5 | 5.9 / 6.2 / 6.3 | 6.1 / 6.1 / 6.5 | 6.4 / 6.4 / 6.6 | 0.0 / 0.0 / 0.0 |
| `stack-restart` | before | 0 of 5 | 5.5 / 5.9 / 6.3 | 5.2 / 5.8 / 6.5 | 24.7 / 30.9 / 32.7 | 24.7 / 25.6 / 26.5 |
| `stack-restart` | after | 5 of 5 | 5.5 / 6.1 / 6.4 | 5.2 / 6.2 / 6.5 | 5.6 / 6.8 / 9.0 | 0.0 / 0.0 / 0.0 |

- Before, the outage after a restart was the time in which no node could be written to: `redis-1` was master by its own
  command line, while the Sentinels still named the promoted node, which had been turned into a replica (read-only
  errors). Then the Sentinels ran a second failover. In some rounds up to 6 s with `NOREPLICAS` came on top.
- After, there are no read-only errors. What is left is the time until one replica is attached again (`NOREPLICAS`).
- "After" with `--after-s 2` has 0 of 5 clean rounds only because of the one missing address interval per round (item 1
  below).

### What is lost

Sums over five rounds. "Sent" means acknowledged by Redis.

| Scenario | Code | Raw events: sent, gone from the bus | Sightings: sent, gone from the bus | Events not in OpenSearch | Alerts not in OpenSearch | Devices missing / wrong address / intervals missing | Counted twice | Syslog lines lost |
|---|---|---|---|---|---|---|---|---|
| `failover` | before | 2708, **0** | 2708, **0** | 0 | 0 | 0 / 0 / 0 | 0 | 21 of 1352 |
| `failover` | after | 2660, **0** | 2660, **0** | 0 | 0 | 0 / 0 / 0 | 0 | 18 of 1325 |
| `cluster-restart` | before | 4638, **1** | 4636, **0** | 1 | 1 | 0 / 0 / 0 | 0 | 784 of 2313 |
| `cluster-restart` | after | 3498, **0** | 3496, **0** | 0 | 0 | 0 / 0 / 0 | 0 | 214 of 1744 |
| `restart-node-down` | before | 3514, **1188** | 3514, **1023** | 0 | 0 | 0 / 0 / 0 | 0 | 1333 of 1756 |
| `restart-node-down` | after | 2436, **0** | 2436, **0** | 0 | 0 | 0 / 0 / 0 | 0 | 214 of 1214 |
| `restart-node-down` `--after-s 2` | before | 3094, **892** | 3092, **729** | 892 | 892 | 71 / 212 / 587 | 0 | 1265 of 1543 |
| `restart-node-down` `--after-s 2` | after | 1818, **0** | 1814, **0** | 0 | 0 | 0 / 0 / 5 | 0 | 210 of 905 |
| `stack-restart` | before | 4258, **1194** | 4256, **1030** | 3 | 240 | 0 / 0 / 0 | 0 | 1854 of 2124 |
| `stack-restart` | after | 3126, **0** | 3126, **0** | 0 | 0 | 0 / 0 / 0 | 0 | 554 of 1559 |

- Before, in `restart-node-down`, the events were gone from the bus, but the services had already processed them. With
  the restart 2 s after the failover they had not, and the same loss reached OpenSearch and the inventory: 892 events,
  71 devices, 212 devices with an outdated address.
- In `cluster-restart` the old master had already copied the new data when the restart came. One acknowledged event was
  still lost, because it had not reached that copy yet.
- `stack-restart` before: in one round 237 alerts were missing in OpenSearch although their events were there, since the
  alerts were still on the bus when it lost them.

### When each service produced again (after the fixes)

Seconds from the first accepted write to the service's own next output. In `failover` the clients follow late (item 2
below). After a restart the services wait for Redis and continue at once, except WS-3 after a full stack restart, which
waits for OpenSearch to boot.

| Service | `failover` | `cluster-restart` | `restart-node-down` | `stack-restart` |
|---|---|---|---|---|
| ws1-collectors | 0.1 / 3.6 / 4.2 | 0.0 / 0.1 / 0.2 | 0.0 / 0.1 / 0.1 | 0.0 / 0.1 / 0.2 |
| ws2-normalization | 9.0 / 9.4 / 9.9 | 0.0 / 0.2 / 0.2 | 0.1 / 0.2 / 0.3 | 0.1 / 0.1 / 0.5 |
| ws3-indexer | 14.0 / 14.4 / 14.9 | 0.0 / 0.2 / 0.3 | 0.1 / 0.2 / 0.4 | 34.4 / 36.2 / 37.4 |
| ws4-detection | 14.0 / 14.4 / 15.0 | 0.0 / 0.2 / 0.2 | 0.1 / 0.2 / 0.3 | 0.1 / 0.3 / 0.5 |
| ws5-ai | 18.1 / 18.5 / 19.1 | 0.0 / 0.2 / 0.2 | 0.0 / 0.1 / 0.5 | 0.0 / 0.1 / 0.4 |
| ws6-inventory | 13.8 / 14.2 / 14.9 | 0.0 / 0.2 / 0.2 | 0.1 / 0.3 / 0.4 | 0.1 / 0.3 / 0.5 |
| ws8-correlation | 18.1 / 18.6 / 19.1 | 0.1 / 0.3 / 0.3 | 0.0 / 0.1 / 0.4 | 0.1 / 0.1 / 0.3 |
| ws9-resolver | 18.1 / 18.5 / 19.1 | 0.0 / 0.2 / 0.2 | 0.0 / 0.0 / 0.5 | 0.0 / 0.1 / 0.5 |
| ws10-sealer | 18.1 / 18.5 / 19.0 | 0.1 / 0.2 / 0.3 | 0.0 / 0.1 / 0.2 | 0.2 / 0.4 / 0.6 |

No service container had to be restarted by hand in any round. Before the third fix, Docker restarted WS-1 one or two
extra times in 2 of 5 `stack-restart` rounds, and in those rounds no syslog line sent after the kill arrived by the end
of the traffic.

## Can the test fail?

- The unmodified code failed it in 20 of 20 restart rounds, for the reasons above.
- **Planted defect:** WS-6 pinned to `redis-1` instead of asking the Sentinels (`BUS_BACKEND=redis` with that node's
  address). The round failed: 220 devices missing in the inventory, 42 with an outdated address, 482 sightings still
  waiting after 200 s, and WS-6 unhealthy, while the other services were clean.
- A first plant did not break anything, which is worth knowing: a WS-6 whose bus client never looks for a new master
  still passed, because WS-6 replaces a failed consumer together with its client, and a new client asks the Sentinels
  first.
- `tools/test_ha_recovery.py` (fast gate, no Docker) plants 31 defects, one at a time, in the record of a clean round.
  Each must fail the verdict.
- The forced redelivery on the live stack: two alerts in 3 of 3 tries before the fix, one in 3 of 3 after.
- An earlier version of the tool could end a round while the outage still ran. Its own verdict showed that. The fault
  was fixed, got a test, and the series was started again. The 5 `failover` rounds with that version were clean; they
  are not in the tables.

## Repeated on the merged code

While this ran, `main` moved to `e8b193e8`, which adds a tenant check and a hang guard to WS-6. The branch has that
merged in, with one conflict in `bus_consumer.py` (both sides kept). Two more rounds of each scenario ran on images
built from the merged code. All 8 were clean: nothing acknowledged was lost or counted twice (4706 events and as many
sightings sent), no read-only errors, and writes were accepted again 5.2 to 6.1 s after a kill and 6.3 to 6.8 s after a
restart. WS-1 lost syslog lines over UDP as before (6 in the two `failover` rounds, 389 in the six restart rounds). The
forced redelivery gave one alert in 3 of 3 tries. The tables above are from the code before that merge.

Then `main` moved again, to `49ab596b`, which reworks how `services/shared/runner.py` and `bus.py` wait out an outage.
After merging that too, two more rounds of each scenario ran on newly built images. All 8 were clean: nothing
acknowledged was lost or counted twice (4686 events and 4684 sightings sent), no read-only errors, and writes were
accepted again 5.8 to 6.5 s after a kill and 4.6 to 7.4 s after a restart. The forced redelivery again gave one alert in 3 of 3
tries. `restart-node-down --after-s 2`, the spool and the planted defect were not repeated on either merged code.

## What was fixed

Three small fixes, each in its own commit with a test that runs without Docker.

1. **A Redis node keeps its role across a restart** (`infra/redis-node-entrypoint.sh`, `infra/docker-compose.ha.yml`;
   test `tools/test_redis_node_entrypoint.py`). The Sentinels record a failover on the node itself with `REPLICAOF` and
   `CONFIG REWRITE`. The data nodes ran without a config file, so there was nothing to rewrite, and a restarted node
   took its role from the compose command line again: `redis-1` came back as master with whatever it held when it died,
   and the other two copied that over their newer data. The nodes now start from a config file on their `/data` volume.
2. **The new-device notification has an id** (`services/ws6-inventory/bus_consumer.py`; test `test_bus_consumer.py`).
   WS-6 put it on `raw.events` without `meta.ingest_id`, so WS-2 made up a new one at each delivery. After a failover
   Redis delivers unfinished messages again, and one new device then became two events and two alerts. The id is now
   derived from the notification.
3. **WS-1 starts even if Redis refuses the demo seed** (`services/ws1-collectors/main.py`; test `test_seed_switch.py`).
   WS-1 writes its bundled demo events before it opens its listeners. Against a read-only Redis that write ended the
   process, and Docker's growing restart delay kept syslog closed for longer than Redis was unavailable. This only
   happens with the seed on (`WS1_SEED_MOCK`); the hardened and homelab profiles switch it off.

## Described, not changed

**1. WS-6 can leave an address out of a device's history** (`services/ws6-inventory/store.py`). WS-6 publishes a new
device's notification before it stores the device. If Redis goes away in that moment, the sighting stays unfinished and
is delivered again 60 s later. By then a newer sighting of the same device on another address may be stored. WS-6
ignores a sighting that is older than the last one, so the device, its current address, its last-seen time and its one
alert are right, but the interval on the first address is missing. It happened in 5 of 5 rounds in which the restart
came 2 s after the traffic flowed again, and in none of the 20 others. The test traffic moves a device to a second
address after 15 s, which is rarer in a real network. This is a rule, not a slip: `test_contract.py` asserts that a late
sighting opens no second interval. Changing it is a decision, so it is not changed here. Suggestion: when a late
sighting is older than the first known interval, add a *closed* interval that ends where the first one begins. The live
test counts the missing interval as a loss and fails the round.

**2. The bus client follows a failover late** (`services/shared/bus.py`). The new master took writes about 6 s after the
kill, but a client that already had a connection got its first acknowledgement only after 15.3 to 15.6 s, and most
services produced again after about 20 to 25 s. The time goes into three timeouts of 5 s, one after the other: reading
from the dead connection; connecting to the old address again, because at that moment the Sentinels still named it; and
connecting to it once more on the next call, because `_with_failover` always tries the last known address first and asks
the Sentinels only after that fails. Nothing is lost, it only takes longer. Suggestion: remember that the last call
failed and ask the Sentinels *before* the next one, and set a `socket_connect_timeout` of 1 s. By the timings above that
should bring the client to about 7 to 10 s; not tried. One round points the same way: a WS-6 that builds a new client
after each error, instead of repairing the old one, produced again 10.0 s after the first accepted write instead of
about 14 s.

**3. A consumer thread can be missing while the service reports healthy** (`services/shared/runner.py`, not touched
because another branch was changing it; still so at `49ab596b`). `_topic_worker` creates its bus client before its retry
loop. If the Sentinels name no master at that moment, the exception ends that one thread, and only WS-6 asks `serve()`
to notice (`fail_on_worker_death`). Reproduced without Docker, with a bus factory that fails once for the second of two
topics: topic one was handled, topic two never, and `/health` answered 200 `ok`. It did not happen in any live round.
Suggestion: create the client inside the loop's error handling, so it is retried like every other bus error; or switch
`fail_on_worker_death` on for all services.

**4. Most of the remaining outage after a full restart is one Redis default.** The master needs one attached replica
before it takes writes (`min-replicas-to-write 1`), both replicas need a full copy, and Redis waits 5 s before it starts
one (`repl-diskless-sync-delay`, to serve several replicas at once). The Redis log shows it: `Delay next BGSAVE for
diskless SYNC` at 12:06:41.5, `Starting BGSAVE` at 12:06:46.6. **Tried:** with `--repl-diskless-sync-delay 0` on the
three nodes, writes were accepted again 1.5 to 1.6 s after the restart instead of 6.4 to 6.5 s (`restart-node-down`, 3
of 3 rounds clean). It is not switched on here, because it is a tuning choice: Redis then may write one snapshot per
replica instead of one for both.

**5. Syslog over UDP loses lines while no write is accepted.** UDP has no acknowledgement, and WS-1 only keeps lines it
could not publish when the spool is on (`SYSLOG_SPOOL_PATH`, off by default). At five lines a second a failover cost 3
to 5 lines a round, and a full restart after it 41 to 44 (142 to 286 before the fix), or 105 to 115 when WS-1 itself
restarts (352 to 395 before). **Tried:** with the spool on, no line was lost in 3 of 3 `failover` rounds (0 of 798). An
HA install that takes UDP syslog should turn it on.

**6. A Sentinel reset after a failover stops the bus.** The Redis nodes now keep their role, so a Sentinel that forgets
the master and starts from the compose file watches `redis-1`, which may be a replica. Tried live on the code merged
with `49ab596b`, once with the three Sentinel volumes deleted and once with `REDIS_SENTINEL_FORCE_RECONFIG=1` (the
compose file does not pass that on, so it took an override file). Both times a new client could not write:
`ReadOnlyError`, and about a minute later `MasterNotFoundError`. The Sentinels declared `redis-1` down for not being a
master, found no replica to promote (`-failover-abort-no-good-slave`), and still reported healthy. In the first trial
all Redis nodes and Sentinels were then restarted: no change after 40 s. Pointing the three Sentinels at the real master
repaired it within a second, with no entry lost from `raw.events`; a later failover, a restart of the Sentinels and one
full round of `failover` were clean. The warning and the commands are in [running the
stack](../guides/running-the-stack.md). The hand-back to `redis-1` works only before a reset: tried afterwards,
`sentinel failover` answered `NOGOODSLAVE`; done before, the reset did no harm (tried once each, on the Redis and
Sentinel nodes alone). Suggestion: let the Sentinel script ask the three nodes for their role before it writes a new
config, instead of trusting the compose file.

## Proposed CI step (not added)

No workflow was changed. In job `ha-live` of `.github/workflows/ci.yml`:

1. Boot with the baseline off: `INVENTORY_BASELINE_SECONDS: "0"` in the job's `env`. `make ha-verify` does not depend on
   it.
2. After the `make ha-verify` step, one round of two scenarios, which adds about 4 minutes:

   ```yaml
         - name: Every service recovers, nothing lost or doubled (failover, then a full restart with the old master down)
           env:
             FENGARDE_E2E_STRICT: "1"
           run: |
             python tools/ha_recovery_live.py --scenario failover --rounds 1 --out "$RUNNER_TEMP/ha-recovery"
             python tools/ha_recovery_live.py --scenario restart-node-down --rounds 1 --out "$RUNNER_TEMP/ha-recovery"
   ```

3. In job `changes`, add `ha_recovery_live|ha_recovery_probe` to the `tools/(...)\.py$` group of the `ha` path filter.

The host half needs the standard library only, so the job needs no new package. The probe runs from the WS-4 image. One
round per run is a trip-wire, not a measurement of the spread: `make ha-recovery` gives that.

## Not proven

- **Real power loss.** Containers were stopped or killed, but the machine's disk cache survived. Redis writes its log to
  disk once a second (`appendfsync everysec`), so a power cut on all nodes can lose about a second of acknowledged
  writes.
- **Separate hosts and network partitions.** All nodes ran on one machine, so no Sentinel was ever cut off from the
  others.
- **Long outages and high load.** Traffic was about 10 to 20 messages a second, and an outage lasted at most half a
  minute.
- **OpenSearch node loss** (see the deviation above); `ha-live` covers one node kill.
- **Upgrade in place** was done once, from the old to the new compose file with `redis-1` as master: all data kept. If
  another node is master at that moment, hand the role back first ([running the stack](../guides/running-the-stack.md)).
