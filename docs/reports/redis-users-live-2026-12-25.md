# One Redis user per service on live stacks, 2026-12-25

Each profile was started with Compose, one after the other, in one cloud VM (4 CPUs, 15.7 GiB; never more
than one stack at a time). Old version: `main` at `0ccc81dd`. New version: branch `feat/redis-user-per-service`. The guide is
[redis-users.md](../guides/redis-users.md). Passwords were random, and no command printed one.

Changes for the VM only: a CA certificate in the base images for the builds, OpenSearch without locked memory and with a
smaller heap. In HA its three nodes ran as three single stores, because the VM allows too few open files for a cluster.
So nothing here says anything about OpenSearch clustering.

## Verdict

| Part | Result |
|---|---|
| Update, base files with a password | 900 events waiting on the bus, all indexed; none lost |
| Update, hardened | 400 waiting events indexed; none lost |
| Update, HA | 400 waiting events indexed; none lost |
| Update without the password step (base, hardened, HA) | Compose refuses and names the variable and the command; in base and HA the same containers kept running (not compared in hardened) |
| Homelab, new start | all services healthy, 100 of 100 events indexed |
| Quick start without a password | 100 of 100 events indexed, Redis without a login as before |
| Rotation, hardened | 15 of 15 Redis passwords changed, the old one is refused, 100 of 100 new events indexed |
| Sentinel failover | two masters killed; promotion in 6.24 s and 6.33 s; no acknowledged write lost |
| Way back to the old version, and forward again (HA) | data kept, 100 waiting events indexed |
| Every command as every user | base, homelab, hardened: 14,976 commands as 12 users, 14,650 refused; HA: 17,464 as 14 users, 17,137 refused. Exactly what the table says |

After normal traffic Redis had logged no refused command (`ACL LOG` empty: base, homelab, HA), and no service log had a
missing right.

## Who can reach what

Measured on the running stacks (last in the second round below, with `incident.members`) with `python tools/test_redis_rights_live.py --compose siem-bus --matrix`; the HA master
gave the same table. The forbidden commands were really sent. The allowed ones were asked for with `ACL DRYRUN`, so that the
check leaves no messages behind. W writes, R reads with a group, T trims, l looks at the length or the newest entry,
`.` refused.

| Stream | ws1-collectors | ws2-normalization | ws3-indexer | ws4-detection | ws5-ai | ws6-inventory | ws8-correlation | ws9-resolver | ws10-sealer | devkit-feeder | shipper |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `ai.requests` | . | . | Tl | Wl | R | . | . | . | . | . | . |
| `ai.requests.deadletter` | . | . | . | . | Wl | . | . | . | . | . | . |
| `ai.results` | . | . | RTl | . | W | . | . | . | . | . | . |
| `ai.results.deadletter` | . | . | Wl | . | . | . | . | . | . | . | . |
| `alerts` | . | . | RTl | Wl | W | . | R | R | . | . | . |
| `alerts.deadletter` | . | . | Wl | . | . | . | Wl | Wl | . | . | . |
| `assets.updates` | W | . | Tl | . | . | R | . | . | . | . | . |
| `assets.updates.deadletter` | . | . | . | . | . | Wl | . | . | . | . | . |
| `entity.updates` | . | . | RTl | . | . | . | . | WR | . | . | . |
| `entity.updates.deadletter` | . | . | Wl | . | . | . | . | Wl | . | . | . |
| `incident.graph` | . | . | RTl | . | . | . | W | . | . | . | . |
| `incident.graph.deadletter` | . | . | Wl | . | . | . | . | . | . | . | . |
| `incident.members` | . | . | RTl | . | . | . | W | . | . | . | . |
| `incident.members.deadletter` | . | . | Wl | . | . | . | . | . | . | . | . |
| `incidents` | . | . | RTl | . | . | . | W | . | . | . | . |
| `incidents.deadletter` | . | . | Wl | . | . | . | . | . | . | . | . |
| `normalized.events` | . | Wl | RTl | R | . | . | . | . | . | . | . |
| `normalized.events.deadletter` | . | . | Wl | Wl | . | . | . | . | . | . | . |
| `raw.events` | Wl | R | Tl | . | . | W | . | . | . | W | W |
| `raw.events.deadletter` | . | Wl | . | . | . | . | . | . | . | . | . |
| `scored.events` | . | . | RTl | Wl | . | . | . | . | . | . | . |
| `scored.events.deadletter` | . | . | Wl | . | . | . | . | . | . | . | . |
| `seal.catchup` | . | . | W | . | . | . | . | . | R | . | . |
| `seal.catchup.deadletter` | . | . | . | . | . | . | . | . | Wl | . | . |
| `seal.checkpoints` | . | . | RTl | . | . | . | . | . | W | . | . |
| `seal.checkpoints.deadletter` | . | . | Wl | . | . | . | . | . | . | . | . |
| `seal.leaves` | . | . | WTl | . | . | . | . | . | R | . | . |
| `seal.leaves.deadletter` | . | . | . | . | . | . | . | . | Wl | . | . |
| `seal.receipts` | . | . | RTl | . | . | . | . | . | W | . | . |
| `seal.receipts.deadletter` | . | . | Wl | . | . | . | . | . | . | . | . |
| `ws1.liveness` | WR | . | . | . | . | . | . | . | . | . | . |
| `ws1.liveness.deadletter` | Wl | . | . | . | . | . | . | . | . | . | . |
| `fengarde:session:*` keys | . | . | RW | . | . | . | . | . | . | . | . |
| `ws4:win:*` keys | . | . | . | RW | . | . | . | . | . | . | . |
| `ws8:corr:*` keys | . | . | . | . | . | . | RW | . | . | . | . |
| `ws8:state:*` keys | . | . | . | . | . | . | RW | . | . | . | . |

## Update of an existing installation (base files)

1. Old version with one shared password. 200 events indexed. Then `ws2`, `ws3` and `ws8` were stopped to build a backlog:
   300 events unread in `raw.events`, 600 in `normalized.events` and `scored.events`, 1,040 alerts unread by two groups.
2. New version checked out, `docker compose up -d --build` without the step: exit 1, message as in the guide, the same
   containers still running.
3. `python tools/hardened_env.py --redis-users infra/.env`, then the same command again: 35 s.
4. All services healthy. In OpenSearch: 200, 600 and 300 distinct events, each once. A login without a user name is
   refused. The dead letters held only what the demo feeder's unsupported samples put there (no parser).

**A fault found here and corrected.** In the first try the user `default` had no rights at all. Redis replays its append-only
file as `default`, so at the restart it dropped every transaction: window counters, sessions and places of the consumer
groups. The events arrived all the same, but the counters were gone. `default` is now switched off and keeps its rights.
After the correction the update logged no refusal while loading, and a restart of Redis gave the same content for all 19
families of keys. `tools/test_redis_rights_live.py` repeats this check.

## HA

- Update: `stop`, then `up -d --build` as in the guide. 400 waiting events indexed, one master, two replicas, every Sentinel
  sees two others. Redis and the Sentinels answer `NOAUTH` without a login.
- `tools/sentinel_failover_live.py`: master killed, promotion in 6.24 s, the window counter of `ws4-detection` kept its state.
- `tools/chaos_failover_test.py`: master killed again, promotion in 6.33 s, 21 of 21 acknowledged writes kept, one write
  refused during the failover.
- The commands of [running-the-stack.md](../guides/running-the-stack.md) for handing the role back and for the repair of the
  Sentinels work with the new users.
- Way back: the commands of the guide, then the old version. It found one master, and the 100 events that waited were indexed.
  Then forward again with the same passwords.

## Second round, the same day

After a review the services lost the right to send Redis a Lua script; Redis gets the known ones from its own container.
Everything was run again in the same VM: old version `main` (`fd7e75b1`, for the last hardened run `aa772bfb`), new version
`bda2104e` (base, homelab) and `b77053ad` (HA and the last hardened run; they differ in the session store and tests).

| Part | Result |
|---|---|
| Update base, hardened, HA | 900, 400 and 400 waiting events indexed, none lost; refused without the password step |
| Scripts removed from Redis by hand (`SCRIPT FLUSH`), all four profiles | all 7 back within 8 s without anybody's help |
| Redis restarted (hardened), three HA nodes restarted at once | all 7 scripts there after 4 s and 3 s; 100 new events each indexed |
| `make ha-verify` | every right on the HA node, then two masters killed: promotion in 6.30 s and 6.31 s, 21 of 21 acknowledged writes kept |
| "A stream takes no new entries" (guide), all four profiles | 200 or 300 events waited, nothing went to the dead letters for it; after the repair command all were indexed |
| "Change the passwords" (guide), base, homelab, HA | 15 of 15 changed, the old ones refused, 200 events that waited meanwhile indexed; hardened by `rotate_hardened.py` |
| Sessions in Redis in the HA profile | login works; the session is still valid after the master was killed |
| Way back to the old version, and forward again (HA) | data kept, 100 waiting events indexed |
| Every command as every user | base, homelab, hardened: 16,968 commands as 12 users, 16,630 refused; HA: 19,791 as 14 users, 19,450 refused. Exactly what the table says |

**A fault found here and corrected.** The first repair command worked on Redis 7.0 and not on the 7.4 of the image. It now
rebuilds the stream beside the old one and puts it in place in one step.

## Third round, 2026-12-29

Only the Redis and Sentinel containers ran this time (Redis 7.4.12, homelab and HA), at merge commit `5e51a1ea`.

- **Finished helper processes.** `redis-scripts.sh` left one behind at every check: 16 after 40 s. With `init: true` there were
  none after 45 s on any of the four Redis containers, and none after the kills below.
- **Failover.** After `docker kill` of the master the next one took its first write after 6.5 s, after `docker stop` 4.4 s. The
  stopped Redis saved its data and ended with exit code 0.
- **Repair of a stream.** Redis then says how many entries each group has left to read: 2, 5 and 7 for three groups, as expected.
- **Every command as every user:** the same numbers as in the second round.

## Not shown

- OpenSearch as a cluster (see above), the mTLS and observability files, and a log shipper on another host.
- An HA stack from before 2026-12-24, or one whose master had moved before the update.
- Redis versions other than 7: the image of the compose files (7.4.12 here) and, for the local test, 7.0.15.
