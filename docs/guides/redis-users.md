# Redis: one user per service

Redis is the message bus between the services. When a Redis password is set, every service logs in as **its own user with
its own password**, and that user may touch only the streams, key prefixes and commands the service needs. Whoever takes
over one service can then no longer read every topic or write to every topic. The `default` user, which Redis gives to
everybody who sends only a password, is switched off: nobody can log in as it, and a connection without a login may do
nothing. (Its rights are still listed in the user file. Redis replays its append-only file as `default` at a restart and
would drop writes that user may not make.)

This holds in every profile that sets a Redis password: the base files with `REDIS_PASSWORD`, homelab, hardened and HA.
**Without `REDIS_PASSWORD` (the plain quick start) nothing changes**: Redis runs without a login, on loopback.

## Who may do what

The table is written from `tools/redis_rights.py`, the one place where rights are defined. `infra/redis-users.acl` and
`infra/redis-sentinel-users.acl` are generated from the same file, and so is `infra/redis-scripts/`, the Lua scripts that
Redis has to know (see below).

| User | Reads (consumer group) | Writes | Also |
|---|---|---|---|
| `ws1-collectors` | `ws1.liveness` (`ws1-health`) | `raw.events`, `assets.updates`, `ws1.liveness`, `ws1.liveness.deadletter` | backlog of `raw.events` |
| `ws2-normalization` | `raw.events` (`cg-normalize`) | `normalized.events`, `raw.events.deadletter` | backlog of `normalized.events` |
| `ws3-indexer` | `normalized.events` (`cg-index`), `scored.events` (`cg-index`), `ai.results` (`cg-index`), `alerts` (`cg-index`, `cg-webhook`), `incidents` (`cg-index`), `entity.updates` (`cg-index`), `incident.graph` (`cg-index`), `incident.members` (`cg-index`), `seal.checkpoints` (`cg-index`), `seal.receipts` (`cg-index`) | `seal.leaves`, `seal.catchup`, `normalized.events.deadletter`, `scored.events.deadletter`, `ai.results.deadletter`, `alerts.deadletter`, `incidents.deadletter`, `entity.updates.deadletter`, `incident.graph.deadletter`, `incident.members.deadletter`, `seal.checkpoints.deadletter`, `seal.receipts.deadletter` | keys `fengarde:session:*`; clean-up: reads the newest entry of, and deletes from, `raw.events`, `normalized.events`, `scored.events`, `ai.requests`, `ai.results`, `alerts`, `assets.updates`, `incidents`, `entity.updates`, `incident.graph`, `incident.members`, `seal.leaves`, `seal.checkpoints`, `seal.receipts` |
| `ws4-detection` | `normalized.events` (`cg-detect`) | `scored.events`, `alerts`, `ai.requests`, `normalized.events.deadletter` | keys `ws4:win:*`; backlog of `scored.events`, `alerts`, `ai.requests` |
| `ws5-ai` | `ai.requests` (`cg-ai`) | `ai.results`, `alerts`, `ai.requests.deadletter` | - |
| `ws6-inventory` | `assets.updates` (`cg-inventory`) | `raw.events`, `assets.updates.deadletter` | - |
| `ws8-correlation` | `alerts` (`cg-correlate`) | `incidents`, `incident.graph`, `incident.members`, `alerts.deadletter` | keys `ws8:corr:*`; keys `ws8:state:*` |
| `ws9-resolver` | `alerts` (`cg-entity`), `entity.updates` (`cg-entity-self`) | `entity.updates`, `alerts.deadletter`, `entity.updates.deadletter` | - |
| `ws10-sealer` | `seal.leaves` (`cg-seal`), `seal.catchup` (`cg-seal-catchup`) | `seal.checkpoints`, `seal.receipts`, `seal.leaves.deadletter`, `seal.catchup.deadletter` | - |
| `devkit-feeder` | - | `raw.events` | - |
| `shipper` | - | `raw.events` | - |
| `health` | - | - | `PING` for the container health check, nothing else |
| `admin` | everything | everything | the operator's user; no service has its password |
| `replica` (HA) | the replication stream, so all data | - | the replicas log in to the master with it |
| `sentinel` (HA) | - | - | the commands a Sentinel needs to watch the nodes and to change their role |

`tools/test_redis_rights.py` reads the code of the services and compares it with this table, in both directions. A new
topic, consumer group or Redis command without a right makes it red, and so does a right nobody uses. What each user may do to the server as a whole (commands without a key, the
list of users, the special users) is written in that test a second time, so that a mistake in the table is noticed.
`tools/test_redis_rights_live.py` tries every command of every user on a real Redis server.

**Adding a topic or a command:** change the entry of the service in `tools/redis_rights.py`, run
`python tools/redis_rights.py --write`, put the output of `--table` here, run both tests.

**Lua scripts:** no service may send Redis a script (`EVAL`, `SCRIPT LOAD`), because one that never ends would make Redis
refuse every other service. A service may only run a script Redis already knows (`EVALSHA`). `infra/redis-scripts.sh` runs
beside every Redis node and loads the project's scripts as the operator; Redis forgets them at a restart, so it looks every
five seconds and loads what is missing. The container is healthy only once they are there. Until then messages wait.

## Passwords

`python tools/hardened_env.py --redis-users <env file>` creates them: one per user, random, in an owner-only file, never
printed. Use `infra/.env` for the base, homelab and HA files (Compose reads it by itself) and `infra/hardened.env` for the
hardened profile, where `hardened_env.py --write` already creates them for a new installation. Run again, it changes nothing.

`REDIS_PASSWORD` switches the login on and is the operator's own password (user `admin`). No service has it.

`infra/redis-users.sh` writes the user file inside the Redis container at every start, with the SHA-256 of each password.
It is not on a volume and not in an image. If a password is missing or
shorter than 16 characters, or two users share one, Redis does not start and the
log names the variables. `FENGARDE_PROFILE=prod` and `tools/check_open_surfaces.py` refuse a shared login too.

### Change the passwords

**Hardened:** `make rotate-hardened` renews all of them with the rest.

**Base files, homelab, HA:** take the Redis lines out of the env file, create new ones, and start again with the same `-f`
files (and `--profile ha`) as always. Messages wait meanwhile; none is lost.

```sh
sed -i.old '/^REDIS_[A-Z0-9_]*PASSWORD=/d' infra/.env
python tools/hardened_env.py --redis-users infra/.env
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml up -d
rm infra/.env.old             # the old passwords
```

To change only some, delete only their lines. A log shipper on the host needs its new password too.

## Update an existing installation

This is for an installation that already sets `REDIS_PASSWORD`. Without one there is nothing to do.

The images must be built anew (`build` or `--build`): in HA, services from an old image cannot log in as their own user.

**Base files, homelab:** run these from the repository, with the same `-f` files you always use.

```sh
unset REDIS_PASSWORD          # a value in the shell would win over the file
python tools/hardened_env.py --redis-users infra/.env
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml up -d --build
```

**Hardened:** the same with the profile's own file.

```sh
python tools/hardened_env.py --redis-users infra/hardened.env
docker compose -f infra/docker-compose.yml -f infra/docker-compose.tls.yml -f infra/docker-compose.hardened.yml \
  --env-file infra/hardened.env build
make up-hardened
```

**HA:** stop first, so that old and new Sentinels never run side by side. `stop` keeps the volumes. If your version is from
before 2026-12-24, read "Upgrading a running HA stack" in [running-the-stack.md](running-the-stack.md) first.

```sh
unset REDIS_PASSWORD
python tools/hardened_env.py --redis-users infra/.env
docker compose -f infra/docker-compose.yml -f infra/docker-compose.ha.yml --profile ha stop
docker compose -f infra/docker-compose.yml -f infra/docker-compose.ha.yml --profile ha up -d --build
```

**After an update that changes a right** (the changelog says so), when you already had one user per service: Redis reads the rights only
when its container starts, and `up -d` does not recreate it when only the file with the rights changed. So do it once, and the
services after it, because one that was refused does not ask again:

```sh
docker compose <your -f files> up -d --build --force-recreate
```

The messages stay, as with every restart. In HA use the two commands above, with `--force-recreate` at the end of the second.

A log shipper on the host (`tools/agent_log_shipper.py`) needs its new login:
`REDIS_URL=redis://shipper:<REDIS_SHIPPER_PASSWORD>@127.0.0.1:6379/0`.

**What happens to the messages:** they stay in Redis, on its volume. Services that start before Redis, or still have the
old password, are refused the login, wait and try again; a refused login or a missing right never counts as a failed
message, so nothing goes to the dead letters for it. Syslog over UDP that arrives while `ws1-collectors` restarts is lost, as
at every restart.

**If you update without the first step:** Compose stops with a message for each missing variable and the command above.
It says so before it changes a container, so the old stack keeps running.

```text
error while interpolating services.redis.environment.[]: required variable REDIS_WS1_PASSWORD is missing a value: this
Redis user has no password, run python tools/hardened_env.py --redis-users FILE with your env file as FILE
```

**Going back** to a version from before: check that version out and start it. It uses only `REDIS_PASSWORD` and ignores the
other variables. In HA the Sentinels keep the user names in their state files, so take them out first, with the stack stopped
and still on this version:

```sh
for n in 1 2 3; do
  docker compose -f infra/docker-compose.yml -f infra/docker-compose.ha.yml --profile ha run --rm --no-deps -T \
    --entrypoint sh redis-sentinel-$n -c 'sed -i -e "/^aclfile /d" -e "/^sentinel auth-user /d" -e "/^sentinel sentinel-/d" \
      -e "s/^\(sentinel auth-pass [^ ]* \).*/\1$REDIS_PASSWORD/" /data/sentinel.conf'
done
```

## Commands for the operator

Inside the container the password is already in the environment, so it does not have to appear on a command line:

```sh
docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin info replication'
docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin acl log 10'      # refused commands
```

HA: the containers are `siem-bus-ha-1` to `-3`; the Sentinels are `siem-sentinel-ha-1` to `-3` with `-p 26379`. Tools such
as `tools/dlq_peek.py` take `REDIS_URL=redis://admin:<REDIS_PASSWORD>@127.0.0.1:6379/0`.

A service whose user lacks a right reports it (`NoPermissionError` in its log, `/health` down) and keeps its messages until
the right is there.

### A stream takes no new entries

The log of a service says `a stream takes no new entries`, and its messages wait. Somebody added an entry with the highest
id there is, and Redis gives every new entry a higher id than the last. Redis has no right against that: a user that may
write to a stream may also choose the id. Find out who did it first (only the users that may write to the stream, see the
table), then repair it:

```sh
docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin xrevrange alerts + - count 3'   # look at it
python tools/redis_admin.py repair-stream siem-bus alerts        # HA: the node that is master, for example siem-bus-ha-1
```

The command copies the stream in one step, gives such entries a new id, and puts the copy in place of the old stream; if
Redis refuses any part, nothing has changed. No entry is deleted or skipped; a group that had read one of these entries gets
it a second time. The stream may also be a `.deadletter` one. Redis stands still while it copies, and needs the memory for
the copy. Do not delete the entry with `XDEL` and use `XSETID`: Redis 7.4 refuses that.

### Redis answers BUSY

A script that does not end makes Redis refuse every other command. No service can start one; the operator's own can still
do it. End it with
`docker exec siem-bus sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --user admin script kill'`. The services wait.

## What this does not stop

- **A service can still fill or empty its own stream.** Redis has no right for "append only": whoever may write to a stream may
  also add an entry with a length limit (`XADD ... MAXLEN 1`) and so push all older entries out, or add entries until
  Redis is full. For `raw.events` that is `ws1-collectors`, `ws6-inventory`, `devkit-feeder` and `shipper`. *What would:* a
  record of what arrived that is kept outside the writer's reach.
- **A service can block its own stream for everybody**, by adding an entry with the highest possible id: Redis then refuses
  every new entry. The services treat that as "Redis does not take anything now" and wait, so nothing goes to the dead
  letters, but nothing moves either until the operator repairs it ("A stream takes no new entries" above). *What would:* a
  gateway in front of Redis that chooses the ids itself.
- **A reader can stop the clean-up of a stream** by creating another consumer group on it and never reading: the clean-up
  waits for every group, and Redis fills up. The log of `ws3-indexer` names a group once nobody has read with it for an
  hour, and `xinfo groups <stream>` lists them all. As the operator, remove it with `xgroup destroy <stream> <group>`.
- **A service can still slow Redis down** with many or large requests. The users limit what it may touch, not how often.
- **`ws3-indexer` can delete from every stream it cleans up**, and can read the newest entry of each. It runs the
  clean-up for all topics. *What would:* a clean-up service of its own that does nothing else.
- **Consumer groups are not separated.** Redis cannot limit a user to one group of a stream. Services that read the same
  stream (`normalized.events`: ws3 and ws4; `alerts`: ws3, ws8 and ws9; `entity.updates`: ws3 and ws9) can acknowledge
  messages in each other's name. *What would:* one stream per reader.
- **A service can still write false content into its own topics.** `ws4-detection` may write alerts, so a taken-over ws4 can
  write false ones. The users limit which topics, not what is true.
- **The Redis and Sentinel containers hold the passwords of all users** in their environment, and so does the env file.
  Whoever has Docker access on the host reads them.
- **The connection is not encrypted.** The logins cross the Compose network in clear text, as before.
- **`INFO` and `SCAN` see the whole server.** `ws3-indexer` can list key names; ws1 to ws6 and ws8
  may run `INFO`: ws1 to ws6 ask how full Redis is before they write, so that a full Redis can empty again (docs/guides/homelab.md),
  ws4 and ws8 also ask for the version. Redis cannot limit that right to the memory section. So a taken-over service also learns
  what the others do not need to tell it: the version of Redis and of the system (useful for choosing an attack), how busy Redis
  is, which commands are used how often, the number of keys, and in HA the addresses of the replicas. It learns no password, no
  user, stream or key name, and never the content of a key it has no right to (`tools/test_redis_rights_live.py` looks for
  them in the full answer). *What would:* a small service of its own that alone may ask and puts only the fill level where
  the others can read it.
- **In HA the user `replica` receives all data**, as a replica must.
