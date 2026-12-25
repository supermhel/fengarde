---
date: 2026-12-25
area: [hardened-access, ha]
prs: []
claims: [redis-user-per-service]
---
# One Redis user per service

Owner decision of 2026-12-25. Where a Redis password is set (base files, homelab, hardened, HA), each service now
logs in as its own Redis user with its own password and may use only its own streams, key prefixes and commands.
Before, one password opened the whole bus. The rights are one table, `tools/redis_rights.py`; a gate test compares
it with the code in both directions. In HA the replicas and Sentinels have their own users too.

An existing installation needs one command before the update (`python tools/hardened_env.py --redis-users <env
file>`); without it Compose refuses and leaves the running stack alone. Tried live on 2026-12-25 for the base files,
hardened and HA, each with messages waiting on the bus: none was lost. Record:
`docs/reports/redis-users-live-2026-12-25.md`.

The live run also found a fault of the first draft: Redis replays its append-only file as the user `default`, so a
`default` without rights made every restart drop the window counters and sessions. `default` is now switched off but
keeps its rights, and `tools/test_redis_rights_live.py` restarts Redis and compares all keys.

After a review the services also lost the right to send Redis Lua scripts: `infra/redis-scripts.sh` loads the known ones.
The rights test keeps a list of its own for what a user may do without a key, and compares the key prefixes the code
opens. All four profiles were run live again.

Not stopped: a service can fill or empty the streams it writes to, and readers of one stream can acknowledge for
each other.
