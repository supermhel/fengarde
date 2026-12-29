- **Upgrade note (every installation that sets `REDIS_PASSWORD`, so also homelab, hardened and HA): one command first.**
  `python tools/hardened_env.py --redis-users infra/.env` (hardened: `infra/hardened.env`), then start as always; HA is
  stopped first. Without it Compose refuses to start, names the missing variables and the command, and leaves the running
  stack as it is. Steps, and the way back: `docs/guides/redis-users.md`. The plain quick start without a password does
  not change.
- **Each service has its own Redis user and password, with only the rights it needs.** Until now one password opened the
  whole bus to every service. Now a service may use only its own streams, key prefixes and commands; `admin` is the
  operator's user, `health` may only ping, and `default` is switched off. In HA the replicas and the Sentinels have users
  of their own too, and the Sentinels no longer answer without a login.
  - The rights are one table, `tools/redis_rights.py`; the ACL files are generated from it. `tools/test_redis_rights.py`
    fails when the code uses a topic, group or Redis command without a right, or a right is no longer used.
    `tools/test_redis_rights_live.py` tries every command as every user on a real Redis server (it skips without one); `make ha-verify` does so on the HA stack.
  - No service may send Redis a Lua script. `infra/redis-scripts.sh` loads the project's own ones beside every Redis
    node and brings them back after a restart. The Redis containers now run with `init: true`, which clears its finished
    helper processes away.
  - A missing password, one under 16 characters, or one that two users share, stops the start of Redis. `FENGARDE_PROFILE=prod` refuses a service
    without its own user, and `check_open_surfaces.py` has the new row `redis-users`.
  - `make rotate-hardened` renews all of these passwords.
  - The Redis session store works in the HA profile: it asks the Sentinels for the master, with the login of its service.
  - A service whose user lacks a right keeps its messages and reports the reason; nothing goes to the dead letters for it.
  - Not stopped by this: a service can still fill its own streams or empty them with `XADD ... MAXLEN`, services that read
    the same stream can acknowledge for each other, and `ws3-indexer` may delete from every stream it cleans up.
