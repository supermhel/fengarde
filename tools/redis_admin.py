"""Redis as the operator: a repair command, and the login for the live test tools.

    python tools/redis_admin.py repair-stream CONTAINER STREAM     # docs/guides/redis-users.md, "A stream takes no new entries"

The tools (chaos_failover_test.py, ha_recovery_live.py, ws8_ha_*.py ...):

run code inside a service's container and write to streams that service has no right for: their own test streams,
or topics of other services. So they log in as the user `admin` (tools/redis_rights.py). Its password is read from the
Redis container that already holds it and passed on through the environment, never as an argument that `ps` would show.
A stack without own Redis users (no password) is left as it is.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from typing import Any

NODES = ("siem-bus-ha-1", "siem-bus-ha-2", "siem-bus-ha-3", "siem-bus")
# In one step: take the entries with the highest possible time out, set the stream back to its last ordinary id, and add
# them again behind it (one of them blocked the stream; the others may be real messages that came after a similar one).
# A group that has read one of them would never be given a new entry again, so it is set back too. It had read every
# ordinary entry before, and gets the ones added again a second time, which every service copes with.
REPAIR_LUA = """
local TOP = '18446744073709551615'
local high = redis.call('XRANGE', KEYS[1], TOP .. '-0', '+')
local info = redis.call('XINFO', 'STREAM', KEYS[1])
local last
for i = 1, #info, 2 do if info[i] == 'last-generated-id' then last = info[i + 1] end end
if string.sub(last, 1, #TOP) ~= TOP then return 'nothing to repair: the last id of the stream is ' .. last end
for _, e in ipairs(high) do redis.call('XDEL', KEYS[1], e[1]) end
local rest = redis.call('XREVRANGE', KEYS[1], '+', '-', 'COUNT', 1)
local now = redis.call('TIME')
local base = rest[1] and rest[1][1] or string.format('%d%03d-0', now[1], math.floor(now[2] / 1000))
redis.call('XSETID', KEYS[1], base)
for _, e in ipairs(high) do redis.call('XADD', KEYS[1], '*', unpack(e[2])) end
local groups = 0
for _, g in ipairs(redis.call('XINFO', 'GROUPS', KEYS[1])) do
  local name, seen
  for i = 1, #g, 2 do
    if g[i] == 'name' then name = g[i + 1] elseif g[i] == 'last-delivered-id' then seen = g[i + 1] end
  end
  if string.sub(seen, 1, #TOP) == TOP then
    redis.call('XGROUP', 'SETID', KEYS[1], name, base)
    groups = groups + 1
  end
end
return 'repaired: ' .. #high .. ' entries got a new id, ' .. groups .. ' group(s) set back to ' .. base
"""
SENTINEL_MASTER = os.getenv("REDIS_SENTINEL_MASTER", "mymaster")


def container_env(name: str) -> dict[str, str]:
    r = subprocess.run(["docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", name],
                       capture_output=True, text=True, timeout=60)
    return dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line) if r.returncode == 0 else {}


def admin_login(container: str) -> dict[str, str]:
    """REDIS_USERNAME, REDIS_PASSWORD and REDIS_URL for the operator, if `container` logs in with a user of its own."""
    own = container_env(container)
    if not own.get("REDIS_USERNAME"):
        return {}
    password = next((p for p in (container_env(n).get("REDIS_PASSWORD") for n in NODES) if p), "")
    login = {"REDIS_USERNAME": "admin", "REDIS_PASSWORD": password}
    if own.get("REDIS_URL"):
        login["REDIS_URL"] = re.sub(r"//[^@/]*@", f"//admin:{password}@", own["REDIS_URL"])
    return login


def exec_as_admin(container: str, *command: str, flags: tuple[str, ...] = ()) -> tuple[list[str], dict[str, str]]:
    """(argv, environment) for `docker exec` with the operator's Redis login in place of the container's own."""
    login = admin_login(container)
    options = [x for name in login for x in ("-e", name)]       # -e NAME without a value: taken from our environment
    return ["docker", "exec", *flags, *options, container, *command], {**os.environ, **login}


def docker_exec(container: str, *command: str, flags: tuple[str, ...] = (), **kwargs: Any) -> subprocess.CompletedProcess:
    argv, env = exec_as_admin(container, *command, flags=flags)
    return subprocess.run(argv, capture_output=True, text=True, env=env, **kwargs)


def redis_cli(node: str, *args: str, port: int = 6379) -> subprocess.CompletedProcess:
    """redis-cli as the operator inside a Redis or Sentinel container, with the password that container holds."""
    script = ('port=$1; shift; if [ -n "${REDIS_HEALTH_PASSWORD:-}" ]; then set -- --user admin "$@"; fi; '
              'REDISCLI_AUTH="${REDIS_PASSWORD:-}" exec redis-cli --no-auth-warning -p "$port" "$@"')
    return subprocess.run(["docker", "exec", node, "sh", "-c", script, "sh", str(port), *args],
                          capture_output=True, text=True, timeout=60)


def sentinel_master(sentinel: str = "siem-sentinel-ha-1") -> str:
    """The master's address as that Sentinel names it, or ''."""
    r = redis_cli(sentinel, "sentinel", "get-master-addr-by-name", SENTINEL_MASTER, port=26379)
    return (r.stdout.split() or [""])[0]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Redis as the operator")
    ap.add_argument("command", choices=["repair-stream"])
    ap.add_argument("container", help="the Redis container, in HA the one that is master")
    ap.add_argument("stream")
    args = ap.parse_args(argv)
    r = redis_cli(args.container, "eval", REPAIR_LUA, "1", args.stream)
    print(r.stdout.strip() or r.stderr.strip())
    return 0 if r.stdout.startswith(("repaired", "nothing to repair")) else 1


if __name__ == "__main__":
    sys.exit(main())
