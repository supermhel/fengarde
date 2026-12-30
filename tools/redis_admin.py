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
# In one step, copy the stream without its highest ids and put the copy in its place. Redis (7.4) never lets a stream go
# below an id it once held and deleted, so the stream itself cannot be set back. Until the last line the old one is not
# touched: whatever goes wrong before, nothing has changed.
# - Ordinary entries keep their ids; each group keeps its place and what it has read and not acknowledged.
# - Entries with the highest possible time get a new id: one of them blocked the stream, the others may be real messages
#   that came after a similar one. A group that had read one had read every ordinary entry before. It is set back, and
#   gets those entries a second time, which every service copes with.
REPAIR_LUA = """
local TOP = '18446744073709551615'
local key, copy, call = KEYS[1], KEYS[2], redis.call
local function field(list, name)
  for i = 1, #list, 2 do if list[i] == name then return list[i + 1] end end
end
local function high(id) return string.sub(id, 1, #TOP) == TOP end
local function later(a, b)      -- of two ordinary ids
  local am, as = string.match(a, '(%d+)-(%d+)')
  local bm, bs = string.match(b, '(%d+)-(%d+)')
  if tonumber(am) ~= tonumber(bm) then return tonumber(am) > tonumber(bm) and a or b end
  return tonumber(as) > tonumber(bs) and a or b
end
local last = field(call('XINFO', 'STREAM', key), 'last-generated-id')
if not high(last) then return 'nothing to repair: the last id of the stream is ' .. last end
if call('EXISTS', copy) == 1 then call('DEL', copy) end     -- only then: after any write a full Redis no longer says no
call('XGROUP', 'CREATE', copy, 'x', '0', 'MKSTREAM')
call('XGROUP', 'DESTROY', copy, 'x')
local floor, from, moved, ids = '0-0', '-', {}, {}
while true do
  local page = call('XRANGE', key, from, '+', 'COUNT', 500)
  for _, e in ipairs(page) do
    if high(e[1]) then
      moved[#moved + 1] = e[2]
    else
      call('XADD', copy, e[1], unpack(e[2]))
      floor = e[1]
      ids[#ids + 1] = e[1]
    end
  end
  if #page < 500 then break end
  from = '(' .. page[#page][1]
end
local groups = call('XINFO', 'GROUPS', key)
for _, g in ipairs(groups) do
  local seen = field(g, 'last-delivered-id')
  if not high(seen) then floor = later(seen, floor) end
end
if floor ~= '0-0' then call('XSETID', copy, floor) end
for _, fields in ipairs(moved) do call('XADD', copy, '*', unpack(fields)) end
local back = 0
for _, g in ipairs(groups) do
  local name, seen = field(g, 'name'), field(g, 'last-delivered-id')
  if high(seen) then seen, back = floor, back + 1 end
  local read = 0        -- how many entries the group has had: without it Redis cannot say how many are left (XINFO lag)
  while read < #ids and later(ids[read + 1], seen) == seen do read = read + 1 end
  call('XGROUP', 'CREATE', copy, name, seen, 'ENTRIESREAD', read)
  from = '-'
  while true do
    local page = call('XPENDING', key, name, from, '+', 500)
    for _, p in ipairs(page) do
      if not high(p[1]) then
        call('XCLAIM', copy, name, p[2], 0, p[1], 'IDLE', p[3], 'RETRYCOUNT', p[4], 'FORCE', 'JUSTID')
      end
    end
    if #page < 500 then break end
    from = '(' .. page[#page][1]
  end
end
call('RENAME', copy, key)
return 'repaired: ' .. #moved .. ' entries got a new id, ' .. back .. ' group(s) set back to ' .. floor
"""
REPAIR_COPY = "fengarde:repair-copy"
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
    r = redis_cli(args.container, "eval", REPAIR_LUA, "2", args.stream, REPAIR_COPY)
    print(r.stdout.strip() or r.stderr.strip())
    return 0 if r.stdout.startswith(("repaired", "nothing to repair")) else 1


if __name__ == "__main__":
    sys.exit(main())
