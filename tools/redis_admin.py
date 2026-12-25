"""The operator's Redis login for the live test tools (chaos_failover_test.py, ha_recovery_live.py, ws8_ha_*.py ...).

They run code inside a service's container and write to streams that service has no right for: their own test streams,
or topics of other services. So they log in as the user `admin` (tools/redis_rights.py). Its password is read from the
Redis container that already holds it and passed on through the environment, never as an argument that `ps` would show.
A stack without own Redis users (no password) is left as it is.
"""
from __future__ import annotations

import os
import re
import subprocess
from typing import Any

NODES = ("siem-bus-ha-1", "siem-bus-ha-2", "siem-bus-ha-3", "siem-bus")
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
