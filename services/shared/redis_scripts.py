"""Run one of the project's Lua scripts on Redis.

With a Redis password set, no service may send Redis a script of its own (EVAL, SCRIPT LOAD): an endless one would make
Redis answer BUSY to every service. It may only run scripts Redis already knows, by their SHA-1 (EVALSHA). The Redis
container loads the ones in ``infra/redis-scripts/``, generated from the constants in the code
(``tools/redis_rights.py --write``), and loads them again whenever they are missing (``infra/redis-scripts.sh``).
"""
from __future__ import annotations


def run_script(client, source: str, keys: list, args: list):
    """redis-py's ``Script``: EVALSHA, and SCRIPT LOAD when Redis does not know the script. Without a password that heals
    itself; with one the load is refused (NoPermissionError), and the message waits until Redis has loaded it."""
    if callable(getattr(client, "register_script", None)):
        return client.register_script(source)(keys=keys, args=args)
    return client.eval(source, len(keys), *keys, *args)     # the test doubles without register_script
