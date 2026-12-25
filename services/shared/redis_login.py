"""How a service logs in to Redis and to the Sentinels.

``REDIS_USERNAME`` and ``REDIS_PASSWORD`` are the service's own Redis user (tools/redis_rights.py has the rights of
each). With ``BUS_BACKEND=redis`` the login is in ``REDIS_URL`` instead. Without a user name the password is Redis'
single one, as in the small proof stacks, and the Sentinels are asked without a login.
"""
from __future__ import annotations

import os


def redis_login() -> dict:
    """Keyword arguments for a Redis client."""
    user, password = os.getenv("REDIS_USERNAME", ""), os.getenv("REDIS_PASSWORD", "") or None
    return {"username": user, "password": password} if user else {"password": password}


def sentinel_login() -> dict:
    """Keyword arguments for ``Sentinel(hosts, ...)``: they go to the Redis it finds, and ``sentinel_kwargs`` to the
    Sentinels themselves, which redis-py otherwise asks without a login."""
    login = redis_login()
    if "username" in login:
        return {**login, "sentinel_kwargs": {**login, "socket_timeout": 1}}
    return login
