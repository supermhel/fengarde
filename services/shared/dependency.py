"""A failure that is not the message's fault.

A handler that raises uses up one of the message's redeliveries; after
``max_redeliveries`` of them the runner moves it to the dead letters. That is
right for a message that cannot be processed and wrong when a dependency of the
service does not take it. For that a handler raises :class:`DependencyUnavailable`
(or returns it for an item of a batch). The delivery is then not counted, and the
message waits on the bus. There are two kinds:

**Nothing can get through** (``everything=True``: nobody listens, wrong password,
missing right, Redis gone, full or busy, a stream at its last id). The runner stops the topic and tries the oldest message
again after 1, 2, 4 ... 30 seconds, until one gets through. However long it
takes, nothing is dead-lettered for it.

**Refused** (the default: an answer that can also hang on one index or one
document, such as "read-only", "too many requests", or none in time). The runner
goes on with the other messages and tries the refused ones again and again, with
pauses of up to 30 seconds. It gives up on a message, and dead-letters it, after
half to all of ``BUS_REFUSED_MAX_WAIT_HOURS`` (default 1, 0 = never), if more
others got through in that time than are waiting. Only time in which others got
through counts, and a message is kept while older ones still get through at a later
try: it only waits its turn (``runner._Waiting.begin_sweep``). A restart of the
service begins the time anew.

The reason for a limit: nothing behind a waiting message can be trimmed from its
stream, so a single one keeps everything that came after it in Redis, until Redis
is full and nothing works any more. Dead letters are in Redis as well, so giving
up helps only when few messages wait and many get through.

Both are shown on `/ready` and as the metric ``<topic>.waiting_s``, and logged as
an error once a minute.

Failures of Redis inside a handler are recognised here, for every service: the
handler could not write its result, whatever the message was.
"""
from __future__ import annotations

import sys


class DependencyUnavailable(RuntimeError):
    """``what`` is shown on `/ready` and in the log, so it names the dependency and
    the kind of failure, never an address, a credential or the text of an error."""

    def __init__(self, what: str, *, everything: bool = False) -> None:
        super().__init__(what)
        self.what = what
        self.everything = everything


# Redis answers these whatever is written: no disk space for its snapshot, too few replicas, a script that does not end
# (with the blank: BUSYGROUP is something else).
_REDIS_REFUSES_WRITES = ("MISCONF", "NOREPLICAS", "BUSY ")
# A stream that holds the highest possible entry id takes no new entry until the operator has repaired it
# (docs/guides/redis-users.md, "A stream takes no new entries").
_STREAM_IS_FULL_UP = "The stream has exhausted the last possible ID"


def as_unavailable(exc: BaseException) -> DependencyUnavailable | None:
    """``exc`` when a handler raised it as such, or the Redis failures described
    above; None for everything else (the message's own failure)."""
    if isinstance(exc, DependencyUnavailable):
        return exc
    errors = sys.modules.get("redis.exceptions")     # not imported: the failure is not from Redis
    if errors is None or not isinstance(exc, errors.RedisError):
        return None
    # NoPermissionError: the service's own Redis user lacks a right (tools/redis_rights.py), whatever the message was.
    down = (errors.ConnectionError, errors.OutOfMemoryError, errors.ReadOnlyError, errors.NoPermissionError)
    if _STREAM_IS_FULL_UP in str(exc):
        return DependencyUnavailable("Redis: a stream takes no new entries (see redis-users.md)", everything=True)
    if isinstance(exc, down) or str(exc).startswith(_REDIS_REFUSES_WRITES):
        return DependencyUnavailable(f"Redis: {type(exc).__name__}", everything=True)
    if isinstance(exc, errors.TimeoutError):
        return DependencyUnavailable(f"Redis: {type(exc).__name__}")
    return None
