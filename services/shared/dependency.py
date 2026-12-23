"""A failure that is not the message's fault.

A handler that raises uses up one of the message's redeliveries; after
``max_redeliveries`` of them the runner moves it to the dead letters. That is
right for a message that cannot be processed and wrong when the service cannot
work at all: the database is down, refuses every write, or the bus itself is
full. For that a handler raises :class:`DependencyUnavailable` (or returns it for
an item of a batch). The runner then

* gives the messages back to the bus as if they had not been delivered: the
  delivery counter does not rise, nothing is dead-lettered;
* stops reading the topic and tries again after 1, 2, 4 ... 30 seconds, one
  message at a time until one gets through;
* reports it: `/ready` answers 503, the metric ``<topic>.waiting_s`` rises, and
  an error line is logged at the start and once a minute.

**Raise it only when other messages would fail as well.** A handler that raises
it for one message that can never succeed keeps that message for ever, and a
message that waits also keeps every later entry of its stream in Redis (nothing
behind it can be trimmed). When the dependency has just taken other messages, an
ordinary exception is the right one.

Failures of Redis inside a handler (the server is gone, or full and refusing
writes) are recognised here, for every service: the handler could not produce its
result, whatever the message was.
"""
from __future__ import annotations

import sys


class DependencyUnavailable(RuntimeError):
    """``what`` is shown on `/ready` and in the log, so it names the dependency and
    the kind of failure, never an address or a credential.

    ``everything``: nothing at all can get through (nobody listens, wrong
    password). Without it the refusal may still hang on the message, for example
    a request that times out, and the runner tries others now and then."""

    def __init__(self, what: str, *, everything: bool = False) -> None:
        super().__init__(what)
        self.what = what
        self.everything = everything


# Redis answers these to any write: no disk space for its snapshot, too few replicas.
_REDIS_REFUSES_WRITES = ("MISCONF", "NOREPLICAS")


def as_unavailable(exc: BaseException) -> DependencyUnavailable | None:
    """``exc`` when a handler raised it as such, or the Redis failures described
    above; None for everything else (the message's own failure)."""
    if isinstance(exc, DependencyUnavailable):
        return exc
    errors = sys.modules.get("redis.exceptions")     # not imported: the failure is not from Redis
    if errors is None or not isinstance(exc, errors.RedisError):
        return None
    down = (errors.ConnectionError, errors.OutOfMemoryError, errors.ReadOnlyError)
    if isinstance(exc, down) or str(exc).startswith(_REDIS_REFUSES_WRITES):
        return DependencyUnavailable(f"Redis: {type(exc).__name__}", everything=True)
    if isinstance(exc, errors.TimeoutError):
        return DependencyUnavailable(f"Redis: {type(exc).__name__}")
    return None
