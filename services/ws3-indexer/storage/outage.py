"""Is a failed write the document's fault, or can OpenSearch not take writes?

:class:`WriteOutage` turns the second kind into ``DependencyUnavailable``
(shared/dependency.py), so that the messages wait instead of using up their
redeliveries. What counts as what:

==============================================  =============================
nobody listens, the name does not resolve,      outage, whatever the message
no route; 401 (wrong password)
no answer in time, connection reset;            outage, unless the store has
429, 502, 503, 504; 403 (read-only indices);    taken another write within
400 ``validation_exception`` (shard limit:      ``EVIDENCE_S``
no new index can be created)
400 with any other type, 413, 500, the rest     the message's own failure
==============================================  =============================

The middle row can also hit one index (one tenant's, one day's) or, rarely, one
document, while everything else is written. A write that went through a moment
ago is the evidence for that. The failure is then counted like any other, and
after the redelivery cap the message goes to the dead letters, from where it can
be requeued. Letting it wait for ever instead would keep every later entry of
the topic in Redis as well.

The store adapter still raises what it always raised: the triage API uses it too.
"""
from __future__ import annotations

import contextlib
import errno
import json
import re
import socket
import time
import urllib.error
from typing import Callable

from shared.dependency import DependencyUnavailable

NAME = "OpenSearch"
EVIDENCE_S = 60.0       # the runner's redelivery interval: every waiting message is tried within it
_MAYBE_STATUS = frozenset({403, 429, 502, 503, 504})
_NO_ROUTE = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED})


class ItemRejected(RuntimeError):
    """One document of a ``/_bulk`` request that OpenSearch did not write."""

    def __init__(self, status: int, error_type: str | None) -> None:
        super().__init__(f"bulk item rejected: HTTP {status} {error_type}")
        self.status, self.error_type = status, error_type


def _error_type(exc: urllib.error.HTTPError) -> str | None:
    try:
        error = json.loads(exc.read()).get("error")
        return error.get("type") if isinstance(error, dict) else None
    except Exception:  # noqa: BLE001 - a proxy's HTML page, an empty body
        return None


def _http(status: int, error_type: str | None) -> DependencyUnavailable | None:
    named = isinstance(error_type, str) and re.fullmatch(r"[a-z_]{1,64}", error_type)
    what = f"{NAME}: HTTP {status}" + (f" {error_type}" if named else "")
    if status == 401:
        return DependencyUnavailable(what, everything=True)
    if status in _MAYBE_STATUS or (status == 400 and error_type == "validation_exception"):
        return DependencyUnavailable(what)
    return None


def unavailable(exc: BaseException) -> DependencyUnavailable | None:
    """``exc`` read by the table above, without the evidence; None = the message's own failure."""
    if isinstance(exc, ItemRejected):
        return _http(exc.status, exc.error_type)
    if isinstance(exc, urllib.error.HTTPError):
        return _http(exc.code, _error_type(exc))
    cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(cause, socket.gaierror) or (isinstance(cause, OSError) and cause.errno in _NO_ROUTE):
        return DependencyUnavailable(f"{NAME}: cannot connect ({type(cause).__name__})", everything=True)
    if isinstance(exc, urllib.error.URLError) or isinstance(cause, (ConnectionError, TimeoutError)):
        # the class only: the text can name the host
        return DependencyUnavailable(f"{NAME}: no answer ({type(cause).__name__})")
    return None


class WriteOutage:
    """One per store, shared by the handlers of all topics."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or (lambda: time.monotonic())
        self._taken_at: float | None = None

    def taken(self) -> None:
        """The store has just written something."""
        self._taken_at = self._clock()

    def saw(self, status: int, error_type: str | None) -> None:
        """The answer for one bulk item. A version conflict or a bad document was
        judged on its own, so the store is taking writes as well."""
        if status < 300 or status == 409 or (status == 400 and _http(status, error_type) is None):
            self.taken()

    def judge(self, exc: Exception) -> Exception:
        """What to report for a message that failed with ``exc``."""
        outage = unavailable(exc)
        if outage is None:
            return exc
        if (not outage.everything and self._taken_at is not None
                and self._clock() - self._taken_at < EVIDENCE_S):
            return exc
        outage.__cause__ = exc
        return outage

    @contextlib.contextmanager
    def judging(self):
        """The same for a block that writes one document."""
        try:
            yield
        except Exception as exc:
            judged = self.judge(exc)
            if judged is exc:
                raise
            raise judged from exc
