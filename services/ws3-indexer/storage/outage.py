"""Is a failed write the document's fault, or did OpenSearch not take it?

:func:`judge` turns the second kind into ``DependencyUnavailable``
(shared/dependency.py), so that the message waits instead of using up its
redeliveries:

==============================================  =============================
nobody listens, the name does not resolve,      nothing can get through: the
no route; 401 (wrong password)                  topic stops until one does
no answer in time, connection reset;            refused: this message waits,
429, 502, 503, 504; 403 (read-only indices);    the others go on
400 ``validation_exception`` (shard limit:
no new index can be created)
400 with any other type, 413, 500, the rest     the message's own failure
==============================================  =============================

The middle row is what a cluster in trouble answers to everything, but also what
one blocked index answers while all others are written. Nothing here tries to
tell the two apart: both wait, and nobody is held up by them.

The store adapter still raises what it always raised: the triage API uses it too.
"""
from __future__ import annotations

import contextlib
import errno
import json
import re
import socket
import urllib.error

from shared.dependency import DependencyUnavailable

NAME = "OpenSearch"
_REFUSED = frozenset({403, 429, 502, 503, 504})
_NO_ROUTE = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH})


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
    if status in _REFUSED or (status == 400 and error_type == "validation_exception"):
        return DependencyUnavailable(what)
    return None


def unavailable(exc: BaseException) -> DependencyUnavailable | None:
    """``exc`` read by the table above; None = the message's own failure."""
    if isinstance(exc, ItemRejected):
        return _http(exc.status, exc.error_type)
    if isinstance(exc, urllib.error.HTTPError):
        return _http(exc.code, _error_type(exc))
    cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(cause, (socket.gaierror, ConnectionRefusedError)) or (
            isinstance(cause, OSError) and cause.errno in _NO_ROUTE):
        return DependencyUnavailable(f"{NAME}: cannot connect ({type(cause).__name__})", everything=True)
    if isinstance(exc, urllib.error.URLError) or isinstance(cause, (ConnectionError, TimeoutError)):
        # the class only: the text can name the host
        return DependencyUnavailable(f"{NAME}: no answer ({type(cause).__name__})")
    return None


def judge(exc: Exception) -> Exception:
    """What to report for a message that failed with ``exc``."""
    outage = unavailable(exc)
    if outage is None:
        return exc
    outage.__cause__ = exc
    return outage


@contextlib.contextmanager
def judging():
    """The same for a block that writes one document."""
    try:
        yield
    except Exception as exc:
        judged = judge(exc)
        if judged is exc:
            raise
        raise judged from exc
