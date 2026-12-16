"""Which HTTP text-line records WS-2's shipper adapters will turn into a line: a frozen copy of their predicates.

ws1 cannot import ws2 (services meet only on the bus), but the HTTP edge must know, before it answers, whether WS-2
will make a line out of an object record. If ws1 passed through an object the adapters then decline, WS-2's text
parser gets a dict, returns None, and the record dead-letters after ws1 answered 200 (#309 review, S1).

``ws2_adapts`` mirrors ``services/ws2-normalization/adapters/__init__.py::adapt_record`` for the two text families,
``fluentbit_journald`` and ``docker_json``: the same family check on the declared type, the same shipper-label and
shape (``sniffs``) routing, and the same decline conditions in ``adapt`` (journald: a valid ``_HOSTNAME`` and a plain
identifier; Docker: a valid container id or name and a parseable ``time``).
``test_port_source_type.py`` runs ``adapt_record`` itself on a corpus of fixtures and mutations and fails if the two
disagree on any record, so a change on either side without the other is caught.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

#: ``SOURCE_TYPES`` of WS-2's ``fluentbit_journald`` and ``docker_json`` adapters (both the same set).
ADAPTER_SOURCE_TYPES = frozenset({"generic_syslog", "linux_ssh"})

#: The string field each adapter builds the line from.
JOURNALD_LINE_FIELD = "MESSAGE"
DOCKER_LINE_FIELD = "log"

# fluentbit_journald.py
_JOURNALD_SNIFF_KEYS = ("_HOSTNAME", "_COMM", "_PID", "_SYSTEMD_UNIT", "_SOURCE_REALTIME_TIMESTAMP", "_TRANSPORT",
                        "SYSLOG_IDENTIFIER", "__REALTIME_TIMESTAMP")
_IDENT_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,255}$")
# docker_json.py
_ID_RE = re.compile(r"^[0-9a-fA-F]{12,64}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _journald_adapts(raw: dict) -> bool:
    if not isinstance(raw.get("MESSAGE"), str):
        return False
    # adapt() needs a valid _HOSTNAME, and _HOSTNAME is one of the sniff keys, so this also covers sniffs().
    host = raw.get("_HOSTNAME")
    if not (isinstance(host, str) and _HOST_RE.fullmatch(host) and host != "-"):
        return False
    for key in ("SYSLOG_IDENTIFIER", "_COMM"):
        v = raw.get(key)
        if isinstance(v, str) and v and v != "-":
            return bool(_IDENT_RE.fullmatch(v))
    return True


def _docker_time_ok(iso) -> bool:
    if not isinstance(iso, str):
        return False
    base = iso[:-1] + "+00:00" if iso.endswith("Z") else iso
    try:
        dt = datetime.fromisoformat(base)
        dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return False
    return True


def _docker_adapts(raw: dict) -> bool:
    if not isinstance(raw.get("log"), str):
        return False
    cid, cname = raw.get("docker_id"), raw.get("docker_name")
    has_id = (isinstance(cid, str) and bool(_ID_RE.fullmatch(cid))) or (isinstance(cname, str) and bool(_NAME_RE.fullmatch(cname)))
    return has_id and _docker_time_ok(raw.get("time"))


def _docker_sniffs(raw: dict) -> bool:
    if "winlog" in raw or "MESSAGE" in raw:
        return False
    return isinstance(raw.get("log"), str) and "stream" in raw and "time" in raw


def ws2_adapts(record, source_type: str, shipper: Optional[str] = None) -> Optional[str]:
    """The field WS-2's adapter will build the line from (``MESSAGE`` or ``log``), or None when no adapter will.

    ``shipper`` is the ``X-Fengarde-Shipper`` label ws1 stamps into ``meta.shipper``. A labelled adapter that declines
    falls through to shape detection, exactly as in ``adapt_record``."""
    if not isinstance(record, dict) or source_type not in ADAPTER_SOURCE_TYPES:
        return None
    try:
        # A docker-json label runs the Docker adapter first (no sniff needed). Otherwise journald comes first, both
        # under its own label and in the sniff order, and its adapt() implies its sniff.
        if shipper == "docker-json" and _docker_adapts(record):
            return DOCKER_LINE_FIELD
        if _journald_adapts(record):
            return JOURNALD_LINE_FIELD
        if _docker_adapts(record) and (shipper == "docker-json" or _docker_sniffs(record)):
            return DOCKER_LINE_FIELD
    except Exception:  # noqa: BLE001 -- adapt_record treats an adapter exception as a decline
        return None
    return None


__all__ = ["ADAPTER_SOURCE_TYPES", "DOCKER_LINE_FIELD", "JOURNALD_LINE_FIELD", "ws2_adapts"]
