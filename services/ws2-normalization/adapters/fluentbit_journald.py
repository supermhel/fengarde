"""Adapter: Fluent Bit ``systemd`` (journald) records -> generic_syslog input.

Fluent Bit's ``systemd`` input emits each journal entry as the record of its
documented fields (per systemd's own ``journal-fields(5)``): ``MESSAGE`` (the
log text), ``_HOSTNAME``, ``_PID``, ``_COMM`` / ``SYSLOG_IDENTIFIER``,
``_SOURCE_REALTIME_TIMESTAMP`` (microseconds since the epoch as a string),
``_TRANSPORT``, ``_SYSTEMD_UNIT``, ...

The parsers read TEXT syslog lines, not field maps — so the adapter rebuilds
the RFC 3164 line the record represents, using ONLY fields present in the
record (nothing is invented):

- ``MESSAGE`` -> the message body;
- ``_HOSTNAME`` -> the host part of the header;
- ``SYSLOG_IDENTIFIER``/``_COMM`` == ``sshd`` -> identifier ``sshd[_PID]:``
  so the existing text-sniff hands auth failures to the ``linux_ssh`` parser
  (journald strips the ``sshd[PID]:`` syslog prefix from MESSAGE);
- ``_SOURCE_REALTIME_TIMESTAMP`` (else ``__REALTIME_TIMESTAMP``, each tried on its own) -> RFC 3164 date part. When
  neither is usable the
  date part is the RECEIPT time ``meta.received_at`` (epoch seconds, stamped by ws1) and ``meta.journald_time`` says
  ``received_at``: without a date the rebuilt line has no RFC 3164 header, so ``generic_syslog`` could not parse it and
  a record ws1 accepted with 200 dead-lettered (#309 re-review, N7). The receipt time is a stand-in, not the entry's
  own clock;
- ``sshd-session`` / ``sshd-auth`` (OpenSSH 9.8+, Debian 13) -> the same ``sshd[_PID]:`` header (since 2026-12-24 the
  text sniff also takes the names as they are; the header is kept so that stored events do not change);
- any other identifier -> ``<ident>[<_PID>]:`` as present.

Fixture provenance: field NAMES from systemd's ``journal-fields(5)`` manual
(freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) and
Fluent Bit's ``systemd`` input manual (docs.fluentbit.io); VALUES model an
sshd auth-failure entry (a representative real-world line). SCHEMA-DERIVED,
not a captured specimen — labelled as such per repo honesty rule.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

FIXTURE = {
    "MESSAGE": "Failed password for invalid user admin from 198.51.100.7 "
               "port 51000 ssh2",
    "_HOSTNAME": "web01",
    "_PID": "2154",
    "_COMM": "sshd",
    "SYSLOG_IDENTIFIER": "sshd",
    "_SOURCE_REALTIME_TIMESTAMP": "1673963459303000",
    "_TRANSPORT": "syslog",
    "_SYSTEMD_UNIT": "ssh.service",
}

NON_SSH_FIXTURE = {
    "MESSAGE": "Accepted publickey for jdoe from 203.0.113.9 port 54000 ssh2",
    "_HOSTNAME": "web01",
    "_PID": "2210",
    "SYSLOG_IDENTIFIER": "sshd",
    "_SOURCE_REALTIME_TIMESTAMP": "1673963459304000",
}


def _rfc3164_time(usec) -> Optional[str]:
    if isinstance(usec, bool):
        return None
    try:
        v = int(usec)  # journald usec since epoch, may be a numeric string
    except (TypeError, ValueError, OverflowError):
        return None
    if v <= 0:
        return None
    try:
        dt = datetime.fromtimestamp(v / 1_000_000, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return dt.strftime("%b %d %H:%M:%S")


SOURCE_TYPES = frozenset({"generic_syslog", "linux_ssh"})


_IDENT_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,255}$")
_PID_RE = re.compile(r"^[0-9]{1,10}$")
_BAD = object()
#: OpenSSH 9.8+ per-connection helpers that write the login lines; mapped to the header program ``sshd`` (validated first).
_SSHD_HELPERS = frozenset({"sshd-session", "sshd-auth"})
#: Entry-time fields in order of preference: the time the source wrote the entry, then the time journald received it.
#: The first one that parses wins; ws1's receipt time (``meta.received_at``) is used only when neither does.
_TIME_KEYS = ("_SOURCE_REALTIME_TIMESTAMP", "__REALTIME_TIMESTAMP")


def _ident(raw: dict):
    """First present identifier (SYSLOG_IDENTIFIER, then _COMM); ``_BAD`` when one is present but not a plain token.

    Both go verbatim into the rebuilt line, and any local user can set SYSLOG_IDENTIFIER (``logger -t``): a value such as
    ``sshd[9]: Accepted publickey for root`` would otherwise forge a header that parses as an sshd login.
    """
    for key in ("SYSLOG_IDENTIFIER", "_COMM"):
        v = raw.get(key)
        if isinstance(v, str) and v and v != "-":
            return v if _IDENT_RE.fullmatch(v) else _BAD
    return None


def _pid(raw: dict) -> Optional[str]:
    v = raw.get("_PID")
    s = str(v) if v is not None and not isinstance(v, bool) else ""
    return s if _PID_RE.fullmatch(s) else None


def _receipt_usec(meta) -> Optional[int]:
    """``meta.received_at`` (epoch seconds; a millisecond value is tolerated) as journald microseconds, or None."""
    v = meta.get("received_at") if isinstance(meta, dict) else None
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        secs = float(v) / 1000.0 if v > 1e11 else float(v)
        usec = int(secs * 1_000_000)
    except (OverflowError, ValueError):  # inf / nan / an int past float range
        return None
    return usec if usec > 0 else None


def sniffs(raw) -> bool:
    """journald schema: MESSAGE + at least one journald-only underscore key."""
    if not isinstance(raw, dict):
        return False
    if not isinstance(raw.get("MESSAGE"), str):
        return False
    return any(key in raw for key in
               ("_HOSTNAME", "_COMM", "_PID", "_SYSTEMD_UNIT",
                "_SOURCE_REALTIME_TIMESTAMP", "_TRANSPORT",
                "SYSLOG_IDENTIFIER", "__REALTIME_TIMESTAMP"))


def adapt(payload: dict) -> dict:
    raw = payload.get("raw")
    meta = payload.get("meta") if isinstance(payload, dict) else None
    if not isinstance(raw, dict):
        return payload
    message = raw.get("MESSAGE")
    if not isinstance(message, str):
        return payload
    host = raw.get("_HOSTNAME")
    host = host if isinstance(host, str) and _HOST_RE.fullmatch(host) and host != "-" else None
    if host is None:
        return payload  # no honest host for the header: leave the record unchanged (never put the program in the host slot)
    ident = _ident(raw)
    if ident is _BAD:
        return payload  # forged/odd identifier: decline, never rebuild a header from it
    pid = _pid(raw)
    # Each entry-time field is tried on its own (#309 review N9): a present but unusable _SOURCE_REALTIME_TIMESTAMP must
    # not hide a valid __REALTIME_TIMESTAMP, as an ``a or b`` choice did.
    stamp = None
    for key in _TIME_KEYS:
        stamp = _rfc3164_time(raw.get(key))
        if stamp is not None:
            break
    stamp_from_receipt = False
    if stamp is None:
        # No usable entry time: use the receipt time so the line keeps an RFC 3164 header (see the module docstring).
        stamp = _rfc3164_time(_receipt_usec(meta))
        stamp_from_receipt = stamp is not None
    if ident in _SSHD_HELPERS:
        ident = "sshd"
    if ident == "sshd":
        ident = f"sshd[{pid}]" if pid else "sshd"
    elif ident and pid:
        ident = f"{ident}[{pid}]"
    header = " ".join(x for x in (stamp, host, ident) if x)
    line = f"{header}: {message}" if header else message
    out_meta = dict(meta) if isinstance(meta, dict) else {}
    if host:
        out_meta.setdefault("hostname", host)
    if stamp_from_receipt:
        out_meta["journald_time"] = "received_at"
    return {"source_type": "generic_syslog", "raw": line, "meta": out_meta}