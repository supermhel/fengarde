"""Generic syslog parser: RFC 3164 and RFC 5424 syslog lines -> OCSF Kernel/Process (1002).

Handles syslog lines that don't match any product-specific parser.
Supports the two common forms:

  <PRI>MMM DD HH:MM:SS hostname program[pid]: message
  MMM DD HH:MM:SS hostname program[pid]: message

The PRI field encodes facility (bits 7-3) and severity (bits 2-0).  When
present, the syslog severity is mapped to OCSF severity_id.  When absent,
severity_id defaults to 1 (Informational).

An RFC 5424 line (``<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG``) is read by ``rfc5424.read_header``:
APP is the program, a numeric PROCID the pid, and facility, PROCID, MSGID and the unparsed structured data
are kept under ``unmapped.syslog``, with the timestamp as sent. A nil HOST or APP is left out. The header
timestamp is the event time only within ``_MAX_PAST_MS`` / ``_MAX_FUTURE_MS`` of receipt, else receipt time is.

An RFC 3164 timestamp has no year: the event gets the year of receipt, or last year when that date is closer to
receipt, or next year when that date is at most one day ahead of receipt. The line cannot say
that it is older: one from more than a year ago gets a date near receipt, and one from last year that is more than half
a year old gets this year's date, which is then still to come.

class_uid 1002 (Kernel / Process) is used — it covers "process exec,
privilege use" and is the closest match for arbitrary system-level syslog
messages that do not belong to a more-specific OCSF class.  activity_id 1
(generic first-in-class activity) is used for all events from this parser.

Syslog PRI severity -> OCSF severity_id mapping:
  0 Emergency  -> 6 Fatal
  1 Alert      -> 5 Critical
  2 Critical   -> 5 Critical
  3 Error      -> 4 High
  4 Warning    -> 3 Medium
  5 Notice     -> 2 Low
  6 Info        -> 1 Informational
  7 Debug       -> 1 Informational
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from .base import Parser, SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL, SEV_FATAL
from .rfc5424 import Header, read_header
from .timeutil import NO_TIME, receipt_ms

#: How far an RFC 5424 header timestamp may be from receipt time and still be the event time. WS-3 names the
#: index after ``time``, so without a limit a sender picks any date and one unauthenticated port can create
#: thousands of indices. 7 days back keeps the real time of a sender's backlog after a long weekend's outage;
#: 1 day ahead covers a wrong clock or zone (the value WS-3 allows for its other index dates).
_MAX_PAST_MS = 7 * 86_400_000
_MAX_FUTURE_MS = 86_400_000

_CLASS = 1002       # Kernel / Process
_ACTIVITY = 1       # generic open/create (first-in-class)

# Syslog PRI field: <NN>
_PRI = re.compile(r"^<(?P<pri>\d{1,3})>")

# RFC 3164 header: MMM DD HH:MM:SS  (DD may be space-padded: " 1")
_HEADER = re.compile(
    r"(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<prog>[^\s:\[]+)"                    # program name (no spaces, no brackets, no colon)
    r"(?:\[(?P<pid>\d+)\])?"                  # optional [pid]
    r":\s*"                                    # colon separator
    r"(?P<msg>.*)",                            # rest is message
    re.DOTALL,
)

# syslog severity bits (PRI & 0x07)
_SYSLOG_SEV_MAP = {
    0: SEV_FATAL,
    1: SEV_CRITICAL,
    2: SEV_CRITICAL,
    3: SEV_HIGH,
    4: SEV_MEDIUM,
    5: SEV_LOW,
    6: SEV_INFO,
    7: SEV_INFO,
}

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5,  "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _sev_from_pri(pri: int) -> int:
    return _SYSLOG_SEV_MAP.get(pri & 0x07, SEV_INFO)


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

_DAY_MS = 86_400_000
#: 29 February of last year counts only up to half a year back, as any other day does by being the closer one.
_HALF_YEAR_MS = 183 * _DAY_MS

_DAYS_IN = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)                  # by month, no leap year
_DAYS_BEFORE = (0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
_DAYS_TO_1970 = 719_162                                                       # from 1 January of the year 1


def _date_ms(year: int, month: int, day: int) -> Optional[int]:
    """Epoch ms of the start of a day (UTC), None when there is no such day (or no such year for ``datetime``)."""
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    if not 1 <= day <= _DAYS_IN[month] + (leap and month == 2) or year > 9999:
        return None
    before = year - 1
    days = before * 365 + before // 4 - before // 100 + before // 400
    return (days + _DAYS_BEFORE[month] + (leap and month > 2) + day - 1 - _DAYS_TO_1970) * _DAY_MS


def clock_ms(hms: str) -> Optional[int]:
    """``hh:mm:ss`` as ms of the day, None when no clock shows it (hour 29, second 60)."""
    hour, minute, second = (int(x) for x in hms.split(":"))
    return (hour * 3600 + minute * 60 + second) * 1000 if hour < 24 and minute < 60 and second < 60 else None


def fit_year(month: int, day: int, clock: Optional[int], received_ms: int) -> int:
    """Epoch ms of a date without a year (``clock`` from :func:`clock_ms`), read as UTC; the module docstring has the
    rule for the year. It is worked out anew for every line: a date text may be remembered, its year may not.

    A date that does not exist (30 February, hour 29) gives ``received_ms`` itself."""
    if received_ms == NO_TIME or clock is None:  # without a time of receipt nothing says which year
        return received_ms
    this_year = (_EPOCH + timedelta(milliseconds=received_ms)).year
    best, distance = received_ms, -1
    # The year of receipt first: within 182 days of receipt no other year can be closer.
    for year in (this_year, this_year - 1, this_year + 1):
        start = _date_ms(year, month, day)
        if start is None:
            continue
        ahead = start + clock - received_ms
        if year == this_year:
            if abs(ahead) <= _HALF_YEAR_MS - _DAY_MS:
                return start + clock
        elif not -_HALF_YEAR_MS <= ahead <= _MAX_FUTURE_MS:
            continue
        # equally far: the earlier year
        if distance < 0 or abs(ahead) < distance or (abs(ahead) == distance and year < this_year):
            best, distance = start + clock, abs(ahead)
    return best


def _best_effort_epoch_ms(month_str: str, day: int, hms: str, received_ms: int) -> int:
    """Epoch ms of an RFC 3164 timestamp: :func:`fit_year` for the texts of the header."""
    return fit_year(_MONTHS[month_str], day, clock_ms(hms), received_ms)


def _deterministic_ingest_id(line: str) -> str:
    """SHA-256-derived UUID-like string for idempotent ingest."""
    digest = hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()
    # format as xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
    return f"{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _unwrap_syslog_message(line: str) -> str:
    """The product payload inside an RFC 3164 or RFC 5424 wrapper, else `line` stripped.

    CEF appliances commonly send ``CEF:0|...`` as the program/message part of a
    syslog record (``<134>Oct 11 22:14:15 relay01 CEF:0|Acme|...``), so the
    header parses with prog="CEF" and the payload must be re-joined."""
    text = line.strip()
    five = read_header(text)
    if five is not None:
        # APP "CEF" with the "CEF:" prefix gone: what a relay that read an RFC 3164 CEF line would re-send
        if (five.app or "").upper() == "CEF" and not five.msg.startswith("CEF:"):
            return "CEF:" + five.msg
        return five.msg
    pri_m = _PRI.match(text)
    if pri_m:
        text = text[pri_m.end():]
    hdr = _HEADER.match(text)
    if hdr is None:
        return text
    message = hdr.group("msg") or ""
    if hdr.group("prog").upper() == "CEF":
        return "CEF:" + message
    return message


class GenericSyslogParser(Parser):
    SOURCE_TYPE = "generic_syslog"
    TEXT_LINE = True
    SECTOR = "common"
    ORIGINAL_FORMAT = "syslog"
    PRODUCT = {"name": "Generic Syslog", "vendor_name": "RFC 3164"}

    def parse(self, raw: dict) -> Optional[dict]:
        line = raw.get("raw")
        if not isinstance(line, str) or not line.strip():
            return None

        meta = raw.get("meta") or {}
        text = line.strip()

        five = read_header(text)
        if five is not None:
            return self._parse_5424(five, line, meta)

        # strip PRI if present
        severity_id = SEV_INFO
        pri_m = _PRI.match(text)
        if pri_m:
            severity_id = _sev_from_pri(int(pri_m.group("pri")))
            text = text[pri_m.end():]

        # parse RFC 3164 header
        hdr = _HEADER.match(text)
        if hdr is None:
            return None

        month_str = hdr.group("month")
        day = int(hdr.group("day"))
        hms = hdr.group("hms")
        hostname = hdr.group("host")
        prog = hdr.group("prog")
        pid_str = hdr.group("pid")
        msg = hdr.group("msg") or ""

        time_ms = _best_effort_epoch_ms(month_str, day, hms, receipt_ms(meta))

        # ingest_id: from meta, else deterministic from raw line
        ingest_id = meta.get("ingest_id") or _deterministic_ingest_id(line)

        event = self.base_event(
            class_uid=_CLASS,
            activity_id=_ACTIVITY,
            severity_id=severity_id,
            time_ms=time_ms,
            ingest_id=ingest_id,
            meta=meta,
            sector=self.resolve_sector(meta),
        )
        event["message"] = msg or line

        event["src_endpoint"] = {"hostname": hostname}

        actor: dict = {"process": {"name": prog}}
        if pid_str is not None:
            try:
                actor["process"]["pid"] = int(pid_str)
            except ValueError:
                pass
        event["actor"] = actor

        return event

    def _parse_5424(self, five: Header, line: str, meta: dict) -> dict:
        # the header clock when it is near receipt time; nil or far off -> receipt time. Without a receipt time
        # (never from WS-1) the full header clock is all there is.
        received = receipt_ms(meta)
        time_ms, far_off = five.time_ms, None
        if time_ms is not None and received != NO_TIME \
                and not -_MAX_PAST_MS <= time_ms - received <= _MAX_FUTURE_MS:
            # ws2's skew stamp compares the event time, so the sender's clock is recorded here
            far_off = time_ms - received
            time_ms = None
        if time_ms is None:
            time_ms = received

        event = self.base_event(
            class_uid=_CLASS,
            activity_id=_ACTIVITY,
            severity_id=_SYSLOG_SEV_MAP[five.severity],
            time_ms=time_ms,
            ingest_id=meta.get("ingest_id") or _deterministic_ingest_id(line),
            meta=meta,
            sector=self.resolve_sector(meta),
        )
        if far_off is not None:
            event["siem"]["clock_skew_ms"] = far_off
        event["message"] = five.msg or line
        if five.host:
            event["src_endpoint"] = {"hostname": five.host}
        if five.app:
            process: dict = {"name": five.app}
            if five.procid and five.procid.isdigit() and len(five.procid) <= 10:
                process["pid"] = int(five.procid)
            event["actor"] = {"process": process}
        extra: dict = {"facility": five.facility}
        for key in ("timestamp", "procid", "msgid", "structured_data"):
            value = getattr(five, key)
            if value:
                extra[key] = value
        event["unmapped"] = {"syslog": extra}
        return event
