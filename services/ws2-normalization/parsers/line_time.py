"""The date that stands in a text line, as an event time (shared by linux_ssh, cef, dns_query, siemens_netsyslog and
ruggedcom_ros; not a parser itself).

:func:`line_time` takes the date texts a line offers, best first, and the record's ``meta``. The first text that is
a date near the time of receipt decides. Forms: epoch milliseconds, ISO 8601, and the syslog date ``[weekday] Mmm d
[yyyy] hh:mm:ss[.fff] [zone]`` with English month names (also with the year first or last, or the day before the
month).

The rules are those of ``generic_syslog``, not new ones:

* No year: ``fit_year``, the year that fits the time of receipt.
* No zone: read as UTC. ``UTC``, ``GMT``, ``Z`` and numeric offsets count. A zone in other letters ("CEST", "IST") has
  no single meaning, so such a date is not read.
* A date that does not exist (30 February, hour 29): not a date.
* More than ``_MAX_PAST_MS`` before or ``_MAX_FUTURE_MS`` after receipt: the next text; without a good one the time
  of receipt, and the distance in ``siem.clock_skew_ms``. WS-3 names the index after the event time, so a sender
  must not pick any date. Here the limit holds for the date without a year too: one so far off may as well belong to
  another year.
* No date: the time of receipt.

An event dated by its line gets ``siem.time_from_line``. The date is the sender's claim, so by default WS-4 counts such
an event at its time of receipt (``engine._window_time_of``): a wrong or false clock changes the date shown, and never
which detection window the event falls into.

Many lines carry the same date text (one second of a busy host), so what a text says is remembered (``_said``): a fixed
number of short texts. The year of a date without one is not part of that; every line works it out from its receipt.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterable, NamedTuple, Optional

from .generic_syslog import _MAX_FUTURE_MS, _MAX_PAST_MS, _MONTHS, clock_ms, fit_year
from .origin import tag_places
from .timeutil import NO_TIME, receipt_ms, to_epoch_ms

_ZONE = r"(?:\s?(?P<zone>Z|(?:UTC|GMT)?[+-][0-9]{2}:?[0-9]{2}|UTC|GMT))?"
_CLOCK = r"(?P<hms>[0-9]{1,2}:[0-9]{2}:[0-9]{2})(?:[.,](?P<fraction>[0-9]{1,9}))?"
_MONTH = "|".join(_MONTHS)
_NAMED = re.compile(
    r"(?:[A-Za-z]{2,9}[.,]{0,2}\s{1,16})??(?:(?P<year1>[0-9]{4})\s{1,16})?"
    r"(?:(?P<month1>" + _MONTH + r")\.?\s{1,16}(?P<day1>[0-9]{1,2})"
    r"|(?P<day2>[0-9]{1,2})\.?\s{1,16}(?P<month2>" + _MONTH + r")\.?)\s{1,16}"
    r"(?:(?P<year2>[0-9]{4})\s{1,16})?" + _CLOCK + _ZONE + r"(?:\s(?P<year3>[0-9]{4}))?")
_ISO = re.compile(r"(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})[T ]" + _CLOCK + _ZONE)
_EPOCH_MS = re.compile(r"[0-9]{13}")  # 2001 to 2286; CEF allows no seconds

#: How many date texts are remembered, and up to which length (a CEF field can hold a whole line): under 1 MB in all.
_REMEMBERED = 1024
_REMEMBERED_LENGTH = 64


class LineTime(NamedTuple):
    ms: int                 # the event time
    from_line: bool         # False: the time of receipt
    far_off: Optional[int]  # line minus receipt in ms, when the line's date was too far off to be used


def header_stamp(line: str) -> Optional[str]:
    """The date text of the syslog header that stands nearest to the message: the sender's own, not that of a relay
    or forwarder in front of it. Only headers count, never text behind the program's tag, which a client may choose."""
    return tag_places(line)[0][-1].stamp


def _offset_ms(zone: Optional[str]) -> int:
    digits = re.sub(r"[^0-9]", "", zone or "")
    if not digits:
        return 0
    hours, minutes = int(digits[:2]), int(digits[2:])
    if hours > 23 or minutes > 59:
        raise ValueError("offset out of range")
    return (hours * 60 + minutes) * (-60_000 if "-" in (zone or "") else 60_000)


class _Said(NamedTuple):
    """What a date text says by itself, whenever it is read."""
    ms: Optional[int]           # epoch ms, when it names its year; else the next five
    month: int = 0
    day: int = 0
    clock: Optional[int] = None  # ms of the day; None: no clock shows that
    offset: int = 0             # of its zone, in ms
    fraction: int = 0           # ms


def _read(text: str) -> Optional[_Said]:
    """``text`` as a date, or None when it is none."""
    if _EPOCH_MS.fullmatch(text):
        ms = to_epoch_ms(int(text))
        return None if ms is None else _Said(ms)
    iso = _ISO.fullmatch(text)
    named = None if iso else _NAMED.fullmatch(text)
    found = iso or named
    if found is None:
        return None
    try:
        offset = _offset_ms(found.group("zone"))
    except ValueError:
        return None
    fraction = int(((found.group("fraction") or "") + "000")[:3])
    if named is None:
        whole = to_epoch_ms(f"{found.group('date')}T{found.group('hms').zfill(8)}Z")
    else:
        month = _MONTHS[named.group("month1") or named.group("month2")]
        day = int(named.group("day1") or named.group("day2"))
        year = named.group("year1") or named.group("year2") or named.group("year3")
        if not year:
            return _Said(None, month, day, clock_ms(named.group("hms")), offset, fraction)
        whole = to_epoch_ms(f"{year}-{month:02d}-{day:02d}T{named.group('hms').zfill(8)}Z")
    return None if whole is None else _Said(whole - offset + fraction)


_said = lru_cache(maxsize=_REMEMBERED)(_read)


def read_date(text: str, received_ms: int) -> Optional[int]:
    """Epoch ms of a date text, or None when it is not a date (or says too little without a time of receipt)."""
    text = text.strip().lstrip(":")
    said = _said(text) if len(text) <= _REMEMBERED_LENGTH else _read(text)
    if said is None:
        return None
    if said.ms is not None:
        return said.ms
    if received_ms == NO_TIME:
        return None
    # the year that fits is judged on the sender's own calendar; an impossible date gives this value back
    here = received_ms + said.offset
    whole = fit_year(said.month, said.day, said.clock, here)
    return None if whole == here else whole - said.offset + said.fraction


def line_time(texts: Iterable[Optional[str]], meta: dict) -> LineTime:
    """The event time of a line that offers the date ``texts`` (best first; None, unreadable ones and
    ones too far from receipt are skipped)."""
    received = receipt_ms(meta)
    far_off = None
    for text in texts:
        ms = read_date(text, received) if text else None
        if ms is None or ms <= 0:
            continue
        if received != NO_TIME and not -_MAX_PAST_MS <= ms - received <= _MAX_FUTURE_MS:
            far_off = ms - received if far_off is None else far_off     # a later date may be good
            continue
        return LineTime(ms, True, None)
    return LineTime(received, False, far_off)


def mark(event: dict, when: LineTime) -> dict:
    """``event`` with the marks of ``when`` (module docstring)."""
    if when.from_line:
        event["siem"]["time_from_line"] = True
    if when.far_off is not None:
        event["siem"]["clock_skew_ms"] = when.far_off  # WS-2 compares the event time, which is the receipt time here
    return event
