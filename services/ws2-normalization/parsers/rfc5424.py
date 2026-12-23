"""RFC 5424 syslog header reader, shared by the text-line syslog parsers (not a parser itself).

``<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD [MSG]``

Only the framing is shared: each parser keeps its own grammar for MSG. :func:`read_header` returns None for
anything that is not a complete, well-formed header, and the caller then does what it does for any other line
(nothing is guessed from a half-valid one). ``-`` (nil) becomes None.

The input is untrusted. Every header field is a bounded run of printable non-space ASCII ended by one space,
each structured-data element is matched with disjoint alternatives, and the structured data is capped at
``_MAX_SD`` characters, so the cost is linear in the line length. Every field is the SENDER'S CLAIM: the host
name is not a proven sender, and the tenant never comes from here.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import NamedTuple, Optional

# field limits of RFC 5424 section 6: HOSTNAME 255, APP-NAME 48, PROCID 128, MSGID 32, SD-ID / PARAM-NAME 32.
# The timestamp allows up to 9 fraction digits (the RFC says 6; senders with nanoseconds exist).
_HEAD = re.compile(
    r"<(?P<pri>[0-9]{1,3})>1 "
    r"(?P<ts>-|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})) "
    r"(?P<host>[!-~]{1,255}) (?P<app>[!-~]{1,48}) (?P<procid>[!-~]{1,128}) (?P<msgid>[!-~]{1,32}) ")

# printable ASCII without space, '=', ']' and '"'
_SD_NAME = r"""[!#-<>-\\^-~]{1,32}"""
# a PARAM-VALUE must escape '"', '\' and ']'; the two branches of the loop cannot start with the same character
_SD_ELEMENT = re.compile(
    r"\[" + _SD_NAME + r"(?: " + _SD_NAME + r'="[^"\\\]]*(?:\\.[^"\\\]]*)*")*\]', re.S)
#: The RFC sets no limit on STRUCTURED-DATA as a whole; this one does. A longer block is not read.
_MAX_SD = 8192


class Header(NamedTuple):
    facility: int
    severity: int
    time_ms: Optional[int]
    host: Optional[str]
    app: Optional[str]
    procid: Optional[str]
    msgid: Optional[str]
    structured_data: Optional[str]  # as sent, escapes included
    msg: str                        # without the separating space and without a BOM
    timestamp: Optional[str]        # as sent


def _epoch_ms(ts: str) -> int:
    """Raises ValueError for a date, time or offset that does not exist."""
    if ts.endswith("Z"):
        tz, ts = timezone.utc, ts[:-1]
    else:
        hours, minutes = int(ts[-5:-3]), int(ts[-2:])
        if hours > 23 or minutes > 59:
            raise ValueError("offset out of range")
        offset = timedelta(hours=hours, minutes=minutes)
        tz, ts = timezone(-offset if ts[-6] == "-" else offset), ts[:-6]
    base, _, fraction = ts.partition(".")
    when = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=tz)
    delta = when - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1000 + int((fraction + "000")[:3])


def _nil(value: str) -> Optional[str]:
    return None if value == "-" else value


def read_header(line: str) -> Optional[Header]:
    """The RFC 5424 header of ``line``, or None when the line does not have a complete, valid one."""
    text = line.strip()
    m = _HEAD.match(text)
    if m is None:
        return None
    pri = int(m.group("pri"))
    if pri > 191:
        return None
    time_ms = None
    if m.group("ts") != "-":
        try:
            time_ms = _epoch_ms(m.group("ts"))
        except ValueError:
            return None

    start = pos = m.end()
    structured_data = None
    if text.startswith("-", pos):
        pos += 1
    else:
        while True:
            element = _SD_ELEMENT.match(text, pos, start + _MAX_SD)
            if element is None:
                break
            pos = element.end()
        if pos == start:
            return None
        structured_data = text[start:pos]
    if pos < len(text) and text[pos] != " ":
        return None

    msg = text[pos + 1:]
    if msg.startswith("\ufeff"):
        msg = msg[1:]
    return Header(pri >> 3, pri & 7, time_ms, _nil(m.group("host")), _nil(m.group("app")),
                  _nil(m.group("procid")), _nil(m.group("msgid")), structured_data, msg,
                  _nil(m.group("ts")))
