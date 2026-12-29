"""Cisco ASA parser: syslog -> OCSF Network Activity (4001).

ASA firewall messages carry a ``%ASA-<sev>-<msgid>:`` tag. We map the
accept/deny semantics to Network Activity activity_ids:

    activity_id 6 = Deny, 7 = Accept, 0 = Unknown   (Contract A / ocsf-classes.md)

Typical built lines::

    %ASA-6-302013: Built outbound TCP connection ... for outside:203.0.113.5/51000 (..) to inside:10.0.0.10/22 (..)
    %ASA-4-106023: Deny tcp src outside:203.0.113.5/51000 dst inside:10.0.0.10/22 by access-group ...

The message number decides how a line is read (``_DENIED``, ``_ACCEPTED``, ``_ADDRESSES``
and ``_ADDRESSES_LAST`` below): some messages quote text that a client wrote, such as a
user name or a URL, and that text must not decide the outcome or an address. A message
without a known outcome is Unknown, never Accept.

The input is untrusted: every pattern here takes time in proportion to the line length
(``test_asa_message_numbers.py`` measures it).

The collector hands us ``{source_type, raw, meta}`` where ``raw`` is the syslog
line and ``meta`` may include ``ip`` / ``timestamp`` / ``received_at``.
"""
from __future__ import annotations

import re
import time
from typing import Optional

from .base import (Parser, SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH,
                   SEV_CRITICAL, IPV4)
from .timeutil import to_epoch_ms
from shared.ocsf import valid_ip, valid_port

# Cisco ASA syslog severity (0-7) -> OCSF severity_id. The old two-level map
# (<=4 -> MEDIUM else INFO) capped emergency/alert/critical (0/1/2) at MEDIUM,
# losing the most urgent signals; map the full range.
_ASA_SEV_MAP = {
    0: SEV_CRITICAL,  # emergency (system unusable)
    1: SEV_CRITICAL,  # alert
    2: SEV_CRITICAL,  # critical
    3: SEV_HIGH,      # error
    4: SEV_MEDIUM,    # warning
    5: SEV_LOW,       # notification
    6: SEV_INFO,      # informational
    7: SEV_INFO,      # debugging
}

# Cisco ASA syslog tag: %ASA-<sev>-<msgid>: <text>
_ASA_TAG = re.compile(r"%ASA-(?P<sev>\d)-(?P<msgid>\d+):(?P<text>.*)", re.S)

# The endpoint IPs are captured loosely below and validated here, so an
# out-of-range octet in a (possibly injected) log line drops the address instead
# of producing an event that fails Contract A's endpoint pattern (see base.IPV4).
_IPV4_FULL = re.compile(IPV4 + r"\Z")

# Endpoints appear in several ASA syntaxes:
#   ACL deny (106023):        src outside:IP/port ... dst inside:IP/port
#   Built/teardown (302013):  ... for outside:IP/port (..) to inside:IP/port
#   Conn denied (106001/6/15):... denied from IP/port to IP/port   (no "zone:" prefix)
# Source keyword = src|from|for, dest keyword = dst|to, each with an OPTIONAL
# "zone:" prefix so both the zoned and the bare IP/port forms are captured.
_IPP = r"(?:[^\s(]*?:)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})/(?P<port>\d{1,10})"
_SRC = re.compile(r"\b(?:src|from|for)\s+" + _IPP)
_TO_WORD = r"(?<!due )(?<!redirected )\b(?:dst|to)\s+"  # "due to NAT ..." and "redirected to ..." end a message
_DST = re.compile(_TO_WORD + _IPP)
_TO = re.compile(_TO_WORD + r"(?!server\s)")
_AT = re.compile(_IPP)
# Where the word in front of the destination stands behind the source address: directly, behind the translated address
# (messages in _TRANSLATED), or behind a user in parentheses.
_TO_NEXT = re.compile(r"\s*(?:dst|to)\s+")
_TO_BEHIND_TRANSLATED = re.compile(r"\s*\([^\s()]+/\d+\)\s*(?:dst|to)\s+")
_TO_BEHIND_USER = re.compile(r"\)\s*(?:dst|to)\s+")
# An address the parser cannot read (IPv6, a name) in front of the first one it can: a word with a colon and "/<port>".
_EARLIER = re.compile(r"\b(?:src|from)\s|(?<!\S)[^\s:]*:\S*/\d")


def _numbers(spec: str) -> frozenset[int]:
    """``"302013-302016 303002"`` -> the message numbers it names."""
    out: set[int] = set()
    for part in spec.split():
        first, _, last = part.partition("-")
        out.update(range(int(first), int(last or first) + 1))
    return frozenset(out)


# The sets follow the message formats in Cisco's "ASA Series Syslog Messages" guide.
#
# Messages whose own wording says that something was denied, rejected or failed to log on.
_DENIED = _numbers(
    "106001 106002 106006 106007 106010-106012 106014-106018 106020-106023 106027 109006 109008 109014 109024 109025 "
    "109034 113005 113015 113037 113042 304002 305013 313001 313004 313008 313009 314005 316001 322001 407001 418001 "
    "424001 424002 446003 448001 450001 605004 610001 611102 618001 710003 716004 716021 716040 717051 752017 778005 "
    "815002")
# Messages whose own wording says that a connection or translation existed, or that something was permitted.
_ACCEPTED = _numbers(
    "109005 109007 113004 113008 113012 302003 302013 302015-302018 302020-302027 302035-302038 302303-302306 303002 "
    "304001 305009-305012 338001-338004 338101-338104 338201 338202 605005 609001 609002 611101 710002 725002 775003")

# Messages that print one of several outcomes, at a fixed place in front of any quoted text.
_ACCESS_LIST = re.compile(r"access-list\s+\S+\s+(?:(?P<denied>denied)|permitted|est-allowed)\b", re.I)
_LOG_SERVER = re.compile(r"\bconnections\s+(?:are\s+)?(?:(?P<denied>denied)|permitted)\b", re.I)
_PRINTED = {106100: _ACCESS_LIST.match, 106102: _ACCESS_LIST.match, 106103: _ACCESS_LIST.match,
            414003: _LOG_SERVER.search, 414006: _LOG_SERVER.search}
# 302014 prints it behind the addresses, and a user in parentheses may stand behind each address and at the end.
# Without a user in front of it, the place is fixed.
_REASON = r"duration\s+\S+\s+bytes\s+\d+(?P<denied>\s+Deny Terminate\b)?"
_TEARDOWN = re.compile(r"Teardown(?:\s+Probe)?\s+TCP\s+connection\s+\d+\s+for\s+[^\s(]+\s+to\s+[^\s(]+\s+" + _REASON, re.I)
_ANY_REASON = re.compile(r"\b" + _REASON, re.I)
_FIRST_WORD = re.compile(r"(?:deny|denied)\b", re.I)
_DENY, _ACCEPT, _UNKNOWN = (6, "Failure"), (7, "Success"), (0, "Unknown")

# Messages with nothing but the firewall's own words in front of the first address.
_ADDRESSES = _numbers(
    "106001 106006 106007 106010 106011 106015 106023 108003-108006 109002 109003 109010 109023 109024 109028 "
    "110002-110005 113042 201003 201006 201010-201013 202010 202016 209006 210005 210007 210008 212006 "
    "302013-302016 302022-302027 302035 302036 302303-302306 302310 302311 303002 303004 303005 305005 305006 "
    "305011-305018 305023 305025-305027 313009 322004 324000-324005 325004-325007 337005 338001-338008 "
    "338101-338104 338201-338204 338308 405103-405107 405201 410001-410004 415001-415020 416001 419001-419006 "
    "420001-420003 420006 421001 421002 421004 421007 423001-423005 428002 429001-429003 429005 429007 431001 "
    "431002 434001-434004 434007 446003 448001 450001 450002 500003-500006 507001 507003 508001 508002 605004 "
    "605005 607001 607004 608001-608005 616001 617001-617004 618001 620001 620002 703001 703002 703008 "
    "710001-710005 710007 725001-725009 725012 725013 725016 725017 725021 725022 733104 733105 775001-775003 "
    "778001 778007 779001 779002 785001 801001 801002 805001-805003 815002-815004 4302310")

# ... of these, the ones that print the translated address in parentheses behind the first address.
_TRANSLATED = _numbers("302013 302015 302022 302024 302035 302303 302305 338001-338008 338101-338104 338201-338204 "
                       "419004-419006 805001 805002")

# Messages that name the user first and end with the two addresses.
_ADDRESSES_LAST = _numbers("109001 109005-109008 109025 109034")
_LAST = re.compile(
    r".*\bfrom\s+" + _IPP + r"\s+to\s+" + _IPP.replace("<ip>", "<dst_ip>").replace("<port>", "<dst_port>")
    + r"(?:\s+on interface\s+\S+)?(?:\s+using\s+\S+(?:\s+connections?)?)?\Z")

_CLASS = 4001  # Network Activity


class CiscoAsaParser(Parser):
    SOURCE_TYPE = "cisco_asa"
    TEXT_LINE = True
    SECTOR = "common"
    ORIGINAL_FORMAT = "syslog"
    PRODUCT = {"name": "ASA", "vendor_name": "Cisco"}

    def parse(self, raw: dict) -> Optional[dict]:
        line = raw.get("raw")
        if not isinstance(line, str):
            return None
        meta = raw.get("meta") or {}

        m = _ASA_TAG.search(line)
        if not m:
            return None
        text = " ".join(m.group("text").strip().split("\n"))  # a line feed starts no new message
        asa_sev = int(m.group("sev"))

        number = int(m.group("msgid")[-10:])
        activity_id, status = self._outcome(number, text)
        src, dst = self._endpoints(number, text)

        time_ms = self._time_ms(meta)
        severity_id = _ASA_SEV_MAP.get(asa_sev, SEV_INFO)

        event = self.base_event(
            class_uid=_CLASS,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=time_ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(meta),
            status=status,
            message=text,
            meta=meta,
            sector=self.resolve_sector(meta),
        )

        peer_ip = valid_ip(meta.get("ip"))
        if src is not None:
            event["src_endpoint"] = src
        elif peer_ip:
            event["src_endpoint"] = {"ip": peer_ip}
        if dst is not None:
            event["dst_endpoint"] = dst

        return event

    @staticmethod
    def _outcome(number: int, text: str) -> tuple[int, str]:
        """(activity_id, status), from the message number or from the place where that message prints it."""
        if number in _DENIED:
            return _DENY
        if number in _ACCEPTED:
            return _ACCEPT
        if number in _PRINTED:
            m = _PRINTED[number](text)
            return _UNKNOWN if m is None else _DENY if m["denied"] else _ACCEPT
        if number == 302014:
            m = _TEARDOWN.match(text)
            found = {m["denied"] is not None} if m else {r["denied"] is not None for r in _ANY_REASON.finditer(text)}
            return _UNKNOWN if len(found) != 1 else _DENY if found.pop() else _ACCEPT
        # any other number: only a denial in its first word counts, which is the firewall's own
        return _DENY if _FIRST_WORD.match(text) else _UNKNOWN

    @classmethod
    def _endpoints(cls, number: int, text: str) -> tuple[Optional[dict], Optional[dict]]:
        """Source and destination, from the places where this message number has them."""
        if number in _ADDRESSES_LAST:
            m = _LAST.match(text.rstrip(" \t\r."))
            if m is None:
                return None, None
            return cls._endpoint(m["ip"], m["port"]), cls._endpoint(m["dst_ip"], m["dst_port"])
        if number not in _ADDRESSES:
            return None, None
        sm = _SRC.search(text)
        if sm is not None and _EARLIER.search(text, 0, sm.start()):
            sm = None  # what follows an unreadable address can be a user name
        if sm is None:
            dm = _DST.search(text) if len(_TO.findall(text)) == 1 else None
        else:
            dm = cls._destination(number, text[sm.end():])
        return (cls._endpoint(sm["ip"], sm["port"]) if sm else None,
                cls._endpoint(dm["ip"], dm["port"]) if dm else None)

    @staticmethod
    def _destination(number: int, text: str) -> Optional[re.Match]:
        """The destination in ``text``, which starts right behind the source address."""
        to = _TO_NEXT.match(text) or (_TO_BEHIND_TRANSLATED.match(text) if number in _TRANSLATED else None)
        if to is None and text.lstrip().startswith("("):
            # a user: taken only when the place is certain
            places = list(_TO_BEHIND_USER.finditer(text))
            to = places[0] if len(places) == 1 else None
        elif to is None and len(_TO.findall(text)) == 1:
            return _DST.search(text)
        return _AT.match(text, to.end()) if to else None

    @staticmethod
    def _endpoint(ip: str, port: str) -> Optional[dict]:
        if not _IPV4_FULL.match(ip):
            return None
        endpoint: dict = {"ip": ip}
        number = valid_port(int(port))
        if number is not None:
            endpoint["port"] = number
        return endpoint

    @staticmethod
    def _time_ms(meta: dict) -> int:
        # FIX 15: route through to_epoch_ms (FILETIME / ISO / epoch handling).
        parsed = to_epoch_ms(meta.get("received_at"))
        return parsed if parsed is not None else int(time.time() * 1000)

    @staticmethod
    def _logged_time(meta: dict) -> Optional[int]:
        return to_epoch_ms(meta.get("received_at"))
