"""Which program wrote a syslog line (shared by the content sniff and the sshd parser; not a parser itself).

A line may contain any text in its message, so a product marker (``sshd[7]:``, ``%ASA-4-106023:``, dnsmasq's
``query[A]``) says what the line is only where the writing program puts its tag: at the start of the line or right
after the syslog header. :func:`tag_places` returns those places, outermost first; a caller matches its own marker at
the start of a place and never searches further on.

A header is an optional PRI and an optional timestamp with an optional host (RFC 3164, also with an ISO 8601
timestamp or the forms of journalctl and logread), a host directly in front of a tag, or a complete RFC 5424 header,
whose APP-NAME names the program. A second header directly behind the first one is what a relay leaves when it puts
its own in front. A program tag ends the search, because what follows is that program's message, except for the tags
that say "this line is somebody else's" (:func:`_forwards`): a log forwarder's, and the container name that the
Docker recipes write (docs/guides/shipping/docker.md).

Limits. The header is the sender's claim. A container's name says nothing about the program inside, so the start of
a container's line counts as a tag place, and so does the start of a message that has no program tag at all.

The input is untrusted: at most ``_MAX_HEADERS`` headers are read, every pattern is anchored and every repetition in
it is bounded, so the cost is linear in the line length.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple, Optional

from .rfc5424 import read_header

#: A sender's header, a relay's and a forwarder's or container's around them; real chains are shorter.
_MAX_HEADERS = 4

# Zone abbreviations, not "any capitals": the next word may be a host in capitals with an untagged message behind it.
_ZONE = (
    r"(?:\s(?:UTC|GMT|CES?T|MES?Z|WES?T|EES?T|BST|IST|MSK|TRT|SAST|[ECMPAN][SD]T|AK[SD]T|HST|BRT|ART|CLS?T|COT|PET|JST|KST"
    r"|HKT|SGT|PKT|WIB|A[EC][SD]T|AWST|NZ[SD]T|[+-][0-9]{2}(?::?[0-9]{2})?)(?=[\s:]))?")


def _stamp(month: str, weekday: str, year_first: str = "") -> str:
    """The forms of a timestamp: RFC 3164, ISO 8601, and what journalctl, logread and date(1) make of them (weekday
    in front, day before month, zone or year behind the time). ``year_first``: "2026 Dec 24 10:00:00"."""
    return (
        r"(?:(?:" + weekday + r")[.,]{0,2}\s{1,16})?"
        r"(?:" + year_first + r"(?:(?:" + month + r")\.?\s{1,16}[0-9]{1,2}|[0-9]{1,2}\.?\s{1,16}(?:" + month + r")\.?)"
        r"\s{1,16}(?:[0-9]{4}\s{1,16})?|[0-9]{4}-[0-9]{2}-[0-9]{2}[T ])"
        r"[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]{1,9})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?"
        + _ZONE + r"(?:\s[0-9]{4}(?=\s))?")


# English and German months. A German weekday is read at the start of the line only (below).
_STAMP = "(?:" + _stamp("Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|M[äa]rz|Mär|Mrz|Mai|Juni|Juli|Sept|Okt|Dez",
                        "Mon|Tue|Wed|Thu|Fri|Sat|Sun") + ")"
# journalctl writes the names in the system's language. Read only at the start of the line: some are ordinary words
# ("set", "do"), and further on they could be the first word of a message. English, German, French, Spanish, Italian,
# Portuguese, Dutch, Polish, Swedish, Danish; for any other language, declare the source type.
_LOCAL_STAMP = "(?:" + _stamp(
    "(?i:janv|jan|ene|gen|sty|f[ée]vr|feb|fev|lut|mars|m[äa]rz|m[äa]r|mrz|mrt|avril|avr|apr|abr|kwi|mai|may|mag|mei|maj|juin|juni|jun"
    "|giu|cze|juil|juli|jul|lug|lip|ao[ûu]t|aug|ago|sie|sept|sep|set|wrz|oct|okt|ott|out|pa[źz]|nov|lis|d[ée]c|dez|dic|gru)",
    "(?i:mon|tue|wed|thu|fri|sat|sun|mo|di|mi|do|fr|sa|so|lun|mar|mer|jeu|ven|sam|dim|mi[ée]|jue|vie|s[áa]b|dom|gio"
    "|seg|ter|qua|qui|sex|ma|wo|vr|za|zo|pon|pn|wt|[śs]r|czw|pt|sob|nie|m[åa]n|tis|tir|ons|tor|fre|l[öø]r|s[öø]n)",
    r"(?:20[0-9]{2}\s{1,16})?") + ")"
# The facility and severity in words that AIX, BusyBox and FreeBSD (verbose) write beside the host.
_LEVEL = (
    r"(?:<?(?:(?:kern|user|mail|daemon|auth|security|syslog|lpr|news|uucp|cron|authpriv|ftp|local[0-7])[|]?){1,4}"
    r"[.:](?:emerg|alert|crit|err|error|warn|warning|notice|info|debug)>?\s{1,16})?")
# A host never ends in a colon: that is a tag. Two exceptions: AIX names the origin of a forwarded line in words, and
# a Cisco ASA may put a colon behind its device name ("dev01: %ASA-...", "dev01 : %ASA-..."). A bare log level is no
# host either: "2026-12-24 10:00:00 ERROR <text>" is an application's own log format, without host and tag.
_HOST = (
    r"(?:(?!<[0-9]{1,3}>|(?i:trace|debug|info|notice|warn|warning|err|error|crit|critical|alert|emerg|fatal|severe)\s|"
    + _STAMP + r")"
    r"(?:(?:Message forwarded from [^\s:]{1,255}:|\[[0-9A-Fa-f.:]{2,64}\]|[^\s\[\]]{1,255}(?<!:))\s{1,16}"
    r"|[^\s:\[\]]{1,255}(?=\s?:\s{0,4}%ASA-)))?")
_TAG_FORM = r"[^\s:\[\]]{1,128}(?:\[[^\s\[\]]{0,32}\])?:"
# Without a timestamp the program tag comes first, or a host directly in front of a tag. That host must look like one
# (a digit, dot or hyphen in it): a plain word there is as likely the first word of a message. "<164>fw01: %ASA-" is
# read on facility local4 only, the ASA's default, because "fw01:" is otherwise any program's tag. Seconds since 1970
# may stand in front of the host.
_BARE_HOST = (
    r"(?:1[0-9]{9}(?:\.[0-9]{1,9})?\s{1,4})?"
    r"(?P<bare>(?=[^\s0-9.-]{0,255}[0-9.-])[\w.:%-]{1,255}(?<!:))\s{1,16}(?=" + _TAG_FORM + r"|%ASA-)"
    r"|(?<=<16[0-7]>)[\w.-]{1,255}(?=:\s{0,4}%ASA-)")


def _header(stamp: str) -> re.Pattern:
    """A relay may put no host behind its timestamp: then the next word starts the sender's header and is no host."""
    return re.compile(
        r"(?:<[0-9]{1,3}>\s{0,16})?(?::?(?P<stamp>" + stamp + r")(?=[\s:])\s{0,16}" + _LEVEL + r"(?P<host>" + _HOST + r")" + _LEVEL
        + r"|" + _BARE_HOST + r")?")


_FIRST_HEADER, _HEADER = _header(_LOCAL_STAMP), _header(_STAMP)
_RELAYED = re.compile(r"<[0-9]{1,3}>|:?" + _STAMP + r"[\s:]")
# the first "name[pid]:" of a line whose header is not recognised
_ANY_TAG = re.compile(r"(?<!\S)(?P<name>[^\s:\[\]]{1,128})\[[0-9]{1,10}\]:")
_TAG = re.compile(r"(?P<name>[^\s:\[\]]{1,128})(?P<pid>\[[^\s\[\]]{0,32}\])?:\s{0,16}")

#: Programs whose message is another program's whole line (docs/guides/shipping: Fluent Bit's syslog output).
_FORWARDERS = frozenset({"fluent-bit", "fluentbit", "fluentd", "td-agent", "td-agent-bit", "vector", "logstash",
                         "rsyslogd", "syslog-ng", "nxlog", "filebeat"})
_CONTAINER_ID = re.compile(r"[0-9A-Fa-f]{12}(?:[0-9A-Fa-f]{52})?")


class Place(NamedTuple):
    program: Optional[str]  # APP-NAME of an RFC 5424 header: ``text`` is that program's message
    text: str               # without a program: starts where a program tag stands, when the line has one
    stamp: Optional[str]    # the date text of the nearest header in front of ``text`` that has one, as sent


def _forwards(program: str, pid: bool, host: Optional[str]) -> bool:
    """Is the message behind this tag another program's line?

    The Docker recipes write ``<container id> <container name>: `` (Fluent Bit) or the container name twice (Vector),
    never with a pid; Docker's own syslog driver writes the container id as the program."""
    if program.lower() in _FORWARDERS or _CONTAINER_ID.fullmatch(program):
        return True
    return not pid and host is not None and (host == program or _CONTAINER_ID.fullmatch(host) is not None)


@lru_cache(maxsize=4)  # the sniff and the parser ask for the same line
def tag_places(line: str, through_any: bool = False) -> tuple[tuple[Place, ...], Optional[str]]:
    """``(places, writer)``: the texts of ``line`` at whose start a program tag counts, outermost first, and the
    program that the line names as its writer (None when it names none, or only forwarders).

    ``through_any`` also looks behind the tag of a program that is not a forwarder. That is for a line whose sender
    or operator already said which product it is."""
    text, writer = line.strip().removeprefix("\ufeff"), None
    places: list[Place] = []
    stamp: Optional[str] = None
    for n in range(_MAX_HEADERS):
        five = read_header(text)
        host: Optional[str]
        program: Optional[str]
        if five is not None:
            host, program, pid, text = five.host, five.app, True, five.msg.lstrip()
            stamp = five.timestamp or stamp
            headed = True
        else:
            header = (_HEADER if n else _FIRST_HEADER).match(text)  # matches at least the empty string
            headed = header is not None and header.end() > 0
            host, program, pid = None, None, False
            if header is not None:
                stamp = header.group("stamp") or stamp
                host = (header.group("host") or header.group("bare") or "").strip() or None
                text = text[header.end():]
        places.append(Place(program, text, stamp))
        if program is None:
            if headed and _RELAYED.match(text):
                continue  # a relay's header in front of the sender's (before the tag: "2026-12-24T10:" looks like one)
            tag = _TAG.match(text)
            if tag is None:
                break
            program, pid, text = tag.group("name"), tag.group("pid") is not None, text[tag.end():]
        if not _forwards(program, pid, host):
            writer = writer or program
            if not through_any:
                break
    return tuple(places), writer


def strip_line_end(text: str) -> str:
    """``text`` without the NUL or line end that some senders leave in, as such or as rsyslog's ``#015``."""
    for _ in range(4):
        text = text.rstrip("\x00 \t\r\n")
        for end in ("#000", "#012", "#015"):
            text = text.removesuffix(end)
    return text.rstrip()


def first_program(line: str, record: int) -> Optional[str]:
    """The program a line names in front of the record that starts at index ``record``: the writer, or, when the
    header is not recognised, the first ``name[pid]:`` before the record (inside it, that is text like any other).
    For a caller that refuses a line of another program; it is no ground to accept one."""
    writer = tag_places(line)[1]
    if writer is None:
        m = _ANY_TAG.search(line, 0, record)
        writer = m.group("name") if m else None
    return writer
