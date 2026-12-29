"""Linux SSH/PAM parser: sshd syslog -> OCSF Authentication (3002).

OpenSSH ``sshd`` is the most common interactive-auth source on Linux hosts and
the canonical brute-force target named by ``contracts/rules/common_bruteforce.yml``
("AD, LDAP, RADIUS, SSH"). This parser turns its syslog lines into OCSF
Authentication events so that rule fires on SSH exactly as it does on AD.

Activity_id mapping (Contract A / ocsf-classes.md):

    "Accepted password|publickey for ..."     -> activity_id 1 (Logon),   Success
    "session closed for user ..."             -> activity_id 2 (Logoff),  Success
    "Failed password ..." / "authentication   -> activity_id 4 (Failure), Failure
        failure" / "Invalid user ..."

Typical lines (``raw`` is the syslog string, ``meta`` may carry ip/received_at)::

    Jun 10 13:55:36 db01 sshd[2154]: Failed password for invalid user admin from 203.0.113.5 port 51000 ssh2
    Jun 10 13:55:40 db01 sshd[2160]: Accepted publickey for deploy from 10.0.0.6 port 50022 ssh2
    Jun 10 14:01:02 db01 sshd[2154]: pam_unix(sshd:session): session closed for user jdoe

RFC 5424 lines (``rfc5424.read_header``) carry the program in APP-NAME instead of a ``sshd[pid]:`` tag. With
APP ``sshd`` (or ``sshd-<x>``, with or without a path) MSG is the sshd message, after a syslog header and
tag if a relay left them at its start.
The structured data and the other header fields are never read as a tag or a message.

The tag counts only where the program that wrote the line puts it (``origin.tag_places``): sshd text inside another
program's message is not an sshd line. With an explicit ``source_type=linux_ssh`` the sender or operator vouches for the
product, so the tag may also start the message of any other program (a wrapper this project does not know), and a line
that names no program at all is searched for it. sshd text further inside a named program's message is still declined.

Syslog RFC3164 timestamps carry no year, so event time comes from
``meta.received_at`` when present (consistent with the Cisco ASA parser), falling
back to now.
"""
from __future__ import annotations

import re
import time
from typing import Optional, Sequence

from .base import Parser, SEV_HIGH, SEV_INFO
from .origin import Place, strip_line_end, tag_places
from .timeutil import to_epoch_ms
from shared.ocsf import valid_ip, valid_port

_CLASS = 3002  # Authentication

# The server-written tag. OpenSSH 9.8+ splits the daemon into ``sshd-session`` /
# ``sshd-auth`` (and some distros ship other ``sshd-<x>`` helpers), each optionally
# ``[pid]``-suffixed; a PAM line may also arrive WITHOUT any sshd tag
# (``pam_sss(sshd:auth): ...``, RFC 5424 forwarders), so ANY ``pam_<module>(sshd:``
# counts. The bounded ``{1,N}`` quantifiers keep the scan linear on adversarial runs
# such as ``pam_pam_pam_...``.
_SSHD = re.compile(r"sshd(?:-[a-z]{1,16})?(?:\[\d{1,10}\])?:|pam_\w{1,40}\(sshd:")

_SSHD_APP = re.compile(r"sshd(?:-[a-z]{1,16})?")
# the tag with the path that some syslog daemons keep (``/usr/sbin/sshd[7]:``)
_OWN_TAG = re.compile(r"(?:/(?:[\w.-]{1,64}/){0,8})?(?P<tag>" + _SSHD.pattern + r")")

# Solaris / illumos decorate the message: ``sshd[7]: [ID 800047 auth.info] Failed ...``.
_REPEATED = re.compile(r"message repeated \d{1,10} times: \[\s")
_SOLARIS_ID = re.compile(r"\[ID\s+\d+\s+\w+\.\w+\]\s*")

# IP token: hex, dots and colons only -> captures BOTH IPv4 (10.0.0.5) and IPv6
# (2001:db8::1). Captured loosely so a line with a malformed address still MATCHES
# (we keep the user + the fact of the login); the address is then validated with
# ipaddress in parse() and dropped if it isn't a real IP, rather than emitting an
# event that fails Contract A's endpoint pattern and gets dead-lettered.
_IPTOKEN = r"[0-9A-Fa-f:.]+"

# ---- grammar (F3 2026-10-02, rewritten after the ssh-differential review) -----------------
# The account name in these lines is text the CLIENT sent, and sshd echoes it verbatim in
# the MIDDLE of the line; the server writes the peer address and port AFTER it. So:
#   * the TAG is the one that stands in its own place, right after the syslog header (the
#     server-written tag always precedes client-chosen text) and the message KIND must be
#     the very start of the body after it -- never a phrase found somewhere inside it;
#   * the account is the text between the kind prefix and the real source, and the real
#     source of "Accepted" / "Failed" is the ``from <ip> port <N> ssh2`` that ends sshd's
#     fixed text (``_authenticated``); in the other messages it is the RIGHTMOST
#     ``from <ip>`` clause. Text of that form typed into the name stays in the name;
#   * PAM failures: ``rhost=`` precedes ``user=`` (the client-chosen, LAST field), so the
#     first ``user=`` starts the account (the whole remainder) and the source is the
#     ``rhost=`` BEFORE it.
# NO regex here backtracks on client-controlled text: each kind prefix is a short anchored
# regex, and everything after it is a linear scan (finditer / search / rfind). The previous
# ``(?P<user>.+) from <ip> ... \s*\Z`` forms were quadratic-to-cubic on whitespace runs
# (26-40 s for one 64 KB line).
#
# Residual ambiguity that no grammar can remove: a username that itself begins with
# ``invalid user `` is indistinguishable from the server's own marker.
_ACCEPTED = re.compile(r"Accepted\s+(?P<method>\S+)\s+for\s+")
# exactly the one blank the server writes before the name: a name of blanks only, or an empty one, leaves
# `` from <ip>`` behind it, and that is still a failed logon from that address
_FAILED = re.compile(r"Failed\s+(?P<method>\S+)\s+for\s(?P<unknown>invalid user\s)?")
_INVALID = re.compile(r"Invalid user\s")
# one candidate source clause; the optional ``%zone`` of an IPv6 link-local peer is
# consumed but kept out of the stored address. The address is a whole word: the ``f`` of a second ``from`` is not
# one, or a name that ends in ``from`` would hide the real clause. sshd writes UNKNOWN for a peer it cannot name.
_FROM = re.compile(r"\sfrom\s+(?P<ip>UNKNOWN|" + _IPTOKEN + r")(?![^\s%])(?:%\S*)?")
_PORT = re.compile(r"\s+port\s+(\d+)")
# the whole clause that ends the fixed part of an "Accepted" / "Failed" message, and a plain key behind it
_CLAUSE = re.compile(r"\sfrom\s(?P<ip>[^\s%]{1,255})(?:%\S{0,64})?\sport\s(?P<port>\d{1,5})\sssh2(?=:\s|$)")
_CERTIFICATE = re.compile(r":\s[A-Za-z0-9-]{1,32}-CERT\s")
_WITH_EXTRA = re.compile(r"publickey|hostbased|gssapi")
_ANY_EXTRA = re.compile(r":\s")
# auth_log() in OpenSSH's auth.c writes the account as %.100s; log.c then escapes it for syslog (``\303``, ``\t``),
# and rsyslog writes a control character that reaches it as such as ``#011``
_MAX_ACCOUNT = 100
_ESCAPED = re.compile(r"\\(?:[0-7]{3}|.)|#[0-7]{3}")
_KEY_END = re.compile(r":\s[A-Za-z0-9-]{1,32}\s(?:[A-Za-z0-9]{1,16}:)?[A-Za-z0-9+/=:]{16,128}")
# "IP-shaped": a digit next to a dot (IPv4, including 999.999.999.999) or two colons
# (IPv6). A hex WORD such as ``feed`` or ``a.b`` after a ``from`` is not a source clause.
_IPSHAPE = re.compile(r"\d\.|\.\d|:[^:]*:|UNKNOWN")


# FIX 7: the local _valid_ip() was replaced by shared.ocsf.valid_ip, which
# additionally collapses IPv4-mapped IPv6 ("::ffff:10.0.0.5") to its dotted-quad
# form ("10.0.0.5") so dual-stack auth events no longer fail Contract A's
# endpoint pattern and get dead-lettered downstream. (The ipaddress.ip_address
# it replaced accepted the mapped form but passed it through unnormalized.)
# "pam_unix(sshd:session): session closed|opened for user jdoe"
_SESSION = re.compile(
    r"pam_\w{1,40}\(sshd:session\):\s+session\s+(?P<state>opened|closed)\s+for user\s+"
)
# "pam_unix(sshd:auth): authentication failure; ... rhost=203.0.113.5  user=admin"
# "PAM 2 more authentication failures; ... rhost=203.0.113.5  user=root"
_PAM_FAIL = re.compile(
    r"(?:pam_\w{1,40}\(sshd:auth\):\s+authentication failure|PAM\s+\d+\s+more authentication failures?)"
)
# ``ruser=`` is not ``user=``; the lookbehind keeps it out.
_PAMUSER = re.compile(r"(?<!\S)user=")
# a whole word here too: with UseDNS the field is a host name, whose owner can start it with any address
_RHOST = re.compile(r"(?<!\S)rhost=(?P<ip>" + _IPTOKEN + r")(?![^\s%])(?:%\S*)?")


class LinuxSshParser(Parser):
    SOURCE_TYPE = "linux_ssh"
    TEXT_LINE = True
    SECTOR = "common"
    ORIGINAL_FORMAT = "syslog"
    PRODUCT = {"name": "OpenSSH", "vendor_name": "OpenBSD"}

    def parse(self, raw: dict) -> Optional[dict]:
        line = raw.get("raw")
        if not isinstance(line, str):
            return None
        meta = raw.get("meta") or {}

        declared = raw.get("source_type") == self.SOURCE_TYPE
        activity_id, status, severity_id, user, ip, port = self._classify(line, declared)
        if activity_id is None:
            return None  # an sshd line we don't model (e.g. "Connection closed")

        # FIX 7: valid_ip collapses ::ffff:10.0.0.5 -> 10.0.0.5 and returns the
        # normalized form; assign the result (not just test it).
        ip = valid_ip(ip)
        if not ip:
            ip = None  # malformed octet in the log line -> drop, fall back to meta.ip
        ip = ip or valid_ip(meta.get("ip"))
        verb = {1: "Logon", 2: "Logoff", 4: "Failed logon"}[activity_id]
        message = f"SSH {verb.lower()} for user {user or '?'}"
        if ip:
            message += f" from {ip}"

        event = self.base_event(
            class_uid=_CLASS,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=self._time_ms(meta),
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(meta),
            status=status,
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
        )

        if ip:
            sep: dict = {"ip": ip}
            if port is not None:
                sep["port"] = port
            event["src_endpoint"] = sep
        if user:
            event["actor"] = {"user": {"name": user}}

        return event

    # ---- classification ------------------------------------------------

    @staticmethod
    def _classify(line: str, declared: bool = False):
        """Return (activity_id, status, severity_id, user, ip, port) or Nones."""
        body = _body(line, declared)
        if body is None:
            return (None, None, None, None, None, None)

        for rx, activity_id, status, severity in (
            (_ACCEPTED, 1, "Success", SEV_INFO),
            (_FAILED, 4, "Failure", SEV_HIGH),
            (_INVALID, 4, "Failure", SEV_HIGH),
        ):
            m = rx.match(body)
            if m:
                rest = body[m.end():]
                fields = m.groupdict()
                parts = _authenticated(rest, not fields.get("unknown"), fields["method"]) if fields else None
                parts = parts or _account_and_source(rest)
                if parts:
                    return (activity_id, status, severity, *parts)

        if _PAM_FAIL.match(body):
            um = _PAMUSER.search(body)
            # the server writes rhost= BEFORE user=; only the account can carry client text
            rm = _RHOST.search(body, 0, um.start() if um else len(body))
            user = body[um.end():].strip() if um else ""
            return (4, "Failure", SEV_HIGH, user or None,
                    rm.group("ip") if rm else None, None)

        m = _SESSION.match(body)
        if m and m.group("state") == "closed":
            user = _session_account(body[m.end():])
            if user:
                return (2, "Success", SEV_INFO, user, None, None)
        # "session opened" is a low-signal duplicate of Accepted -> skip.

        return (None, None, None, None, None, None)

    @staticmethod
    def _time_ms(meta: dict) -> int:
        # FIX 15: route through to_epoch_ms so FILETIME / epoch-seconds / ISO
        # strings all normalize the same way (the old `int(ra*1000) if ra<1e12`
        # one-liner mishandled FILETIME < 1e12 daylight and ISO strings).
        parsed = to_epoch_ms(meta.get("received_at"))
        return parsed if parsed is not None else int(time.time() * 1000)

    @staticmethod
    def _logged_time(meta: dict) -> Optional[int]:
        return to_epoch_ms(meta.get("received_at"))


def _body(line: str, declared: bool) -> Optional[str]:
    """The sshd MESSAGE of a line that sshd wrote, or None. Everything the grammar matches is anchored to its start,
    so text inside a client-chosen account name is never read as a message kind."""
    places, _ = tag_places(line)
    body = sshd_message(places)
    if body is None and declared:
        places, writer = tag_places(line, through_any=True)
        body = sshd_message(places)
        if body is None and writer is None:
            # an unknown header and no program named: the leftmost tag, since the server's precedes client text
            rest = places[-1].text
            m = _SSHD.search(rest)
            body = _after_tag(rest, m.start(), m.end()) if m else None
    return body


def sshd_message(places: Sequence[Place]) -> Optional[str]:
    """The text after sshd's own tag in the first of ``places`` that has one (a bare ``pam_*(sshd:...)`` module tag
    is part of the message), minus an optional Solaris ``[ID n fac.lvl]`` decoration; None when sshd wrote none."""
    for place in places:
        if is_sshd_app(place.program):
            # MSG is the message, so a tag typed into the account name further on is not one; only the header and
            # tag that a relay left at its very start are skipped
            inner = sshd_message([p for p in tag_places(place.text)[0] if p.program is None])
            return inner if inner is not None else _undecorated(place.text)
        m = _OWN_TAG.match(place.text) if place.program is None else None
        if m:
            return _after_tag(place.text, m.start("tag"), m.end())
    return None


def _after_tag(text: str, start: int, end: int) -> str:
    body = text[start:] if text.startswith("pam_", start) else text[end:]
    return _undecorated(body.lstrip())


def _undecorated(body: str) -> str:
    """Without Solaris' message ID, a line end that the sender left in, sshd's ``[preauth]`` and rsyslog's
    ``message repeated N times: [ .. ]`` (read as one event)."""
    sid = _SOLARIS_ID.match(body)
    if sid:
        body = body[sid.end():]
    body = strip_line_end(strip_line_end(body).removesuffix("[preauth]"))
    repeated = _REPEATED.match(body)
    return body[repeated.end():-1].rstrip() if repeated and body.endswith("]") else body


def is_sshd_app(app: Optional[str]) -> bool:
    """Is this RFC 5424 APP-NAME sshd itself (``sshd``, ``sshd-<x>``, ``/usr/sbin/sshd``)?"""
    return app is not None and _SSHD_APP.fullmatch(app.rsplit("/", 1)[-1]) is not None


def _authenticated(rest: str, known: bool, method: str):
    """``<account> from <address> port <N> ssh2[: <extra>]`` -> (account, address, port), or None without that clause.

    sshd writes the clause once, but the client may repeat it in two places. One is ``extra``, the text behind it: the
    key ID of a certificate, the client's user and host name (hostbased), a principal (gssapi). The other is the
    account, if it does not exist on the server; an existing one (``known``) has a name that the client did not choose.
    So for an existing account the FIRST clause is sshd's, whatever follows. For another one:

    * Without a method that has ``extra`` (a password, for example) the LAST clause is sshd's. With one:
    * sshd writes at most 100 bytes of the account, so its clause starts within them. That also settles a message that
      was cut off (sshd writes at most 1023 bytes, a relay may cut earlier): the cut is far behind that point.
    * If the last such clause ends the message, or only a plain key follows, it is sshd's: behind an earlier one,
      ``extra`` would run on to the end.
    * Otherwise an earlier clause counts only if ``extra`` with client text follows it. If more than one is left,
      nothing tells them apart, and the logon is recorded without account and with the sender's address, as for any
      line that names no usable one."""
    if known:
        first = _CLAUSE.search(rest)
        clauses = [first] if first else []
    elif not _WITH_EXTRA.match(method):
        clauses = list(_CLAUSE.finditer(rest))[-1:]
    else:
        clauses = []
        for clause in _CLAUSE.finditer(rest):
            if clause.start() > 4 * _MAX_ACCOUNT:  # an escaped byte takes at most four characters
                break
            if len(_ESCAPED.sub("x", rest[:clause.start()])) <= _MAX_ACCOUNT:
                clauses.append(clause)
        if not clauses:
            return (None, None, None) if _CLAUSE.search(rest) else None
        last = clauses[-1]
        if last.end() == len(rest) or _KEY_END.fullmatch(rest, last.end()):
            clauses = [last]
        else:
            client_text = _CERTIFICATE if method.startswith("publickey") else _ANY_EXTRA
            clauses = [c for c in clauses if c is last or client_text.match(rest, c.end())]
            if len(clauses) > 1:
                return None, None, None
    if not clauses:
        return None
    clause = clauses[0]
    return rest[:clause.start()].strip() or None, clause.group("ip"), valid_port(_as_int(clause.group("port")))


def _account_and_source(rest: str):
    """``<account> from <ip>[%zone] [port N] ...`` -> (account, ip, port), or None.

    The real source is the RIGHTMOST IP-shaped ``from`` clause (the server writes it after
    the client-chosen account); non-IP words after it (``from feed``) are skipped. If that
    clause is IP-shaped but not a valid address (``999.999.999.999``), it still decides --
    parse() then drops the address -- so an earlier, forged, valid-looking clause can
    never take its place; the same holds for ``UNKNOWN``. Linear: one finditer pass, no backtracking on client text."""
    for c in reversed(list(_FROM.finditer(rest))):
        tok = c.group("ip")
        if not _IPSHAPE.search(tok):
            continue
        pm = _PORT.match(rest, c.end())
        # a blank name is what the client sent; the logon attempt is real without it
        return rest[:c.start()].strip() or None, tok, valid_port(_as_int(pm.group(1))) if pm else None
    return None


def _session_account(rest: str) -> str:
    """Account of a ``session closed for user <name>[(uid=N)] [by ...(uid=N)]`` line: cut a
    TRAILING ``by ...(uid=N)`` and ``(uid=N)`` with rfind (no lazy regex on client text)."""
    s = rest.strip()
    if s.endswith(")"):
        b = s.rfind(" by ")
        if b > 0 and "(uid=" in s[b:]:
            s = s[:b].rstrip()
    if s.endswith(")"):
        j = s.rfind("(uid=")
        if j > 0 and s[j + 5:-1].isdigit():
            s = s[:j].rstrip()
    return s


def _as_int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
