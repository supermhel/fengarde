"""Siemens RUGGEDCOM ROS (Rugged Operating System, the switch firmware) security syslog parser -> OCSF.

Sources (both public on Siemens Industry Online Support; neither document is in this repository):

* "RUGGEDCOM ROS v5.5 Configuration Manual, For RSG2488", edition 10/2020, document C79000-G8976-1472-01
  (SIOS entry 109737237). Section 1.3 "Logged Security Events" lists, per event category, the message template
  ROS writes, with facility and severity. Section 4.6.4 "Managing Remote Logging" says the remote syslog client
  uses RFC 3164 over UDP (port 514 by default) and maps every message onto ONE facility the operator picks
  (USER, LOCAL0..LOCAL7; default LOCAL7, while the 1.3 table lists local0).
* "RUGGEDCOM ROS v5.2 User Guide, For RSG908C", 06/2018, RC1390-EN-01 (SIOS entry 109757205), section
  "Security Alarms for Login Authentication": successful and failed logins are logged for every access path
  (SSH, Web, Console, Telnet, RSH); a logout only for SSH, Telnet and Console; 10 failures in 5 minutes lock the
  service for an hour (all three are configurable).

The regular expressions below are this project's own, written from those templates; no table or text of either
document is reproduced. Every test line is synthetic (documentation addresses, made-up users and hostnames). No
line in this repository was captured from a real ROS device, so what is proven is "the parser reads lines shaped
like the documented templates", not "the parser reads every firmware's real output".

What the documents leave open, and how this parser reads it:

* The templates start with ``{date} {time} LEVEL {temperature}`` (the level word is INFO, WARN, NOTE or ERRO; the
  temperature is printed like ``37C``). The documents print no concrete date or time, and do not say whether the
  remote syslog line repeats this prefix after the RFC 3164 header. The prefix is therefore optional here, and
  when present its date must be a numeric date (``2026-12-15``, ``15/12/2026``, ...) and its time ``hh:mm:ss``.
* The Console templates carry no address and every network-protocol template carries one; a line that breaks
  that pairing is not read as a template (``None``).
* The table's own typesetting is not uniform (a missing closing quote around a user name, ``loggd out``, user names
  with and without quotes). The parser accepts those variants and nothing wider: the address is bare or in
  balanced parentheses, and an unspecified address (``0.0.0.0``, ``::``) is refused. The documents print no
  program tag, so none is stripped: ``app[42]: Failed SSH user ...`` from another product is not read as ROS.
* Some forms are inferred, not printed: the table shows the password and user-name lines for the Admin and Guest
  accounts, with a network protocol; the Operator account (the Passwords form has Admin, Operator and Guest
  fields) and the Console form (no address, like every other Console template) are read the same way. The
  public-key logon's ``{role}`` is read as one of the three access levels.
* The account-delete template prints ``new:-`` at a line break, so the dash may be a hyphenation artefact:
  ``new: - MODIFIED.``, ``new:- MODIFIED.`` and ``new:MODIFIED.`` all read as an emptied user name.
* The port-security templates print ``port 1`` where the port goes and ``{VLAN ID}`` for the VLAN: both are read as
  plain numbers. The success template prints ``{protocol}``; only ``802.1X`` is read, the word the failure template
  and the success entry's condition name. A port or VLAN written any other way (``1/1``, ``VLAN 5``) is not read.

Covered (everything else returns ``None``, so WS-2 dead-letters it instead of guessing):

    Console user '<u>' logged in with <level> level              -> 3002 Authentication, 1 Logon
    <proto> user '<u>' logged in with <level> level <ip>         -> 3002/1 (network)
    <proto> user <u> (pub id <n> fingerprint:<f>) logged in with <level> access <ip>
                                                                  -> 3002/1 (key / certificate logon)
    Failed Console user '<u>' login attempt                      -> 3002/4 Failure
    Failed <proto> user '<u>' login attempt <ip>                 -> 3002/4 (network)
    Console user '<u>', cmd: Logged out                          -> 3002/2 Logoff (manual or timed out; the
                                                                     session-locked-after-inactivity entry is
                                                                     printed with this same text, so it maps
                                                                     here too)
    <proto> user '<u>' (<ip>), cmd: Logged out                   -> 3002/2 (network)
    <proto> user '<u>' logged out (IP:<ip>).                     -> 3002/2 (remote session timed out)
    <proto> user '<u>' (<ip>) Passwords <Admin|Operator|Guest> Password - MODIFIED.
                                                                  -> 3003 Account Change, 3 Password Change
    <proto> user <u> <ip>, Passwords <Level> Username, old: <old>, new: - MODIFIED.
                                                                  -> 3003/4 Delete (the account name was emptied)
    802.1X port <n> authorized addr <mac>, <vlan>                -> 3002/1 Logon (a device admitted on a port)
    802.1X port <n> auth failed, addr <mac>, <vlan>              -> 3002/4 Failure

    Excessive failed <proto> access/login attempts, service locked.
                                                                  -> 3002/99 Other, activity_name Lockout
    Configuration changed                                         -> 5019 Device Config State Change, 1 Log

The lockout line locks a login service, not an account, and names neither account nor address. ``Configuration
changed`` says neither who changed what; the event carries ``device`` and no ``dst_endpoint``.

The two port-security events name no account: the client is ``src_endpoint.mac``, the port and VLAN are
``unmapped.siemens.switch_port`` and ``vlan``, and ``unmapped.siemens.event`` (``port_authorized`` /
``port_auth_failed``) tells a rule they are not an account logon (``ot_netdevice_failed_logon_burst`` leaves
``port_auth_failed`` out).

``<level>`` is one of ROS's three access levels (admin, operator, guest) and is kept in
``unmapped.siemens.access_level``. ROS keeps one account per access level (the Passwords form's Admin, Operator
and Guest user names); for the two account events the changed account is named by its level in
``unmapped.siemens.account_level``, and, for the delete, by its old user name in ``unmapped.target_user``.

Deliberately not mapped (``None``):

* ``'<level>' level password changed``: written next to the ``Passwords ... Password - MODIFIED`` line for the same
  change but carries no acting user; mapping both would count one change twice.
* A user name renamed to a non-empty value (``new: <name>``): no Account Change activity in
  contracts/ocsf-classes.md fits a rename.
* ``Secure port <n> learned addr <mac>, <vlan>``: the manual writes it next to the ``authorized addr`` line for the
  same admission; mapping both would count one device twice.
* Other configuration lines (``... - MODIFIED`` on a setting, factory defaults): the manual documents them, but
  their exact wording is not recorded in this repository, so only ``Configuration changed`` is read.
* ``closing connection``, RADIUS unreachable, ``clearlogs``, firmware-signature failures and backups: no class in
  the table fits them without stretching it.
  Path to yes for each of these: an owner decision on the class table, then the mapping with its own test.

RFC 5424 headers (``rfc5424.read_header``): the documents describe RFC 3164 only, so such a line is what a relay
that re-frames the device's message would send. MSG is read with the templates above, HOSTNAME and the facility come
from the header, and APP-NAME must be nil: ROS prints no program tag, so a named program is another product's line.
Not read: an APP-NAME a relay filled in, and an RFC 3164 header left inside MSG. Tested with synthetic lines only,
with no device and no relay.

Device identity: the syslog header's HOSTNAME (or ``meta.host``) is written to ``unmapped.siemens.device`` (the same key the
siemens_netsyslog parser writes, with ``family = "ruggedcom_ros"``) and to ``dst_endpoint`` (the device is the
target of the logon). Event time: the date of the RFC 3164 or RFC 5424 header (``line_time``), else
``meta.received_at``. The form of the ``{date}`` in ROS's own prefix is not documented, so ``03/04/2026`` is never
read; a prefix that starts with the year (``2026-12-15 10:00:00``) is, when it stands where the header's date would.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Optional

from .base import Parser, SEV_HIGH, SEV_INFO, SEV_MEDIUM, device_object
from .rfc5424 import read_header
from .line_time import LineTime, header_stamp, line_time, mark
from .timeutil import to_epoch_ms
from shared.ip_utils import canonical_mac
from shared.ocsf import valid_ip

_AUTH = 3002
_ACCT = 3003
_CONFIG = 5019

# A real syslog line is short; a multi-kilobyte line is not one of these templates. The cap keeps every regex
# below linear in practice (the lazy account groups are additionally bounded).
_MAX_LINE = 4096

_PRI = re.compile(r"<(?P<pri>\d{1,3})>")
_RFC3164 = re.compile(
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<rest>.*)", re.S)

# ROS's own prefix inside the message: {date} {time} LEVEL {temperature}. Every part is optional (see the module
# docstring); the documents run some parts together without a space ("{time}WARN", "INFO{temperature}").
_LOCAL_PREFIX = re.compile(
    r"(?:(?P<date>\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4})\s+(?P<time>\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)\s*)?"
    r"(?:(?P<level>INFO|WARN|NOTE|ERRO)(?![A-Za-z_])\s*)?"
    r"(?:(?P<temp>-?\d{1,3}C)\s*)?")

_IP = r"[0-9A-Fa-f:.]{2,45}"
_PROTO = r"(?P<proto>[A-Za-z][A-Za-z0-9.+-]{0,15})"
# a quoted account: the only client-chosen value in these lines. Every template is anchored at its end and the
# fields after the account are quote-free, so a forged "' login attempt 198.51.100.9" typed into the name stays
# in the name (the lazy group grows until the REAL trailing fields match).
_QUSER = r"'(?P<user>[^\r\n]{1,128}?)'"
_LEVEL = r"(?P<level>admin|operator|guest)"
_ACCT_LEVEL = r"(?P<acct>Admin|Operator|Guest)"

_I = re.IGNORECASE
_LOGON = re.compile(_PROTO + r"\s+user\s+" + _QUSER + r"\s+logged in with\s+" + _LEVEL + r"\s+level"
                    + r"(?:\s+(?P<lp>\()?(?P<ip>" + _IP + r")(?P<rp>\))?)?\s*\.?", _I)
_LOGON_KEY = re.compile(_PROTO + r"\s+user\s+(?P<user>[^\s'()]{1,128})\s+\(pub id\s+(?P<keyid>\d{1,5})\s+"
                        r"fingerprint:\s*(?P<fp>[^\s()]{1,160})\)\s+logged in with\s+" + _LEVEL + r"\s+access"
                        + r"(?:\s+(?P<lp>\()?(?P<ip>" + _IP + r")(?P<rp>\))?)?\s*\.?", _I)
_FAILED = re.compile(r"Failed\s+" + _PROTO + r"\s+user\s+" + _QUSER + r"\s+login attempt"
                     + r"(?:\s+(?P<lp>\()?(?P<ip>" + _IP + r")(?P<rp>\))?)?\s*\.?", _I)
# "console user 'u', cmd: Logged out" -- the table also prints it with the closing quote missing, and (as its
# session-locked-after-inactivity example) with a space before the comma; the network form carries "(ip)" (once
# without parentheses) and once reads "loggd out". The name must end on a non-blank character: with the closing
# quote optional, a name allowed to end in a blank gives the lazy group 128 stop points inside a long blank run,
# each rescanning the run (PR #326 review r2, about 0.1 s per 4 KB line).
_LOGOFF_CMD = re.compile(_PROTO + r"\s+user\s+'(?P<user>[^\r\n']{0,127}?[^\s'])'?"
                         + r"(?:\s+(?P<lp>\()?(?P<ip>" + _IP + r")(?P<rp>\))?)?\s*,\s*cmd:\s*(?:logged|loggd)\s+out\s*\.?", _I)
_LOGOFF_TIMEOUT = re.compile(_PROTO + r"\s+user\s+" + _QUSER + r"\s+logged out"
                             + r"(?:\s+\(IP:\s*(?P<ip>" + _IP + r")\))?\s*\.?", _I)
_PASSWORD = re.compile(_PROTO + r"\s+user\s+(?:" + _QUSER + r"|(?P<user_bare>[^\s'(),]{1,128}))"
                       + r"(?:\s+(?P<lp>\()?(?P<ip>" + _IP + r")(?P<rp>\))?)?\s*(?:,\s*)?Passwords\s+" + _ACCT_LEVEL
                       + r"\s+Password\s*-\s*MODIFIED\s*\.?", _I)
_USERNAME = re.compile(_PROTO + r"\s+user\s+(?:" + _QUSER + r"|(?P<user_bare>[^\s'(),]{1,128}))"
                       + r"(?:\s+(?P<lp>\()?(?P<ip>" + _IP + r")(?P<rp>\))?)?\s*(?:,\s*)?Passwords\s+" + _ACCT_LEVEL
                       + r"\s+Username\s*,\s*old:\s*(?P<old>[^\s,]{0,128}),\s*new:"
                       # the new name, when there is one, cannot start with the dash of " - MODIFIED"; keeping it in an
                       # optional group leaves no two blank runs side by side (PR #326 review: no quadratic backtracking)
                       + r"(?:[ \t]*(?P<new>[^\s,-][^\s,]{0,127}))?\s*(?:-\s*)?MODIFIED\s*\.?", _I)

# 802.1X port security: no account and no address, the client is a MAC on a switch port (module docstring).
_PORT_HEAD = r"802\.1X\s+port\s+(?P<port>\d{1,3})\s+"
_PORT_TAIL = (r"\s+addr\s+(?P<mac>[0-9A-Fa-f]{2}(?P<sep>[:-])[0-9A-Fa-f]{2}(?:(?P=sep)[0-9A-Fa-f]{2}){4})"
              r"\s*,\s*(?P<vlan>\d{1,4})\s*\.?")
_PORT_AUTHORIZED = re.compile(_PORT_HEAD + "authorized" + _PORT_TAIL, _I)
_PORT_FAILED = re.compile(_PORT_HEAD + r"auth\s+failed\s*," + _PORT_TAIL, _I)


# The two device-state sentences. Neither names an account or an address.
_LOCKED = re.compile(r"Excessive\s+failed\s+" + _PROTO
                     + r"\s+access/login attempts\s*,\s*service locked\s*\.?", _I)
_CONFIG_CHANGED = re.compile(r"Configuration\s+changed\s*\.?", _I)


class RuggedcomRosParser(Parser):
    SOURCE_TYPE = "ruggedcom_ros"
    TEXT_LINE = True
    SECTOR = "common"
    ORIGINAL_FORMAT = "syslog"
    PRODUCT = {"name": "RUGGEDCOM ROS", "vendor_name": "Siemens"}

    def parse(self, raw: dict) -> Optional[dict]:
        line = raw.get("raw")
        if not isinstance(line, str) or not line.strip() or len(line) > _MAX_LINE:
            return None
        meta = raw.get("meta") or {}
        meta_host = meta.get("host")
        meta_host = meta_host.strip()[:255] if isinstance(meta_host, str) and meta_host.strip() else None

        facility, candidates = _frame(line)
        for host, body in candidates:
            hit = _classify(body)
            if hit is not None:
                return self._build(hit, facility, host or meta_host, meta, line_time([header_stamp(line)], meta))
        return None

    def _build(self, hit: dict, facility: Optional[int], host: Optional[str], meta: dict,
               when: LineTime) -> Optional[dict]:
        user = hit["user"].strip() if "user" in hit else None  # port and device-state templates name none
        if user == "":
            return None  # an account event with no account is not one of these templates
        src_ip = valid_ip(hit["ip"]) if hit.get("ip") else None
        if hit.get("ip") and (src_ip is None or ipaddress.ip_address(src_ip).is_unspecified):
            # the address slot holds something that is not a usable source address (or "::"/"0.0.0.0"): not the
            # documented template
            return None

        event = mark(self.base_event(
            class_uid=hit["class_uid"],
            activity_id=hit["activity_id"],
            severity_id=hit["severity_id"],
            time_ms=when.ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=to_epoch_ms(meta.get("received_at")),
            status=hit["status"],
            message=_message(hit, user, src_ip, host),
            meta=meta,
            sector=self.resolve_sector(meta),
        ), when)

        siemens: dict = {"family": "ruggedcom_ros", "event": hit["event"]}
        if host:
            siemens["device"] = host
        if facility is not None:
            siemens["facility"] = facility
        for key in ("protocol", "interface", "access_level", "account_level", "ros_level", "key_id",
                    "key_fingerprint", "switch_port", "vlan"):
            if hit.get(key):
                siemens[key] = hit[key]
        event["unmapped"] = {"siemens": siemens}
        if hit.get("activity_name"):
            event["activity_name"] = hit["activity_name"]
        if hit.get("target"):
            event["unmapped"]["target_user"] = {"name": hit["target"]}

        if src_ip:
            event["src_endpoint"] = {"ip": src_ip}
        elif hit.get("mac"):
            event["src_endpoint"] = {"mac": hit["mac"]}
        if hit["class_uid"] == _CONFIG:
            # OCSF 5019 requires device and has no destination: the line's host, else the sender's address
            name = host or valid_ip(meta.get("ip"))
            if name:
                event["device"] = device_object(name)
        elif host:
            dev_ip = valid_ip(host)
            event["dst_endpoint"] = {"ip": dev_ip} if dev_ip else {"hostname": host}
        if user:
            event["actor"] = {"user": {"name": user}}
        return event


# ---- framing ------------------------------------------------------------------------------------

def _frame(line: str):
    """(facility, [(hostname, message), ...]). After an RFC 3164 timestamp the next token is the HOSTNAME;
    without one the hostname position is ambiguous ("sw1 SSH user ..." vs "SSH user ..."), so both readings are
    offered, the header-less one last. An RFC 5424 header names both, so it gives one reading, or none when it
    names a program. Each message is matched against fully anchored templates only."""
    five = read_header(line)
    if five is not None:
        return five.facility, [(five.host, five.msg.strip())] if five.app is None else []
    text = line.strip()
    facility = None
    m = _PRI.match(text)
    if m:
        pri = int(m.group("pri"))
        if pri <= 191:
            facility = pri >> 3
        text = text[m.end():].lstrip()
    m3 = _RFC3164.fullmatch(text)
    if m3:
        text = m3.group("rest").strip()
    host, _, msg = text.partition(" ")
    candidates: list[tuple[Optional[str], str]] = []
    # a token that is wholly part of ROS's own prefix (INFO, WARN, 37C, INFO37C) is not a HOSTNAME: without one,
    # the device falls back to meta.host instead of becoming "INFO" (PR #326 review r2)
    if (msg and not host.endswith(":") and 0 < len(host) <= 255 and host != "-"
            and not _LOCAL_PREFIX.fullmatch(host)):
        candidates.append((host, msg.strip()))
    candidates.append((None, text))
    return facility, candidates


# ---- classification -----------------------------------------------------------------------------

def _classify(body: str) -> Optional[dict]:
    pm = _LOCAL_PREFIX.match(body)
    rest = body[pm.end():].strip() if pm else body.strip()
    ros_level = pm.group("level") if pm else None
    if not rest:
        return None

    hit = _match_port(rest) or _match_state(rest)
    if hit is None:
        hit = _match(rest)
        if hit is None:
            return None
        # The user templates carry the source address exactly when the user came in over the network: the Console
        # forms have none, every protocol form has one. A line that breaks this pairing is not a template.
        if (hit.get("interface") == "Console") != (not hit.get("ip")):
            return None
    if ros_level:
        hit["ros_level"] = ros_level
    return hit


def _endpoint_fields(proto: str) -> dict:
    # "Console" is the local serial interface; every other word is the network protocol the user came in over
    if proto.lower() == "console":
        return {"interface": "Console"}
    return {"protocol": proto}


def _fullmatch(rx: re.Pattern, rest: str) -> Optional[re.Match]:
    """fullmatch, refusing an address with one parenthesis but not the other ("(192.0.2.1" or "192.0.2.1)")."""
    m = rx.fullmatch(rest)
    if m is not None and "lp" in rx.groupindex and (m.group("lp") is None) != (m.group("rp") is None):
        return None
    return m


def _match_port(rest: str) -> Optional[dict]:
    m = _PORT_FAILED.fullmatch(rest)
    if m:
        event, activity_id, status, severity = "port_auth_failed", 4, "Failure", SEV_MEDIUM
    else:
        m = _PORT_AUTHORIZED.fullmatch(rest)
        if not m:
            return None
        event, activity_id, status, severity = "port_authorized", 1, "Success", SEV_INFO
    return {"event": event, "class_uid": _AUTH, "activity_id": activity_id, "status": status,
            "severity_id": severity, "protocol": "802.1X", "switch_port": m.group("port"), "vlan": m.group("vlan"),
            "mac": canonical_mac(m.group("mac"))}


def _match_state(rest: str) -> Optional[dict]:
    m = _LOCKED.fullmatch(rest)
    if m:
        return {"event": "service_locked", "class_uid": _AUTH, "activity_id": 99, "activity_name": "Lockout",
                "status": "Failure", "severity_id": SEV_HIGH, **_endpoint_fields(m.group("proto"))}
    if _CONFIG_CHANGED.fullmatch(rest):
        return {"event": "configuration_changed", "class_uid": _CONFIG, "activity_id": 1, "activity_name": "Log",
                "status": "Success", "severity_id": SEV_MEDIUM}
    return None


def _match(rest: str) -> Optional[dict]:
    m = _fullmatch(_FAILED, rest)
    if m:
        local = m.group("proto").lower() == "console"
        return {"event": "logon_failed_local" if local else "logon_failed_network", "class_uid": _AUTH,
                "activity_id": 4, "status": "Failure", "severity_id": SEV_HIGH, "user": m.group("user"),
                "ip": m.group("ip"), **_endpoint_fields(m.group("proto"))}
    m = _fullmatch(_LOGON, rest)
    if m:
        local = m.group("proto").lower() == "console"
        return {"event": "logon_local" if local else "logon_network", "class_uid": _AUTH, "activity_id": 1,
                "status": "Success", "severity_id": SEV_INFO, "user": m.group("user"), "ip": m.group("ip"),
                "access_level": m.group("level").lower(), **_endpoint_fields(m.group("proto"))}
    m = _fullmatch(_LOGON_KEY, rest)
    if m:
        return {"event": "logon_public_key", "class_uid": _AUTH, "activity_id": 1, "status": "Success",
                "severity_id": SEV_INFO, "user": m.group("user"), "ip": m.group("ip"),
                "access_level": m.group("level").lower(), "key_id": m.group("keyid"),
                "key_fingerprint": m.group("fp"), **_endpoint_fields(m.group("proto"))}
    m = _fullmatch(_LOGOFF_CMD, rest)
    if m:
        local = m.group("proto").lower() == "console"
        return {"event": "logoff_local" if local else "logoff_network", "class_uid": _AUTH, "activity_id": 2,
                "status": "Success", "severity_id": SEV_INFO, "user": m.group("user"), "ip": m.group("ip"),
                **_endpoint_fields(m.group("proto"))}
    m = _fullmatch(_LOGOFF_TIMEOUT, rest)
    if m:
        return {"event": "logoff_remote_timeout", "class_uid": _AUTH, "activity_id": 2, "status": "Success",
                "severity_id": SEV_INFO, "user": m.group("user"), "ip": m.group("ip"),
                **_endpoint_fields(m.group("proto"))}
    m = _fullmatch(_PASSWORD, rest)
    if m:
        return {"event": "password_changed", "class_uid": _ACCT, "activity_id": 3, "status": "Success",
                "severity_id": SEV_MEDIUM, "user": m.group("user") or m.group("user_bare"), "ip": m.group("ip"),
                "account_level": m.group("acct").lower(), **_endpoint_fields(m.group("proto"))}
    m = _fullmatch(_USERNAME, rest)
    if m:
        if m.group("new") or not m.group("old"):
            return None  # a rename (or an empty old name): no Account Change activity fits, see the docstring
        return {"event": "account_deleted", "class_uid": _ACCT, "activity_id": 4, "status": "Success",
                "severity_id": SEV_MEDIUM, "user": m.group("user") or m.group("user_bare"), "ip": m.group("ip"),
                "account_level": m.group("acct").lower(), "target": m.group("old"),
                **_endpoint_fields(m.group("proto"))}
    return None


def _message(hit: dict, user: Optional[str], src_ip: Optional[str], host: Optional[str]) -> str:
    parts = ["RUGGEDCOM ROS " + hit["event"].replace("_", " ")]
    if user:
        parts.append(f"user {user}")
    if hit.get("mac"):
        parts.append(f"{hit['mac']} port {hit['switch_port']} vlan {hit['vlan']}")
    if hit.get("target"):
        parts.append(f"target {hit['target']}")
    if src_ip:
        parts.append(f"from {src_ip}")
    if host:
        parts.append(f"on {host}")
    return " ".join(parts)
