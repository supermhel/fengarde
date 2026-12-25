"""Siemens network-component syslog parser: SCALANCE and RUGGEDCOM RX1400 security events -> OCSF.

Source of the message vocabulary: Siemens Industry Online Support, entry 109805218, "Syslog Security
Events - SCALANCE & RUGGEDCOM Network components", V1.0, 12/2021. That document lists, per IEC 62443-3-3
requirement, the message templates the devices write. The regular expressions below are this project's
own, written from those templates; no table or text of the document is reproduced here, and every test
line is synthetic (documentation and reserved addresses, made-up users). No line in this repository was captured from a
real device: what is proven is "the parser reads lines shaped like the documented templates", not
"the parser reads every firmware's real output".

Covered (everything else returns ``None``, so WS-2 dead-letters it instead of guessing):

SCALANCE (XB/XC/XF/XP/XR, XM/XR-500, M-800, S615, SC-600, W700/W1700; syslog facility local0):

    <iface>: User <u> logged in.                     -> 3002 Authentication, 1 Logon
    <iface>: Default user <u> logged in.             -> 3002/1, unmapped.siemens.default_account = true
    <iface>: User <u> failed to log in.              -> 3002/4 Failure
    <iface>: User <u> logged out.                    -> 3002/2 Logoff
    <proto>: User <u> has logged in from <ip>.       -> 3002/1 (network)
    <proto>: Default user <u> logged in from <ip>.   -> 3002/1, default_account = true
    <proto>: User <u> failed to log in from <ip>.    -> 3002/4
    <proto>: User <u> [has ]logged out from <ip>.    -> 3002/2
    <proto>: User <u> changed own password.          -> 3003 Account Change, 3 Password Change
    <proto>: User <u> changed password of user <t>.  -> 3003/3
    <proto>: User <u> created user-account <t>.      -> 3003/1 Create
    <proto>: User <u> deleted user-account <t>.      -> 3003/4 Delete
    ACCEPT|REJECT|DROP(n) in:.. out:.. len:.. s-mac:.. d-mac:.. s-ip:.. d-ip:.. proto:sp->dp
                                                     -> 4001 Network Activity, 7 Accept / 6 Deny

``default_account = true`` means the device reported that its default (built-in) account logged in. The document
calls this a hint that the default setup may be unchanged; it does not say the message stops once the default
password is changed, so the field does not claim the factory password still works.

Account lockout and configuration change, with or without the ``<iface>:`` prefix (which device family writes
them, and with which prefix, is not recorded in this repository; the event is labelled ``scalance``):

    User <u> account is locked for <n> minutes after <m> unsuccessful login attempts.
                                                     -> 3002/99 Other, activity_name Lockout
    Device configuration changed.                    -> 5019 Device Config State Change, 1 Log

RUGGEDCOM RX1400 (facilities auth / authpriv / daemon):

    login failed, reason='..', user='..', context='..', proto='..', user ipaddr='..'
    login failed, user:'..', reason='..', user ipaddr='..', context='..', proto='..'
                                                     -> 3002/4 Failure (bad password, unknown user,
                                                        access denied)
    username:<u> usid:<n> started <ctx> session from ip:<ip> [source-port:<p>] [through <proto> protocol]
                                                     -> 3002/1 Logon
    username:<u> usid:<n> stopped <ctx> session from ip:<ip>
                                                     -> 3002/2 Logoff
    audit user: <u>/<id> WebUI action '...users/userid{"<t>"}/set-password'
                                                     -> 3003/3 Password Change

Deliberately not mapped (``None``):

* RUGGEDCOM writes several lines for ONE logon or failure: the ``audit user: ...`` echo lines (bad password,
  no such local user, logged in over, assigned to groups, logged out) accompany the ``login failed`` /
  ``username: ... started|stopped`` lines above. Mapping both would count every failure twice, so only the
  line that carries the source address is mapped.
* A loaded configuration file: the document has a message for it, but its wording is not recorded in this
  repository, so only ``Device configuration changed.`` is read.
* Port security: the document has no wired port-security or 802.1X message (its client authentication messages
  are about WLAN clients), so there is nothing to read here; ruggedcom_ros reads the ones ROS documents.
* Brute-force-protection alarms, VPN (IPsec/OpenVPN/SINEMA RC), user-specific firewall, WLAN, session
  lock/limits, group management, backup/restore, firmware integrity and audit-log-cleared messages: no class in
  the table fits them without stretching it.
  Path to yes: an owner decision on the class table, then each mapping with its own test.

Routing. ``source_type=siemens_netsyslog`` is taken as given. On the ``generic_syslog`` path (what the ws1 syslog
listener stamps on every line) WS-2 hands a line to this parser only when the parser fully parses it (see
``parsers/__init__.py``); a plain SCALANCE sentence ("<iface>: User <u> ...") is claimed there only if, in addition,
its PRI facility is local0 (when the line carries a PRI) and its interface word is one of ``SCALANCE_PREFIXES``
(``claimable_from_generic``). A RUGGEDCOM line is claimed there only if it names no program or one of
``RUGGEDCOM_PROGRAMS``, on a documented facility. Anything else stays a generic event.

Framing: RFC 3164, RFC 5424 (one or more structured-data elements, or ``-``) and header-less lines.

Device identity: the syslog HOSTNAME (or ``meta.host``) is written to ``unmapped.siemens.device``, and for
authentication / account events also to ``dst_endpoint`` (the device is the target of the logon). The
SCALANCE-family rule pack groups on ``unmapped.siemens.device``; a line with no hostname cannot be attributed
to a device and is not counted by it (``common_bruteforce`` still sees failures that carry a source IP).

Event time: the date of the RFC 3164 or RFC 5424 header (``line_time``), else ``meta.received_at``. What the devices
write there (zone, or a date before the clock was set) was not checked against a Siemens document or a device.
"""
from __future__ import annotations

import re
from typing import Optional

from .base import Parser, SEV_HIGH, SEV_INFO, SEV_LOW, SEV_MEDIUM, device_object
from .line_time import LineTime, header_stamp, line_time, mark
from .timeutil import to_epoch_ms
from shared.ocsf import valid_ip, valid_port

_AUTH = 3002
_ACCT = 3003
_NET = 4001
_CONFIG = 5019

# A real syslog line is short; a multi-kilobyte line is not one of these templates. The cap keeps every
# regex below linear in practice (the lazy account groups are additionally bounded).
_MAX_LINE = 4096

_PRI = re.compile(r"<(?P<pri>\d{1,3})>")
# RFC 5424: "1 2026-12-08T10:00:00Z host app procid msgid [sd][sd]... msg" (sd may be "-"). An SD element is
# "[id param="value" ...]"; a quoted value may hold "]" and backslash escapes, so it is matched as a unit.
_SD_ELEMENT = r'\[(?:[^\]\\"]|\\.|"(?:[^"\\]|\\.){0,1024}"){0,2048}\]'
_RFC5424 = re.compile(
    r"1\s+\S{10,40}\s+(?P<host>\S{1,255})\s+\S{1,48}\s+\S{1,128}\s+\S{1,32}\s+(?:-|(?:" + _SD_ELEMENT
    + r"){1,32})\s?(?P<msg>.*)",
    re.S)
# RFC 3164: "Mmm dd hh:mm:ss host msg"
_RFC3164 = re.compile(
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<rest>.*)", re.S)
# a program tag with a pid ("confd[812]: "); an interface prefix such as "Console:" has no pid and is kept
_PROG_TAG = re.compile(r"[A-Za-z][\w.-]{0,31}\[\d{1,10}\]:\s*")

_IPTOK = r"[0-9A-Fa-f:.]{2,45}"
_ACCT_TOK = r"\S{1,128}?"
# the account of a failed logon is whatever was typed, blanks included; the fixed text behind it ends the sentence
_TYPED = r".{0,128}?"
_PREFIX = r"(?P<prefix>[A-Za-z][A-Za-z0-9_-]{0,15}):\s+"

# ---- SCALANCE: "<prefix>: <sentence>." ------------------------------------------------------------
# (name, regex on the text after the prefix, class, activity, status, severity)
_SCALANCE = [
    ("default_user_logon_network",
     re.compile(r"Default user (?P<user>" + _ACCT_TOK + r") logged in from (?P<ip>" + _IPTOK + r")\.?"),
     _AUTH, 1, "Success", SEV_MEDIUM),
    ("default_user_logon_local",
     re.compile(r"Default user (?P<user>" + _ACCT_TOK + r") logged in\.?"),
     _AUTH, 1, "Success", SEV_MEDIUM),
    ("logon_network",
     re.compile(r"User (?P<user>" + _ACCT_TOK + r") has logged in from (?P<ip>" + _IPTOK + r")\.?"),
     _AUTH, 1, "Success", SEV_INFO),
    ("logon_failed_network",
     re.compile(r"User (?P<user>" + _TYPED + r") failed to log in from (?P<ip>" + _IPTOK + r")\.?"),
     _AUTH, 4, "Failure", SEV_HIGH),
    ("logoff_network",
     re.compile(r"User (?P<user>" + _ACCT_TOK + r") (?:has )?logged out from (?P<ip>" + _IPTOK + r")\.?"),
     _AUTH, 2, "Success", SEV_INFO),
    ("logon_local",
     re.compile(r"User (?P<user>" + _ACCT_TOK + r") logged in\.?"),
     _AUTH, 1, "Success", SEV_INFO),
    ("logon_failed_local",
     re.compile(r"User (?P<user>" + _TYPED + r") failed to log in\.?"),
     _AUTH, 4, "Failure", SEV_HIGH),
    ("logoff_local",
     re.compile(r"User (?P<user>" + _ACCT_TOK + r") logged out\.?"),
     _AUTH, 2, "Success", SEV_INFO),
    ("password_changed_own",
     re.compile(r"User (?P<user>" + _ACCT_TOK + r") changed own password\.?"),
     _ACCT, 3, "Success", SEV_MEDIUM),
    ("password_changed_other",
     re.compile(r"User (?P<user>\S{1,128}) changed password of user (?P<target>" + _ACCT_TOK + r")\.?"),
     _ACCT, 3, "Success", SEV_MEDIUM),
    ("account_created",
     re.compile(r"User (?P<user>\S{1,128}) created user-account (?P<target>" + _ACCT_TOK + r")\.?"),
     _ACCT, 1, "Success", SEV_MEDIUM),
    ("account_deleted",
     re.compile(r"User (?P<user>\S{1,128}) deleted user-account (?P<target>" + _ACCT_TOK + r")\.?"),
     _ACCT, 4, "Success", SEV_MEDIUM),
]
_SCALANCE_PREFIX = re.compile(_PREFIX)

# The two sentences read with or without an "<iface>: " prefix: the repository records their wording, not a prefix.
_LOCKED = re.compile(
    r"User (?P<user>\S{1,128}) account is locked for (?P<minutes>\d{1,6}) minutes after (?P<attempts>\d{1,6}) "
    r"unsuccessful login attempts\.?")
_CONFIG_CHANGED = re.compile(r"Device configuration changed\.?")

# The interface / protocol words the documented SCALANCE templates are written with (the document's examples:
# local "Console"; network "WBM", "UDP", "TCP", "Telnet", "SSH", "Console", "PNIO", "PB", "OPC"). An explicit
# source_type=siemens_netsyslog accepts any prefix; on the generic_syslog path a sentence is claimed only with one of
# these words, so an application line shaped like "Worker: User u logged in." is not taken for a switch.
SCALANCE_PREFIXES = frozenset({"Console", "WBM", "UDP", "TCP", "Telnet", "SSH", "PNIO", "PB", "OPC"})
_LOCAL0 = 16  # syslog facility local0: the SCALANCE templates are documented on it

_MAC = r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}"
_FIREWALL = re.compile(
    r"(?P<action>ACCEPT|REJECT|DROP)\((?P<rule>\d{1,10})\)"
    r"\s+in:(?P<in>\S{0,32})\s+out:(?P<out>\S{0,32})\s+len:(?P<len>\d{1,6})"
    r"(?:\s+s-mac:(?P<smac>" + _MAC + r"))?(?:\s+d-mac:(?P<dmac>" + _MAC + r"))?"
    r"\s+s-ip:(?P<sip>" + _IPTOK + r")\s+d-ip:(?P<dip>" + _IPTOK + r")"
    r"(?:\s+(?P<proto>[A-Za-z][A-Za-z0-9]{0,15})(?::(?P<sport>\d{1,5})->(?P<dport>\d{1,5}))?)?\s*")

# ---- RUGGEDCOM ----------------------------------------------------------------------------------
# The programs in this repository's RX1400 lines (synthetic: no device was tried) and the documented facilities
# daemon, auth and authpriv. "username" is no program: the session record starts with "username:". Another program
# or facility needs source_type=siemens_netsyslog.
RUGGEDCOM_PROGRAMS = frozenset({"confd", "rmfmgr", "username"})
_RC_FACILITIES = (3, 4, 10)
# The account is the only client-chosen value in these lines. Every field after it is quote-free and the
# match is anchored at the end, so a forged ", user ipaddr='...'" typed into the account stays in the account
# (the lazy group grows until the REAL trailing fields match).
_RC_FAIL_A = re.compile(
    r"login failed,\s*reason='(?P<reason>[^']{0,128})',\s*user='(?P<user>.{0,256}?)',"
    r"\s*context='(?P<ctx>[^']{0,64})',\s*proto='(?P<proto>[^']{0,64})',"
    r"\s*user ipaddr='(?P<ip>[^']{0,64})'\s*")
_RC_FAIL_B = re.compile(
    r"login failed,\s*user[:=]\s*'(?P<user>.{0,256}?)',\s*reason='(?P<reason>[^']{0,128})',"
    r"\s*user ipaddr='(?P<ip>[^']{0,64})',\s*context='(?P<ctx>[^']{0,64})',"
    r"\s*proto='(?P<proto>[^']{0,64})'\s*")
_RC_SESSION = re.compile(
    r"username:\s*(?P<user>\S{1,128})\s+usid:\s*(?P<usid>\d{1,10})\s+(?P<verb>started|stopped)"
    r"\s+(?P<ctx>\S{1,32})\s+session\s+from\s+ip:\s*(?P<ip>" + _IPTOK + r")"
    r"(?:\s+source-?port:\s*(?P<port>\d{1,5}))?(?:\s+through\s+(?P<proto>\S{1,32})\s+protocol)?\s*")
_RC_SETPW = re.compile(
    r"audit user:\s*(?P<user>[^/\s]{1,128})/(?P<uid>\S{0,16})\s+WebUI action\s+'(?P<path>[^']{1,512})'\s*")
_RC_SETPW_PATH = re.compile(r'.*/users/userid\{"(?P<target>[^"]{1,128})"\}/set-password')


class SiemensNetSyslogParser(Parser):
    SOURCE_TYPE = "siemens_netsyslog"
    TEXT_LINE = True
    SECTOR = "common"
    ORIGINAL_FORMAT = "syslog"
    PRODUCT = {"name": "SCALANCE / RUGGEDCOM", "vendor_name": "Siemens"}

    def parse(self, raw: dict) -> Optional[dict]:
        line = raw.get("raw")
        if not isinstance(line, str) or not line.strip() or len(line) > _MAX_LINE:
            return None
        meta = raw.get("meta") or {}
        facility, candidates = _frame(line)
        meta_host = meta.get("host")
        meta_host = meta_host.strip()[:255] if isinstance(meta_host, str) and meta_host.strip() else None

        for host, body in candidates:
            hit = _classify(body)
            if hit is not None:
                return self._build(hit, facility, host or meta_host, meta, line_time([header_stamp(line)], meta))
        return None

    # ---- event construction ---------------------------------------------------------------------

    def _build(self, hit: dict, facility: Optional[int], host: Optional[str], meta: dict,
               when: LineTime) -> Optional[dict]:
        cls, activity_id = hit["class_uid"], hit["activity_id"]
        user, target = (hit.get("user") or "").strip(), hit.get("target")
        if cls in (_AUTH, _ACCT) and not user and activity_id != 4:
            return None  # an account event with no account is not one of these templates; a failed logon may have
            #              been tried with a blank name
        src_ip = valid_ip(hit["ip"]) if hit.get("ip") else None

        event = mark(self.base_event(
            class_uid=cls,
            activity_id=activity_id,
            severity_id=hit["severity_id"],
            time_ms=when.ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=to_epoch_ms(meta.get("received_at")),
            status=hit["status"],
            message=_message(hit, src_ip, host),
            meta=meta,
            sector=self.resolve_sector(meta),
        ), when)

        siemens: dict = {"family": hit["family"], "event": hit["event"]}
        if host:
            siemens["device"] = host
        if facility is not None:
            siemens["facility"] = facility
        for key in ("interface", "protocol", "context", "reason", "rule"):
            if hit.get(key):
                siemens[key] = hit[key]
        if hit["event"].startswith("default_user_logon"):
            siemens["default_account"] = True
        event["unmapped"] = {"siemens": siemens}
        if hit.get("activity_name"):
            event["activity_name"] = hit["activity_name"]
        if cls == _CONFIG:
            # OCSF 5019 requires device and has no destination: the line's host, else the sender's address
            name = host or valid_ip(meta.get("ip"))
            if name:
                event["device"] = device_object(name)
            return event

        if cls == _NET:
            sep: dict = {"ip": src_ip} if src_ip else {}
            dep: dict = {}
            dip = valid_ip(hit["dip"]) if hit.get("dip") else None
            if dip:
                dep["ip"] = dip
            for ep, mac_key, port_key in ((sep, "smac", "sport"), (dep, "dmac", "dport")):
                if hit.get(mac_key):
                    ep["mac"] = hit[mac_key]
                port = valid_port(_as_int(hit.get(port_key)))
                if port is not None:
                    ep["port"] = port
            if not sep.get("ip") or not dep.get("ip"):
                return None  # a firewall line without both addresses is not the documented template
            event["src_endpoint"], event["dst_endpoint"] = sep, dep
            return event

        if src_ip:
            sep = {"ip": src_ip}
            port = valid_port(_as_int(hit.get("port")))
            if port is not None:
                sep["port"] = port
            event["src_endpoint"] = sep
        if host:
            dev_ip = valid_ip(host)
            event["dst_endpoint"] = {"ip": dev_ip} if dev_ip else {"hostname": host}
        if user:
            event["actor"] = {"user": {"name": user}}
        if cls == _ACCT:
            # the changed account, exposed like windows_eventlog's Account Change events: OCSF's actor slot
            # already holds the acting user ("changed own password" changes the actor's own account)
            event["unmapped"]["target_user"] = {"name": target or user}
        return event


def record_start(line: str) -> int:
    """Index in ``line`` where the device's own record starts (behind header, host and program tag)."""
    end = len(line.rstrip())
    return next((end - len(body) for _, body in _frame(line)[1] if _classify(body) is not None), end)


def claimable_from_generic(event: dict, writer: Optional[str] = None) -> bool:
    """May a line that arrived as ``generic_syslog`` be handed to this parser, given the event it parsed to?

    The firewall record and the RUGGEDCOM lines have shapes no other source writes (that is what the registry sniffs
    for). A plain SCALANCE sentence is short and generic-looking, so it is claimed only
    if the line's PRI facility (when it has one) is local0 AND its interface word is a documented one.

    ``writer`` is the program that the line names (``origin.first_program``); a message of any other program is that
    program's text. The documented SCALANCE templates name none (their first word is the interface). A RUGGEDCOM line
    names none or one of ``RUGGEDCOM_PROGRAMS``, and its PRI facility, when it has one, is a documented one.
    """
    siemens = (event.get("unmapped") or {}).get("siemens") or {}
    if siemens.get("family") == "ruggedcom":
        return (writer is None or writer in RUGGEDCOM_PROGRAMS) \
            and siemens.get("facility", _RC_FACILITIES[0]) in _RC_FACILITIES
    if siemens.get("family") == "scalance" and writer is not None and writer not in SCALANCE_PREFIXES:
        return False
    if str(siemens.get("event", "")).startswith("firewall_"):
        return True
    facility = siemens.get("facility")
    if facility is not None and facility != _LOCAL0:
        return False
    return (siemens.get("interface") or siemens.get("protocol")) in SCALANCE_PREFIXES


# ---- framing ------------------------------------------------------------------------------------

def _frame(line: str):
    """(facility, [(hostname, message body), ...]). Without a timestamp the hostname position is ambiguous
    ("host Console: User ..." vs "Console: User ..."), so both readings are offered, the header-less one
    last; each body is tried against fully anchored templates only, and the hostname kept is the one of
    the reading that matched."""
    text = line.strip()
    facility = None
    m = _PRI.match(text)
    if m:
        pri = int(m.group("pri"))
        if pri <= 191:
            facility = pri >> 3
        text = text[m.end():].lstrip()
    m5 = _RFC5424.fullmatch(text)
    if m5:
        return facility, [(_host_or_none(m5.group("host")), _strip_tag(m5.group("msg").strip()))]
    m3 = _RFC3164.fullmatch(text)
    if m3:
        text = m3.group("rest").strip()
    host, _, msg = text.partition(" ")
    candidates = []
    if msg and not host.endswith(":") and host != "User":
        candidates.append((_host_or_none(host), _strip_tag(msg.strip())))
    candidates.append((None, _strip_tag(text)))
    return facility, candidates


def _host_or_none(tok: str) -> Optional[str]:
    tok = tok.strip()
    if not tok or tok == "-" or len(tok) > 255:
        return None
    return tok


def _strip_tag(msg: str) -> str:
    m = _PROG_TAG.match(msg)
    return msg[m.end():] if m else msg


# ---- classification -----------------------------------------------------------------------------

def _classify(body: str) -> Optional[dict]:
    m = _FIREWALL.fullmatch(body)
    if m:
        deny = m.group("action") != "ACCEPT"
        return {"family": "scalance", "event": "firewall_" + m.group("action").lower(),
                "class_uid": _NET, "activity_id": 6 if deny else 7,
                "status": "Failure" if deny else "Success", "severity_id": SEV_LOW if deny else SEV_INFO,
                "ip": m.group("sip"), "dip": m.group("dip"), "sport": m.group("sport"),
                "dport": m.group("dport"), "smac": m.group("smac"), "dmac": m.group("dmac"),
                "protocol": (m.group("proto") or "").lower() or None, "rule": m.group("rule"),
                "interface": f"in:{m.group('in')} out:{m.group('out')}"}

    for rx in (_RC_FAIL_A, _RC_FAIL_B):
        m = rx.fullmatch(body)
        if m:
            return {"family": "ruggedcom", "event": "logon_failed", "class_uid": _AUTH, "activity_id": 4,
                    "status": "Failure", "severity_id": SEV_HIGH, "user": m.group("user").strip(),
                    "ip": m.group("ip"), "reason": m.group("reason"), "context": m.group("ctx"),
                    "protocol": m.group("proto")}
    m = _RC_SESSION.fullmatch(body)
    if m:
        started = m.group("verb") == "started"
        return {"family": "ruggedcom", "event": "session_started" if started else "session_stopped",
                "class_uid": _AUTH, "activity_id": 1 if started else 2, "status": "Success",
                "severity_id": SEV_INFO, "user": m.group("user"), "ip": m.group("ip"),
                "port": m.group("port"), "context": m.group("ctx"), "protocol": m.group("proto")}
    m = _RC_SETPW.fullmatch(body)
    if m:
        pm = _RC_SETPW_PATH.fullmatch(re.sub(r"\s+", "", m.group("path")))
        if pm:
            return {"family": "ruggedcom", "event": "password_changed_other", "class_uid": _ACCT,
                    "activity_id": 3, "status": "Success", "severity_id": SEV_MEDIUM,
                    "user": m.group("user"), "target": pm.group("target")}
        return None

    pm = _SCALANCE_PREFIX.match(body)
    state = _match_state(body[pm.end():].rstrip() if pm else body.rstrip())
    if state:
        if pm:
            state["interface"] = pm.group("prefix")
        return state
    if pm:
        rest = body[pm.end():].rstrip()
        for name, rx, cls, act, status, sev in _SCALANCE:
            m = rx.fullmatch(rest)
            if m:
                g = m.groupdict()
                hit = {"family": "scalance", "event": name, "class_uid": cls, "activity_id": act,
                       "status": status, "severity_id": sev, "user": g.get("user"),
                       "target": g.get("target"),
                       # the sentence's own full stop is swallowed by the address token: drop it
                       "ip": g["ip"].rstrip(".") if g.get("ip") else None}
                key = "protocol" if name.endswith("_network") or cls == _ACCT else "interface"
                hit[key] = pm.group("prefix")
                return hit
    return None


def _match_state(rest: str) -> Optional[dict]:
    m = _LOCKED.fullmatch(rest)
    if m:
        return {"family": "scalance", "event": "account_locked", "class_uid": _AUTH, "activity_id": 99,
                "activity_name": "Lockout", "status": "Failure", "severity_id": SEV_HIGH, "user": m.group("user")}
    if _CONFIG_CHANGED.fullmatch(rest):
        return {"family": "scalance", "event": "configuration_changed", "class_uid": _CONFIG, "activity_id": 1,
                "activity_name": "Log", "status": "Success", "severity_id": SEV_MEDIUM}
    return None


def _message(hit: dict, src_ip: Optional[str], host: Optional[str]) -> str:
    fam = "SCALANCE" if hit["family"] == "scalance" else "RUGGEDCOM"
    words = hit["event"].replace("_", " ")
    parts = [f"{fam} {words}"]
    if hit.get("user"):
        parts.append(f"user {hit['user']}")
    if hit.get("target") and hit.get("target") != hit.get("user"):
        parts.append(f"target {hit['target']}")
    if src_ip:
        parts.append(f"from {src_ip}")
    if host:
        parts.append(f"on {host}")
    return " ".join(parts)


def _as_int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
