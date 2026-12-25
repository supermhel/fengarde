"""WS-2 parser registry.

One parser per source type. Adding a source = add a module + register it here;
no existing parser is touched. ``get_parser(source_type)`` returns an instance or
``None`` if unknown. ``resolve(raw_payload)`` adds a content sniff so a protocol-level
source (e.g. ``syslog_rfc5424``) is routed to the right product parser.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from .base import Parser
from .cisco_asa import CiscoAsaParser
from .active_directory import ActiveDirectoryParser
from .vmware_vsphere import VmwareVsphereParser
from .linux_ssh import LinuxSshParser, sshd_message
from .generic_syslog import GenericSyslogParser, _unwrap_syslog_message
from .origin import first_program, tag_places
from .windows_eventlog import WindowsEventLogParser
from .db_audit import DbAuditParser
from .mcp_agent import McpAgentParser
from .opcua_audit import OpcUaAuditParser
from .n8n_audit import STREAM_PREFIX, N8nAuditParser
from .dns_query import DnsQueryParser
from .k8s_audit import K8sAuditParser
from .cef import CefParser
from .cloudtrail import CloudTrailParser
from .sysmon import SysmonParser
from .modbus_anomaly import ModbusAnomalyParser
from .inventory_diff import InventoryDiffParser
from .mail_gateway import MailGatewayParser
from .m365_audit import M365AuditParser
from .suricata_eve import SuricataEveParser, looks_like_eve
from .zeek_json import ZeekJsonParser
from .siemens_netsyslog import SCALANCE_PREFIXES, SiemensNetSyslogParser, claimable_from_generic, record_start
from .ruggedcom_ros import RuggedcomRosParser
from .plugins import discover_plugin_parsers

_REGISTRY: dict[str, Parser] = {
    p.SOURCE_TYPE: p
    for p in (CiscoAsaParser(), ActiveDirectoryParser(), VmwareVsphereParser(),
              LinuxSshParser(), GenericSyslogParser(), WindowsEventLogParser(),
              DbAuditParser(), McpAgentParser(), OpcUaAuditParser(), N8nAuditParser(),
              DnsQueryParser(), K8sAuditParser(), CefParser(), CloudTrailParser(),
              SysmonParser(), ModbusAnomalyParser(), InventoryDiffParser(),
              MailGatewayParser(), M365AuditParser(), SuricataEveParser(), ZeekJsonParser(),
              SiemensNetSyslogParser(), RuggedcomRosParser())
}

#: Built-in parsers that read ``raw`` as one text line (``Parser.TEXT_LINE``). ws1 keeps a frozen copy
#: (services/ws1-collectors/collectors/text_line_types.py) for its per-port declaration allowlist and its HTTP
#: text-line unwrap; test_port_source_type.py fails when the two differ. Taken before plugins are added: a plugin
#: is never declarable on a ws1 port (ws1 cannot see it), but its own TEXT_LINE still enables the fallback below.
TEXT_LINE_SOURCE_TYPES: frozenset = frozenset(st for st, p in _REGISTRY.items() if p.TEXT_LINE)

# Real Cisco ASA tag shape (mirrors cisco_asa.py's own _ASA_TAG): a bare "%ASA"
# substring can appear inside attacker-controlled content (e.g. a crafted SSH
# username) and must not be enough to route away from the real source parser.
_ASA_TAG_RE = re.compile(r"%ASA-\d-\d+:")

# Siemens SCALANCE / RUGGEDCOM (siemens_netsyslog.py): only shapes no other source writes are sniffed --
# the SCALANCE firewall record ("ACCEPT(1) in:.. out:.. len:.. ... s-ip:"), the RUGGEDCOM "login failed,"
# key='value' record and its "username:<u> usid:<n> started|stopped" session line. The plain
# "<iface>: User <u> logged in." sentences are too generic for this sniff; they go through the stricter
# _SCALANCE_SENTENCE_RE + claimable_from_generic check below (documented interface word, facility local0).
_SIEMENS_SNIFF_RE = re.compile(
    r"\b(?:ACCEPT|REJECT|DROP)\(\d{1,10}\)\s+in:\S{0,32}\s+out:\S{0,32}\s+len:\d"
    r"|login failed,\s*(?:reason='|user[:=]\s*')[^\n]*user ipaddr='"
    r"|username:\s*\S{1,128}\s+usid:\s*\d{1,10}\s+(?:started|stopped)\s")
# Siemens RUGGEDCOM ROS (ruggedcom_ros.py): a literal pre-filter on the ROS-specific template words ("user" plus one
# of "logged in with", "login attempt", "logged out", "loggd out", "passwords"). Only a pre-filter, and never routed
# on by itself: ruggedcom_ros is reached only when it fully parses the line (_claiming_text_parser), so a look-alike
# stays generic. Plain substring tests, not a regex: this runs on every generic_syslog line, and a lazy
# "user '...'" regex here cost about 128 steps per character on a line repeating "user '" (PR #326 review r2, #7).
_ROS_SNIFF_WORDS = ("logged in with", "login attempt", "logged out", "loggd out", "passwords")
# the two 802.1X port-security templates name no user
_ROS_PORT_SNIFF_WORDS = ("auth failed, addr ", "authorized addr ")


# "Configuration changed" is two ordinary words, so from generic_syslog it is read as ROS only behind ROS's own
# level and temperature ("WARN 37C Configuration changed").
_ROS_CONFIG_SNIFF_RE = re.compile(r"(?:info|warn|note|erro)[ \t]{0,4}-?\d{1,3}c[ \t]{0,4}configuration changed")


def _ros_sniff(raw: str) -> bool:
    low = raw[:4096].lower()
    if "access/login attempts" in low or ("configuration changed" in low and _ROS_CONFIG_SNIFF_RE.search(low)):
        return True
    if any(word in low for word in _ROS_PORT_SNIFF_WORDS):
        return True
    return "user" in low and any(word in low for word in _ROS_SNIFF_WORDS)


# Pre-filter for the plain SCALANCE sentences: one of the documented interface words, then "User " or
# "Default user ". Only a pre-filter; _claimed_scalance_sentence decides.
_SCALANCE_SENTENCE_RE = re.compile(
    r"(?:^|[\s>])(?:" + "|".join(sorted(SCALANCE_PREFIXES))
    + r"):\s+(?:Default user\s|User\s|Device configuration changed)")

# Markers that say "this product wrote the line", each matched only at the start of a place where a program tag stands
# (origin.tag_places), and the RFC 5424 APP-NAMEs that may stand in front of it. linux_ssh has its own check
# (sshd_message). cef and siemens_netsyslog are not here: their record is the whole message, whatever program sends it.
#: source_type -> (APP-NAME, marker)
_OWN_MARKER = {
    # Cisco writes "<time> <device> : %ASA-..."; a program called asa is what some relays name it
    "cisco_asa": (
        re.compile(r"(?i:(?:cisco[-_]?)?asa)"),
        re.compile(r"(?:[^\s:]{1,255}\s{1,4}:\s{0,4}|:\s{0,4}|(?i:(?:cisco[-_]?)?asa)(?:\[[0-9]{1,10}\])?:\s{0,4})?"
                   + _ASA_TAG_RE.pattern)),
    # log-queries=extra puts "<serial> <address>/<port> " in front of the query, =proto also "UDP " / "TCP "
    "dns_query": (
        re.compile(r"dnsmasq[\w.-]{0,32}|pihole-FTL"),
        re.compile(r"(?:(?:dnsmasq[\w.-]{0,32}|pihole-FTL)(?:\[[0-9]{1,10}\])?:\s{0,4})?"
                   r"(?:(?:UDP |TCP )?[0-9]{1,10} [0-9A-Fa-f.:]{2,45}/[0-9]{1,5} )?query\[")),
}


def _wrote(source_type: str, places: tuple) -> bool:
    """Does the line's own program tag say ``source_type``? True for a type that is not told by a tag."""
    if source_type == "linux_ssh":
        return sshd_message(places) is not None
    if source_type not in _OWN_MARKER:
        return True
    app, marker = _OWN_MARKER[source_type]
    return any((p.program is None or app.fullmatch(p.program)) and marker.match(p.text) for p in places)


# M4.5: external pip packages can register additional parsers (docs/plugin-
# development.md) via the "fengarde.parsers" entry-point group. Purely
# additive -- a plugin can never override a built-in SOURCE_TYPE (see
# discover_plugin_parsers' docstring). No installed plugins -> this is a
# no-op, zero behavior change (the common case; this repo ships none).
_REGISTRY.update(discover_plugin_parsers(set(_REGISTRY)))


def get_parser(source_type: str) -> Optional[Parser]:
    return _REGISTRY.get(source_type)


# --- content-sniff discriminators (used only when source_type is unknown) -----
# EventIDs the AD parser owns; every OTHER EventID goes to windows_eventlog (its
# superset producer). Previously ANY "EventID" substring routed to AD, so a
# windows-only 4688/4720/... hit AD, returned None, and was dropped.
_AD_EVENTIDS = {4624, 4634, 4647, 4625, 4768, 4771}
# P0-3: Sysmon (Microsoft-Windows-Sysmon/Operational) uses the SAME "EventID"
# field name as the Security channel but a disjoint, low-numbered ID space
# (1-29ish vs. Security's 4-thousand range) -- no numeric collision with
# _AD_EVENTIDS or windows_eventlog._EVENT_MAP. Checked explicitly (not left to
# the windows_eventlog fallback) so a sysmon.py-shaped payload without an
# explicit source_type doesn't silently dead-letter through the wrong parser.
# EventID 10 (ProcessAccess) is mapped by sysmon.py (2026-10-20) but is NOT in this sniff set: a record with EventID 10 and no
# explicit source_type falls through to windows_eventlog (no mapping -> DLQ). Set source_type="sysmon" to reach the Sysmon parser.
_SYSMON_EVENTIDS = {1, 3, 5, 11}  # 5 (ProcessTerminate) added 2026-09-10, see sysmon.py
# operation verbs unique to each of the two class-sharing "operation" parsers.
# Shared verbs (delete/update) are deliberately absent -- a bare "delete" with no
# discriminating field is genuinely ambiguous and must NOT be silently guessed.
_DB_ONLY_VERBS = ("grant", "revoke", "alter", "select", "insert", "drop", "query")
_VMWARE_ONLY_VERBS = ("deploy", "read", "get", "reconfig", "destroy", "remove",
                      "create", "clone", "migrate", "poweron", "poweroff")


def _as_record(raw) -> Optional[dict]:
    """Return the structured record dict from a raw payload, or None if it isn't
    JSON-object-shaped (a plain syslog text line is not)."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.lstrip().startswith("{"):
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else None
        except (ValueError, TypeError):
            return None
    return None


def _resolve_structured(rec: dict) -> Optional[Parser]:
    """Route a structured (JSON) record by SPECIFIC fields/values, never by a
    substring of a value (which attacker-controlled log content could spoof).
    Returns None when routing is genuinely ambiguous, so main() dead-letters it
    with a "set source_type" hint instead of silently mis-parsing."""
    # MCP/agent tool-call audit. Mirrors McpAgentParser's own field aliases
    # (_pick(rec, "tool", "tool_name", "name") / _pick(rec, "arguments", "args",
    # "params")) -- a record using only the alias names must route here too,
    # not fall through to dead-letter.
    if ("tool" in rec or "tool_name" in rec or "name" in rec) and \
            ("arguments" in rec or "args" in rec or "params" in rec):
        return _REGISTRY["mcp_agent"]
    # k8s audit event: auditID is unique to the k8s audit-log schema.
    if "auditID" in rec:
        return _REGISTRY["k8s_audit"]
    # AWS CloudTrail record: this exact field combo is CloudTrail-specific.
    if "eventName" in rec and "eventSource" in rec and "eventTime" in rec:
        return _REGISTRY["cloudtrail"]
    # n8n log streaming: the event's name is under eventName ("n8n.audit.user.login.failed").
    if str(rec.get("eventName") or "").startswith(STREAM_PREFIX):
        return _REGISTRY["n8n_audit"]
    # Office 365 Management Activity API common schema: Operation + Workload +
    # CreationTime together are specific to it. (mail_gateway has no field set
    # unique across gateway vendors, so it is routed by source_type only.)
    if "Operation" in rec and "Workload" in rec and "CreationTime" in rec:
        return _REGISTRY["m365_audit"]
    # Network-sensor JSON. Checked before the eventType/event_type branch below: Suricata's `event_type` key would
    # otherwise route to n8n_audit. Suricata EVE: a KNOWN event_type + integer flow_id + src_ip/dest_ip/pcap_cnt
    # (looks_like_eve; `stats` has no flow_id). Zeek: uid + id.orig_h (conn/dns/modbus); notice.log has neither, so it
    # is reachable by source_type="zeek_json" only.
    if looks_like_eve(rec):
        return _REGISTRY["suricata_eve"]
    if "uid" in rec and "id.orig_h" in rec:
        return _REGISTRY["zeek_json"]
    # Modbus/TCP observed frame: functionCode is unique to this parser's shape
    # (no other registered parser uses that field name).
    if "functionCode" in rec:
        return _REGISTRY["modbus_anomaly"]
    # inventory diff: mac + sector + device_type is unique to this parser's
    # notification shape (the inventory worker's output contract).
    if "mac" in rec and "sector" in rec and "device_type" in rec:
        return _REGISTRY["inventory_diff"]
    # eventType: OPC UA (CamelCase Audit*[EventType]) vs n8n (dotted lower-case)
    et = rec.get("eventType") or rec.get("event_type") or rec.get("type")
    if isinstance(et, str) and et:
        # FIX (swarm): OPC UA event types start with "Audit" but don't always
        # carry the "EventType" suffix (e.g. "Audit.CustomAction"). Match any
        # "Audit" prefix so those route to opcua_audit instead of falling
        # through to the n8n dotted check (which would misroute "Audit.Foo" via
        # the "." branch). Checked BEFORE the n8n dotted-lowercase branch; a
        # dotted n8n type never starts with "Audit". The source_type-authoritative
        # path (resolve()) is unaffected.
        if et.startswith("Audit"):
            return _REGISTRY["opcua_audit"]
        if "." in et or et in ("login", "logout") or "workflowId" in rec or "webhook" in rec:
            return _REGISTRY["n8n_audit"]
        if "nodeId" in rec or "sourceName" in rec:
            return _REGISTRY["opcua_audit"]
        return _REGISTRY["n8n_audit"]
    # Windows Event Log vs Active Directory by EventID VALUE
    eid = rec.get("EventID")
    if isinstance(eid, (int, str)) and not isinstance(eid, bool):
        try:
            eid_i = int(eid)
        except (ValueError, TypeError):
            eid_i = None
        if eid_i is not None:
            if eid_i in _AD_EVENTIDS:
                return _REGISTRY["active_directory"]
            if eid_i in _SYSMON_EVENTIDS:
                return _REGISTRY["sysmon"]
            return _REGISTRY["windows_eventlog"]  # superset; None -> honest DLQ
    # DB audit vs vSphere (both class-share on "operation") by verb + fields
    if "operation" in rec:
        op = str(rec.get("operation") or "").lower()
        db_ish = any(v in op for v in _DB_ONLY_VERBS) or "object" in rec or "table" in rec
        vm_ish = (any(v in op for v in _VMWARE_ONLY_VERBS) or "." in op
                  or "vm" in rec or "target" in rec or "createdTime" in rec)
        if db_ish and not vm_ish:
            return _REGISTRY["db_audit"]
        if vm_ish and not db_ish:
            return _REGISTRY["vmware_vsphere"]
        return None  # ambiguous -> dead-letter, don't corrupt
    return None


def _sniffed(raw: str) -> list[Parser]:
    """Every product parser whose content sniff matches a text (syslog) line, in precedence order.

    The searches below only pre-filter. A marker somewhere in the line may be text that another program quotes, so
    what decides is whether it stands where the writing program puts its tag (``_wrote``)."""
    out = []
    if raw.startswith("CEF:") or _unwrap_syslog_message(raw).startswith("CEF:"):
        out.append(_REGISTRY["cef"])
    # sshd is checked first: a bare "%ASA" substring (no strict tag) can
    # appear inside attacker-controlled content (e.g. a crafted SSH
    # username) and must never outrank a real sshd marker.
    # Any name of the sshd family (sshd, sshd-session, ...), as a tag or an APP-NAME: _wrote decides.
    if "sshd" in raw:
        out.append(_REGISTRY["linux_ssh"])
    if _ASA_TAG_RE.search(raw):
        out.append(_REGISTRY["cisco_asa"])
    if "query[" in raw and " from " in raw:
        out.append(_REGISTRY["dns_query"])
    if _SIEMENS_SNIFF_RE.search(raw[:4096]):
        out.append(_REGISTRY["siemens_netsyslog"])
    if not out:
        return out
    places, _ = tag_places(raw)
    return [parser for parser in out if _wrote(parser.SOURCE_TYPE, places)]


def _sniff_text(raw: str) -> Optional[Parser]:
    """Product-specific parser for a text (syslog) line, or None. siemens_netsyslog is reached only through a claim:
    its sniff alone is a shape somewhere in the line, and routing on it would dead-letter a line that quotes one."""
    return next((p for p in _sniffed(raw) if p.SOURCE_TYPE != "siemens_netsyslog"), None)


def _claim(candidate: Parser, raw_payload: dict, raw: str) -> Optional[dict]:
    """The event of ``candidate`` for a line nobody declared, or None when it does not claim the line."""
    try:
        event = candidate.parse(raw_payload)
        if event is not None and candidate.SOURCE_TYPE == "siemens_netsyslog" \
                and not claimable_from_generic(event, first_program(raw, record_start(raw))):
            return None
        return event
    except Exception:  # noqa: BLE001 -- hostile line must not escape the sniff
        return None


def _claim_candidates(raw: str) -> list[Parser]:
    """The parsers a claim tries, in order. ruggedcom_ros comes first when its pre-filter matches: it claims only a
    message that is ONE anchored ROS template end to end, which no other product writes, and trying it first keeps an
    account name typed into a ROS line ("sshd[1", "x%ASA-4-1:y", a Siemens RX1400 shape) from handing the line to
    another parser (PR #326 review, finding 2). It is reached only through a claim, never as the bare sniff result."""
    ros = [_REGISTRY["ruggedcom_ros"]] if _ros_sniff(raw) else []
    return ros + _sniffed(raw)


def _claiming_text_parser(raw_payload: dict, raw: str) -> Optional[Parser]:
    """The first sniffed specific parser that really parses this line (``_claim_candidates`` order), or None.

    A sniff hit the parser then declines (an sshd "Connection closed" line, an
    app message merely mentioning "sshd[") must keep today's generic_syslog
    result instead of becoming a new dead-letter; when several sniffs match, a
    declining parser no longer hides a later one that parses the line.
    shortcut: claimed lines are parsed twice (here + normalize_one); regex-cheap,
    revisit only if WS-2 profiling shows it.
    """
    for candidate in _claim_candidates(raw):
        if _claim(candidate, raw_payload, raw) is not None:
            return candidate
    return None


def _claimed_scalance_sentence(raw_payload: dict, raw: str) -> Optional[Parser]:
    """siemens_netsyslog for a plain SCALANCE sentence, only if ALL hold: the Siemens parser fully parses the
    line; its PRI facility, when it has one, is local0; its interface word is a documented SCALANCE one
    (claimable_from_generic). Otherwise None, and the line stays generic_syslog."""
    if not _SCALANCE_SENTENCE_RE.search(raw[:4096]):
        return None
    candidate = _REGISTRY["siemens_netsyslog"]
    return candidate if _claim(candidate, raw_payload, raw) is not None else None


def resolve(raw_payload: dict) -> Optional[Parser]:
    """Pick a parser for a raw.events payload.

    ``source_type`` is authoritative (exact registry match). Content-sniff is a
    best-effort fallback for protocol-level sources whose product isn't named; it
    routes on specific fields/values, keeps every registered parser reachable, and
    returns None (-> dead-letter) rather than silently mis-routing an ambiguous
    payload.

    Exception: ``generic_syslog`` is the label WS-1's UDP listener stamps on
    EVERY datagram (it cannot know the product), so it means "unidentified
    syslog line", not a product claim. For that label only, a text line is
    content-sniffed first and handed to a specific parser if that parser
    actually parses it; otherwise it stays on ``generic_syslog``.
    """
    st = raw_payload.get("source_type", "") or ""
    parser = _REGISTRY.get(st)
    raw = raw_payload.get("raw")
    # mypy-narrowing: check isinstance directly at each use site rather than
    # caching a boolean, so the str type follows into the helpers below.
    if parser is not None:
        if st == "generic_syslog" and isinstance(raw, str) \
                and not raw.lstrip().startswith("{"):
            return (_claiming_text_parser(raw_payload, raw)
                    or _claimed_scalance_sentence(raw_payload, raw) or parser)
        return parser
    # Text-line sources (raw is a syslog string, not JSON).
    if isinstance(raw, str) and not raw.lstrip().startswith("{"):
        # catch-all syslog is now reachable
        return (_claiming_text_parser(raw_payload, raw) or _sniff_text(raw)
                or _claimed_scalance_sentence(raw_payload, raw) or _REGISTRY["generic_syslog"])
    rec = _as_record(raw)
    if rec is None:
        return None
    return _resolve_structured(rec)


def resolve_declined(raw_payload: dict, declined: Parser) -> Optional[tuple]:
    """``(parser, event)`` for a text line whose DECLARED type's parser returned None, or None (-> dead-letter as before).

    A declared text-line type (a ws1 port declared for it, or an HTTP batch with that source_type) is authoritative
    for routing, but a source can still carry a line its parser does not model: a relay mixes another product's
    lines into the port, or a firmware message the parser does not map. Such a line is still a syslog line, so it
    gets exactly what an unidentified line gets (``generic_syslog`` semantics): the content sniff, then the
    ``generic_syslog`` catch-all. Only when every one of these holds:

    * ``source_type`` is a registered text-line type other than ``generic_syslog`` and ``declined`` is its parser
      (not a sniffed one: a ``generic_syslog`` line already had the sniff);
    * ``raw`` is a string that is not JSON-object-shaped.

    The declined parser is not tried again. ``event`` is the sniffed parser's result when it parsed the line (so the
    caller does not parse it twice), else None and the caller runs ``parser`` (``generic_syslog``) itself. The caller
    counts the fallback (``declared_text_fallback``)."""
    st = raw_payload.get("source_type", "") or ""
    if st == "generic_syslog" or _REGISTRY.get(st) is not declined or not getattr(declined, "TEXT_LINE", False):
        return None
    raw = raw_payload.get("raw")
    if not isinstance(raw, str) or raw.lstrip().startswith("{"):
        return None
    for candidate in _claim_candidates(raw):
        if candidate is declined:
            continue
        event = _claim(candidate, raw_payload, raw)
        if event is not None:
            return candidate, event
    return _REGISTRY["generic_syslog"], None


def known_sources() -> list[str]:
    return sorted(_REGISTRY)
