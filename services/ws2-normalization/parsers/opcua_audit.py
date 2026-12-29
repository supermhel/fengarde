"""OPC UA audit-event parser: industrial control-system audit logs -> OCSF.

v0.4 Track P2 (OT/industrial wedge). OPC UA (IEC 62541) is the first OT
source, not S7/PROFINET: Part 5 of the spec defines a PUBLICLY documented,
structured audit-event model (AuditCreateSessionEventType,
AuditActivateSessionEventType, AuditCertificateEventType,
AuditWriteUpdateEventType, AuditUpdateMethodEventType) that a server exports
as a JSON audit-log line. S7/PROFINET was picked second -- not because its
telemetry is unconditionally "proprietary-shaped" (a 2026-07-21 re-check,
docs/archive/superpowers/specs/2026-07-21-s7-profinet-decision-gate.md, found S7-1500
actually ships a real RFC 5424 syslog security-event feed), but because the
concrete event-classification vocabulary needed to parse it honestly sits
behind a Siemens support login this repo's maintainers didn't have access to
at either pass. Still deferred, now for a narrower, evidenced reason -- see
that file before re-deferring it again.

Fixtures in this module/its tests are SPEC-DERIVED (built from the OPC UA
Part 5 event field definitions), not captured from a live PLC/SCADA stack --
labeled as such per the honest-status convention. A design partner with a
real OPC UA server validates the shape later.

Mapping (Contract A / ocsf-classes.md):
    Session/activate/certificate audit events -> 3002 Authentication
        (activity 1 Logon / 2 Logoff, per the event's action; 99 Other for every certificate check, which is no
         logon whether it passed or not, and for a refused CreateSession, where no user is known yet)
    Write/method-call audit events            -> 6003 API Activity
        (activity 3 Update for a value write, 99 Other for a method call:
         the record does not say what the method did)
    With 99 the activity_name is the audit event type.

Raw bus payload ``raw`` is one JSON audit-log record, e.g.::

    {"eventType": "AuditWriteUpdateEventType", "sourceName": "Write",
     "clientUserId": "engineer01", "clientAddress": "10.20.0.15",
     "serverId": "plc-line3", "nodeId": "ns=2;s=Line3.SetpointTemp",
     "status": true, "time": 1751500000000}
"""
from __future__ import annotations

import json
import time
from typing import Optional

from .base import Parser, SEV_HIGH, SEV_INFO, SEV_MEDIUM, status_from_outcome
from .timeutil import to_epoch_ms
from shared.ocsf import valid_ip, safe_str

_CLASS_AUTH = 3002       # Authentication
_CLASS_API = 6003        # API Activity

# OPC UA Part 5 audit event types this parser recognizes.
_SESSION_EVENTS = {"AuditCreateSessionEventType", "AuditActivateSessionEventType"}
_CLOSE_EVENTS = {"AuditCloseSessionEventType"}
_CERT_EVENTS = {"AuditCertificateEventType", "AuditCertificateDataMismatchEventType",
                "AuditCertificateExpiredEventType", "AuditCertificateInvalidEventType"}
_WRITE_EVENTS = {"AuditWriteUpdateEventType", "AuditUpdateStateEventType"}
_METHOD_EVENTS = {"AuditUpdateMethodEventType"}

# Node-id patterns commonly used for configuration/firmware namespaces --
# a coarse heuristic (documented as such), consumed by ot_config_change.yml.
_CONFIG_NODE_MARKERS = ("Config", "Firmware", "Setpoint", "Parameter")


def _pick(rec: dict, *keys):
    for k in keys:
        if k in rec and rec[k] is not None:
            return rec[k]
    return None


def _status_ok(rec: dict) -> bool:
    """The outcome of an audit event. The standard's ``Status`` is a boolean. A number there is read as an OPC UA
    status code: 0 is Good, and the top bit set (0x80......, or negative if signed) is Bad."""
    status = rec.get("status")
    if isinstance(status, int) and not isinstance(status, bool) and (status <= 0 or status >= 0x80000000):
        return status == 0
    # a string "false" or a 4xx code is a Failure
    return status_from_outcome(rec, keys=("status", "success")) == "Success"


class OpcUaAuditParser(Parser):
    SOURCE_TYPE = "opcua_audit"
    SECTOR = "datacenter"  # OT/industrial routes alongside the DC vertical for now
    ORIGINAL_FORMAT = "json"
    PRODUCT = {"name": "OPC UA Server", "vendor_name": "generic"}

    def parse(self, raw: dict) -> Optional[dict]:
        rec = raw.get("raw")
        if isinstance(rec, str):
            try:
                rec = json.loads(rec)
            except (ValueError, TypeError):
                return None
        if not isinstance(rec, dict):
            return None
        meta = raw.get("meta") or {}

        event_type = _pick(rec, "eventType", "EventType")
        if not event_type or not isinstance(event_type, str):   # 2026-10-20 fuzz finding: a dict/list is unhashable
            return None

        if event_type in _SESSION_EVENTS or event_type in _CLOSE_EVENTS or event_type in _CERT_EVENTS:
            return self._auth_event(rec, meta, event_type)
        if event_type in _WRITE_EVENTS or event_type in _METHOD_EVENTS:
            return self._api_event(rec, meta, event_type)
        return None  # an OPC UA audit event type we don't model yet

    # -- session/certificate audit -> Authentication ------------------------
    def _auth_event(self, rec: dict, meta: dict, event_type: str) -> dict:
        user = safe_str(_pick(rec, "clientUserId", "userId"))
        client_ip = valid_ip(_pick(rec, "clientAddress", "clientIp") or meta.get("ip"))
        server_id = _pick(rec, "serverId", "server")
        status_ok = _status_ok(rec)

        if event_type in _CLOSE_EVENTS:
            activity_id, severity_id = 2, SEV_INFO
        else:
            activity_id = 1
            severity_id = SEV_INFO if status_ok else SEV_HIGH
        if event_type in _CERT_EVENTS or (not status_ok and event_type == "AuditCreateSessionEventType"):
            # Other: a certificate check is not a logon, and a refused one no failed logon. A server writes both events for one rejected certificate (OPC 10000-4, 6.5.6),
            # often an expired one that is retried. CreateSession has no user yet (its name is always
            # "System/CreateSession"); a wrong password fails at ActivateSession.
            activity_id = 99
        if event_type in _CERT_EVENTS:
            severity_id = SEV_HIGH if not status_ok else SEV_MEDIUM

        message = f"OPC UA {event_type} for {user or 'unknown client'} on {server_id or 'server'}"
        event = self.base_event(
            class_uid=_CLASS_AUTH,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=self._time_ms(rec, meta),
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(rec, meta),
            status="Success" if status_ok else "Failure",
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
            activity_name=event_type if activity_id == 99 else None,
        )
        if client_ip:
            event["src_endpoint"] = {"ip": client_ip}
        if user:
            event["actor"] = {"user": {"name": user}}
        event["unmapped"] = {"ot": {"server_id": server_id, "event_type": event_type}}
        return event

    # -- write/method-call audit -> API Activity -----------------------------
    def _api_event(self, rec: dict, meta: dict, event_type: str) -> dict:
        user = safe_str(_pick(rec, "clientUserId", "userId"))
        client_ip = valid_ip(_pick(rec, "clientAddress", "clientIp") or meta.get("ip"))
        server_id = _pick(rec, "serverId", "server")
        node_id = _pick(rec, "nodeId", "targetNodeId") or ""
        status_ok = _status_ok(rec)

        activity_id = 99 if event_type in _METHOD_EVENTS else 3  # Other : Update
        is_config = any(marker.lower() in str(node_id).lower() for marker in _CONFIG_NODE_MARKERS)
        severity_id = SEV_HIGH if is_config else SEV_MEDIUM

        message = f"OPC UA {event_type} on {node_id or 'unknown node'} by {user or 'unknown client'}"
        event = self.base_event(
            class_uid=_CLASS_API,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=self._time_ms(rec, meta),
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(rec, meta),
            status="Success" if status_ok else "Failure",
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
            activity_name=event_type if activity_id == 99 else None,
        )
        event["api"] = {"operation": event_type}
        if client_ip:
            event["src_endpoint"] = {"ip": client_ip}
        if user:
            event["actor"] = {"user": {"name": user}}
        event["unmapped"] = {"ot": {
            "server_id": server_id, "node_id": node_id,
            "device_type": "plc", "is_config_node": is_config,
        }}
        return event

    @staticmethod
    def _time_ms(rec: dict, meta: dict) -> int:
        return (to_epoch_ms(rec.get("time"))
                or to_epoch_ms(rec.get("timestamp"))
                or to_epoch_ms(meta.get("received_at"))
                or int(time.time() * 1000))

    @staticmethod
    def _logged_time(rec: dict, meta: dict) -> Optional[int]:
        return to_epoch_ms(meta.get("received_at"))
