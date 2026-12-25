"""n8n audit/execution-log parser: automation-platform events -> OCSF.

v0.4 Track P3 (opportunistic niche -- 100k+ internet-facing n8n instances per
the market analysis, governance features paywalled in n8n's paid tiers,
self-hosters otherwise unwatched). n8n emits structured audit/execution log
events; this parser accepts a JSON shape following n8n's own event-type
naming (`workflow.created`, `workflow.updated`, `workflow.activated`,
`credentials.accessed`, `webhook.created`) plus login events.

Mapping (Contract A / ocsf-classes.md):
    workflow.*/webhook.*/credentials.* -> 6003 API Activity
        (activity 1 Create, 2 Read, 3 Update per event-type verb)
    user login/logout                 -> 3002 Authentication

A login is ``user.login`` with an outcome field, or n8n's own two events ``user.login.success`` and
``user.login.failed`` (also with something between ``user`` and ``login``). All are 3002 activity 1; a failed one has status
Failure, which the brute-force rules count.

Two shapes are read: the flat one below, and the one n8n's log streaming writes, with the name under ``eventName``
(``n8n.audit.user.login.failed``) and the fields under ``payload``.

Raw bus payload ``raw`` is one JSON audit event, e.g.::

    {"eventType": "webhook.created", "user": "alice",
     "ip": "203.0.113.9", "workflowId": "wf-42",
     "path": "/webhook/incoming-order", "ts": 1751500000000}
"""
from __future__ import annotations

import json
from typing import Optional

from .base import Parser, SEV_HIGH, SEV_INFO, SEV_BY_CATEGORY, status_from_outcome
from .timeutil import receipt_ms, to_epoch_ms
from shared.ocsf import valid_ip, safe_str

_CLASS_API = 6003
_CLASS_AUTH = 3002

_LOGIN_EVENTS = {"user.login", "login"}
_LOGOUT_EVENTS = {"user.logout", "logout"}
STREAM_PREFIX = "n8n.audit."


def _login_result(event_type: str) -> Optional[str]:
    """"failed" or "success" for ``user.login.failed`` and the like, else None."""
    parts = event_type.split(".")
    return parts[-1] if len(parts) > 1 and parts[-2] == "login" and parts[-1] in ("failed", "success") else None

# eventType verb -> (activity_id, severity), severity from the shared
# cross-source rubric (base.SEV_BY_CATEGORY, P2.2) so "deleted" lands as
# CRITICAL like vmware/db's delete, not a source-specific MEDIUM.
_VERB_MAP = {
    "created": (1, SEV_BY_CATEGORY["write"]),
    "activated": (1, SEV_BY_CATEGORY["write"]),
    "read": (2, SEV_BY_CATEGORY["read"]),
    "viewed": (2, SEV_BY_CATEGORY["read"]),
    "updated": (3, SEV_BY_CATEGORY["modify"]),
    "accessed": (3, SEV_HIGH),   # credential access -- treated as sensitive
    "deleted": (4, SEV_BY_CATEGORY["destroy"]),
}


def _pick(rec: dict, *keys):
    for k in keys:
        if k in rec and rec[k] is not None:
            return rec[k]
    return None


class N8nAuditParser(Parser):
    SOURCE_TYPE = "n8n_audit"
    SECTOR = "common"
    ORIGINAL_FORMAT = "json"
    PRODUCT = {"name": "n8n", "vendor_name": "n8n GmbH"}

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

        event_type = _pick(rec, "eventType", "event_type", "type")
        name = rec.get("eventName")
        if event_type is None and isinstance(name, str) and name.startswith(STREAM_PREFIX):
            event_type = name.removeprefix(STREAM_PREFIX)
            payload = rec.get("payload")
            rec = {**(payload if isinstance(payload, dict) else {}), "ts": rec.get("ts")}
        if not event_type or not isinstance(event_type, str):  # fuzz finding: a dict/list is unhashable
            return None

        user = safe_str(_pick(rec, "user", "userEmail", "username"))
        src_ip = valid_ip(_pick(rec, "ip", "src_ip", "ipAddress") or meta.get("ip"))
        time_ms = self._time_ms(rec, meta)

        if event_type in _LOGIN_EVENTS or event_type in _LOGOUT_EVENTS or _login_result(event_type):
            return self._auth_event(event_type, user, src_ip, time_ms, rec, meta)
        return self._api_event(event_type, user, src_ip, time_ms, rec, meta)

    def _auth_event(self, event_type, user, src_ip, time_ms, rec, meta) -> dict:
        activity_id = 2 if event_type in _LOGOUT_EVENTS else 1
        # A failed login MUST NOT be recorded as a successful authentication --
        # that would suppress the brute-force/credential rules this feeds.
        status = "Failure" if _login_result(event_type) == "failed" else status_from_outcome(rec)
        message = f"n8n {event_type} for {user or 'unknown user'}"
        event = self.base_event(
            class_uid=_CLASS_AUTH,
            activity_id=activity_id,
            severity_id=SEV_HIGH if status == "Failure" else SEV_INFO,
            time_ms=time_ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(rec, meta),
            status=status,
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
        )
        if src_ip:
            event["src_endpoint"] = {"ip": src_ip}
        if user:
            event["actor"] = {"user": {"name": user}}
        return event

    def _api_event(self, event_type, user, src_ip, time_ms, rec, meta) -> Optional[dict]:
        verb = str(event_type).rsplit(".", 1)[-1].lower()
        activity_id, severity_id = _VERB_MAP.get(verb, (2, SEV_INFO))

        workflow_id = _pick(rec, "workflowId", "workflow_id")
        webhook_path = _pick(rec, "path", "webhookPath")

        message = f"n8n {event_type} by {user or 'unknown user'}"
        event = self.base_event(
            class_uid=_CLASS_API,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=time_ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(rec, meta),
            status=status_from_outcome(rec),
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
        )
        event["api"] = {"operation": str(event_type)}
        if src_ip:
            event["src_endpoint"] = {"ip": src_ip}
        if user:
            event["actor"] = {"user": {"name": user}}
        unmapped: dict = {"n8n": {}}
        if workflow_id:
            unmapped["n8n"]["workflow_id"] = workflow_id
        if webhook_path:
            unmapped["n8n"]["webhook_path"] = webhook_path
        if unmapped["n8n"]:
            event["unmapped"] = unmapped
        return event

    @staticmethod
    def _time_ms(rec: dict, meta: dict) -> int:
        return (to_epoch_ms(rec.get("ts"))
                or to_epoch_ms(rec.get("timestamp"))
                or receipt_ms(meta))

    @staticmethod
    def _logged_time(rec: dict, meta: dict) -> Optional[int]:
        return to_epoch_ms(meta.get("received_at"))
