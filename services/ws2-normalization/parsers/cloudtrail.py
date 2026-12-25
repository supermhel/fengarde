"""AWS CloudTrail parser: management/data-event records -> OCSF.

v0.5 Track A4 (first cloud-control-plane producer). CloudTrail's JSON record
shape is publicly documented (https://docs.aws.amazon.com/awscloudtrail/latest/
userguide/cloudtrail-event-reference-record-contents.html) -- fixtures here
are spec-derived, same discipline as opcua_audit.py/k8s_audit.py, not captured
from a real AWS account.

Mapping (Contract A / ocsf-classes.md):
    eventName == "ConsoleLogin"  -> 3002 Authentication, activity_id 1 Logon,
        status from responseElements.ConsoleLogin (Success/Failure).
    every other eventName        -> 6003 API Activity, activity_id from a
        verb-prefix heuristic on eventName (Create/Put/Run->1, Describe/Get/
        List->2, Update/Modify/Attach->3, Delete/Terminate/Remove->4,
        default 2). A call that turns off logging, threat monitoring or an
        encryption key gets its activity from ``cloudtrail_controls`` instead,
        plus ``api``, ``resources`` (what was turned off) and
        ``unmapped.cloud.turned_off`` ("logging" or "key").

``unmapped.cloud.principal`` is who may be excluded in a rule: the role behind
an assumed-role session (the session name changes with every run), else the
actor. ``unmapped.cloud.error_code`` is AWS's reason when the call failed.

``unmapped.cloud.identity_type``/``mfa_used`` carry userIdentity.type and
additionalEventData.MFAUsed straight through -- consumed by
contracts/rules/cloud_root_console_login.yml (root login, no MFA).
"""
from __future__ import annotations

from typing import Optional

from .base import Parser, SEV_BY_CATEGORY, SEV_HIGH, SEV_INFO, status_from_outcome
from .cloudtrail_controls import DELETE, control_change
from .timeutil import receipt_ms, to_epoch_ms
from shared.ocsf import valid_ip, safe_str

_CLASS_AUTH = 3002
_CLASS_API = 6003

_PREFIX_TO_ACTIVITY = [
    (("Create", "Put", "Run", "Add", "Register"), 1, "write"),
    (("Describe", "Get", "List", "Head"), 2, "read"),
    (("Update", "Modify", "Attach", "Set"), 3, "modify"),
    (("Delete", "Terminate", "Remove", "Detach"), 4, "destroy"),
]


def _classify_api(event_name: str):
    for prefixes, activity_id, category in _PREFIX_TO_ACTIVITY:
        if event_name.startswith(prefixes):
            return activity_id, SEV_BY_CATEGORY[category]
    return 2, SEV_BY_CATEGORY["read"]


#: AWS answers these when a caller is too fast; the caller sends the same call again.
_THROTTLED = ("Throttling", "ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


class CloudTrailParser(Parser):
    SOURCE_TYPE = "cloudtrail"
    SECTOR = "common"
    ORIGINAL_FORMAT = "json"
    PRODUCT = {"name": "AWS CloudTrail", "vendor_name": "Amazon Web Services"}

    def parse(self, raw: dict) -> Optional[dict]:
        rec = raw.get("raw")
        if not isinstance(rec, dict):
            return None
        meta = raw.get("meta") or {}

        event_name = str(rec.get("eventName") or "")
        if not event_name:
            return None
        _user_identity_raw = rec.get("userIdentity")
        user_identity: dict = _user_identity_raw if isinstance(_user_identity_raw, dict) else {}

        change = None
        error = safe_str(rec.get("errorCode")) or ""
        message = f"CloudTrail {event_name} ({rec.get('eventSource', '?')})"
        if event_name == "ConsoleLogin":
            _response_raw = rec.get("responseElements")
            response: dict = _response_raw if isinstance(_response_raw, dict) else {}
            status = status_from_outcome(response, keys=("ConsoleLogin",))
            activity_id = 1
            severity_id = SEV_INFO if status == "Success" else SEV_HIGH
            class_uid = _CLASS_AUTH
        else:
            change = control_change(rec.get("eventSource"), event_name, rec.get("requestParameters"))
            if change:
                activity_id = change.activity_id
                severity_id = (SEV_BY_CATEGORY["destroy"] if activity_id == DELETE
                               else SEV_HIGH if change.turned_off else SEV_BY_CATEGORY["modify"])
            else:
                activity_id, severity_id = _classify_api(event_name)
            status = "Success"  # CloudTrail records the call was made; errorCode (if any) below
            if rec.get("errorCode"):
                status = "Failure"
            class_uid = _CLASS_API
            if change and change.turned_off:
                what = f"{change.kind} {change.name or '(not named)'}" + (f": {change.detail}" if change.detail else "")
                message += f" - {'refused by AWS (' + error + ')' if error else 'done'}: {what}"

        event = self.base_event(
            class_uid=class_uid,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=self._time_ms(rec, meta),
            ingest_id=meta.get("ingest_id") or rec.get("eventID"),
            status=status,
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
        )

        name = self._actor_name(user_identity)
        if name:
            event["actor"] = {"user": {"name": name}}

        src_ip = valid_ip(rec.get("sourceIPAddress"))
        if src_ip:
            event["src_endpoint"] = {"ip": src_ip}

        _additional_raw = rec.get("additionalEventData")
        additional: dict = _additional_raw if isinstance(_additional_raw, dict) else {}
        event["unmapped"] = {
            "cloud": {
                "identity_type": user_identity.get("type"),
                "mfa_used": additional.get("MFAUsed"),
                "event_source": rec.get("eventSource"),
            }
        }
        if change and change.turned_off:
            event["api"] = {"operation": event_name, "service": {"name": str(rec.get("eventSource"))}}
            event["resources"] = [{"type": change.kind, "name": change.name}]
            cloud = event["unmapped"]["cloud"]
            cloud["principal"] = self._principal(user_identity) or name or "unknown"
            if error:
                event["api"]["response"] = {"error": error}
                cloud["error_code"] = error
            if error not in _THROTTLED:
                cloud["turned_off"] = change.turned_off
            if change.detail:
                cloud["change"] = change.detail
        return event

    @staticmethod
    def _principal(identity: dict) -> str:
        """The role ARN behind an assumed-role session, else ''."""
        context = identity.get("sessionContext")
        issuer = context.get("sessionIssuer") if isinstance(context, dict) else None
        return safe_str(issuer.get("arn") if isinstance(issuer, dict) else None) or ""

    @staticmethod
    def _actor_name(identity: dict) -> str:
        """``arn`` when the record has one. AWS's record of a failed IAM sign-in has none, only
        ``accountId`` and ``userName``: build the user's ARN from them, so one user has one name
        (an IAM path is not in the record). A hidden user name names nobody: AWS replaces it when
        the typed name is not a user. Otherwise the account id."""
        arn = safe_str(identity.get("arn"))
        if arn:
            return arn
        account = safe_str(identity.get("accountId"))
        user = safe_str(identity.get("userName"))
        if user == "HIDDEN_DUE_TO_SECURITY_REASONS":
            return ""
        if account and user and identity.get("type") == "IAMUser":
            return f"arn:aws:iam::{account}:user/{user}"
        return account or ""

    @staticmethod
    def _time_ms(rec: dict, meta: dict) -> int:
        # FIX 15: numeric fallback now also routes through to_epoch_ms so
        # FILETIME / epoch-seconds / ms normalize identically (the old
        # `int(ra*1000) if ra<1e12 else int(ra)` mishandled FILETIME).
        ts = rec.get("eventTime")
        if isinstance(ts, str) and ts:
            parsed = to_epoch_ms(ts)
            if parsed:
                return parsed
        return receipt_ms(meta)
