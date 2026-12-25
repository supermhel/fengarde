"""Which CloudTrail calls turn off AWS logging, threat monitoring or an encryption key.

``control_change`` gives the API Activity (6003) activity of such a call and, when the call turns something off or
narrows it, what and which one. Call and parameter names are AWS's API definitions (botocore 1.45.8 service models);
CloudTrail writes the parameter names with a small first letter, so they are read without regard to case.

A record holds the new setting, not the old one: an ``UpdateTrail`` that sends ``isMultiRegionTrail: false`` to a
trail that never was multi-Region looks the same as one that narrows it.
"""
from __future__ import annotations

from typing import NamedTuple, Optional

from shared.ocsf import safe_str

UPDATE, DELETE = 3, 4
LOGGING, KEY = "logging", "key"
_MAX_NAME = 256

#: (service, call) -> (activity, what is turned off, its type, the parameter that names it)
_ALWAYS = {
    ("cloudtrail", "StopLogging"): (UPDATE, LOGGING, "CloudTrail trail", "name"),
    ("cloudtrail", "DeleteTrail"): (DELETE, LOGGING, "CloudTrail trail", "name"),
    ("cloudtrail", "StopEventDataStoreIngestion"): (UPDATE, LOGGING, "CloudTrail event data store", "eventdatastore"),
    ("cloudtrail", "DeleteEventDataStore"): (DELETE, LOGGING, "CloudTrail event data store", "eventdatastore"),
    ("guardduty", "DeleteDetector"): (DELETE, LOGGING, "GuardDuty detector", "detectorid"),
    ("guardduty", "StopMonitoringMembers"): (UPDATE, LOGGING, "GuardDuty member accounts", "accountids"),
    ("guardduty", "DisassociateMembers"): (UPDATE, LOGGING, "GuardDuty member accounts", "accountids"),
    ("guardduty", "DeleteMembers"): (DELETE, LOGGING, "GuardDuty member accounts", "accountids"),
    ("guardduty", "DisassociateFromAdministratorAccount"): (UPDATE, LOGGING, "GuardDuty detector", "detectorid"),
    ("guardduty", "DisassociateFromMasterAccount"): (UPDATE, LOGGING, "GuardDuty detector", "detectorid"),
    ("config", "StopConfigurationRecorder"): (UPDATE, LOGGING, "Config recorder", "configurationrecordername"),
    ("config", "DeleteConfigurationRecorder"): (DELETE, LOGGING, "Config recorder", "configurationrecordername"),
    ("config", "DeleteDeliveryChannel"): (DELETE, LOGGING, "Config delivery channel", "deliverychannelname"),
    ("kms", "DisableKey"): (UPDATE, KEY, "KMS key", "keyid"),
    # The key stops working at once; KMS deletes it after 7 to 30 days with a DeleteKey record of its own.
    ("kms", "ScheduleKeyDeletion"): (UPDATE, KEY, "KMS key", "keyid"),
    ("kms", "DeleteImportedKeyMaterial"): (DELETE, KEY, "KMS key", "keyid"),
}
_TRAIL_FLAGS = (
    ("ismultiregiontrail", "recording in the other Regions off"),
    ("includeglobalserviceevents", "events of global services such as IAM off"),
    ("isorganizationtrail", "recording of the other accounts of the organization off"),
    ("enablelogfilevalidation", "log file validation off"),
)


class ControlChange(NamedTuple):
    activity_id: int
    turned_off: Optional[str] = None   # LOGGING, KEY, or None: the call turns nothing off
    kind: str = ""
    name: str = ""
    detail: str = ""


def _lower(value) -> dict:
    return {str(k).lower(): v for k, v in value.items()} if isinstance(value, dict) else {}


def _is(value, wanted: bool) -> bool:
    return value is wanted or (isinstance(value, str) and value.strip().lower() == str(wanted).lower())


def _name(value) -> str:
    if isinstance(value, list):
        value = ", ".join(v for v in value if isinstance(v, str))
    return (safe_str(value) or "")[:_MAX_NAME]


def _recorded(params: dict) -> Optional[set]:
    """The management events ("read", "write") that the new selectors of a trail record in full, or None when the
    record does not show the selectors. A selector that leaves out sources or calls does not count as full."""
    basic, advanced = params.get("eventselectors"), params.get("advancedeventselectors")
    if not isinstance(basic, list) and not isinstance(advanced, list):
        return None
    out: set = set()
    for sel in map(_lower, basic if isinstance(basic, list) else []):
        if _is(sel.get("includemanagementevents"), False) or sel.get("excludemanagementeventsources"):
            continue
        mode = str(sel.get("readwritetype") or "All").lower()
        out |= {"readonly": {"read"}, "writeonly": {"write"}}.get(mode, {"read", "write"})
    for sel in map(_lower, advanced if isinstance(advanced, list) else []):
        fields = sel.get("fieldselectors")
        rows = [_lower(f) for f in fields] if isinstance(fields, list) else []
        by_field = {str(r.get("field")).lower(): r.get("equals") for r in rows}
        if by_field.get("eventcategory") != ["Management"] or set(by_field) - {"eventcategory", "readonly"}:
            continue
        only = by_field.get("readonly")
        if "readonly" not in by_field:
            out |= {"read", "write"}
        elif isinstance(only, list) and len(only) == 1:
            out.add("read" if _is(only[0], True) else "write")
    return out


def control_change(event_source, event_name: str, request) -> Optional[ControlChange]:
    """None for a call that is none of these."""
    service = str(event_source or "").lower().removesuffix(".amazonaws.com")
    params = _lower(request)
    known = _ALWAYS.get((service, event_name))
    if known:
        activity, off, kind, key = known
        return ControlChange(activity, off, kind, _name(params.get(key)))
    if (service, event_name) == ("cloudtrail", "UpdateTrail"):
        off = [text for key, text in _TRAIL_FLAGS if _is(params.get(key), False)]
        return ControlChange(UPDATE, LOGGING if off else None, "CloudTrail trail", _name(params.get("name")),
                             ", ".join(off))
    if (service, event_name) == ("cloudtrail", "PutEventSelectors"):
        kept = _recorded(params)
        lost = sorted({"read", "write"} - kept) if kept is not None else []
        return ControlChange(UPDATE, LOGGING if lost else None, "CloudTrail trail", _name(params.get("trailname")),
                             f"management events no longer recorded in full: {', '.join(lost)}" if lost else "")
    if (service, event_name) == ("guardduty", "UpdateDetector"):
        off = _is(params.get("enable"), False)
        return ControlChange(UPDATE, LOGGING if off else None, "GuardDuty detector", _name(params.get("detectorid")),
                             "suspended" if off else "")
    return None
