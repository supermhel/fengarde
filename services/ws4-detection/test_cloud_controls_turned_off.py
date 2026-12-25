"""Turning off AWS logging, threat monitoring or an encryption key raises one alert that says who, what and whether AWS
carried it out. Runs the real WS-2 normalizer, the shipped rules and make_alert.

The records are built from AWS's API definitions (operation and parameter names, botocore 1.45.8) in the outer shape
of a CloudTrail record. They are not captured records.

Run: python services/ws4-detection/test_cloud_controls_turned_off.py
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
for entry in (HERE, ROOT / "services", ROOT / "services" / "ws2-normalization"):
    sys.path.insert(0, str(entry))


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ws2 = _load("ws2_main", ROOT / "services" / "ws2-normalization" / "main.py")
ws4 = _load("ws4_main", HERE / "main.py")
from engine import load_rules  # noqa: E402

LOG_OFF, LOG_REFUSED = "3f1b9eb8-3aaf-4100-97d4-95393357af1f", "a7e5dce8-2c89-4876-bf39-53b57ce37767"
KEY_OFF, KEY_REFUSED = "8af0b030-8410-4ec5-907b-c6a945866680", "6af0d648-cb75-4583-ba32-330617710e46"
TRAIL = "arn:aws:cloudtrail:eu-central-1:123456789012:trail/org-trail"
KEY = "arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
ROLE = "arn:aws:iam::123456789012:role/infra-deploy"
USER = {"type": "IAMUser", "accountId": "123456789012", "userName": "mallory",
        "arn": "arn:aws:iam::123456789012:user/mallory"}
RUN = {"type": "AssumedRole", "arn": "arn:aws:sts::123456789012:assumed-role/infra-deploy/run-4711",
       "sessionContext": {"sessionIssuer": {"type": "Role", "arn": ROLE, "userName": "infra-deploy"}}}
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def event(service, call, params, error=None, identity=None):
    rec = {"eventTime": "2026-12-01T10:00:00Z", "eventSource": f"{service}.amazonaws.com", "eventName": call,
           "awsRegion": "eu-central-1", "sourceIPAddress": "203.0.113.7", "userIdentity": identity or USER,
           "requestParameters": params, "responseElements": None, "eventID": f"{service}-{call}"}
    if error:
        rec["errorCode"] = error
    ev, errors = ws2.normalize_one({"source_type": "cloudtrail", "raw": rec, "meta": {}})
    assert ev is not None, errors
    return ev


def alerts(ev):
    return [ws4.make_alert(ev, rule, 0) for rule in ws4.Detector().process(ev)[1]]


def advanced(*fields):
    return {"fieldSelectors": [{"field": f, "equals": v} for f, v in fields]}


MANAGEMENT = ("eventCategory", ["Management"])
#: (service, call, parameters, activity, what the alert must name)
TURNS_OFF = [
    ("cloudtrail", "StopLogging", {"name": TRAIL}, 3, TRAIL),
    ("cloudtrail", "DeleteTrail", {"name": "org-trail"}, 4, "org-trail"),
    ("cloudtrail", "UpdateTrail", {"name": "org-trail", "isMultiRegionTrail": False}, 3, "other Regions off"),
    ("cloudtrail", "UpdateTrail", {"name": "org-trail", "includeGlobalServiceEvents": False}, 3, "global services"),
    ("cloudtrail", "UpdateTrail", {"name": "org-trail", "isOrganizationTrail": False}, 3, "other accounts"),
    ("cloudtrail", "UpdateTrail", {"name": "org-trail", "enableLogFileValidation": False}, 3, "validation off"),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "eventSelectors": [
        {"readWriteType": "All", "includeManagementEvents": False, "dataResources": []}]}, 3, "in full: read, write"),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "eventSelectors": [
        {"readWriteType": "ReadOnly", "includeManagementEvents": True}]}, 3, "in full: write"),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "eventSelectors": []}, 3, "in full: read, write"),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "eventSelectors": [
        {"readWriteType": "All", "excludeManagementEventSources": ["kms.amazonaws.com"]}]}, 3, "in full: read, write"),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "advancedEventSelectors": [
        advanced(("eventCategory", ["Data"]), ("resources.type", ["AWS::S3::Object"]))]}, 3, "in full: read, write"),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "advancedEventSelectors": [
        advanced(MANAGEMENT, ("readOnly", ["true"]))]}, 3, "in full: write"),
    ("cloudtrail", "StopEventDataStoreIngestion", {"eventDataStore": "eds-1"}, 3, "eds-1"),
    ("cloudtrail", "DeleteEventDataStore", {"eventDataStore": "eds-1"}, 4, "eds-1"),
    ("guardduty", "DeleteDetector", {"detectorId": "d-1"}, 4, "d-1"),
    ("guardduty", "UpdateDetector", {"detectorId": "d-1", "enable": False}, 3, "d-1: suspended"),
    ("guardduty", "StopMonitoringMembers", {"detectorId": "d-1", "accountIds": ["111122223333", "444455556666"]}, 3,
     "111122223333, 444455556666"),
    ("guardduty", "DisassociateMembers", {"detectorId": "d-1", "accountIds": ["111122223333"]}, 3, "111122223333"),
    ("guardduty", "DeleteMembers", {"detectorId": "d-1", "accountIds": ["111122223333"]}, 4, "111122223333"),
    ("guardduty", "DisassociateFromAdministratorAccount", {"detectorId": "d-1"}, 3, "d-1"),
    ("guardduty", "DisassociateFromMasterAccount", {"detectorId": "d-1"}, 3, "d-1"),
    ("config", "StopConfigurationRecorder", {"configurationRecorderName": "default"}, 3, "default"),
    ("config", "DeleteConfigurationRecorder", {"configurationRecorderName": "default"}, 4, "default"),
    ("config", "DeleteDeliveryChannel", {"deliveryChannelName": "default"}, 4, "default"),
    ("kms", "DisableKey", {"keyId": KEY}, 3, KEY),
    ("kms", "ScheduleKeyDeletion", {"keyId": KEY, "pendingWindowInDays": 7}, 3, KEY),
    ("kms", "DeleteImportedKeyMaterial", {"keyId": KEY}, 4, KEY),
]
#: Everyday calls of an administrator, an infrastructure tool or AWS itself. None may raise one of the four alerts.
NORMAL = [
    ("cloudtrail", "StartLogging", {"name": TRAIL}),
    ("cloudtrail", "CreateTrail", {"name": "org-trail", "isMultiRegionTrail": False}),
    ("cloudtrail", "UpdateTrail", {"name": "org-trail", "s3BucketName": "logs"}),
    ("cloudtrail", "UpdateTrail", {"name": "org-trail", "isMultiRegionTrail": True, "includeGlobalServiceEvents": True,
                                   "enableLogFileValidation": True}),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "eventSelectors": [
        {"readWriteType": "All", "includeManagementEvents": True,
         "dataResources": [{"type": "AWS::S3::Object", "values": ["arn:aws:s3"]}]}]}),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "eventSelectors": [
        {"readWriteType": "ReadOnly"}, {"readWriteType": "WriteOnly"}]}),
    ("cloudtrail", "PutEventSelectors", {"trailName": "org-trail", "advancedEventSelectors": [
        advanced(MANAGEMENT), advanced(("eventCategory", ["Data"]), ("resources.type", ["AWS::S3::Object"]))]}),
    ("cloudtrail", "PutEventSelectors", None),
    ("cloudtrail", "GetTrailStatus", {"name": TRAIL}),
    ("guardduty", "UpdateDetector", {"detectorId": "d-1", "enable": True, "findingPublishingFrequency": "ONE_HOUR"}),
    ("guardduty", "UpdateDetector", {"detectorId": "d-1"}),
    ("guardduty", "CreateDetector", {"enable": True}),
    ("config", "StartConfigurationRecorder", {"configurationRecorderName": "default"}),
    ("config", "PutConfigurationRecorder", {"configurationRecorder": {"name": "default"}}),
    ("kms", "RotateKey", None),
    ("kms", "RotateKeyOnDemand", {"keyId": KEY}),
    ("kms", "EnableKeyRotation", {"keyId": KEY}),
    ("kms", "CancelKeyDeletion", {"keyId": KEY}),
    ("kms", "EnableKey", {"keyId": KEY}),
    ("kms", "GenerateDataKey", {"keyId": KEY}),
    ("kms", "DeleteAlias", {"aliasName": "alias/old"}),
    ("cognito-idp", "DeleteTrail", {"name": "not CloudTrail"}),
]


def test_turned_off_and_refused():
    for service, call, params, activity, named in TURNS_OFF:
        done, refused = (KEY_OFF, KEY_REFUSED) if service == "kms" else (LOG_OFF, LOG_REFUSED)
        for error, want in ((None, done), ("AccessDenied", refused)):
            ev = event(service, call, params, error)
            got = alerts(ev)
            check([a["rule_id"] for a in got] == [want], f"{call} {error}: raised {[a['rule_title'] for a in got]}")
            check((ev["class_uid"], ev["activity_id"], ev["type_uid"]) == (6003, activity, 600300 + activity),
                  f"{call}: {ev['class_uid']}/{ev['activity_id']}")
            for a in got:
                check(a["actor"]["user"]["name"] == USER["arn"], f"{call}: who is {a.get('actor')}")
                check(named in a["message"], f"{call}: {named!r} is not in {a['message']!r}")
                check(("refused by AWS (AccessDenied)" in a["message"]) is bool(error), f"{call}: {a['message']}")
                check(a["api"].get("response") == ({"error": error} if error else None), f"{call}: {a['api']}")
                check(a["api"]["operation"] == call and a["resources"][0]["type"], f"{call}: {a.get('resources')}")


def test_normal_calls():
    for service, call, params in NORMAL:
        for error in (None, "AccessDenied"):
            ev = event(service, call, params, error)
            check(not alerts(ev), f"{call} {params} {error}: raised {[a['rule_title'] for a in alerts(ev)]}")
            check("resources" not in ev, f"{call}: marked as turned off")
    ev = event("kms", "DisableKey", {"keyId": KEY}, "ThrottlingException")
    check(not alerts(ev), "a throttled call, which the caller repeats, raised an alert")


def test_odd_records():
    """No parameters or strange ones: still an alert for a call that always turns something off, never a crash."""
    for params in (None, [], "x", {"name": None}, {"name": {"a": 1}}, {"NAME": 7}):
        check(len(alerts(event("cloudtrail", "StopLogging", params))) == 1, f"StopLogging {params!r}")
    for selectors in ({}, [None, 3, "x"], [{"fieldSelectors": 4}], [{"fieldSelectors": [{"field": [], "equals": {}}]}]):
        for key in ("eventSelectors", "advancedEventSelectors"):
            event("cloudtrail", "PutEventSelectors", {"trailName": "t", key: selectors})
    ev = event("cloudtrail", "StopLogging", {"name": "x\x1b[31m" + "y" * 5000})
    check("\x1b" not in json.dumps(ev) and "\\u001b" not in json.dumps(ev), "control characters kept")
    check(len(ev["resources"][0]["name"]) <= 256, "an endless name is kept whole")


def test_exclusion():
    """The list ships empty; a role on it is left out for every session of that role, and only for that role."""
    ev, other = (event("cloudtrail", "StopLogging", {"name": TRAIL}, identity=i) for i in (RUN, USER))
    check(len(alerts(ev)) == 1, "the shipped list must leave nobody out")
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(ROOT / "contracts" / "allowlists", Path(tmp) / "allowlists")
        (Path(tmp) / "allowlists" / "cloud_automation_principals.yml").write_text(
            json.dumps({"entries": [ROLE]}), encoding="utf-8")
        rules = {r.id: r for r in load_rules(ROOT / "contracts" / "rules", Path(tmp) / "allowlists")}
        check(not rules[LOG_OFF]._eval_condition(ev), "the listed role still raises the alert")
        check(rules[LOG_OFF]._eval_condition(other), "somebody else is left out too")


def test_harmless_days():
    """The figures in docs/guides/running-the-stack.md: an infrastructure tool's everyday calls, and the day it takes
    down one test account (trail stopped and deleted, recorder stopped, one key scheduled for deletion)."""
    teardown = [("cloudtrail", "StopLogging", {"name": TRAIL}), ("cloudtrail", "DeleteTrail", {"name": TRAIL}),
                ("config", "StopConfigurationRecorder", {"configurationRecorderName": "default"}),
                ("kms", "ScheduleKeyDeletion", {"keyId": KEY})]
    everyday = [event(s, c, p, identity=RUN) for s, c, p in NORMAL]
    down = [event(s, c, p, identity=RUN) for s, c, p in teardown]
    check((len(everyday), sum(len(alerts(e)) for e in everyday)) == (22, 0), "everyday calls: not 0 alerts for 22 calls")
    check([a["rule_id"] for e in down for a in alerts(e)] == [LOG_OFF, LOG_OFF, LOG_OFF, KEY_OFF], "teardown: not 4 alerts")


def test_other_alerts_unchanged():
    """Only an event that names a resource adds the new fields."""
    rule = next(iter(ws4.Detector().rules))
    plain = event("iam", "CreateUser", {"userName": "x"})
    check(not {"message", "api", "resources"} & set(ws4.make_alert(plain, rule, 0)), "an ordinary alert changed")


if __name__ == "__main__":
    test_turned_off_and_refused()
    test_normal_calls()
    test_odd_records()
    test_exclusion()
    test_harmless_days()
    test_other_alerts_unchanged()
    for line in FAILS:
        print("FAIL:", line)
    print(f"test_cloud_controls_turned_off: {'FAIL' if FAILS else 'OK'}")
    sys.exit(1 if FAILS else 0)
