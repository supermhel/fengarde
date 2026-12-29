"""Unit tests for the opcua_audit parser (v0.4 Track P2).

Fixtures here are SPEC-DERIVED from OPC UA Part 5's audit-event field
definitions, not captured from a live server -- labeled per the honest-
status convention (see the module docstring in opcua_audit.py).

Run with:
    python services/ws2-normalization/parsers/test_opcua_audit.py
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(SERVICES))

from shared.ocsf import validate  # noqa: E402
from parsers.opcua_audit import OpcUaAuditParser  # noqa: E402
from parsers import resolve  # noqa: E402

PARSER = OpcUaAuditParser()


def _raw(rec, meta=None):
    return {"source_type": "opcua_audit", "raw": rec, "meta": meta or {}}


class TestOpcUaAuditParser(unittest.TestCase):

    def test_session_create_is_authentication_logon(self):
        event = PARSER.parse(_raw({
            "eventType": "AuditCreateSessionEventType", "clientUserId": "engineer01",
            "clientAddress": "10.20.0.15", "serverId": "plc-line3",
            "status": True, "time": 1751500000000,
        }))
        self.assertIsNotNone(event)
        self.assertEqual(event["class_uid"], 3002)
        self.assertEqual(event["activity_id"], 1)
        self.assertEqual(event["status"], "Success")
        self.assertEqual(event["actor"]["user"]["name"], "engineer01")
        self.assertEqual(validate(event), [])

    def test_session_close_is_logoff(self):
        event = PARSER.parse(_raw({"eventType": "AuditCloseSessionEventType",
                                    "clientUserId": "engineer01"}))
        self.assertEqual(event["activity_id"], 2)

    def test_failed_session_is_high_severity_failure(self):
        event = PARSER.parse(_raw({"eventType": "AuditActivateSessionEventType",
                                    "clientUserId": "attacker", "status": False}))
        self.assertEqual(event["status"], "Failure")
        self.assertEqual(event["severity_id"], 4)  # SEV_HIGH

    def test_certificate_event_is_authentication(self):
        event = PARSER.parse(_raw({"eventType": "AuditCertificateInvalidEventType",
                                    "clientUserId": "unknown", "status": False}))
        self.assertEqual(event["class_uid"], 3002)
        self.assertEqual(event["status"], "Failure")
        self.assertEqual(event["activity_id"], 99)  # not a logon
        self.assertEqual(validate(event), [])

    def test_refused_create_session_is_not_a_logon(self):
        """No user is known at CreateSession, so its failure is no failed logon; ActivateSession's is."""
        rec = {"eventType": "AuditCreateSessionEventType", "clientUserId": "System/CreateSession", "status": False}
        event = PARSER.parse(_raw(rec))
        self.assertEqual((event["activity_id"], event["status"], event["severity_id"]), (99, "Failure", 4))
        self.assertEqual(validate(event), [])
        event = PARSER.parse(_raw({**rec, "eventType": "AuditActivateSessionEventType", "clientUserId": "bob"}))
        self.assertEqual((event["activity_id"], event["status"]), (1, "Failure"))

    def test_numeric_status_is_an_opcua_status_code(self):
        """0 is Good, 0x80...... is Bad (0x80210000: Bad_IdentityTokenRejected), also as a signed number."""
        for status, want in ((0, "Success"), (0x80210000, "Failure"), (0x80210000 - 2**32, "Failure"),
                             (False, "Failure"), (True, "Success"), (401, "Failure")):
            for kind in ("AuditActivateSessionEventType", "AuditWriteUpdateEventType"):
                event = PARSER.parse(_raw({"eventType": kind, "clientUserId": "bob", "status": status}))
                self.assertEqual(event["status"], want, (kind, status))
        event = PARSER.parse(_raw({"eventType": "AuditActivateSessionEventType", "success": 0}))
        self.assertEqual(event["status"], "Failure")  # a flag, not a status code

    def test_write_event_is_api_activity_update(self):
        event = PARSER.parse(_raw({
            "eventType": "AuditWriteUpdateEventType", "clientUserId": "engineer01",
            "clientAddress": "10.20.0.15", "serverId": "plc-line3",
            "nodeId": "ns=2;s=Line3.SetpointTemp", "status": True,
        }))
        self.assertEqual(event["class_uid"], 6003)
        self.assertEqual(event["activity_id"], 3)
        self.assertTrue(event["unmapped"]["ot"]["is_config_node"])
        self.assertEqual(event["unmapped"]["ot"]["device_type"], "plc")
        self.assertEqual(validate(event), [])

    def test_write_event_non_config_node_lower_severity(self):
        event = PARSER.parse(_raw({
            "eventType": "AuditWriteUpdateEventType", "clientUserId": "op1",
            "nodeId": "ns=2;s=Line3.HeartbeatCounter", "status": True,
        }))
        self.assertFalse(event["unmapped"]["ot"]["is_config_node"])
        self.assertEqual(event["severity_id"], 3)  # SEV_MEDIUM

    def test_method_call_is_api_activity_other(self):
        event = PARSER.parse(_raw({
            "eventType": "AuditUpdateMethodEventType", "clientUserId": "engineer01",
            "nodeId": "ns=2;s=Line3.ResetAlarm", "status": True,
        }))
        self.assertEqual(event["class_uid"], 6003)
        self.assertEqual((event["activity_id"], event["activity_name"]), (99, "AuditUpdateMethodEventType"))

    def test_a_passed_certificate_check_is_no_logon(self):
        event = PARSER.parse(_raw({"eventType": "AuditCertificateEventType", "clientUserId": "op", "status": True}))
        self.assertEqual((event["class_uid"], event["activity_id"], event["status"], event["activity_name"]),
                         (3002, 99, "Success", "AuditCertificateEventType"))

    def test_unknown_event_type_returns_none(self):
        self.assertIsNone(PARSER.parse(_raw({"eventType": "SomeOtherEventType"})))

    def test_missing_event_type_returns_none(self):
        self.assertIsNone(PARSER.parse(_raw({"clientUserId": "x"})))

    def test_malformed_input_returns_none(self):
        self.assertIsNone(PARSER.parse(_raw("not json")))
        self.assertIsNone(PARSER.parse(_raw(None)))
        self.assertIsNone(PARSER.parse({}))

    def test_json_string_raw_parses(self):
        import json
        event = PARSER.parse(_raw(json.dumps({
            "eventType": "AuditCreateSessionEventType", "clientUserId": "x"})))
        self.assertIsNotNone(event)

    def test_content_sniff_resolves_to_opcua_audit(self):
        payload = {"source_type": "unknown",
                   "raw": {"eventType": "AuditWriteUpdateEventType",
                           "nodeId": "ns=2;s=X", "clientUserId": "x"}}
        self.assertIsInstance(resolve(payload), OpcUaAuditParser)

    def test_type_uid_invariant(self):
        for rec in (
            {"eventType": "AuditCreateSessionEventType", "clientUserId": "x"},
            {"eventType": "AuditWriteUpdateEventType", "nodeId": "ns=2;s=X", "clientUserId": "x"},
            {"eventType": "AuditUpdateMethodEventType", "nodeId": "ns=2;s=X", "clientUserId": "x"},
        ):
            with self.subTest(rec=rec):
                event = PARSER.parse(_raw(rec))
                self.assertEqual(event["type_uid"],
                                event["class_uid"] * 100 + event["activity_id"])
                self.assertEqual(validate(event), [])

    def test_iso_timestamp_preserved_not_replaced_by_now(self):
        """Regression for H5: an ISO-8601 'time' used to fail the old
        isinstance(int, float) check and silently fall back to now(), losing
        the real event time. Must route through timeutil.to_epoch_ms()."""
        event = PARSER.parse(_raw({
            "eventType": "AuditCreateSessionEventType", "clientUserId": "x",
            "time": "2020-01-01T00:00:00Z",
        }))
        self.assertEqual(event["time"], 1577836800000)

    def test_wrong_typed_ip_and_user_dropped_not_crashed(self):
        """Regression for a Hypothesis property-testing finding (M1): see
        test_db_audit.py's identical regression for the shared root cause
        (services/shared/ocsf.py::valid_ip/safe_str)."""
        event = PARSER.parse(_raw({
            "eventType": "AuditCreateSessionEventType",
            "clientAddress": 12345, "clientUserId": {"bad": "type"},
        }))
        self.assertIsNotNone(event)
        self.assertEqual(validate(event), [])
        self.assertNotIn("src_endpoint", event)
        self.assertNotIn("actor", event)


if __name__ == "__main__":
    unittest.main(verbosity=2)
