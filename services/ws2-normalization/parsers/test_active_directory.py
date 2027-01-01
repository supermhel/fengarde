"""Unit tests for the active_directory parser.

Run with:
    python services/ws2-normalization/parsers/test_active_directory.py
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Make shared/ and parsers/ importable when running this file directly.
HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent.parent   # services/

sys.path.insert(0, str(HERE.parent))   # ws2-normalization/ (so `parsers` pkg works)
sys.path.insert(0, str(SERVICES))       # services/ (so `shared` works)

from shared.ocsf import validate  # noqa: E402
from parsers.active_directory import ActiveDirectoryParser  # noqa: E402

PARSER = ActiveDirectoryParser()


def _raw(rec, meta=None):
    return {"source_type": "active_directory", "raw": rec, "meta": meta or {}}


REC_4625 = {
    "EventID": 4625, "TimeCreated": 1750000000000,
    "TargetUserName": "jdoe", "TargetDomainName": "BANKCORP",
    "TargetUserSid": "S-1-5-21-1", "IpAddress": "10.20.30.40",
    "WorkstationName": "wks-jdoe", "MacAddress": "AA:BB:CC:DD:EE:FF",
}


class TestActiveDirectoryParser(unittest.TestCase):

    def test_failed_logon_parses_with_valid_fields(self):
        event = PARSER.parse(_raw(REC_4625))
        self.assertIsNotNone(event)
        self.assertEqual(event["class_uid"], 3002)
        self.assertEqual(event["activity_id"], 4)
        self.assertEqual(event["status"], "Failure")
        self.assertEqual(event["src_endpoint"]["ip"], "10.20.30.40")
        self.assertEqual(event["src_endpoint"]["hostname"], "wks-jdoe")
        self.assertEqual(event["src_endpoint"]["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(event["actor"]["user"]["name"], "jdoe")
        self.assertEqual(event["actor"]["user"]["domain"], "BANKCORP")
        self.assertEqual(event["actor"]["user"]["uid"], "S-1-5-21-1")
        self.assertEqual(validate(event), [])

    def test_unknown_event_id_returns_none(self):
        self.assertIsNone(PARSER.parse(_raw({"EventID": 9999})))

    def test_wrong_typed_ip_mac_user_dropped_not_crashed(self):
        """F6 regression (adversarial repo-wide bug hunt, 2026-07-16): this
        parser skipped the M1 fix (services/shared/ocsf.py::valid_ip/
        valid_mac/safe_str) that db_audit/linux_ssh/mcp_agent/n8n_audit/
        opcua_audit/windows_eventlog already got -- see
        test_windows_eventlog.py's identical regression for the shared root
        cause. `rec` is attacker-controllable JSON; a wrong-typed IP/MAC/
        hostname/user field must be dropped from the event, never crash the
        parser and never produce a schema-invalid OCSF event that gets
        silently dead-lettered (missing a real logon/failure event on this
        bank-sector Authentication source).

        Note for future maintainers: this exact bug was NOT caught by
        test_property_hardening.py's generic Hypothesis fuzzing despite
        that suite covering every registered parser -- its random `raw`
        dicts essentially never happen to set EventID to one of this
        parser's 6 specific recognized values (4624/4634/4647/4625/4768/
        4771), so `parse()` returns None before ever reaching the
        vulnerable field assignments. A property test alone is not a
        substitute for a deterministic case on the parser's actual
        accepted-input shape.
        """
        rec = {
            "EventID": 4625, "TimeCreated": 1750000000000,
            "TargetUserName": {"bad": "type"}, "IpAddress": 12345,
            "MacAddress": ["also", "bad"], "WorkstationName": {"nested": True},
            "TargetUserSid": ["not", "a", "sid"],
        }
        event = PARSER.parse(_raw(rec))
        self.assertIsNotNone(event)
        self.assertEqual(validate(event), [])
        self.assertNotIn("src_endpoint", event)
        # actor.user.name is dropped (TargetUserName was wrong-typed) so the
        # whole actor block is absent -- SubjectUserName wasn't provided either.
        self.assertNotIn("actor", event)

    def test_wrong_typed_sid_alone_still_stringified_not_dropped(self):
        """TargetUserSid uses str(), not safe_str() (mirrors
        windows_eventlog.py) -- a wrong-typed sid degrades to a stringified
        value rather than silently dropping the whole actor/user block when
        the user's NAME is otherwise valid."""
        rec = {
            "EventID": 4625, "TimeCreated": 1750000000000,
            "TargetUserName": "jdoe", "TargetUserSid": ["weird"],
        }
        event = PARSER.parse(_raw(rec))
        self.assertIsNotNone(event)
        self.assertEqual(validate(event), [])
        self.assertEqual(event["actor"]["user"]["name"], "jdoe")
        self.assertEqual(event["actor"]["user"]["uid"], "['weird']")

    def test_workstation_dash_falls_back_to_computer(self):
        """Gap-hunt finding 5 (2026-08-26): Windows NTLM/network logons log a
        literal '-' WorkstationName. That's truthy, so the old
        ``WorkstationName or Computer`` chain never reached Computer and every
        such event grouped under src_endpoint.hostname='-' -- a permanently
        firing noise bucket for common_bruteforce_sourceless, with every
        coordinated-brute-force attempt colliding on ONE idempotent alert_id.
        '-' (like ''/None) must be treated as absent so Computer wins."""
        rec = {
            "EventID": 4625, "TimeCreated": 1750000000000,
            "TargetUserName": "jdoe", "IpAddress": "10.20.30.40",
            "WorkstationName": "-", "Computer": "DC01.bankcorp.local",
        }
        event = PARSER.parse(_raw(rec))
        self.assertIsNotNone(event)
        self.assertEqual(event["src_endpoint"]["hostname"], "DC01.bankcorp.local",
                         "'-' WorkstationName must fall back to Computer")
        self.assertEqual(event["src_endpoint"]["ip"], "10.20.30.40")
        self.assertEqual(validate(event), [])

    def test_workstation_dash_without_computer_yields_no_hostname(self):
        """'-' with no Computer: hostname must be ABSENT (not '-'), so the
        event can't land in the '-' grouping bucket at all. src_endpoint is
        still emitted because the source IP is present."""
        rec = {
            "EventID": 4625, "TimeCreated": 1750000000000,
            "TargetUserName": "jdoe", "IpAddress": "10.20.30.40",
            "WorkstationName": "-",
        }
        event = PARSER.parse(_raw(rec))
        self.assertIsNotNone(event)
        self.assertNotIn("hostname", event["src_endpoint"],
                         "hostname must be absent when WorkstationName is '-'; "
                         f"got {event['src_endpoint']!r}")
        self.assertEqual(event["src_endpoint"]["ip"], "10.20.30.40")
        self.assertEqual(validate(event), [])

    def test_empty_workstation_still_falls_back_to_computer(self):
        """Empty-string WorkstationName (falsy) keeps the pre-existing ``or``
        fallback working end-to-end."""
        rec = {
            "EventID": 4625, "TimeCreated": 1750000000000,
            "TargetUserName": "jdoe", "IpAddress": "10.20.30.40",
            "WorkstationName": "", "Computer": "DC02",
        }
        event = PARSER.parse(_raw(rec))
        self.assertIsNotNone(event)
        self.assertEqual(event["src_endpoint"]["hostname"], "DC02")
        self.assertEqual(validate(event), [])


    def test_logon_target_host_is_dst_endpoint(self):
        """gap-hunt R4-136: the machine the 4624 was logged on is the destination, so lateral-movement
        rules can count AD logons; src hostname keeps its WorkstationName -> Computer fallback."""
        rec = {"EventID": 4624, "TimeCreated": 1750000000000, "TargetUserName": "jdoe",
               "IpAddress": "10.0.0.5", "WorkstationName": "wks-jdoe", "Computer": "srv-file01"}
        ev = PARSER.parse(_raw(rec))
        self.assertEqual(ev["dst_endpoint"], {"hostname": "srv-file01"})
        self.assertEqual(ev["src_endpoint"]["hostname"], "wks-jdoe")
        self.assertEqual(validate(ev), [])
        no_computer = dict(rec)
        no_computer.pop("Computer")
        self.assertNotIn("dst_endpoint", PARSER.parse(_raw(no_computer)))


# --- ADR-012 WP 3: logon-session key (AD 4624) -------------------------------------------------------------------
# FIXTURE PROVENANCE: TEMPLATE-DERIVED (invented LogonId values in the documented field shape); not a real capture.
class TestActiveDirectoryLogonKey(unittest.TestCase):
    REC = {"EventID": 4624, "TimeCreated": 1750000000000, "TargetUserName": "jdoe",
           "IpAddress": "10.0.0.5", "WorkstationName": "wks-jdoe", "Computer": "srv-file01",
           "TargetLogonId": "0x00000000000CE96D"}

    def test_4624_target_logon_id_canonicalised_and_scoped_to_computer(self):
        ev = PARSER.parse(_raw(self.REC))
        self.assertEqual(ev["actor"]["session"], {"uid": "ce96d"})
        self.assertEqual(ev["siem"]["key_scope"], {"host": "srv-file01", "sensor": "active_directory"})
        self.assertEqual(validate(ev), [])

    def test_session_key_without_a_named_user(self):
        rec = {k: v for k, v in self.REC.items() if k != "TargetUserName"}
        rec["SubjectUserName"] = "-"
        ev = PARSER.parse(_raw(rec))
        self.assertEqual(ev["actor"], {"session": {"uid": "ce96d"}})
        self.assertEqual(validate(ev), [])

    def test_negative_values_dropped(self):
        for v in ("0x0", "-", "", None, 0, "0xZZ", "f" * 129, {"x": 1}):
            ev = PARSER.parse(_raw(dict(self.REC, TargetLogonId=v)))
            self.assertNotIn("session", ev.get("actor", {}), repr(v))
            self.assertNotIn("key_scope", ev["siem"], repr(v))
            self.assertEqual(validate(ev), [], repr(v))

    def test_no_computer_means_no_key(self):
        rec = {k: v for k, v in self.REC.items() if k != "Computer"}
        ev = PARSER.parse(_raw(rec))
        self.assertNotIn("session", ev["actor"])
        self.assertNotIn("key_scope", ev["siem"])

    def test_failed_logon_and_ticket_events_carry_no_session(self):
        for eid in (4625, 4768, 4771, 4634):
            ev = PARSER.parse(_raw(dict(self.REC, EventID=eid)))
            self.assertIsNotNone(ev, eid)
            self.assertNotIn("session", ev.get("actor", {}), eid)
            self.assertNotIn("key_scope", ev["siem"], eid)

    def test_name_domain_and_sid_come_from_one_side(self):
        rec = {"EventID": 4634, "TimeCreated": 1750000000000, "Computer": "dc01", "SubjectUserName": "svc",
               "SubjectDomainName": "CORP", "SubjectUserSid": "S-1-5-21-7", "TargetDomainName": "OTHER", "TargetUserSid": "S-1-5-21-9"}
        self.assertEqual(PARSER.parse(_raw(rec))["actor"]["user"], {"name": "svc", "domain": "CORP", "uid": "S-1-5-21-7"})
        for eid in (4624, 4634, 4647, 4768, 4771):  # "-" is an unknown account, not the process that asked
            ev = PARSER.parse(_raw(dict(rec, EventID=eid, TargetUserName="-")))
            self.assertNotIn("user", ev.get("actor", {}), eid)
            self.assertIn("for user ?", ev["message"])
        self.assertEqual(PARSER.parse(_raw(dict(rec, TargetUserName="jdoe", TargetDomainName="-")))["actor"]["user"],
                         {"name": "jdoe", "uid": "S-1-5-21-9"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
