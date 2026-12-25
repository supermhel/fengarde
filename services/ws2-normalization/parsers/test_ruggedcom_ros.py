"""Unit tests for the ruggedcom_ros parser (Siemens RUGGEDCOM ROS security syslog).

Every line here is SYNTHETIC: written by this project from the message templates in the public "RUGGEDCOM ROS v5.5
Configuration Manual, For RSG2488" (C79000-G8976-1472-01, 10/2020, section 1.3 "Logged Security Events"), with
documentation addresses, made-up users and made-up hostnames. None was captured from a device, so these tests prove
the parser reads the documented shapes, not that it reads every firmware's real output.

Run with:
    python services/ws2-normalization/parsers/test_ruggedcom_ros.py
"""
from __future__ import annotations

import re
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(SERVICES))

from shared.ocsf import validate  # noqa: E402
from parsers import resolve, resolve_declined  # noqa: E402
from parsers.ruggedcom_ros import RuggedcomRosParser  # noqa: E402

PARSER = RuggedcomRosParser()
HDR = "<190>Dec 15 10:00:00 rsg-cell2 "      # local7.info: the ROS default remote facility
PFX = "2026-12-15 10:00:00 INFO 37C "        # ROS's own {date} {time} LEVEL {temperature} prefix


def _parse(line, meta=None):
    return PARSER.parse({"source_type": "ruggedcom_ros", "raw": line, "meta": meta or {}})


def _routed(line, source_type="generic_syslog"):
    return resolve({"source_type": source_type, "raw": line, "meta": {}}).SOURCE_TYPE


class _Base(unittest.TestCase):
    def assertEvent(self, line, cls, act, status, user, ip=None, meta=None):
        ev = _parse(line, meta)
        self.assertIsNotNone(ev, line)
        self.assertEqual(validate(ev), [], line)
        self.assertEqual((ev["class_uid"], ev["activity_id"], ev["status"]), (cls, act, status), line)
        self.assertEqual(ev["type_uid"], cls * 100 + act)
        self.assertEqual(ev["siem"]["source_type"], "ruggedcom_ros")
        self.assertEqual(ev["unmapped"]["siemens"]["family"], "ruggedcom_ros")
        self.assertEqual(ev["actor"]["user"]["name"], user)
        if ip is not None:
            self.assertEqual(ev["src_endpoint"]["ip"], ip)
        else:
            self.assertNotIn("src_endpoint", ev)
        return ev


class TestAuthentication(_Base):

    def test_local_logon(self):
        ev = self.assertEvent(HDR + PFX + "Console user 'tech1' logged in with admin level", 3002, 1, "Success",
                              "tech1")
        siemens = ev["unmapped"]["siemens"]
        self.assertEqual((siemens["interface"], siemens["access_level"], siemens["device"]),
                         ("Console", "admin", "rsg-cell2"))
        self.assertEqual(siemens["facility"], 23)
        self.assertEqual(ev["dst_endpoint"], {"hostname": "rsg-cell2"})

    def test_network_logon_each_level(self):
        for level in ("admin", "operator", "guest"):
            ev = self.assertEvent(HDR + PFX + f"SSH user 'tech1' logged in with {level} level 198.51.100.7",
                                  3002, 1, "Success", "tech1", "198.51.100.7")
            self.assertEqual(ev["unmapped"]["siemens"]["access_level"], level)
            self.assertEqual(ev["unmapped"]["siemens"]["protocol"], "SSH")

    def test_public_key_logon(self):
        ev = self.assertEvent(HDR + PFX + "SSH user tech1 (pub id 2 fingerprint:5e:1d:0c:aa) logged in with "
                              "operator access 198.51.100.7", 3002, 1, "Success", "tech1", "198.51.100.7")
        self.assertEqual((ev["unmapped"]["siemens"]["key_id"], ev["unmapped"]["siemens"]["key_fingerprint"]),
                         ("2", "5e:1d:0c:aa"))

    def test_failed_logons(self):
        ev = self.assertEvent(HDR + PFX + "Failed Console user 'mallory' login attempt", 3002, 4, "Failure",
                              "mallory")
        self.assertEqual(ev["unmapped"]["siemens"]["event"], "logon_failed_local")
        ev = self.assertEvent(HDR + PFX + "Failed HTTPS user 'mallory' login attempt 203.0.113.66", 3002, 4,
                              "Failure", "mallory", "203.0.113.66")
        self.assertEqual(ev["unmapped"]["siemens"]["event"], "logon_failed_network")

    def test_logoffs_and_the_documented_typesetting_variants(self):
        for line in ("console user 'tech1', cmd: Logged out",          # lower-case interface word
                     "Console user 'tech1, cmd: Logged out",            # closing quote missing
                     "Console user 'tech1' , cmd: Logged out"):         # space before the comma
            self.assertEvent(HDR + PFX + line, 3002, 2, "Success", "tech1")
        for line in ("SSH user 'tech1' (198.51.100.7), cmd: Logged out",
                     "Telnet user 'tech1' 198.51.100.7, cmd: loggd out",
                     "HTTPS user 'tech1' logged out (IP:198.51.100.7)."):
            self.assertEvent(HDR + PFX + line, 3002, 2, "Success", "tech1", "198.51.100.7")

    def test_ipv6_source(self):
        self.assertEvent(HDR + PFX + "Failed SSH user 'mallory' login attempt 2001:db8::66", 3002, 4, "Failure",
                         "mallory", "2001:db8::66")


class TestAccountChange(_Base):

    def test_password_changed(self):
        for acct in ("Admin", "Operator", "Guest"):
            ev = self.assertEvent(HDR + PFX + f"HTTPS user 'tech1' (198.51.100.7) Passwords {acct} Password - "
                                  "MODIFIED.", 3003, 3, "Success", "tech1", "198.51.100.7")
            self.assertEqual(ev["unmapped"]["siemens"]["account_level"], acct.lower())
            self.assertNotIn("target_user", ev["unmapped"])   # ROS names the account by level only

    def test_password_changed_on_console(self):
        self.assertEvent(HDR + PFX + "Console user 'tech1' Passwords Guest Password - MODIFIED.", 3003, 3,
                         "Success", "tech1")

    def test_account_deleted_by_emptying_the_name(self):
        # the manual breaks the line after "new:-": the dash may be a hyphenation artefact, so all readings count
        for new in ("new: - MODIFIED.", "new:- MODIFIED.", "new:-MODIFIED.", "new:MODIFIED."):
            ev = self.assertEvent(HDR + PFX + "HTTPS user tech1 198.51.100.7, Passwords Guest Username, old: "
                                  f"viewer2, {new}", 3003, 4, "Success", "tech1", "198.51.100.7")
            self.assertEqual(ev["unmapped"]["target_user"], {"name": "viewer2"})

    def test_rename_and_companion_lines_are_not_mapped(self):
        self.assertIsNone(_parse(HDR + PFX + "HTTPS user tech1 198.51.100.7, Passwords Guest Username, old: guest, "
                                 "new: viewer - MODIFIED."))
        self.assertIsNone(_parse(HDR + PFX + "'admin' level password changed"))


PORT_PFX = "2026-12-15 10:00:00 WARN 43C "
MAC = "00-0A-DC-12-30-00"


class TestPortSecurity(unittest.TestCase):
    """802.1X port security: no account and no address, the client is a MAC on a switch port."""

    def assertPort(self, line, act, status, event, port="1", vlan="1"):
        ev = _parse(line)
        self.assertIsNotNone(ev, line)
        self.assertEqual(validate(ev), [], line)
        self.assertEqual((ev["class_uid"], ev["activity_id"], ev["type_uid"], ev["status"]),
                         (3002, act, 300200 + act, status), line)
        siemens = ev["unmapped"]["siemens"]
        self.assertEqual((siemens["family"], siemens["event"], siemens["protocol"], siemens["switch_port"],
                          siemens["vlan"]), ("ruggedcom_ros", event, "802.1X", port, vlan), line)
        self.assertEqual(ev["src_endpoint"], {"mac": "00:0A:DC:12:30:00"}, line)   # one canonical MAC form
        self.assertNotIn("actor", ev)
        return ev

    def test_auth_failed(self):
        ev = self.assertPort(HDR + PORT_PFX + f"802.1X port 1 auth failed, addr {MAC}, 1", 4, "Failure",
                             "port_auth_failed")
        self.assertEqual(ev["dst_endpoint"], {"hostname": "rsg-cell2"})
        self.assertEqual((ev["unmapped"]["siemens"]["device"], ev["unmapped"]["siemens"]["ros_level"]),
                         ("rsg-cell2", "WARN"))
        self.assertEqual(ev["severity_id"], 3)                                    # the manual says Warning

    def test_authorized(self):
        ev = self.assertPort(HDR + PFX + f"802.1X port 1 authorized addr {MAC}, 1", 1, "Success", "port_authorized")
        self.assertEqual(ev["severity_id"], 1)

    def test_variants(self):
        # the manual runs time and level together ("{time}WARN"); colons and lower case are the same device
        self.assertPort(HDR + "2026-12-15 10:00:00WARN 43C 802.1X port 24 auth failed, addr 00:0a:dc:12:30:00, 4094",
                        4, "Failure", "port_auth_failed", port="24", vlan="4094")
        ev = self.assertPort(f"802.1X port 1 authorized addr {MAC}, 1", 1, "Success", "port_authorized")
        self.assertNotIn("dst_endpoint", ev)                                      # no header, so no device

    def test_what_is_not_read(self):
        for body in (
            f"Secure port 1 learned addr {MAC}, 1",                  # companion line of the same admission
            f"SSH port 1 authorized addr {MAC}, 1",                  # only 802.1X is read
            f"802.1X port 1/1 authorized addr {MAC}, 1",             # port and VLAN are plain numbers
            f"802.1X port 1 authorized addr {MAC}, VLAN 1",
            f"802.1X port 1 authorized addr {MAC}",
            "802.1X port 1 auth failed, addr 00-0A-DC:12-30-00, 1",  # mixed separators
            "802.1X port 1 auth failed, addr 00-0A-DC-12-30, 1",     # five octets
            f"802.1X port 1 auth failed addr {MAC}, 1",              # the template has a comma
            f"802.1X port 1 auth failed, addr {MAC}, 1 extra",
        ):
            self.assertIsNone(_parse(HDR + PORT_PFX + body), body)

    def test_routing(self):
        body = f"802.1X port 1 auth failed, addr {MAC}, 1"
        for st in ("generic_syslog", ""):
            self.assertEqual(_routed(HDR + PORT_PFX + body, source_type=st), "ruggedcom_ros")
        self.assertEqual(_routed(HDR + "app[7]: " + body), "generic_syslog")
        self.assertEqual(_routed(HDR + PORT_PFX + f"Secure port 1 learned addr {MAC}, 1"), "generic_syslog")


class TestDeviceState(unittest.TestCase):
    """The lockout and the configuration change: no account, no address."""

    LOCK = HDR + "2026-12-15 10:00:00 WARN 37C Excessive failed SSH access/login attempts, service locked."
    CHANGE = HDR + PFX + "Configuration changed"

    def test_lockout(self):
        ev = _parse(self.LOCK)
        self.assertEqual(validate(ev), [])
        self.assertEqual((ev["class_uid"], ev["activity_id"], ev["type_uid"], ev["activity_name"], ev["status"]),
                         (3002, 99, 300299, "Lockout", "Failure"))
        self.assertEqual(ev["unmapped"]["siemens"]["event"], "service_locked")
        self.assertEqual(ev["unmapped"]["siemens"]["protocol"], "SSH")
        self.assertEqual(ev["dst_endpoint"], {"hostname": "rsg-cell2"})
        for absent in ("actor", "src_endpoint", "device"):
            self.assertNotIn(absent, ev)

    def test_configuration_changed(self):
        ev = _parse(self.CHANGE)
        self.assertEqual(validate(ev), [])
        self.assertEqual((ev["class_uid"], ev["category_uid"], ev["activity_id"], ev["type_uid"]), (5019, 5, 1, 501901))
        self.assertEqual((ev["activity_name"], ev["status"]), ("Log", "Success"))
        self.assertEqual(ev["device"], {"type_id": 0, "hostname": "rsg-cell2"})
        for absent in ("actor", "src_endpoint", "dst_endpoint"):
            self.assertNotIn(absent, ev)
        by_ip = _parse("<190>Dec 15 10:00:00 192.0.2.10 " + PFX + "Configuration changed.")
        self.assertEqual(by_ip["device"], {"type_id": 0, "ip": "192.0.2.10"})

    def test_change_without_hostname(self):
        ev = _parse(PFX + "Configuration changed", {"ip": "192.0.2.9"})
        self.assertEqual(ev["device"], {"type_id": 0, "ip": "192.0.2.9"})
        self.assertNotIn("device", ev["unmapped"]["siemens"])  # a sender address is not the name rules group on
        self.assertEqual(_parse(self.CHANGE, {"ip": "192.0.2.9"})["device"], {"type_id": 0, "hostname": "rsg-cell2"})
        self.assertNotIn("device", _parse(PFX + "Configuration changed"))

    def test_routing(self):
        self.assertEqual(_routed(self.LOCK), "ruggedcom_ros")
        self.assertEqual(_routed(self.CHANGE), "ruggedcom_ros")
        # without ROS's level and temperature, two ordinary words stay generic
        self.assertEqual(_routed("<190>Dec 15 10:00:00 app01 Configuration changed"), "generic_syslog")
        self.assertEqual(_routed(HDR + PFX + "Configuration changed by deploy job"), "generic_syslog")

    def test_wider_wording_is_not_read(self):
        for line in (HDR + PFX + "Configuration changed by admin",
                     HDR + PFX + "Excessive failed SSH access/login attempts, service locked. extra"):
            self.assertIsNone(_parse(line), line)


class TestFraming(_Base):

    def test_prefix_variants(self):
        line = "Failed SSH user 'mallory' login attempt 203.0.113.66"
        for prefix in ("", "INFO 37C ", "INFO37C ", "2026-12-15 10:00:00 INFO ", "15/12/2026 10:00:00.250 INFO -5C ",
                       "2026-12-15 10:00:00WARN 43C "):
            self.assertEvent(HDR + prefix + line, 3002, 4, "Failure", "mallory", "203.0.113.66")

    def test_header_less_and_program_tag(self):
        ev = self.assertEvent("Failed SSH user 'mallory' login attempt 203.0.113.66", 3002, 4, "Failure", "mallory",
                              "203.0.113.66")
        self.assertNotIn("device", ev["unmapped"]["siemens"])
        ev = self.assertEvent("rsg-cell2 Failed SSH user 'mallory' login attempt 203.0.113.66", 3002, 4, "Failure",
                              "mallory", "203.0.113.66")
        self.assertEqual(ev["unmapped"]["siemens"]["device"], "rsg-cell2")
        # the documents print no program tag, so none is stripped: another product's line that merely contains a
        # ROS template after its own tag is not a ROS event (PR #326 review r2, finding 4)
        for tag in ("ros: ", "app[42]: "):
            self.assertIsNone(_parse(HDR + tag + PFX + "Failed SSH user 'mallory' login attempt 203.0.113.66"))

    def test_prefix_token_is_not_the_device(self):
        """PR #326 review r2, finding 3: with no RFC 3164 HOSTNAME, a level word or temperature is not the device;
        the sender in meta.host is."""
        for line in ("<190>Dec 15 10:00:00 INFO 37C Failed SSH user 'mallory' login attempt 203.0.113.66",
                     "WARN Failed SSH user 'mallory' login attempt 203.0.113.66",
                     "37C Failed SSH user 'mallory' login attempt 203.0.113.66",
                     "INFO37C Failed SSH user 'mallory' login attempt 203.0.113.66"):
            ev = self.assertEvent(line, 3002, 4, "Failure", "mallory", "203.0.113.66",
                                  meta={"host": "198.51.100.200"})
            self.assertEqual(ev["unmapped"]["siemens"]["device"], "198.51.100.200", line)
            self.assertEqual(ev["dst_endpoint"], {"ip": "198.51.100.200"}, line)
        ev = self.assertEvent("<190>Dec 15 10:00:00 sw1 INFO 37C Failed SSH user 'mallory' login attempt 203.0.113.66",
                              3002, 4, "Failure", "mallory", "203.0.113.66", meta={"host": "198.51.100.200"})
        self.assertEqual(ev["unmapped"]["siemens"]["device"], "sw1")

    def test_address_slot_is_strict(self):
        """PR #326 review r2, finding 5: one parenthesis without the other, and unspecified addresses, are refused."""
        for tail in ("(203.0.113.66", "203.0.113.66)", "::", "0.0.0.0", "(0.0.0.0)"):
            self.assertIsNone(_parse(HDR + PFX + "Failed SSH user 'mallory' login attempt " + tail), tail)
        self.assertIsNone(_parse(HDR + PFX + "SSH user 'tech1' (198.51.100.7, cmd: Logged out"))
        self.assertEvent(HDR + PFX + "Failed SSH user 'mallory' login attempt (203.0.113.66)", 3002, 4, "Failure",
                         "mallory", "203.0.113.66")

    def test_meta_host_and_device_ip(self):
        ev = self.assertEvent("Failed SSH user 'mallory' login attempt 203.0.113.66", 3002, 4, "Failure", "mallory",
                              "203.0.113.66", meta={"host": "rsg-from-meta"})
        self.assertEqual(ev["unmapped"]["siemens"]["device"], "rsg-from-meta")
        ev = self.assertEvent("<190>Dec 15 10:00:00 192.0.2.40 Failed SSH user 'mallory' login attempt 203.0.113.66",
                              3002, 4, "Failure", "mallory", "203.0.113.66")
        self.assertEqual(ev["dst_endpoint"], {"ip": "192.0.2.40"})

    def test_received_at_is_event_time(self):
        ev = _parse(HDR + PFX + "Failed SSH user 'mallory' login attempt 203.0.113.66",
                    {"received_at": 1750000700000, "ingest_id": "ros-1"})
        self.assertEqual(ev["time"], 1750000700000)
        self.assertEqual(ev["siem"]["ingest_id"], "ros-1")


HDR5424 = "<190>1 2026-12-15T10:00:00Z rsg-cell2 - - - - "   # a relay's RFC 5424 re-framing, nil APP-NAME


class TestRfc5424(_Base):

    def test_every_mapped_kind_reads_like_the_rfc3164_line(self):
        messages = [
            "Console user 'tech1' logged in with admin level",
            "SSH user 'tech1' logged in with guest level 198.51.100.7",
            "SSH user tech1 (pub id 3 fingerprint:aa:bb) logged in with operator access 198.51.100.7",
            "Failed SSH user 'tech1' login attempt 198.51.100.7",
            "Console user 'tech1', cmd: Logged out",
            "SSH user 'tech1' logged out (IP:198.51.100.7).",
            "HTTPS user 'tech1' (198.51.100.7) Passwords Guest Password - MODIFIED.",
            "SSH user tech1 198.51.100.7, Passwords Guest Username, old: visitor, new: - MODIFIED.",
            "802.1X port 1 authorized addr 00-0A-DC-12-30-00, 1",
            "802.1X port 1 auth failed, addr 00-0A-DC-12-30-00, 1",
        ]
        meta = {"ingest_id": "i-1", "trace_id": "t-1", "received_at": 1_790_000_000.0}
        for message in messages:
            new, old = _parse(HDR5424 + PFX + message, meta), _parse(HDR + PFX + message, meta)
            self.assertIsNotNone(old, message)
            self.assertIsNotNone(new, message)
            self.assertEqual(validate(new), [], message)
            self.assertEqual(new, old, message)

    def test_header_variants(self):
        body = "Failed SSH user 'tech1' login attempt 198.51.100.7"
        for head in ('<190>1 2026-12-15T10:00:00.123+01:00 rsg-cell2 - - - [a@1 k="v \\] x"] ',
                     "<190>1 - rsg-cell2 - 7 ID1 - \ufeff", "  " + HDR5424):
            ev = self.assertEvent(head + body, 3002, 4, "Failure", "tech1", "198.51.100.7")
            self.assertEqual((ev["unmapped"]["siemens"]["device"], ev["unmapped"]["siemens"]["facility"]),
                             ("rsg-cell2", 23), head)

    def test_extra_blanks_before_msg_keep_the_ros_prefix(self):
        ev = _parse(HDR5424 + "  " + PFX + "Console user 'tech1' logged in with admin level")
        self.assertEqual(ev["unmapped"]["siemens"]["ros_level"], "INFO")

    def test_nil_host_takes_meta_host(self):
        line = "<134>1 - - - - - - " + "Console user 'tech1' logged in with admin level"
        ev = self.assertEvent(line, 3002, 1, "Success", "tech1", meta={"host": "sw9"})
        self.assertEqual((ev["unmapped"]["siemens"]["device"], ev["unmapped"]["siemens"]["facility"]), ("sw9", 16))
        self.assertNotIn("dst_endpoint", self.assertEvent(line, 3002, 1, "Success", "tech1"))

    def test_event_time_is_receipt_time_not_the_header(self):
        ev = _parse("<190>1 2001-01-01T00:00:00Z sw1 - - - - Console user 'a' logged in with admin level",
                    {"received_at": 1_790_000_000.0})
        self.assertEqual(ev["time"], 1_790_000_000_000)

    def test_what_is_not_read(self):
        body = "Failed SSH user 'tech1' login attempt 198.51.100.7"
        for line in ("<190>1 - app01 myapp - - - " + body,              # a named program is another product
                     "<190>1 - sw1 ruggedcom - - - " + body,
                     "<190>1 - sw1 - - - [a@1 k=\"" + body + "\"] up",    # structured data is never the message
                     "<190>1 - sw1 - - - - note: " + body,               # the template starts MSG
                     HDR5424 + HDR + body,                               # an RFC 3164 header left inside MSG
                     "<190>1 - sw1 - - - " + body,                       # a header field is missing
                     "<190>2 - sw1 - - - - " + body):                    # not version 1
            self.assertIsNone(_parse(line), line)

    def test_routing(self):
        body = "Failed SSH user 'sshd[1' login attempt 198.51.100.7"
        self.assertEqual(_routed(HDR5424 + body), "ruggedcom_ros")
        self.assertEqual(_routed("<190>1 - app01 myapp - - - " + body), "generic_syslog")


class TestRejects(unittest.TestCase):

    def test_malformed_and_partial(self):
        for line in (
            HDR + PFX + "Failed SSH user 'mallory' login attempt",            # network form without its address
            HDR + PFX + "Failed Console user 'mallory' login attempt 203.0.113.66",   # console form with one
            HDR + PFX + "Failed SSH user 'mallory' login",
            HDR + PFX + "Failed SSH user 'mallory",
            HDR + PFX + "Failed SSH user '' login attempt 203.0.113.66",
            HDR + PFX + "Failed SSH user '   ' login attempt 203.0.113.66",
            HDR + PFX + "Failed SSH user 'mallory' login attempt 999.1.1.1",
            HDR + PFX + "Failed SSH user 'mallory' login attempt dead",
            HDR + PFX + "SSH user 'tech1' logged in with root level 198.51.100.7",
            HDR + PFX + "SSH user 'tech1' logged in with admin level 198.51.100.7 extra",
            HDR + PFX + "RADIUS Primary server is unreachable",
            HDR + PFX + "Console user 'tech1', cmd: clearlogs",
            HDR + PFX,
            "", "   ", "x" * 5000,
        ):
            self.assertIsNone(_parse(line), line[:100])

    def test_non_string_raw(self):
        for raw in (None, 42, {"msg": "Failed SSH user 'a' login attempt 192.0.2.1"}, ["x"]):
            self.assertIsNone(PARSER.parse({"source_type": "ruggedcom_ros", "raw": raw, "meta": {}}))

    def test_forged_trailer_stays_in_the_account(self):
        ev = _parse(HDR + PFX + "Failed SSH user 'a' login attempt 198.51.100.9' login attempt 203.0.113.66")
        self.assertEqual(ev["actor"]["user"]["name"], "a' login attempt 198.51.100.9")
        self.assertEqual(ev["src_endpoint"]["ip"], "203.0.113.66")

    def test_hostile_long_account_is_bounded(self):
        line = HDR + PFX + "Failed SSH user '" + "'" * 3000 + " login attempt"
        self.assertIsNone(_parse(line))

    def test_long_blank_runs_stay_linear(self):
        """PR #326 review, finding 1: "\\s*,?\\s*" before "Passwords" backtracked quadratically (0.3-0.5 s for one 4 KB
        line). Every blank of every template is inflated to a long run of spaces or tabs, completed and truncated,
        through parse() and through resolve() from generic_syslog; each line must stay well under the bound.
        Review r2: an UNCLOSED quoted account followed by a blank run (finding 1) is added, and each line is timed
        as the best of three runs so one scheduler or GC spike cannot fail the gate (finding 2)."""
        templates = [
            "Console user 'tech1' logged in with admin level",
            "SSH user 'tech1' logged in with admin level 198.51.100.7",
            "SSH user tech1 (pub id 1 fingerprint:5e:1d) logged in with admin access 198.51.100.7",
            "Failed SSH user 'mallory' login attempt 203.0.113.66",
            "SSH user 'tech1' (198.51.100.7), cmd: Logged out",
            "HTTPS user 'tech1' logged out (IP:198.51.100.7).",
            "HTTPS user 'tech1' (198.51.100.7) Passwords Admin Password - MODIFIED.",
            "HTTPS user tech1 198.51.100.7, Passwords Guest Username, old: viewer2, new: - MODIFIED.",
        ]
        lines = []
        for tpl in templates:
            gaps = [m.start() for m in re.finditer(r" ", tpl)]
            for gap in gaps:
                for blank in (" " * 3000, "\t" * 3000):
                    full = PFX + tpl[:gap] + blank + tpl[gap + 1:]
                    lines += [full, full[:-4]]
        for blank in (" " * 3900, "\t" * 3900):
            lines.append(HDR + "Console user '" + blank
                         + " (pub id 1 fingerprint:aa) logged in with admin access 192.0.2.1")
            lines.append(HDR + "SSH user '" + blank + " , cmd: Logged out")
        worst, worst_line = 0.0, ""
        for line in lines:
            for call in (lambda x: _parse(x), lambda x: _routed(x)):
                took = float("inf")
                for _ in range(3):
                    t0 = time.perf_counter()
                    call(line)
                    took = min(took, time.perf_counter() - t0)
                if took > worst:
                    worst, worst_line = took, line
        self.assertLess(worst, 0.025, f"{worst * 1000:.1f} ms for {worst_line[:60]!r}...{worst_line[-40:]!r}")

    def test_routing_sniff_stays_linear(self):
        """PR #326 review r2 re-check, finding 7: the ROS routing pre-filter runs on every generic_syslog line. As a
        lazy "user '...'" regex it cost about 17 ms on a 4 KB line repeating "user '" (a literal check: under 1 ms).
        Best of five through resolve(); the bound sits well between the two."""
        for line in (HDR + "SSH user '" + "user '" * 650 + " Passwords Admin Password - MODIFIED.",
                     HDR + "user '" * 680 + " logged out",
                     HDR + "Failed SSH user '" + "user '" * 650 + " login attempt 192.0.2.1"):
            took = float("inf")
            for _ in range(5):
                t0 = time.perf_counter()
                _routed(line)
                took = min(took, time.perf_counter() - t0)
            self.assertLess(took, 0.006, f"{took * 1000:.1f} ms for {line[:60]!r}...{line[-40:]!r}")


class TestRouting(unittest.TestCase):

    def test_generic_syslog_lines_are_claimed_only_when_they_parse(self):
        for line in (HDR + PFX + "Failed SSH user 'mallory' login attempt 203.0.113.66",
                     HDR + PFX + "Console user 'tech1' logged in with admin level",
                     HDR + PFX + "SSH user 'tech1' (198.51.100.7), cmd: Logged out",
                     HDR + PFX + "HTTPS user 'tech1' logged out (IP:198.51.100.7).",
                     HDR + PFX + "SSH user tech1 (pub id 1 fingerprint:5e:1d) logged in with admin access 198.51.100.7",
                     HDR + PFX + "HTTPS user 'tech1' (198.51.100.7) Passwords Admin Password - MODIFIED."):
            self.assertEqual(_routed(line), "ruggedcom_ros", line)
            self.assertEqual(_routed(line, source_type=""), "ruggedcom_ros", line)
        for line in (HDR + "app[12]: Failed SSH user 'mallory' login attempt from the jump host",
                     HDR + PFX + "Failed SSH user 'mallory' login attempt",
                     HDR + "web[3]: user 'bob' logged in with admin level privileges today"):
            self.assertEqual(_routed(line), "generic_syslog", line)

    def test_account_name_cannot_hand_a_ros_line_to_another_parser(self):
        """PR #326 review, finding 2: an account name carrying another product's sniff marker used to send the line
        to that parser (dead-letter, or a forged cisco_asa 4001 Accept). The ROS claim is tried first."""
        for name in ("sshd[1", "pam_unix(sshd:", "x%ASA-4-1:y", "username: a usid: 1 started x",
                     "login failed, user='a', reason='b', user ipaddr='c', context='d', proto='e'",
                     "q query[A] x from y"):
            line = HDR + PFX + f"Failed SSH user '{name}' login attempt 203.0.113.66"
            for st in ("generic_syslog", ""):
                parser = resolve({"source_type": st, "raw": line, "meta": {}})
                self.assertEqual(parser.SOURCE_TYPE, "ruggedcom_ros", (name, st))
                ev = parser.parse({"source_type": st, "raw": line, "meta": {}})
                self.assertEqual((ev["class_uid"], ev["activity_id"], ev["actor"]["user"]["name"]), (3002, 4, name))

    def test_unknown_source_type_lookalike_is_not_dead_lettered(self):
        """PR #326 review, nit 3: with no source_type, a line matching only the ROS pre-filter stays generic."""
        for line in ("ticket 42: Passwords Admin Password was rotated by ops",
                     "ticket 43: Passwords Admin Password - MODIFIED by the change board",
                     "web[3]: user 'bob' logged in with admin level privileges today"):
            self.assertEqual(_routed(line, source_type=""), "generic_syslog", line)

    def test_other_sources_keep_their_parser(self):
        self.assertEqual(_routed("<38>Dec 15 10:00:00 bastion sshd[811]: Failed password for root from 203.0.113.66 "
                                 "port 4242 ssh2"), "linux_ssh")
        self.assertEqual(_routed("<131>Dec  8 10:00:00 sw-cell3 WBM: User mallory failed to log in from "
                                 "203.0.113.66."), "siemens_netsyslog")
        self.assertEqual(_routed("<83>Dec  8 10:00:00 rx1400-a confd[812]: login failed, reason='Bad password', "
                                 "user='tech9', context='cli', proto='ssh', user ipaddr='203.0.113.66'"),
                         "siemens_netsyslog")

    def test_declared_port_falls_back_for_an_unmapped_line(self):
        parser = resolve({"source_type": "ruggedcom_ros", "raw": "x", "meta": {}})
        self.assertIs(type(parser), RuggedcomRosParser)
        got = resolve_declined({"source_type": "ruggedcom_ros", "raw": HDR + PFX + "RADIUS Primary server is "
                                "unreachable", "meta": {}}, parser)
        self.assertIsNotNone(got)
        self.assertEqual(got[0].SOURCE_TYPE, "generic_syslog")


if __name__ == "__main__":
    unittest.main(verbosity=1)
