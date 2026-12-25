"""Unit tests for the siemens_netsyslog parser (SCALANCE / RUGGEDCOM RX1400 security syslog).

Every line here is SYNTHETIC: written by this project from the message templates in Siemens Industry Online
Support doc 109805218 ("Syslog Security Events - SCALANCE & RUGGEDCOM Network components", V1.0, 12/2021),
with documentation and reserved addresses, made-up users and made-up hostnames. None was captured from a device, so these tests
prove the parser reads the documented shapes, not that it reads every firmware's real output.

Run with:
    python services/ws2-normalization/parsers/test_siemens_netsyslog.py
"""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(SERVICES))

from shared.ocsf import validate  # noqa: E402
from parsers import resolve  # noqa: E402
from parsers.siemens_netsyslog import SiemensNetSyslogParser  # noqa: E402

PARSER = SiemensNetSyslogParser()
HDR = "<134>Dec  8 10:00:00 sw-cell3 "      # local0.info, SCALANCE switch
RC = "<83>Dec  8 10:00:00 rx1400-a "         # authpriv.err, RUGGEDCOM router


def _parse(line, meta=None):
    return PARSER.parse({"source_type": "siemens_netsyslog", "raw": line, "meta": meta or {}})


def _routed(line, source_type="generic_syslog"):
    return resolve({"source_type": source_type, "raw": line, "meta": {}}).SOURCE_TYPE


class _Base(unittest.TestCase):
    def assertEvent(self, line, cls, act, status, user=None, ip=None):
        ev = _parse(line)
        self.assertIsNotNone(ev, line)
        self.assertEqual(validate(ev), [], line)
        self.assertEqual((ev["class_uid"], ev["activity_id"], ev["status"]), (cls, act, status), line)
        self.assertEqual(ev["type_uid"], cls * 100 + act)
        self.assertEqual(ev["siem"]["source_type"], "siemens_netsyslog")
        if user is not None:
            self.assertEqual(ev["actor"]["user"]["name"], user)
        if ip is not None:
            self.assertEqual(ev["src_endpoint"]["ip"], ip)
        else:
            self.assertNotIn("src_endpoint", ev)
        return ev


class TestScalanceAuthentication(_Base):

    def test_local_logon(self):
        ev = self.assertEvent(HDR + "Console: User opsadmin logged in.", 3002, 1, "Success", "opsadmin")
        s = ev["unmapped"]["siemens"]
        self.assertEqual((s["family"], s["event"], s["interface"], s["device"]),
                         ("scalance", "logon_local", "Console", "sw-cell3"))
        self.assertEqual(s["facility"], 16)  # local0
        self.assertEqual(ev["dst_endpoint"], {"hostname": "sw-cell3"})
        self.assertNotIn("default_account", s)

    def test_local_default_user_logon(self):
        ev = self.assertEvent(HDR + "Console: Default user admin logged in.", 3002, 1, "Success", "admin")
        self.assertIs(ev["unmapped"]["siemens"]["default_account"], True)
        self.assertEqual(ev["severity_id"], 3)  # MEDIUM: a success, but on a factory account

    def test_local_failed_logon(self):
        ev = self.assertEvent(HDR + "Console: User mallory failed to log in.", 3002, 4, "Failure", "mallory")
        self.assertEqual(ev["severity_id"], 4)

    def test_local_logout(self):
        self.assertEvent(HDR + "Console: User opsadmin logged out.", 3002, 2, "Success", "opsadmin")

    def test_network_logon(self):
        ev = self.assertEvent(HDR + "SSH: User opsadmin has logged in from 198.51.100.7.", 3002, 1, "Success",
                              "opsadmin", "198.51.100.7")
        self.assertEqual(ev["unmapped"]["siemens"]["protocol"], "SSH")

    def test_network_default_user_logon(self):
        ev = self.assertEvent(HDR + "WBM: Default user admin logged in from 198.51.100.7.", 3002, 1, "Success",
                              "admin", "198.51.100.7")
        self.assertIs(ev["unmapped"]["siemens"]["default_account"], True)

    def test_network_failed_logon(self):
        self.assertEvent(HDR + "WBM: User mallory failed to log in from 203.0.113.66.", 3002, 4, "Failure",
                         "mallory", "203.0.113.66")

    def test_network_logout_both_wordings(self):
        for line in (HDR + "Telnet: User opsadmin has logged out from 198.51.100.7.",
                     HDR + "Telnet: User opsadmin logged out from 198.51.100.7."):
            self.assertEvent(line, 3002, 2, "Success", "opsadmin", "198.51.100.7")

    def test_ipv6_source(self):
        self.assertEvent(HDR + "SSH: User opsadmin has logged in from 2001:db8::7.", 3002, 1, "Success",
                         "opsadmin", "2001:db8::7")

    def test_device_ip_as_hostname(self):
        ev = self.assertEvent("<134>Dec  8 10:00:00 192.0.2.20 SSH: User opsadmin has logged in from "
                              "198.51.100.7.", 3002, 1, "Success", "opsadmin", "198.51.100.7")
        self.assertEqual(ev["dst_endpoint"], {"ip": "192.0.2.20"})


class TestScalanceAccountChange(_Base):

    def test_own_password_change(self):
        ev = self.assertEvent(HDR + "WBM: User opsadmin changed own password.", 3003, 3, "Success", "opsadmin")
        self.assertEqual(ev["unmapped"]["target_user"], {"name": "opsadmin"})

    def test_other_password_change(self):
        ev = self.assertEvent(HDR + "Telnet: User opsadmin changed password of user tech2.", 3003, 3, "Success",
                              "opsadmin")
        self.assertEqual(ev["unmapped"]["target_user"], {"name": "tech2"})

    def test_account_created_and_deleted(self):
        ev = self.assertEvent(HDR + "WBM: User opsadmin created user-account svc-backup.", 3003, 1, "Success",
                              "opsadmin")
        self.assertEqual(ev["unmapped"]["target_user"], {"name": "svc-backup"})
        ev = self.assertEvent(HDR + "WBM: User opsadmin deleted user-account svc-backup.", 3003, 4, "Success",
                              "opsadmin")
        self.assertEqual(ev["unmapped"]["target_user"], {"name": "svc-backup"})


class TestScalanceFirewall(_Base):
    LINE = ("<134>Dec  8 10:00:00 rtr-m816 {act}(3) in:vlan1 out:ppp0 len:60 s-mac:02:00:5e:10:00:01 "
            "d-mac:02:00:5e:10:00:02 s-ip:192.0.2.15 d-ip:198.51.100.40 tcp:49152->443")

    def test_accept_is_network_accept(self):
        ev = self.assertEvent(self.LINE.format(act="ACCEPT"), 4001, 7, "Success", ip="192.0.2.15")
        self.assertEqual(ev["src_endpoint"], {"ip": "192.0.2.15", "mac": "02:00:5e:10:00:01", "port": 49152})
        self.assertEqual(ev["dst_endpoint"], {"ip": "198.51.100.40", "mac": "02:00:5e:10:00:02", "port": 443})
        s = ev["unmapped"]["siemens"]
        self.assertEqual((s["protocol"], s["rule"], s["device"]), ("tcp", "3", "rtr-m816"))
        self.assertNotIn("actor", ev)

    def test_reject_and_drop_are_network_deny(self):
        for act in ("REJECT", "DROP"):
            self.assertEvent(self.LINE.format(act=act), 4001, 6, "Failure", ip="192.0.2.15")

    def test_portless_protocol_and_no_macs(self):
        ev = self.assertEvent("<134>Dec  8 10:00:00 rtr-m816 DROP(1) in:vlan2 out:vlan1 len:84 "
                              "s-ip:192.0.2.15 d-ip:192.0.2.99 icmp", 4001, 6, "Failure", ip="192.0.2.15")
        self.assertEqual(ev["dst_endpoint"], {"ip": "192.0.2.99"})

    def test_bad_address_is_not_an_event(self):
        self.assertIsNone(_parse(self.LINE.format(act="ACCEPT").replace("192.0.2.15", "999.1.1.1")))


class TestRuggedcom(_Base):

    def test_login_failed_bad_password(self):
        ev = self.assertEvent(RC + "confd[812]: login failed, reason='Bad password', user='tech9', context='cli', "
                                   "proto='ssh', user ipaddr='203.0.113.66'", 3002, 4, "Failure", "tech9",
                              "203.0.113.66")
        s = ev["unmapped"]["siemens"]
        self.assertEqual((s["family"], s["reason"], s["context"], s["protocol"], s["facility"]),
                         ("ruggedcom", "Bad password", "cli", "ssh", 10))

    def test_login_failed_unknown_user(self):
        self.assertEvent(RC + "confd[812]: login failed, reason='No such local user', user='ghost', "
                              "context='netconf', proto='ssh', user ipaddr='203.0.113.67'", 3002, 4, "Failure",
                         "ghost", "203.0.113.67")

    def test_access_denied_variant(self):
        ev = self.assertEvent(RC + "confd[812]: login failed, user:'tech9', reason='Provided invalid password', "
                                   "user ipaddr='203.0.113.66', context='webui', proto='https'", 3002, 4, "Failure",
                              "tech9", "203.0.113.66")
        self.assertEqual(ev["unmapped"]["siemens"]["context"], "webui")

    def test_session_started_and_stopped(self):
        ev = self.assertEvent("<37>Dec  8 10:00:00 rx1400-a rmfmgr[90]: username:tech2 usid:41 started cli "
                              "session from ip:198.51.100.7 source-port:50122 through ssh protocol", 3002, 1,
                              "Success", "tech2", "198.51.100.7")
        self.assertEqual(ev["src_endpoint"]["port"], 50122)
        self.assertEqual(ev["unmapped"]["siemens"]["facility"], 4)  # auth
        self.assertEvent("<37>Dec  8 10:00:00 rx1400-a rmfmgr[90]: username:tech2 usid:41 stopped cli "
                         "session from ip:198.51.100.7", 3002, 2, "Success", "tech2", "198.51.100.7")

    def test_webui_set_password(self):
        ev = self.assertEvent(RC + "confd[812]: audit user: admin/1000 WebUI action "
                                   "'/rmf_admin:admin/users/userid{\"tech2\"}/set-password'", 3003, 3, "Success",
                              "admin")
        self.assertEqual(ev["unmapped"]["target_user"], {"name": "tech2"})

    def test_forged_trailing_fields_stay_in_the_account(self):
        """The account is the only client-chosen value; the real address is the server-written last field."""
        ev = _parse(RC + "confd[812]: login failed, reason='Bad password', user='x', context='cli', proto='ssh', "
                         "user ipaddr='198.18.0.1', context='cli', proto='ssh', user ipaddr='203.0.113.66'")
        self.assertEqual(ev["src_endpoint"]["ip"], "203.0.113.66")
        self.assertIn("198.18.0.1", ev["actor"]["user"]["name"])


class TestDeviceState(unittest.TestCase):
    """Account lockout and configuration change, with or without an interface prefix."""

    LOCKED = "User svc account is locked for 30 minutes after 5 unsuccessful login attempts."

    def test_lockout(self):
        for line, routed in ((HDR + self.LOCKED, "generic_syslog"), (HDR + "WBM: " + self.LOCKED, "siemens_netsyslog"),
                             (self.LOCKED, "generic_syslog")):
            ev = _parse(line)
            self.assertIsNotNone(ev, line)
            self.assertEqual(validate(ev), [], line)
            self.assertEqual((ev["class_uid"], ev["activity_id"], ev["activity_name"], ev["status"]),
                             (3002, 99, "Lockout", "Failure"), line)
            self.assertEqual(ev["actor"]["user"]["name"], "svc", line)
            self.assertEqual(ev.get("dst_endpoint"), {"hostname": "sw-cell3"} if line.startswith("<") else None, line)
            self.assertEqual(_routed(line), routed, line)

    def test_configuration_changed(self):
        ev = _parse(HDR + "Console: Device configuration changed.")
        self.assertEqual(validate(ev), [])
        self.assertEqual((ev["class_uid"], ev["activity_id"], ev["type_uid"]), (5019, 1, 501901))
        self.assertEqual(ev["device"], {"type_id": 0, "hostname": "sw-cell3"})
        for absent in ("actor", "src_endpoint", "dst_endpoint"):
            self.assertNotIn(absent, ev)
        self.assertEqual(_routed(HDR + "Console: Device configuration changed."), "siemens_netsyslog")
        self.assertIsNotNone(_parse(HDR + "Device configuration changed."))
        self.assertEqual(_routed("<14>Dec  8 10:00:00 app01 Console: Device configuration changed."), "generic_syslog")


    def test_change_without_hostname(self):
        line = "Console: Device configuration changed."
        ev = _parse(line, {"ip": "192.0.2.9"})
        self.assertEqual(ev["device"], {"type_id": 0, "ip": "192.0.2.9"})
        self.assertNotIn("device", ev["unmapped"]["siemens"])
        self.assertNotIn("device", _parse(line))


class TestHonestNone(unittest.TestCase):
    """Lines the parser does not model return None (WS-2 dead-letters them); nothing is guessed."""

    def test_companion_and_unmodelled_lines(self):
        for line in (
            RC + "confd[812]: audit user: tech9/0 Provided bad password",          # companion of login failed
            RC + "confd[812]: audit user: ghost/0 no such local user",
            RC + "confd[812]: audit user: tech2/0 logged in over ssh from 198.51.100.7 with authmeth: password",
            HDR + "VAP1.1: Client 02:00:5e:10:00:09 failed to authenticate, status (Invalid group cipher).",
            RC + "confd[812]: audit user: admin/1000 WebUI action '/rmf_admin:admin/interfaces/set-mtu'",
            HDR + "Console: something else happened.",
            HDR + "WBM: User  logged in.",                                          # empty account
            "",
            "   ",
        ):
            self.assertIsNone(_parse(line), line)

    def test_other_products_are_not_claimed(self):
        for line in (
            "Jun 10 13:55:36 db01 sshd[2154]: Failed password for invalid user admin from 203.0.113.5 port 51000 ssh2",
            "%ASA-4-106023: Deny tcp src outside:203.0.113.5/51000 dst inside:10.0.0.10/22 by access-group acl_out",
            "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
        ):
            self.assertIsNone(_parse(line), line)

    def test_non_string_and_oversized(self):
        self.assertIsNone(PARSER.parse({"source_type": "siemens_netsyslog", "raw": {"x": 1}, "meta": {}}))
        self.assertIsNone(PARSER.parse({"source_type": "siemens_netsyslog", "raw": None, "meta": {}}))
        self.assertIsNone(_parse(HDR + "Console: User " + "a" * 5000 + " logged in."))

    def test_adversarial_line_is_fast(self):
        t0 = time.perf_counter()
        for line in (
            RC + "login failed, reason='x', user='" + "', " * 1500,
            HDR + "WBM: User " + "a " * 1900 + "logged in from",
            "ACCEPT(1) in: out: len:1 " + "s-ip:" * 700,
            "<131>1 2026-12-08T10:00:00Z h - - - " + '[a x="' * 670,      # structured-data floods
            "<131>1 2026-12-08T10:00:00Z h - - - " + '[a x="1"]' * 31 + "[" + "b" * 3700,
        ):
            _parse(line)
        self.assertLess(time.perf_counter() - t0, 2.0)


class TestRfc5424(_Base):

    def test_no_structured_data(self):
        ev = self.assertEvent("<131>1 2026-12-08T10:00:00Z sw-cell3 - - - - WBM: User mallory failed to log in "
                              "from 203.0.113.66.", 3002, 4, "Failure", user="mallory", ip="203.0.113.66")
        self.assertEqual(ev["unmapped"]["siemens"]["device"], "sw-cell3")

    def test_several_structured_data_elements(self):
        for sd in ('[origin ip="192.0.2.8"][meta sequenceId="7"]',
                   '[a x="1"][b y="has ] inside"][c z="esc \\" quote"]'):
            ev = self.assertEvent(f"<131>1 2026-12-08T10:00:00Z sw-cell3 - - - {sd} WBM: User mallory failed to "
                                  "log in from 203.0.113.66.", 3002, 4, "Failure", user="mallory",
                                  ip="203.0.113.66")
            self.assertEqual(ev["unmapped"]["siemens"]["device"], "sw-cell3", sd)

    def test_unterminated_structured_data_is_not_an_event(self):
        self.assertIsNone(_parse('<131>1 2026-12-08T10:00:00Z sw-cell3 - - - [a x="1" WBM: User m failed to log in.'))


class TestRouting(unittest.TestCase):

    def test_explicit_source_type_is_authoritative(self):
        self.assertEqual(_routed(HDR + "Console: User opsadmin logged in.", "siemens_netsyslog"),
                         "siemens_netsyslog")

    def test_specific_shapes_are_sniffed_from_generic_syslog(self):
        for line in (
            "<132>Dec  8 10:00:00 rtr-m816 REJECT(3) in:vlan1 out:ppp0 len:60 s-ip:192.0.2.15 "
            "d-ip:203.0.113.9 tcp:49153->502",
            RC + "confd[812]: login failed, reason='Bad password', user='tech9', context='cli', proto='ssh', "
                 "user ipaddr='203.0.113.66'",
            "<37>Dec  8 10:00:00 rx1400-a rmfmgr[90]: username:tech2 usid:41 stopped cli session from "
            "ip:198.51.100.7",
        ):
            self.assertEqual(_routed(line), "siemens_netsyslog", line)

    def test_plain_sentences_are_claimed_on_local0_with_a_documented_interface(self):
        """The ws1 syslog listener stamps every line generic_syslog; a SCALANCE sentence on local0 with a documented
        interface word, which the parser fully parses, goes to siemens_netsyslog."""
        for line in (HDR + "Console: User opsadmin logged in.",
                     HDR + "Console: Default user admin logged in.",
                     "<131>Dec  8 10:00:00 sw-cell3 WBM: User mallory failed to log in from 203.0.113.66.",
                     HDR + "SSH: Default user admin logged in from 198.51.100.7.",
                     HDR + "Telnet: User opsadmin changed password of user tech4.",
                     HDR + "WBM: User opsadmin created user-account svc7.",
                     "Console: User opsadmin logged in."):  # no PRI: the facility test does not apply
            self.assertEqual(_routed(line), "siemens_netsyslog", line)
        for source_type in ("generic_syslog", "unknown_label"):
            self.assertEqual(_routed(HDR + "PNIO: User opsadmin has logged in from 192.0.2.40.", source_type),
                             "siemens_netsyslog")

    def test_generic_app_line_on_another_facility_stays_generic(self):
        for line in ("<14>Dec  8 10:00:00 app01 Console: User bob logged in.",       # user.info
                     "<86>Dec  8 10:00:00 app01 Console: User bob logged in.",       # authpriv.info
                     "<38>Dec  8 10:00:00 sw-cell3 WBM: User bob failed to log in from 203.0.113.66."):  # auth
            self.assertEqual(_routed(line), "generic_syslog", line)

    def test_unknown_interface_word_stays_generic(self):
        for line in (HDR + "Worker: User bob logged in.",
                     HDR + "webapp: User bob failed to log in from 203.0.113.66.",
                     HDR + "console: User bob logged in.",                           # case matters
                     HDR + "CLI: Default user admin logged in."):
            self.assertEqual(_routed(line), "generic_syslog", line)
        # the same word with an explicit source type is still parsed: the list only gates content routing
        self.assertEqual(_routed(HDR + "Worker: User bob logged in.", "siemens_netsyslog"), "siemens_netsyslog")
        self.assertIsNotNone(_parse(HDR + "Worker: User bob logged in."))

    def test_sentence_the_parser_rejects_stays_generic(self):
        for line in (HDR + "WBM: User bob logged in from somewhere.",
                     HDR + "Console: User bob did something else."):
            self.assertEqual(_routed(line), "generic_syslog", line)

    def test_sniff_needs_the_parser_to_claim_the_line(self):
        """A line that only looks like the shape (bad address) keeps generic_syslog, not a new dead-letter."""
        self.assertEqual(_routed("<132>Dec  8 10:00:00 rtr REJECT(3) in:vlan1 out:ppp0 len:60 s-ip:999.0.0.1 "
                                 "d-ip:203.0.113.9 tcp:1->2"), "generic_syslog")

    def test_sshd_still_wins(self):
        line = ("Jun 10 13:55:36 db01 sshd[2154]: Failed password for invalid user "
                "username:x usid:1 started from 203.0.113.5 port 51000 ssh2")
        self.assertEqual(_routed(line), "linux_ssh")


if __name__ == "__main__":
    unittest.main(verbosity=1)
