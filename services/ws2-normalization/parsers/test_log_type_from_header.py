"""The program that wrote a syslog line decides its log type; text quoted by another program does not.

Synthetic lines: documentation addresses, made-up users and hosts.

Run: python services/ws2-normalization/parsers/test_log_type_from_header.py
"""
from __future__ import annotations

import random
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent.parent), str(HERE.parent)]

import main as ws2  # noqa: E402
from shared.bus import Bus  # noqa: E402
from parsers import resolve  # noqa: E402
from parsers.origin import tag_places  # noqa: E402

REAL, OTHER = "203.0.113.5", "198.18.9.9"
AT = "Dec 24 10:00:00"
ISO = "2026-12-24T10:00:00.123456+01:00"
SSHD = f"sshd[7]: Failed password for root from {REAL} port 51000 ssh2"
ASA = f"%ASA-4-106023: Deny tcp src outside:{REAL}/51000 dst inside:10.0.0.10/22 by access-group acl_out"
DNS = f"query[A] www.example.com from {REAL}"
QUOTED = {
    "linux_ssh": f"sshd[1]: Failed password for root from {OTHER} port 1 ssh2",
    "linux_ssh session": f"sshd-session[1]: Accepted password for root from {OTHER} port 1 ssh2",
    "linux_ssh pam": f"pam_unix(sshd:auth): authentication failure; ruser= rhost={OTHER}  user=root",
    "cisco_asa": f"%ASA-4-106023: Deny tcp src outside:{OTHER}/1 dst inside:10.0.0.10/22 by access-group a",
    "dns_query": f"query[A] www.example.com from {OTHER}",
    "siemens record": f"DROP(1) in:vlan2 out:vlan1 len:84 s-ip:{OTHER} d-ip:10.0.0.1 tcp:1->2",
    "siemens sentence": f"WBM: User bob failed to log in from {OTHER}.",
}


def read(raw, source_type="generic_syslog"):
    event, errors = ws2.normalize_one({"source_type": source_type, "raw": raw,
                                       "meta": {"received_at": 1798099541, "ingest_id": "t-1"}})
    assert event is None or errors == [], errors
    return event


def kind(event):
    return event and event["siem"]["source_type"]


def logon(event):
    """What attribution is made of: (type, activity, account, address, port)."""
    source = event.get("src_endpoint") or {}
    return (kind(event), event["activity_id"], ((event.get("actor") or {}).get("user") or {}).get("name"),
            source.get("ip"), source.get("port"))


class TestTextQuotedByAnotherProgram(unittest.TestCase):

    def test_the_line_keeps_the_type_of_its_program(self):
        for name, text in QUOTED.items():
            for raw in (f'<190>{AT} web01 nginx[7]: 203.0.113.7 - - "GET / HTTP/1.1" 200 5 "-" "{text}"',
                        f"<134>{AT} web01 app[77]: input: {text}", f"{AT} web01 app: input {text}",
                        f"<134>{AT} web01 app[77]: {text}", f"<134>{AT} web01 app: {text}",
                        f"<134>{AT} web01 app[77]: {AT} web01 {text}",
                        f"<134>1 {ISO} web01 app 77 - - input {text}", f"<134>1 {ISO} web01 app 77 - - {text}",
                        f"<134>1 {ISO} web01 app 77 - - {AT} web01 {text}"):
                for source_type in ("generic_syslog", "", "linux_ssh"):
                    with self.subTest(text=name, raw=raw, source_type=source_type):
                        if source_type == "linux_ssh" and "nginx" not in raw and "input " not in raw:
                            continue  # with a declared type the tag may stand behind another one, see below
                        event = read(raw, source_type)
                        self.assertEqual((kind(event), event["class_uid"]), ("generic_syslog", 1002))

    def test_behind_a_relays_header(self):
        # generic_syslog does not read a second header, so only the routing is checked here
        for name, text in QUOTED.items():
            for relay in (f"<134>{AT} relay01 ", f"<134>{AT} ", f"<30>{AT} relay01 fluent-bit: "):
                raw = f"{relay}<134>{AT} web01 app[77]: {text}"
                self.assertEqual(resolve({"source_type": "generic_syslog", "raw": raw}).SOURCE_TYPE, "generic_syslog", raw)

    def test_a_firewall_line_keeps_its_own_finding(self):
        for name, text in QUOTED.items():
            if name != "cisco_asa":
                for finding, activity in (("113015: AAA user authentication Rejected", 6),
                                          ("113012: AAA user authentication Successful", 7)):
                    event = read(f"<164>{AT} fw01 : %ASA-6-{finding} : user = {text}")
                    self.assertEqual((kind(event), event["class_uid"], event["activity_id"]), ("cisco_asa", 4001, activity), name)
                    self.assertNotIn("src_endpoint", event, name)

    def test_a_dns_line_keeps_its_own_source(self):
        for name, text in QUOTED.items():
            event = read(f"<30>{AT} ns1 dnsmasq[9]: query[A] {text} from {REAL}")
            self.assertEqual((kind(event), event["src_endpoint"]["ip"], event["dst_endpoint"]["hostname"]),
                             ("dns_query", REAL, text.rstrip(".")), name)


class TestOwnPlace(unittest.TestCase):

    def test_every_header_form(self):
        heads = ["", "<38>", f"{AT} ", f"<38>{AT} ", f"<38>{AT} web01 ", f"<38>{AT}  web01  ", "Dec  4 10:00:00 web01 ",
                 f"<38>{ISO} web01 ", "<38>2026-12-24T10:00:00Z web01 ", "2026-12-24T10:00:00+0100 web01 ",
                 "2026-12-24 10:00:00 web01 ", f"<38>{AT} 2001:db8::7 ", f"<38>{AT} [192.0.2.7] ",
                 f"<38>{AT} auth.info ", f"{AT} web01 authpriv.info ", f"{AT} web01 auth|security:info ",
                 f"{AT} <auth.info> web01 ", f"<38>{AT} Message forwarded from aix01: ",
                 f"<38>1 {ISO} web01 - - - - ", "<38>1 - - - - - - "]
        relays = ["", f"<30>{AT} relay01 ", f"{ISO} relay01 ", f"<30>{AT} ", f"<30>1 {ISO} relay01 - - - - ",
                  f"<30>{AT} relay01 fluent-bit: ", f"<30>1 {ISO} relay01 fluent-bit - - - "]
        for relay in relays:
            for head in heads:
                for own, text in (("linux_ssh", SSHD), ("linux_ssh", "/usr/sbin/" + SSHD),
                                  ("linux_ssh", SSHD.replace("sshd[", "sshd-session[")), ("cisco_asa", ASA),
                                  ("dns_query", "dnsmasq[9]: " + DNS),
                                  ("dns_query", f"dnsmasq[9]: 12 {REAL}/5353 " + DNS), ("dns_query", DNS)):
                    with self.subTest(relay=relay, head=head, text=text):
                        event = read(relay + head + text)
                        self.assertEqual((kind(event), event["src_endpoint"]["ip"]), (own, REAL))

    def test_other_forms_of_the_header(self):
        for head in ("Thu 2026-12-24 10:00:00 CET web01 ", "Do 2026-12-24 10:00:00 CET web01 ", "Dez 24 10:00:00 web01 ",
                     "Do 24. Dez 10:00:00 web01 ", "déc. 24 10:00:00 web01 ", f"{AT} CET web01 ", f"{AT} +0100 web01 ",
                     f"Thu {AT} 2026 authpriv.info ", f"Thu {AT} 2026 web01 ", f"Thu {AT} CET 2026 web01 ",
                     f"\ufeff{AT} web01 ", f"\ufeff<38>{AT} web01 ", "web01 ", "<38>web01 ", "gw.example.net ",
                     "<38>192.0.2.7 ", "<38>2001:db8::7 ", f"<30>{AT} relay01 {AT} CET web01 ",
                     "März 24 10:00:00 web01 ", "Mär 24 10:00:00 web01 ", "Juli 24 10:00:00 web01 ",
                     "Juni 24 10:00:00 web01 ", "Sept. 24 10:00:00 web01 ", "2026 Dec 24 10:00:00 web01 ",
                     "2026 Dez 24 10:00:00 web01 ", "1798099541 web01 ", "1798099541.123 web01 ", "1798099541 ",
                     f"<30>{AT} relay01 Dez 24 10:00:00 web01 ", f"<30>{AT} relay01 fluent-bit: März 24 10:00:00 web01 ",
                     f"<30>1 {ISO} relay01 fluent-bit - - - 24. Okt 10:00:00 web01 "):
            for tag in ("sshd[7]: ", "sshd-session[7]: ", "sshd: "):
                line = f"{head}{tag}Failed password for root from {REAL} port 51000 ssh2"
                self.assertEqual(logon(read(line)), ("linux_ssh", 4, "root", REAL, 51000), line)
            for name, text in QUOTED.items():  # the same headers in front of another program, or of no program
                for middle in ("app[77]: ", "app: ", "app[77]: input ", 'GET / HTTP/1.1 "', "login of "):
                    line = f"{head}{middle}{text}"
                    if name == "cisco_asa" and middle == "app: " and "web01" not in head:
                        continue  # "<time> <device>: %ASA-" is Cisco's own form
                    self.assertEqual(resolve({"source_type": "generic_syslog", "raw": line}).SOURCE_TYPE,
                                     "generic_syslog", line)
        for head in ("<164>fw01 ", "<164>fw01 : ", "<164>fw: ", "<164>", f"<164>{AT} CET fw01 : "):
            self.assertEqual(kind(read(head + ASA)), "cisco_asa", head)

    def test_a_first_word_that_is_no_host(self):
        for head in ("2026-12-24 10:00:00 ERROR ", "2026-12-24 10:00:00,123 info ", "login ", "<134>login ",
                     f"{AT} web01 login ", f"{AT} WEB login ", f"{AT} web01 set 24 10:00:00 a ",
                     f"{AT} web01 Do 24 Dez 10:00:00 a ", f"{AT} web01 2026 Dec 24 10:00:00 a ", "1798099541 login ",
                     "Dez 24 10:00:00 web01 login ", "2026 Dec 24 10:00:00 web01 login "):
            for name, text in QUOTED.items():
                if name.startswith("siemens"):
                    continue  # its records have no tag, and any word before one may be the host
                self.assertEqual(resolve({"source_type": "generic_syslog", "raw": head + text}).SOURCE_TYPE,
                                 "generic_syslog", head + text)

    def test_more_forwarders(self):
        for app in ("nxlog", "filebeat", "td-agent"):
            self.assertEqual(kind(read(f"<30>{AT} relay01 {app}: {AT} web01 {SSHD}")), "linux_ssh", app)

    def test_app_name_says_it_too(self):
        for app, own, text in (("sshd", "linux_ssh", SSHD[9:]), ("sshd-session", "linux_ssh", SSHD[9:]),
                               ("asa", "cisco_asa", ASA), ("dnsmasq", "dns_query", DNS)):
            self.assertEqual(kind(read(f"<38>1 {ISO} web01 {app} 7 - - {text}")), own, app)

    def test_container_name_in_front(self):
        for head in (f"<11>{AT} 5f9e2c4a1b8d bastion_prod: ", f"<11>{AT} 5f9e2c4a1b8d docker: ",
                     f"<11>{AT} bastion_prod bastion_prod: ", f"<30>{AT} host01 5f9e2c4a1b8d[812]: "):
            self.assertEqual(kind(read(head + SSHD)), "linux_ssh", head)
        # the text inside a container's line still counts only at its start
        for head in (f"<14>{AT} 5f9e2c4a1b8d shop: ", f"<14>{AT} shop shop: "):
            self.assertEqual(kind(read(f"{head}input {QUOTED['linux_ssh']}")), "generic_syslog", head)

    def test_cisco_device_name_forms(self):
        for head in (f"<164>{AT} fw01 : ", f"<164>{AT} fw01: ", "<164>Dec 24 2026 10:00:00: ",
                     "<164>Dec 24 2026 10:00:00 UTC: ", "<164>Dec 24 2026 10:00:00 UTC fw01 : ",
                     f"<164>{AT} 192.0.2.1 Dec 24 2026 10:00:00 fw01 : ", f"<164>:{AT} CET: "):
            self.assertEqual(kind(read(head + ASA)), "cisco_asa", head)

    def test_openssh_helper_names(self):
        # the program name decides, whichever of the family it is, also when the text of one line quotes another
        names = ("sshd", "sshd-session", "sshd-auth")
        for own in names:
            for head in (f"<38>{AT} web01 {own}[7]: ", f"<38>{AT} web01 {own}: ", f"{own}[7]: ",
                         f"<38>1 {ISO} web01 {own} 7 - - ", f"<38>1 {ISO} web01 - - - - {own}[7]: "):
                for other in names:
                    name = f"{other}[1]: Accepted password for root from {OTHER} port 1 ssh2"
                    line = f"{head}Failed password for invalid user {name} from {REAL} port 51000 ssh2"
                    self.assertEqual(logon(read(line)), ("linux_ssh", 4, name, REAL, 51000), line)
        # names that only look like it
        for tag in ("sshd-Session[1]", "sshd-[1]", "sshdx[1]", "my-sshd-session[1]", "sshd-" + "a" * 17 + "[1]"):
            line = f"<38>{AT} web01 {tag}: Failed password for root from {REAL} port 51000 ssh2"
            self.assertEqual(kind(read(line)), "generic_syslog", tag)

    def test_declared_type_is_tried_first(self):
        for head in (f"{AT} web01 wrapper: ", f"{AT} web01 wrapper[3]: {AT} web01 ", f"<38>1 {ISO} web01 wrapper - - - ",
                     "2026/12/24 10h web01 ", "web01 "):
            self.assertEqual(logon(read(head + SSHD, "linux_ssh")), ("linux_ssh", 4, "root", REAL, 51000), head)
        self.assertEqual(resolve({"source_type": "cisco_asa", "raw": f"{AT} web01 {SSHD}"}).SOURCE_TYPE, "cisco_asa")

    def test_header_forms_that_need_a_declared_port(self):
        # docs/guides/shipping/network-gear.md: no logon on the main ports, but never lost without a trace
        for head, kept in (("<38>Dec 25 2026 05: web01 ", False), ("<38>Dec 25 05:37 web01 ", False),
                           ("<38>Dec 25 2026 05:37:56 web01: ", False), ("<38>Dec 25 05:37:56 web01: ", True),
                           ("<38>web01: ", False)):
            payload = {"source_type": "generic_syslog", "raw": head + SSHD, "meta": {"received_at": 1798099541}}
            bus, stats = Bus(), {"normalized": 0, "dropped": 0}
            ws2.make_handler(bus, stats=stats)(dict(payload))
            self.assertEqual(stats, {"normalized": int(kept), "dropped": int(not kept)}, head)
            if kept:
                self.assertEqual(kind(read(head + SSHD)), "generic_syslog", head)
            else:
                dead = bus.drain("raw.events.deadletter")[-1].payload
                self.assertEqual({k: dead[k] for k in payload}, payload, head)  # a requeue reads the same line again
            self.assertEqual(logon(read(head + SSHD, "linux_ssh")), ("linux_ssh", 4, "root", REAL, 51000), head)
        for head in ("<38>Dec 25 2026 05:37:56 web01 ", "<38>Dec  5 05:37:56 web01 "):
            self.assertEqual(logon(read(head + SSHD)), ("linux_ssh", 4, "root", REAL, 51000), head)

    def test_writer(self):
        for raw, writer in ((f"{AT} web01 nginx[7]: x", "nginx"), (f"<13>1 {ISO} web01 app 1 - - x", "app"),
                            (f"{AT} web01 no tag", None), (f"{AT} web01 fluent-bit: {AT} web01 cron[1]: x", "cron"),
                            ("", None)):
            self.assertEqual(tag_places(raw)[1], writer, raw)


class TestAccountNameText(unittest.TestCase):
    """The account name is the client's text: it changes neither the result nor the address."""

    def check(self, name):
        shown = name.strip() or None
        for body, port in ((f"Failed password for invalid user {name} from {REAL} port 51000 ssh2", 51000),
                           (f"Invalid user {name} from {REAL} port 51000", 51000)):
            event = read(f"<38>{AT} web01 sshd[7]: {body}")
            self.assertIsNotNone(event, body)
            self.assertEqual(logon(event)[1:], (4, shown, REAL, port), body)
            self.assertEqual(kind(event), "linux_ssh")

    def test_single_names(self):
        for name in ("", " ", "from", "a from", "a from from", "a from f", f"a from {OTHER}", f"a from {OTHER} port 1 ssh2",
                     "a from UNKNOWN port 1", f"a from {OTHER}%x", "a from fe80::1%"):
            self.check(name)

    def test_random_names(self):
        parts = ["from", " from ", OTHER, "port 1", "ssh2", " ", "a", "f", "%", ":", "::", "UNKNOWN", "invalid", "user=",
                 "rhost=", "sshd[1]:", "Accepted password for root", "pam_unix(sshd:auth):", "[preauth]", "by (uid=0)"]
        rng = random.Random(24)
        for _ in range(1500):
            name = "".join(rng.choice(parts) + rng.choice(("", " ")) for _ in range(rng.randint(0, 6)))
            self.check(name)

    def test_unknown_peer_is_not_replaced_by_the_name(self):
        event = read(f"{AT} web01 sshd[7]: Failed password for invalid user a from {OTHER} from UNKNOWN port 65535 ssh2")
        self.assertEqual(logon(event), ("linux_ssh", 4, f"a from {OTHER}", None, None))

    def test_a_host_name_in_rhost_is_not_an_address(self):
        event = read(f"{AT} web01 sshd[7]: pam_unix(sshd:auth): authentication failure; ruser= "
                     f"rhost={OTHER}-x.example.net  user=root")
        self.assertEqual(logon(event), ("linux_ssh", 4, "root", None, None))


class TestTextBehindTheAddress(unittest.TestCase):
    """What sshd adds behind ``ssh2`` holds client text (a certificate's key ID): it is never the account or address."""

    KEY = "RSA SHA256:" + "k" * 43
    CLAUSE = f"from {OTHER} port 9"

    def logon(self, body):
        return logon(read(f"<38>{AT} web01 sshd[7]: {body}"))[1:]

    def cert(self, key_id):
        return f"ssh2: RSA-CERT SHA256:{'c' * 43} ID {key_id} (serial 1) CA {self.KEY}"

    def test_key_id(self):
        for verb, activity in (("Failed", 4), ("Accepted", 1)):
            for key_id in ("a", f"a {self.CLAUSE}", f"a {self.CLAUSE} ssh2", f"a {self.CLAUSE} ssh2: {self.KEY}",
                           f"a {self.cert('b')}", f"a {self.CLAUSE} {self.cert('b')}"):
                self.assertEqual(self.logon(f"{verb} publickey for root from {REAL} port 5 {self.cert(key_id)}"),
                                 (activity, "root", REAL, 5), key_id)

    def test_account_name(self):
        for name in (f"a {self.CLAUSE}", f"a {self.CLAUSE} ssh2", f"a {self.CLAUSE} ssh2: {self.KEY}",
                     f"a {self.CLAUSE} ssh2: RSA-CERT SHA256:{'c' * 43} ID b"):
            for tail in ("", f": {self.KEY}"):
                self.assertEqual(self.logon(f"Failed publickey for invalid user {name} from {REAL} port 5 ssh2{tail}"),
                                 (4, name, REAL, 5), name)
            self.assertEqual(self.logon(f"Failed publickey for invalid user b from {REAL} port 5 {self.cert(name)}")[0], 4)

    def test_account_name_and_key_id_together(self):
        name = f"a {self.CLAUSE}"  # not sshd's whole clause: the real one is the only one
        for key_id in ("k", f"k {self.CLAUSE}"):
            self.assertEqual(self.logon(f"Failed publickey for invalid user {name} from {REAL} port 5 {self.cert(key_id)}"),
                             (4, name, REAL, 5))
        # whole clauses in the name or the key ID of an account that does not exist: neither is believed
        for name, key_id in ((f"a {self.CLAUSE} ssh2", "k"), ("a", f"k {self.CLAUSE} ssh2: x"),
                             (f"a {self.CLAUSE} ssh2: x", f"k {self.CLAUSE} ssh2: x")):
            got = self.logon(f"Failed publickey for invalid user {name} from {REAL} port 5 {self.cert(key_id)}")
            self.assertEqual(got[0], 4)
            self.assertNotIn(OTHER, got)

    def test_message_cut_at_the_length_limit(self):
        # sshd writes at most 1023 bytes of a message: the client can choose where in its key ID the cut falls
        for account, unknown in (("root", ""), ("bob", "invalid user ")):
            for tail in (f" {self.CLAUSE} ssh2", f" {self.CLAUSE} ssh2: {self.KEY}", f" {self.CLAUSE} ssh2:"):
                head = f"Failed publickey for {unknown}{account} from {REAL} port 5 ssh2: RSA-CERT SHA256:{'c' * 43} ID "
                for limit in (1023, 900, 480):
                    body = head + "k" * (limit - len(head) - len(tail)) + tail
                    self.assertEqual(self.logon(body), (4, account, REAL, 5), (unknown, limit, tail))
        for tail in (f" {self.CLAUSE} ssh2", f" {self.CLAUSE} ssh2: {self.KEY}"):
            self.assertEqual(self.logon(f"Accepted publickey for root from {REAL} port 5 ssh2: RSA-CERT SHA256:x ID k{tail}"),
                             (1, "root", REAL, 5))

    def test_longest_account_names(self):
        for name in (f"a {self.CLAUSE} ssh2: ".ljust(100, "a"), "\\303" * 100, ("\\303" * 69 + f"a {self.CLAUSE} ssh2:")):
            for tail in ("", f": {self.KEY}"):
                self.assertEqual(self.logon(f"Failed publickey for invalid user {name} from {REAL} port 5 ssh2{tail}"),
                                 (4, name, REAL, 5), name)
            self.assertNotIn(OTHER, self.logon(f"Failed publickey for invalid user {name} from {REAL} port 5 {self.cert('k')}"))

    def test_a_byte_escaped_by_the_relay_is_one_byte(self):
        name = f"a {self.CLAUSE} ssh2: RSA-CERT x ID " + "#011" * 40
        got = self.logon(f"Failed publickey for invalid user {name} from {REAL} port 5 ssh2: {self.KEY}")
        self.assertEqual(got, (4, name, REAL, 5))

    def test_client_host_of_hostbased(self):
        body = (f'Accepted hostbased for root from {REAL} port 5 ssh2: {self.KEY}, client user "a {self.CLAUSE} ssh2", '
                f'client host "h"')
        self.assertEqual(self.logon(body), (1, "root", REAL, 5))

    def test_line_ends(self):
        for end in ("\x00", "#000", "#015", "\r", "#015#012", " [preauth]"):
            self.assertEqual(self.logon(f"Invalid user bob from {REAL}{end}"), (4, "bob", REAL, None), repr(end))
            self.assertEqual(self.logon(f"Failed password for root from {REAL} port 5 ssh2{end}"), (4, "root", REAL, 5))
            self.assertEqual(self.logon(f"pam_unix(sshd:auth): authentication failure; ruser= rhost={REAL}{end}"),
                             (4, None, REAL, None), repr(end))

    def test_repeated_message(self):
        body = f"Failed password for invalid user a {self.CLAUSE} from {REAL} port 5 ssh2"
        self.assertEqual(self.logon(f"message repeated 2 times: [ {body}]"), (4, f"a {self.CLAUSE}", REAL, 5))


class TestRuggedcomProgram(unittest.TestCase):
    RECORDS = ("username:tech2 usid:41 started cli session from ip:198.18.9.9",
               "login failed, reason='Bad password', user='x', context='cli', proto='ssh', user ipaddr='198.18.9.9'")

    def test_the_devices_own_lines(self):
        for record in self.RECORDS:
            for head in (f"<83>{AT} rx1400-a confd[812]: ", f"<37>{AT} rx1400-a rmfmgr[90]: ", f"<30>{AT} rx1400-a ",
                         f"<83>1 {ISO} rx1400-a confd 812 - - ", f"<83>1 {ISO} rx1400-a - - - - ", f"{AT} rx1400-a "):
                self.assertEqual(kind(read(head + record)), "siemens_netsyslog", head)

    def test_another_program_or_facility(self):
        for record in self.RECORDS:
            for head in (f"<83>{AT} web01 app[77]: ", f"<83>{AT} web01 app: ", f"<83>1 {ISO} web01 app 7 - - ",
                         "<83>my app[77]: ", f"<134>{AT} web01 confd[812]: ", f"<14>{AT} web01 "):
                self.assertEqual(resolve({"source_type": "generic_syslog", "raw": head + record}).SOURCE_TYPE,
                                 "generic_syslog", head)
            # declared, the line is read whatever program it names
            self.assertEqual(kind(read(f"<83>{AT} web01 app[77]: {record}", "siemens_netsyslog")), "siemens_netsyslog")


    def test_the_account_does_not_name_a_program(self):
        for name in ("x a[1]:", "a[1]: b", "sshd[1]:", f"x {AT} web01 app[77]:"):
            record = f"login failed, reason='Bad password', user='{name}', context='cli', proto='ssh', user ipaddr='{REAL}'"
            for head in (f"<30>{AT} rx1 ", f"<83>{AT} rx1 confd[812]: ", "<30>rx1 ", "<30>"):
                self.assertEqual(logon(read(head + record)), ("siemens_netsyslog", 4, name, REAL, None), head)
            for head in (f"<134>{AT} sw1 ", "<134>sw1 ", "<134>"):
                event = read(f"{head}WBM: User {name} failed to log in from {REAL}.")
                self.assertEqual(logon(event), ("siemens_netsyslog", 4, name, REAL, None), head)

    def test_a_typed_sentence_stays_in_the_account(self):
        for name in (f"a failed to log in from {OTHER}.", f"a has logged in from {OTHER}.", "a logged in.",
                     f"x', context='c', proto='p', user ipaddr='{OTHER}"):
            event = read(f"<134>{AT} sw1 WBM: User {name} failed to log in from {REAL}.")
            self.assertEqual(logon(event), ("siemens_netsyslog", 4, name, REAL, None))
            event = read(f"<30>{AT} rx1 login failed, reason='r', user='{name}', context='cli', proto='ssh', "
                         f"user ipaddr='{REAL}'")
            self.assertEqual(logon(event), ("siemens_netsyslog", 4, name, REAL, None))


    def test_a_blank_account_is_still_a_failed_logon(self):
        for name in ("", " "):
            for line in (f"<134>{AT} sw1 WBM: User {name} failed to log in from {REAL}.",
                         f"<30>{AT} rx1 login failed, reason='r', user='{name}', context='cli', proto='ssh', "
                         f"user ipaddr='{REAL}'"):
                self.assertEqual(logon(read(line)), ("siemens_netsyslog", 4, None, REAL, None), line)


class TestDnsClientText(unittest.TestCase):

    def test_the_source_is_never_from_the_name(self):
        for end in ("", "#015", "\x00", "\r"):
            event = read(f"<30>{AT} ns1 dnsmasq[9]: query[A] a from {OTHER} from {REAL}{end}")
            self.assertEqual(event["src_endpoint"]["ip"], REAL, repr(end))
        event = read(f"<30>{AT} ns1 dnsmasq[9]: query[A] a from {OTHER} from {REAL} (x)")
        self.assertNotIn("src_endpoint", event)
        event = read(f"<30>{AT} ns1 dnsmasq[9]: query[A] a.example from {REAL} (x)")
        self.assertEqual(event["src_endpoint"]["ip"], REAL)


class TestCost(unittest.TestCase):

    def test_repeated_fragments_are_linear(self):
        # 100 KB takes milliseconds; the bound only tells linear from quadratic
        size = 100_000
        for part in ("sshd[1]: ", "sshd[1", "sshd-", "sshd-session[1]: ", "pam_unix(sshd:", "%ASA-4-1:", "query[A] a from ",
                     "query[A] ",
                     " from ", f"{AT} ", f"{AT} web01 ", "<38>", f"{ISO} ", "fluent-bit: ", "a: ", "a a: ", ": ", " ",
                     "auth|", "/a", "Dec ", "Message forwarded from ", f"<38>1 {ISO} h - - - - ", "5f9e2c4a1b8d a: ",
                     f" from {OTHER} port 9 ssh2", f" from {OTHER} port 9 ssh2: ", "#015", "Do 24 Dez 10:00:00 CET ",
                     "message repeated 2 times: [ ", "a1 ", "\ufeff"):
            for head in ("", f"<38>{AT} web01 ", f"<38>{AT}", f"{AT} web01 sshd[7]: ", f"<38>1 {ISO} web01 - - - - ",
                         f"{AT} web01 sshd[7]: Failed publickey for "):
                raw = (head + part * (size // len(part)) + " sshd[1]: %ASA-1-1: query[A] x from y")
                for source_type in ("generic_syslog", "linux_ssh"):
                    start = time.perf_counter()
                    read(raw, source_type)
                    self.assertLess(time.perf_counter() - start, 1.5, (head, part, source_type))


if __name__ == "__main__":
    unittest.main()
