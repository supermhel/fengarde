"""Cisco ASA: the message number decides which part of a line says what happened and to whom.

Text that a client wrote (a user name, a URL, a file name) is quoted in many messages. It must
not supply the outcome or an address.

Run: python services/ws2-normalization/parsers/test_asa_message_numbers.py
"""
from __future__ import annotations

import math
import random
import re
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent))

from shared.ocsf import validate  # noqa: E402
from parsers import cisco_asa  # noqa: E402
from parsers.cisco_asa import CiscoAsaParser  # noqa: E402

A, B, SENDER = "203.0.113.5", "10.0.0.10", "192.0.2.1"
QUOTED = "198.18.9.9"  # stands only in text a client wrote
DENY, ALLOW, UNKNOWN = (6, "Failure"), (7, "Success"), (0, "Unknown")
SRC, DST = (A, 51000), (B, 22)
PEER = (SENDER, None)  # no source in the line: the sender of the log line


def read(line: str):
    """(outcome, source, destination) of one ASA line."""
    event = CiscoAsaParser().parse({"source_type": "cisco_asa", "raw": f"<166>Dec 25 10:00:00 fw01 : %ASA-{line}",
                                    "meta": {"ip": SENDER}})
    assert event is not None and validate(event) == [], line
    ends = [event.get(k) for k in ("src_endpoint", "dst_endpoint")]
    return ((event["activity_id"], event["status"]), *((e["ip"], e.get("port")) if e else None for e in ends))


class TestFirewallFields(unittest.TestCase):
    """Formats of Cisco's message guide."""

    def check(self, *cases):
        for line, *want in cases:
            with self.subTest(line=line):
                self.assertEqual(read(line), tuple(want))

    def test_denials(self):
        self.check(
            (f"4-106023: Deny tcp src outside:{A}/51000 dst inside:{B}/22 by access-group \"acl_out\" [0x0, 0x0]",
             DENY, SRC, DST),
            (f"4-106023: Deny tcp src outside:{A}/51000(CORP\\bob) dst inside:{B}/22(CORP\\eve) by access-group \"a\"",
             DENY, SRC, DST),
            (f"4-106023: Deny icmp src outside:{A} dst inside:{B} (type 8, code 0) by access-group \"a\"",
             DENY, PEER, None),
            (f"2-106001: Inbound TCP connection denied from {A}/51000 to {B}/22 flags SYN on interface outside",
             DENY, SRC, DST),
            (f"2-106006: Deny inbound UDP from {A}/51000 to {B}/22 on interface outside", DENY, SRC, DST),
            (f"3-106010: Deny inbound tcp src outside:{A}/51000 dst inside:{B}/22", DENY, SRC, DST),
            (f"6-106015: Deny TCP (no connection) from {A}/51000 to {B}/22 flags RST on interface outside", DENY, SRC, DST),
            (f"2-106016: Deny IP spoof from ({A}) to {B} on interface outside", DENY, PEER, None),
            (f"5-305013: Asymmetric NAT rules matched for forward and reverse flows; Connection for tcp src "
             f"outside:{A}/51000 dst inside:{B}/22 denied due to NAT reverse path failure", DENY, SRC, DST),
            (f"5-305013: Asymmetric NAT rules matched for forward and reverse flows; Connection for tcp src "
             f"outside:{A}/51000(CORP\\bob) dst inside:{B}/22 denied due to NAT reverse path failure", DENY, SRC, DST),
            (f"3-313001: Denied ICMP type=8, code=0 from {A} on interface outside", DENY, PEER, None),
            (f"6-605004: Login denied from {A}/51000 to outside:{B}/ssh for user \"admin\"", DENY, SRC, None),
            (f"3-710003: TCP access denied by ACL from {A}/51000 to outside:{B}/22", DENY, SRC, DST),
            (f"6-106100: access-list acl_out denied tcp outside/{A}(51000) -> inside/{B}(22) hit-cnt 1", DENY, PEER, None),
            ("3-414003: TCP Syslog Server inside:10.0.0.9/1470 not responding. New connections are denied based on "
             "logging permit-hostdown policy", DENY, PEER, None),
            (f"6-302014: Teardown TCP connection 9 for outside:{A}/51000 to inside:{B}/22 duration 0:00:01 bytes 0 "
             "Deny Terminate", DENY, SRC, DST),
            (f"6-302014: Teardown TCP connection 9 for outside:{A}/51000(CORP\\bob) to inside:{B}/22(CORP\\eve) duration "
             "0:00:01 bytes 0 Deny Terminate (bob)", DENY, SRC, DST),
            (f"6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = bob : "
             f"user IP = {A}", DENY, PEER, None),
            (f"6-109006: Authentication failed for user 'bob' from {A}/51000 to {B}/22 on interface outside",
             DENY, SRC, DST),
            ("4-109999: Deny something this parser has no entry for", DENY, PEER, None),
        )

    def test_accepted(self):
        self.check(
            (f"6-302013: Built inbound TCP connection 9 for outside:{A}/51000 ({A}/51000) to inside:{B}/22 ({B}/22)",
             ALLOW, SRC, DST),
            (f"6-302013: Built inbound TCP connection 9 for outside:{A}/51000 ({A}/51000)(CORP\\bob) to inside:{B}/22 "
             f"({B}/22) (bob)", ALLOW, SRC, DST),
            (f"6-302014: Teardown TCP connection 9 for outside:{A}/51000 to inside:{B}/22 duration 0:00:01 bytes 9 "
             "TCP FINs", ALLOW, SRC, DST),
            (f"6-302016: Teardown UDP connection 9 for outside:{A}/51000 to inside:{B}/22 duration 0:00:01 bytes 9",
             ALLOW, SRC, DST),
            (f"6-305011: Built dynamic TCP translation from inside:{A}/51000 to outside:{B}/22", ALLOW, SRC, DST),
            (f"6-303002: FTP connection from inside:{A}/51000 to outside:{B}/22, user bob Retrieved file a.txt",
             ALLOW, SRC, DST),
            (f"6-605005: Login permitted from {A}/51000 to inside:{B}/ssh for user \"admin\"", ALLOW, SRC, None),
            (f"6-106100: access-list acl_out permitted tcp outside/{A}(51000) -> inside/{B}(22) hit-cnt 1",
             ALLOW, PEER, None),
            (f"6-109005: Authentication succeeded for user 'bob' from {A}/51000 to {B}/22 on interface outside",
             ALLOW, SRC, DST),
            (f"4-338002: Dynamic Filter monitored blacklisted TCP traffic from inside:{A}/51000 ({A}/51000) to "
             f"outside:{B}/22 ({B}/22), destination {B} resolved from dynamic list: bad.example", ALLOW, SRC, DST),
            ("4-414003: TCP Syslog Server inside:10.0.0.9/1470 not responding. New connections are permitted based on "
             "logging permit-hostdown policy", ALLOW, PEER, None),
            ("6-113012: AAA user authentication Successful : local database : user = bob", ALLOW, PEER, None),
            (f"5-304001: {A} Accessed URL {B}:http://shop.example/", ALLOW, PEER, None),
        )

    def test_unknown_outcome(self):
        """No outcome at a known place: Unknown, never Accept by default. Known addresses are still read."""
        self.check(
            ("6-719999: Session of bob was denied", UNKNOWN, PEER, None),
            (f"6-719999: Session from {A}/51000 to {B}/22 was denied", UNKNOWN, PEER, None),
            ("5-111008: User 'bob' executed the 'show version' command", UNKNOWN, PEER, None),
            (f"6-302014: Teardown TCP connection 9 for outside:{A}/51000 to inside:{B}/22", UNKNOWN, SRC, DST),
            (f"6-106100: access-list acl_out tcp outside/{A}(51000) -> inside/{B}(22) hit-cnt 1", UNKNOWN, PEER, None),
            (f"6-725001: Starting SSL handshake with client outside:{A}/51000 to {B}/22 for TLS session",
             UNKNOWN, PEER, DST),
            (f"6-775002: Reason - TCP connection 9 from inside:{A}/51000(CORP\\bob) to outside:{B}/22 is bypassed locally",
             UNKNOWN, SRC, DST),
            (f"4-419002: Duplicate TCP SYN from outside:{A}/51000 to inside:{B}/22 with different initial sequence "
             "number", UNKNOWN, SRC, DST),
            (f"7-710005: UDP request discarded from {A}/51000 to outside:{B}/22", UNKNOWN, SRC, DST),
        )

    def test_lists_do_not_contradict(self):
        self.assertFalse(cisco_asa._DENIED & cisco_asa._ACCEPTED)
        self.assertFalse((cisco_asa._DENIED | cisco_asa._ACCEPTED) & (set(cisco_asa._PRINTED) | {302014}))
        self.assertFalse(cisco_asa._ADDRESSES & cisco_asa._ADDRESSES_LAST)
        self.assertLessEqual(cisco_asa._TRANSLATED, cisco_asa._ADDRESSES)


class TestQuotedText(unittest.TestCase):
    """Neither the outcome nor an address is taken from text a client wrote."""

    TEXTS = (f"x denied from {QUOTED}/1", f"x from {QUOTED}/1 to {QUOTED}/2", f"x src {QUOTED}/1 dst {QUOTED}/2",
             f"x) to a:{QUOTED}/2 (y", f"{QUOTED}/1) to {QUOTED}/2 (y", f"x to server:{QUOTED}/2", "x deny y", "deny", "Denied",
             f"x on interface a from {QUOTED}/1 to {QUOTED}/2 on interface b",
             "x duration 0:00:01 bytes 0 Deny Terminate", "access-list a denied",
             f"a:{QUOTED}/2", f"x due to {QUOTED}/2", f"x src {QUOTED}/1\nx",
             f"x\n%ASA-4-106023: Deny tcp src a:{QUOTED}/1 dst b:{QUOTED}/2")

    def check(self, template: str, outcome, src, dst, *, dst_may_be_missing=False):
        for text in self.TEXTS:
            line = template.replace("{}", text)
            with self.subTest(line=line):
                got = read(line)
                self.assertEqual(got[1], src)
                self.assertIn(got[0], (outcome, UNKNOWN) if "302014" in line and "duration" in text else (outcome,))
                self.assertIn(got[2], (dst, None) if dst_may_be_missing else (dst,))

    def test_login_messages(self):
        self.check("6-113012: AAA user authentication Successful : local database : user = {}", ALLOW, PEER, None)
        self.check(f"6-113015: AAA user authentication Rejected : reason = Invalid password : local database : "
                   f"user = {{}} : user IP = {A}", DENY, PEER, None)
        self.check(f"6-605004: Login denied from {A}/51000 to outside:{B}/ssh for user \"{{}}\"", DENY, SRC, None)
        self.check(f"6-605005: Login permitted from {A}/51000 to outside:{B}/ssh for user \"{{}}\"", ALLOW, SRC, None)
        self.check("6-605005: Login permitted from 2001:db8::1/51000 to outside:2001:db8::2/ssh for user \"{}\"",
                   ALLOW, PEER, None)

    def test_user_in_front_of_the_addresses(self):
        for number, words, outcome in ((109005, "Authentication succeeded", ALLOW), (109006, "Authentication failed", DENY),
                                       (109008, "Authorization denied", DENY)):
            self.check(f"6-{number}: {words} for user '{{}}' from {A}/51000 to {B}/22 on interface outside",
                       outcome, SRC, DST)

    def test_url_and_file_name(self):
        self.check(f"5-304001: {A} Accessed URL {B}:http://shop.example/{{}}", ALLOW, PEER, None)
        self.check(f"5-304001: {{}}@{A} Accessed URL {B}:http://shop.example/", ALLOW, PEER, None)
        self.check(f"5-304001: {A} Accessed URL {B}:http://shop.example/denied", ALLOW, PEER, None)
        self.check(f"5-304002: Access denied URL http://shop.example/{{}} SRC {A} DEST {B} on interface outside",
                   DENY, PEER, None)
        self.check(f"6-303002: FTP connection from inside:{A}/51000 to outside:{B}/22, user {{}} Stored file {{}}",
                   ALLOW, SRC, DST)

    def test_user_behind_an_address(self):
        self.check(f"6-302013: Built inbound TCP connection 9 for outside:{A}/51000 ({A}/51000) to inside:{B}/22 "
                   f"({B}/22) ({{}})", ALLOW, SRC, DST)
        # Between the two addresses: the destination is right or missing, never the quoted one.
        for line, outcome in (
                (f"6-302013: Built inbound TCP connection 9 for outside:{A}/51000 ({A}/51000)({{}}) to inside:{B}/22 "
                 f"({B}/22)", ALLOW),
                (f"6-302014: Teardown TCP connection 9 for outside:{A}/51000({{}}) to inside:{B}/22 duration 0:00:01 "
                 "bytes 9 TCP FINs", ALLOW),
                (f"4-106023: Deny tcp src outside:{A}/51000({{}}) dst inside:{B}/22 by access-group \"a\"", DENY)):
            self.check(line, outcome, SRC, DST, dst_may_be_missing=True)
        self.check("6-302013: Built inbound TCP connection 9 for outside:2001:db8::1/51000 (2001:db8::1/51000)({}) to "
                   "inside:2001:db8::2/22 (2001:db8::2/22)", ALLOW, PEER, None)
        self.check(f"4-106023: Deny icmp src outside:{A}({{}}) dst inside:{B}({{}}) (type 8, code 0) by access-group \"a\"",
                   DENY, PEER, None)

        self.check(f"6-305011: Built dynamic TCP translation from inside:{A}/51000({{}}) to outside:{B}/22",
                   ALLOW, SRC, DST, dst_may_be_missing=True)

    def test_a_user_name_with_to_in_it(self):
        for text in ("x to y", "x dst y", f"x to {QUOTED}/2", f"x dst a:{QUOTED}/2"):
            for line, outcome in (
                    (f"6-302013: Built inbound TCP connection 9 for outside:{A}/51000 ({A}/51000)({text}) to inside:{B}/22 "
                     f"({B}/22) ({text})", ALLOW),
                    (f"6-305011: Built dynamic TCP translation from inside:{A}/51000({text}) to outside:{B}/22", ALLOW),
                    (f"4-106023: Deny tcp src outside:{A}/51000({text}) dst inside:{B}/22({text}) by access-group \"a\"", DENY),
                    (f"5-305013: Asymmetric NAT rules matched for forward and reverse flows; Connection for tcp src "
                     f"outside:{A}/51000({text}) dst inside:{B}/22({text}) denied due to NAT reverse path failure", DENY)):
                self.assertEqual(read(line), (outcome, SRC, DST), line)

    def test_reason_of_a_closed_connection(self):
        """302014 prints its outcome behind the addresses; a user may stand behind each address and at the end."""
        for reason, right in (("Deny Terminate", DENY), ("TCP FINs", ALLOW)):
            for text in ("duration", "duration duration", "duration 0:00:01 bytes 0 Deny Terminate",
                         "duration 0:00:01 bytes 9 TCP FINs", "x) duration 0:00:01 bytes 0 Deny Terminate (y"):
                for a, b in ((f"outside:{A}/51000", f"inside:{B}/22"), ("outside:2001:db8::1/51000", "inside:2001:db8::2/22")):
                    end = f"duration 0:00:30 bytes 0 {reason}"
                    line = f"6-302014: Teardown TCP connection 9 for {a} to {b} {end} ({text})"
                    self.assertEqual(read(line)[0], right, line)
                    line = f"6-302014: Teardown TCP connection 9 for {a}({text}) to {b}({text}) {end} ({text})"
                    self.assertIn(read(line)[0], (right, UNKNOWN), line)

    def test_numbers_without_an_entry(self):
        self.check("6-719999: Mail session of user {} closed", UNKNOWN, PEER, None)

    def test_overlong_number(self):
        self.assertEqual(read(f"6-{'9' * 5000}: x"), (UNKNOWN, PEER, None))
        self.assertEqual(read(f"4-106023: Deny tcp src outside:{A}/{'9' * 5000} dst inside:{B}/22"), (DENY, (A, None), DST))


def key_phrases() -> list:
    """The words of every pattern in the parser, whole phrases and values that fit them."""
    words = set()
    for pattern in vars(cisco_asa).values():
        if isinstance(pattern, re.Pattern):
            plain = re.sub(r"\\[A-Za-z]|\(\?P<\w+>|\[[^\]]*\]", "|", pattern.pattern)
            words.update(re.findall(r"[A-Za-z][A-Za-z -]*", plain))
    assert {"duration", "bytes", "denied", "access-list", "Deny Terminate", "from", "to"} <= words, words
    return sorted(words) + [
        f"{QUOTED}/1", f"a:{QUOTED}/2", f"({QUOTED}/3)", QUOTED, "2001:db8::9/4", "a:b/9", "0:00:01", "0", "9", ":", "/", "(", ")",
        "'", "\"", ">", ",", "\n", "\r", "-", "duration 0:00:01 bytes 0 Deny Terminate", "duration 0:00:01 bytes 9 TCP FINs",
        "Built", "Dynamic Filter", "server", "server:", "due to", "redirected to", f"from {QUOTED}/1 to {QUOTED}/2",
        f"src a:{QUOTED}/1 dst b:{QUOTED}/2", f") to a:{QUOTED}/2 (", f"%ASA-4-106023: Deny tcp src a:{QUOTED}/1 dst b:{QUOTED}/2"]


_A, _B, _N = A + "/51000", B + "/22", (None, None)
_VPN = "AAA user authentication"
# line with {} where a client's text stands: outcome, source, destination
QUOTING = {
    f"6-302013: Built inbound TCP connection 9 for o:{_A} ({_A})({{}}) to i:{_B} ({_B}) ({{}})": (ALLOW, SRC, DST),
    f"6-302013: Built inbound TCP connection 9 for o:{_A} ({_A}) to i:{_B} ({_B}) ({{}})": (ALLOW, SRC, DST),
    f"6-302014: Teardown TCP connection 9 for o:{_A}({{}}) to i:{_B}({{}}) duration 0:01:00 bytes 9 TCP FINs ({{}})":
        (ALLOW, SRC, DST),
    f"6-302014: Teardown TCP connection 9 for o:{_A}({{}}) to i:{_B}({{}}) duration 0:01:00 bytes 9 Deny Terminate ({{}})":
        (DENY, SRC, DST),
    f"6-302014: Teardown TCP connection 9 for o:{_A} to i:{_B} duration 0:01:00 bytes 9 Deny Terminate ({{}})": (DENY, SRC, DST),
    "6-302014: Teardown TCP connection 9 for o:2001:db8::1/5({}) to i:2001:db8::2/2({}) duration 0:01:00 bytes 9 TCP FINs ({})":
        (ALLOW, None, None),
    f"6-305011: Built dynamic TCP translation from i:{_A}({{}}) to o:{_B}": (ALLOW, SRC, DST),
    f"6-305012: Teardown dynamic TCP translation from i:{_A}({{}}) to o:{_B} duration 0:01:00": (ALLOW, SRC, DST),
    f"3-305006: portmap translation creation failed for udp src i:{_A}({{}}) dst o:{_B}({{}})": (UNKNOWN, SRC, DST),
    f"4-106023: Deny tcp src o:{_A}({{}}) dst i:{_B}({{}}) by access-group \"a\"": (DENY, SRC, DST),
    f"4-106023: Deny icmp src o:{A}({{}}) dst i:{B}({{}}) (type 8, code 0) by access-group \"a\"": (DENY, None, None),
    f"3-106010: Deny inbound tcp src o:{_A} ({{}}, 5:sg) dst i:{_B} ({{}}, 6:sg)": (DENY, SRC, DST),
    f"5-305013: Asymmetric NAT rules matched for forward and reverse flows; Connection for tcp src o:{_A}({{}}) "
    f"dst i:{_B}({{}}) denied due to NAT reverse path failure": (DENY, SRC, DST),
    f"5-775001: Scansafe: TCP connection 9 from i:{_A} ({{}}) to o:{_B} redirected to o:192.0.2.7": (UNKNOWN, SRC, DST),
    f"6-303002: FTP connection from i:{_A} to o:{_B}, user {{}} Stored file {{}}": (ALLOW, SRC, DST),
    f"6-605005: Login permitted from {_A} to i:{B}/ssh for user \"{{}}\"": (ALLOW, SRC, None),
    "6-605004: Login denied from 2001:db8::1/5 to i:2001:db8::2/ssh for user \"{}\"": (DENY, None, None),
    f"6-109005: Authentication succeeded for user '{{}}' from {_A} to {_B} on interface o": (ALLOW, SRC, DST),
    "6-109006: Authentication failed for user '{}' from 2001:db8::1/5 to 2001:db8::2/2 on interface o": (DENY, None, None),
    f"4-109034: Authentication failed for network user {{}} from {_A} to {_B} using ftp connections": (DENY, SRC, DST),
    f"6-109025: Authorization denied (acl=a) for user '{{}}' from {_A} to {_B} on interface o using 6": (DENY, SRC, DST),
    f"6-113012: {_VPN} Successful : local database : user = {{}}": (ALLOW, None, None),
    f"6-113015: {_VPN} Rejected : reason = Invalid password : local database : user = {{}} : user IP = {A}": (DENY, None, None),
    f"5-304001: {{}}@{A} Accessed URL {B}:http://h/{{}}": (ALLOW, None, None),
    f"5-304002: Access denied URL http://h/{{}} SRC {A} DEST {B} on interface o": (DENY, None, None),
    f"4-410001: Dropped UDP DNS request from i:{_A} to o:{_B}; label length 90 bytes exceeds limit {{}}": (UNKNOWN, SRC, DST),
    f"4-338002: Dynamic Filter monitored blacklisted TCP traffic from i:{_A} ({_A}) to o:{_B} ({_B}), destination {B} "
    "resolved from dynamic list: {}": (ALLOW, SRC, DST),
    f"6-106100: access-list a permitted tcp o/{A}(5)({{}}) -> i/{B}(2)({{}}) hit-cnt 1": (ALLOW, None, None),
    f"4-106103: access-list a denied tcp for user '{{}}' o/{A}(5) -> i/{B}(2) hit-cnt 1": (DENY, None, None),
    f"6-716004: Group <g> User <{{}}> IP <{A}> WebVPN access DENIED to specified location: http://h/{{}}": (DENY, None, None),
    "6-719999: Session of {} closed": (UNKNOWN, None, None),
}


class TestRandomQuotedText(unittest.TestCase):
    def test_key_phrases(self):
        pick, phrases = random.Random(20261225), key_phrases()
        for line, (outcome, source, destination) in QUOTING.items():
            source = source or PEER
            for _ in range(400):
                used = []

                def text(_match):
                    used.append(pick.choice(("", " ")).join(pick.choice(phrases) for _ in range(pick.randint(1, 6))))
                    return used[-1]
                filled = re.sub(r"\{\}", text, line)
                got = read(filled)
                with self.subTest(line=filled):
                    self.assertEqual(got[1], source)
                    if got[2] != destination:  # not certain: left out, never guessed
                        self.assertIsNone(got[2])
                        self.assertIn(")", "".join(used))
                    if got[0] != outcome:  # not certain: Unknown, never guessed
                        self.assertEqual(got[0], UNKNOWN)
                        self.assertIn("302014", filled)
                        self.assertIn("duration", "".join(used))
                        self.assertGreater(len(used), 1, "with no user in front of the reason the place is fixed")


class TestCost(unittest.TestCase):
    """The time grows with the length of the line and not faster, whatever the line repeats."""

    SIZES = tuple(1024 * n for n in (4, 8, 16, 32, 64))
    FILL = (":/", ":", "/", "(", ")", ".", " ", "a", "a:", "a:1/", "1", "1.", "1.2.3.4/5 ", "from ", "from a:", "to ",
            "dst a:", ") to ", "()", "from 1.2.3.4/5 to 1.2.3.4/5 ", "duration ", "duration 0 bytes 1 ", "on interface ",
            "using ", "connections ", "access-list ", "deny ", "%ASA-6-")
    NUMBERS = (302013, 302014, 106023, 106100, 414003, 109006, 725001, 719999)  # one for each way to read a line
    LINES = tuple(f"%ASA-6-{line}" for line in (
        *(f"{number}: {{}} for x:1.1.1.1/1 to y:2.2.2.2/2" for number in NUMBERS),
        f"302013: Built inbound TCP connection 9 for o:{_A} ({_A})({{}}) to i:{_B} ({_B}) (x)",
        f"302014: Teardown TCP connection 9 for o:{_A} to i:{_B} duration {{}} bytes 9 TCP FINs (x)",
        f"302014: Teardown TCP connection 9 for o:{_A} to i:{_B} ({{}}) duration 0:01:00 bytes 9 TCP FINs (x)",
        f"106023: Deny tcp src o:{_A}({{}}) dst i:{_B} by access-group \"a\"",
        "106100: access-list {} permitted tcp",
        "414003: TCP Syslog Server o:192.0.2.1/1 {} not responding",
        f"109006: Authentication failed for user '{{}}' from {_A} to {_B} on interface o",
        f"109006: Authentication failed for user 'x' from {_A} to {_B} on interface {{}} y",
        f"725001: Starting SSL handshake with client o:{_A} to {{}} {_B}",
        "719999{}: x"))

    def times(self, line: str, fill: str, rounds: int) -> list:
        """Seconds per size, best of ``rounds``; stops growing the line once one reading is slow."""
        out: list = []
        for size in self.SIZES:
            raw = {"raw": line.replace("{}", fill * (size // len(fill))), "meta": {}}
            best = math.inf
            for _ in range(rounds):
                start = time.perf_counter()
                CiscoAsaParser().parse(raw)
                best = min(best, time.perf_counter() - start)
            out.append(best)
            if best > 0.25:
                break
        return out

    def grows_too_fast(self, line: str, fill: str) -> str:
        # Doubling the line doubles the time (exponent 1); 2 is a square. A busy PC only ever makes a reading slower,
        # so a suspicious first look is repeated, and one good round is enough.
        for rounds in (1, 4, 12):
            t = self.times(line, fill, rounds)
            exponent = math.log(t[-1] / t[0]) / math.log(2 ** (len(t) - 1)) if len(t) > 1 else math.inf
            if exponent < 1.5 and t[-1] < 0.25:
                return ""
        return f"{fill!r} in {line!r}: exponent {exponent:.2f}, ms {[round(1000 * x, 2) for x in t]}"

    def test_every_kind_of_line(self):
        for line in self.LINES:
            with self.subTest(line=line):  # the first slow filling ends a line's turn: each one costs seconds
                self.assertEqual(next(filter(None, (self.grows_too_fast(line, fill) for fill in self.FILL)), ""), "")


if __name__ == "__main__":
    unittest.main(verbosity=1)
