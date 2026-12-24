"""Lines exactly as real senders put them on the wire (captured 2026-12-24, docs/reports/real-syslog-senders-2026-12-24.md).

Every line below was written by a real sshd (OpenSSH 10.0p2 on Debian 13, 9.2p1 on Debian 12) in a throwaway container after
wrong-password logins with the real ssh client, forwarded by the named sender with the configuration of the shipping guide,
and copied unchanged from ``raw.events``. The hosts are the test containers' names, the addresses a Docker bridge network.
``python tools/real_sender_check.py --dump DIR`` captures such lines again.

Run: python services/ws2-normalization/test_real_sender_lines.py
"""
from __future__ import annotations

import importlib
import sys
import unittest
from pathlib import Path

SERVICES = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICES))
sys.path.insert(0, str(SERVICES / "ws2-normalization"))
sys.path.append(str(SERVICES / "ws1-collectors"))

import main as ws2  # noqa: E402
from collectors.syslog_tcp_server import SyslogTCPServer  # noqa: E402
from parsers import resolve  # noqa: E402
from shared.bus import Bus  # noqa: E402

BRUTEFORCE_ID = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"  # contracts/rules/common_bruteforce.yml

#: rsyslog 8.2610.0, configs/rsyslog-forward.conf: the twelve wrong passwords of one run. The tag is ``sshd-session``.
RSYSLOG_DEBIAN13 = """\
<38>Dec 24 08:05:40 rsyslog-tcp-3164 sshd-session[65]: Failed password for invalid user op13x3 from 172.18.0.8 port 40380 ssh2
<38>Dec 24 08:05:40 rsyslog-tcp-3164 sshd-session[71]: Failed password for invalid user op13x2 from 172.18.0.8 port 40412 ssh2
<38>Dec 24 08:05:40 rsyslog-tcp-3164 sshd-session[67]: Failed password for invalid user op13x4 from 172.18.0.8 port 40388 ssh2
<38>Dec 24 08:05:40 rsyslog-tcp-3164 sshd-session[68]: Failed password for invalid user op13x1 from 172.18.0.8 port 40404 ssh2
<38>Dec 24 08:05:43 rsyslog-tcp-3164 sshd-session[67]: Failed password for invalid user op13x4 from 172.18.0.8 port 40388 ssh2
<38>Dec 24 08:05:43 rsyslog-tcp-3164 sshd-session[65]: Failed password for invalid user op13x3 from 172.18.0.8 port 40380 ssh2
<38>Dec 24 08:05:43 rsyslog-tcp-3164 sshd-session[68]: Failed password for invalid user op13x1 from 172.18.0.8 port 40404 ssh2
<38>Dec 24 08:05:44 rsyslog-tcp-3164 sshd-session[71]: Failed password for invalid user op13x2 from 172.18.0.8 port 40412 ssh2
<38>Dec 24 08:05:46 rsyslog-tcp-3164 sshd-session[65]: Failed password for invalid user op13x3 from 172.18.0.8 port 40380 ssh2
<38>Dec 24 08:05:46 rsyslog-tcp-3164 sshd-session[68]: Failed password for invalid user op13x1 from 172.18.0.8 port 40404 ssh2
<38>Dec 24 08:05:46 rsyslog-tcp-3164 sshd-session[67]: Failed password for invalid user op13x4 from 172.18.0.8 port 40388 ssh2
<38>Dec 24 08:05:48 rsyslog-tcp-3164 sshd-session[71]: Failed password for invalid user op13x2 from 172.18.0.8 port 40412 ssh2
"""

#: (sender, line, user, source address)
FAILED = [
    ("syslog-ng 4.13.1, RFC 3164, Debian 13",
     "<38>Dec 24 08:05:40 syslog-ng-tcp-3164 sshd-session[75]: Failed password for invalid user op13x2 "
     "from 172.18.0.6 port 46380 ssh2", "op13x2", "172.18.0.6"),
    ("syslog-ng 4.13.1, RFC 3164, Debian 12",
     "<38>Dec 24 08:05:41 syslog-ng-tcp-3164 sshd[59]: Failed password for invalid user op12x4 "
     "from 172.18.0.11 port 53882 ssh2", "op12x4", "172.18.0.11"),
    ("rsyslog 8.2610.0, RFC 5424, Debian 13 (two spaces: the message keeps the one after the tag)",
     "<38>1 2026-12-24T07:50:29.255363+00:00 rsyslog-tcp-5424 sshd-session 49 - -  Failed password for invalid user op13x2 "
     "from 172.18.0.25 port 47552 ssh2", "op13x2", "172.18.0.25"),
    ("rsyslog 8.2610.0, RFC 5424 over TLS (the frame ends in a line feed)",
     "<38>1 2026-12-24T07:50:29.326854+00:00 rsyslog-tls-5424 sshd-session 51 - -  Failed password for invalid user op13x1 "
     "from 172.18.0.17 port 60476 ssh2\n", "op13x1", "172.18.0.17"),
    ("syslog-ng 4.13.1, RFC 5424 over TLS, with structured data",
     '<38>1 2026-12-24T07:53:28+00:00 syslog-ng-tls-5424 sshd-session 57 - [meta sequenceId="29"] Failed password for '
     "invalid user op13x1 from 172.18.0.22 port 52250 ssh2\n", "op13x1", "172.18.0.22"),
]

#: sshd-session lines that are no logon: they stay generic events, as the same lines of an older ``sshd[pid]`` do.
NOT_A_LOGON = [
    "<38>Dec 24 08:05:46 rsyslog-tcp-3164 sshd-session[68]: Connection closed by invalid user op13x1 172.18.0.8 "
    "port 40404 [preauth]",
]


#: One message of three lines, as a sender whose framing carries line breaks delivers it.
MULTI_LINE = [
    ("syslog-ng 4.13.1, UDP, RFC 3164",
     "<13>Dec 24 07:53:39 syslog-ng-udp-3164 app[114]: line one\nline two\n  at line three"),
    ("syslog-ng 4.13.1, TLS, RFC 5424",
     '<13>1 2026-12-24T07:53:38+00:00 syslog-ng-tls-5424 app 115 - [meta sequenceId="86"] line one\nline two\n  at line three\n'),
]


def _payload(line: str) -> dict:
    return {"source_type": "generic_syslog", "raw": line, "meta": {"received_at": 1798099541, "ingest_id": "t-1"}}


class TestRealSshdLines(unittest.TestCase):
    def test_failed_logon(self):
        for sender, line, user, ip in FAILED:
            with self.subTest(sender=sender):
                event, errors = ws2.normalize_one(_payload(line))
                self.assertEqual(errors, [])
                self.assertEqual((event["siem"]["source_type"], event["type_uid"]), ("linux_ssh", 300204))
                self.assertEqual((event["actor"]["user"]["name"], event["src_endpoint"]["ip"]), (user, ip))

    def test_other_session_lines_stay_generic(self):
        for line in NOT_A_LOGON:
            event, errors = ws2.normalize_one(_payload(line))
            self.assertEqual((errors, event["siem"]["source_type"]), ([], "generic_syslog"))

    def test_other_session_lines_are_no_dead_letters_whatever_the_label(self):
        # a label no parser has (empty, or a plugin type ws2 lacks): the content picks linux_ssh, which models logins only
        for line in NOT_A_LOGON + [old.replace("sshd-session[", "sshd[") for old in NOT_A_LOGON]:
            for label in ("", "acme_plugin", "linux_ssh", "cisco_asa"):
                with self.subTest(label=label, line=line):
                    event, errors = ws2.normalize_one({**_payload(line), "source_type": label})
                    self.assertEqual(errors, [])
                    self.assertEqual(event["siem"]["source_type"], "generic_syslog")

    def test_a_login_is_read_under_an_unknown_label(self):
        for label in ("", "acme_plugin"):
            event, errors = ws2.normalize_one({**_payload(FAILED[0][1]), "source_type": label})
            self.assertEqual((errors, event["siem"]["source_type"]), ([], "linux_ssh"))

    def test_the_suffix_is_bounded(self):
        # the sniff takes what linux_ssh's own tag takes, nothing wider
        for tag in ("sshd-Session[1]", "sshd-[1]", "sshd-" + "a" * 17 + "[1]"):
            line = f"<38>Dec 24 08:05:40 web01 {tag}: Failed password for root from 192.0.2.7 port 1 ssh2"
            self.assertEqual(resolve(_payload(line)).SOURCE_TYPE, "generic_syslog", tag)

    def test_twelve_wrong_passwords_raise_the_brute_force_alert(self):
        bus = Bus()
        server = SyslogTCPServer(bus, port=0)
        server._drain_newline("172.18.0.4", bytearray(RSYSLOG_DEBIAN13.encode()))
        server.stop()
        self.assertEqual(ws2.run(bus)["normalized"], 12)
        saved = {m: sys.modules.pop(m, None) for m in ("main", "engine", "scoring")}
        try:
            sys.path.insert(0, str(SERVICES / "ws4-detection"))
            ws4 = importlib.import_module("main")
            ws4.run(bus, ws4.Detector())
        finally:
            sys.modules.update({m: v for m, v in saved.items() if v is not None})
        alerts = [m.payload for m in bus.consume("alerts", group="cg-test-alerts")]
        self.assertIn((BRUTEFORCE_ID, "172.18.0.8"), [(a["rule_id"], a["src_endpoint"]["ip"]) for a in alerts])


class TestRealMessages(unittest.TestCase):
    def test_line_breaks_do_not_glue_words(self):
        for sender, line in MULTI_LINE:
            with self.subTest(sender=sender):
                event, errors = ws2.normalize_one(_payload(line))
                self.assertEqual(errors, [])
                self.assertEqual(event["message"], "line one line two   at line three")

    def test_same_message_in_both_formats(self):
        # rsyslog 8.2610.0, the same logger(1) call through rsyslog-forward.conf and rsyslog-forward-rfc5424.conf
        old = "<28>Dec 24 07:50:38 rsyslog-tcp-3164 backup[97]: job finished with 3 warnings"
        new = "<28>1 2026-12-24T07:50:38.478959+00:00 rsyslog-tcp-5424 backup 100 - -  job finished with 3 warnings"
        for line, pid in ((old, 97), (new, 100)):
            event, errors = ws2.normalize_one(_payload(line))
            self.assertEqual((errors, event["message"]), ([], "job finished with 3 warnings"))
            self.assertEqual(event["actor"]["process"], {"name": "backup", "pid": pid})


if __name__ == "__main__":
    unittest.main()
