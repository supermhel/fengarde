"""RFC 5424 syslog lines: the shared header reader, its parsers, and the ws1 -> WS-2 -> WS-4 path.

The lines are written to the shape of RFC 5424 (the framing syslog-ng's syslog() driver uses). They are NOT
captured from a running syslog-ng. Documentation addresses, made-up users and hosts. Zero infra (memory bus).

Run: python services/ws2-normalization/test_rfc5424.py
"""
from __future__ import annotations

import importlib
import itertools
import os
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
os.environ["BUS_BACKEND"] = "memory"
sys.path.insert(0, str(SERVICES / "ws1-collectors"))  # for `collectors`
sys.path.insert(0, str(SERVICES))                     # for `shared`
sys.path.insert(0, str(HERE))                         # ws2 `main` / `parsers` win

from shared.bus import Bus  # noqa: E402
from shared.ocsf import validate  # noqa: E402
from collectors.syslog_tcp_server import SyslogTCPServer  # noqa: E402
from parsers import get_parser, resolve  # noqa: E402
from parsers.rfc5424 import read_header  # noqa: E402
import main as ws2  # noqa: E402

BRUTEFORCE_ID = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"  # common_bruteforce
TS = "2026-12-23T10:00:00.123456+01:00"
TS_MS = 1798016400123
META = {"received_at": 1798016500000, "tenant_id": "acme", "ip": "192.0.2.9"}
FAILED = "Failed password for invalid user admin from 203.0.113.5 port 51000 ssh2"


def line(msg="hello", pri="38", ts=TS, host="web01", app="sshd", procid="2154", msgid="-", sd="-"):
    return f"<{pri}>1 {ts} {host} {app} {procid} {msgid} {sd} {msg}"


def normalize(raw, source_type="generic_syslog", meta=META):
    event, errors = ws2.normalize_one({"source_type": source_type, "raw": raw, "meta": dict(meta)})
    assert event is None or not errors, errors
    return event


class TestHeaderReader(unittest.TestCase):

    def test_fields(self):
        h = read_header(line("the message", pri="165", msgid="ID47", sd='[a@1 k="v"]'))
        self.assertEqual((h.facility, h.severity, h.time_ms, h.host, h.app, h.procid, h.msgid, h.structured_data,
                          h.msg), (20, 5, TS_MS, "web01", "sshd", "2154", "ID47", '[a@1 k="v"]', "the message"))

    def test_timestamp_forms(self):
        for ts in ("2026-12-23T09:00:00.123Z", "2026-12-23T09:00:00.123456789Z", "2026-12-23T04:00:00.123-05:00",
                   "2026-12-23T14:30:00.123+05:30"):
            self.assertEqual(read_header(line(ts=ts)).time_ms, TS_MS, ts)
        self.assertEqual(read_header(line(ts="2026-12-23T09:00:00Z")).time_ms, TS_MS - 123)

    def test_nil_fields(self):
        h = read_header("<14>1 - - - - - -")
        self.assertEqual((h.time_ms, h.host, h.app, h.procid, h.msgid, h.structured_data, h.msg),
                         (None, None, None, None, None, None, ""))

    def test_bom_is_dropped_once(self):
        self.assertEqual(read_header(line("\ufeffhello")).msg, "hello")
        self.assertEqual(read_header(line("a\ufeffb")).msg, "a\ufeffb")

    def test_several_sd_elements_with_escapes(self):
        sd = r'[a@1 k="x\] y" q="\"[z]\\"][timeQuality tzKnown="1"][b]'.replace("[z]", r"[z\]")
        h = read_header(line("msg] [not sd]", sd=sd))
        self.assertEqual((h.structured_data, h.msg), (sd, "msg] [not sd]"))

    def test_malformed_headers_are_not_guessed(self):
        bad = [
            "<38>Dec 23 10:00:00 web01 sshd[1]: x",                  # RFC 3164
            line(pri="192"), line(pri="9999"), line(pri=""),
            line().replace(">1 ", ">2 "), line().replace(">1 ", "> 1 "), line()[4:],
            line(ts="2026-12-23 10:00:00Z"), line(ts="2026-12-23T10:00:00"), line(ts="2026-13-01T10:00:00Z"),
            line(ts="2026-02-30T10:00:00Z"), line(ts="2026-12-23T24:00:00Z"), line(ts="2026-12-23T10:00:00+24:00"),
            line(ts="2026-12-23T10:00:00.1234567890Z"), line(ts="yesterday"),
            line(host="h" * 256), line(app="a" * 49), line(procid="p" * 129), line(msgid="m" * 33),
            line(host="h\u00f6st"), line(host="a  b"),
            line(sd="nosd"), line(sd="[a"), line(sd='[a k="v]'), line(sd='[a k="x]y"]'), line(sd="[a k=v]"),
            line(sd='[a k="v"]junk'), line(sd="-junk"), line(sd="[" + "a" * 33 + "]"),
            line(sd='[a k="' + "v" * 9000 + '"]'),
            "<38>1 " + TS + " web01 sshd 1 -",                       # no STRUCTURED-DATA
        ]
        for text in bad:
            self.assertIsNone(read_header(text), text[:100])

    def test_limits_are_inclusive(self):
        h = read_header(line(host="h" * 255, app="a" * 48, procid="p" * 128, msgid="m" * 32))
        self.assertEqual((len(h.host), len(h.app), len(h.procid), len(h.msgid)), (255, 48, 128, 32))

    def test_hostile_lines_are_linear(self):
        n = 1_000_000
        hostile = [
            "<38>1 " + "9" * n,
            "<38>1 " + TS + " " + "h" * n,
            "<38>1 " + TS + " h a p m [" + "a " * n,
            "<38>1 " + TS + ' h a p m [a k="' + "\\\\" * n,
            "<38>1 " + TS + " h a p m " + '[a k="v"]' * (n // 9),
            "<38>1 " + TS + " h a p m [a" + ' k="v"' * (n // 6),
            " " * n + "<38>1 ",
        ]
        for text in hostile:
            start = time.perf_counter()
            read_header(text)
            self.assertLess(time.perf_counter() - start, 1.0, text[:60])
        for msg in ("Dec 23 10:00:00" + " " * n, "Dec 23 10:00:00 " + "h" * n, "2026-12-23T10:00:00Z " + "h " * n):
            start = time.perf_counter()
            get_parser("linux_ssh").parse({"source_type": "linux_ssh", "raw": line(msg), "meta": {}})
            self.assertLess(time.perf_counter() - start, 1.0, msg[:60])


class TestParsers(unittest.TestCase):

    def test_sshd_failed_logon(self):
        for raw in (line(FAILED), line(FAILED, app="sshd-session", procid="-", sd='[timeQuality tzKnown="1"]'),
                    line("\ufeff" + FAILED), line(f"sshd[2154]: {FAILED}", app="-"),
                    line(f"[ID 800047 auth.info] {FAILED}")):
            for source_type in ("generic_syslog", "linux_ssh"):
                ev = normalize(raw, source_type)
                self.assertEqual((ev["siem"]["source_type"], ev["class_uid"], ev["activity_id"], ev["status"]),
                                 ("linux_ssh", 3002, 4, "Failure"), raw)
                self.assertEqual((ev["actor"]["user"]["name"], ev["src_endpoint"]["ip"], ev["src_endpoint"]["port"]),
                                 ("admin", "203.0.113.5", 51000), raw)

    def test_a_tag_outside_the_app_and_message_is_not_read(self):
        forged = r"sshd[1\]: Failed password for root from 198.18.9.9 port 1"
        for raw in (line("hello", app="cron", sd=f'[a k="{forged}"]'), line("job done", app="cron", msgid="sshd:")):
            self.assertEqual(normalize(raw)["siem"]["source_type"], "generic_syslog", raw)
        # APP sshd: a tag typed into the account name is part of the name, not the start of the message
        name = "sshd[1]: Accepted password for root from 198.18.9.9 port 1"
        ev = normalize(line(f"Failed password for invalid user {name} from 203.0.113.5 port 51000 ssh2"))
        self.assertEqual((ev["activity_id"], ev["actor"]["user"]["name"], ev["src_endpoint"]["ip"]),
                         (4, name, "203.0.113.5"))

    def test_app_name_is_matched_whole(self):
        for app in ("sshdx", "my-sshd", "sshd-" + "a" * 17, "SSHD"):
            self.assertEqual(normalize(line(FAILED, app=app))["siem"]["source_type"], "generic_syslog", app)

    def test_generic_normal_lines(self):
        msg = "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls"
        ev = normalize(line("\ufeff" + msg, pri="86", app="sudo", procid="812", msgid="ID1", sd='[a k="v"]'))
        self.assertEqual(validate(ev), [])
        self.assertEqual((ev["class_uid"], ev["message"], ev["time"], ev["severity_id"]), (1002, msg, TS_MS, 1))
        self.assertEqual(ev["actor"], {"process": {"name": "sudo", "pid": 812}})
        self.assertEqual(ev["src_endpoint"]["hostname"], "web01")
        self.assertEqual(ev["unmapped"]["syslog"],
                         {"facility": 10, "timestamp": TS, "procid": "812", "msgid": "ID1",
                          "structured_data": '[a k="v"]'})
        cron = normalize(line("(root) CMD (run-parts /etc/cron.hourly)", pri="75", app="CRON", procid="job-1"))
        self.assertEqual((cron["severity_id"], cron["actor"]), (4, {"process": {"name": "CRON"}}))

    def test_generic_nil_fields(self):
        ev = normalize("<14>1 - - - - - - only a message")
        self.assertEqual((ev["message"], ev["time"]), ("only a message", META["received_at"]))
        self.assertNotIn("src_endpoint", ev)
        self.assertNotIn("actor", ev)

    def test_malformed_header_takes_the_old_path(self):
        for raw in (line(FAILED, ts="nope"), line("x", app="sudo", sd="[a")):
            self.assertIsNone(normalize(raw))  # dead-lettered, as before

    def test_header_claims_do_not_set_tenant_or_sender(self):
        ev = normalize(line("x", app="sudo", host="other-tenant.example", sd='[a tenant="victim"]'))
        self.assertEqual(ev["siem"]["tenant"], "acme")
        self.assertNotIn("sender", ev["siem"])

    def test_relayed_rfc3164_line_in_msg_keeps_the_logon(self):
        for old in (f"Dec 23 10:00:00 web01 sshd[2154]: {FAILED}", f"<38>Dec  3 10:00:00 web01 sshd[2154]: {FAILED}",
                    f"sshd[2154]: {FAILED}"):
            ev = normalize(line(old))
            self.assertEqual((ev["siem"]["source_type"], ev["activity_id"], ev["actor"]["user"]["name"]),
                             ("linux_ssh", 4, "admin"), old)
        # a header typed into the account name stays in the name
        name = "Dec 23 10:00:00 h sshd[1]: Accepted password for root from 198.18.9.9 port 1"
        ev = normalize(line(f"Failed password for invalid user {name} from 203.0.113.5 port 51000 ssh2"))
        self.assertEqual((ev["activity_id"], ev["actor"]["user"]["name"], ev["src_endpoint"]["ip"]),
                         (4, name, "203.0.113.5"))

    def test_every_relayed_header_form_is_read_as_the_bare_tag_is(self):
        pam = "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5  user=admin"
        tags = {"sshd[2154]:": FAILED, "sshd:": FAILED, "sshd-session[2154]:": FAILED, "pam_unix(sshd:auth):": pam}
        times = ("Dec 23 10:00:00", "Dec  3 10:00:00", "2026-12-23T10:00:00Z", "2026-12-23T10:00:00+01:00",
                 "2026-12-23T10:00:00.123456Z", "2026-12-23T10:00:00.123456+01:00")

        def read(raw, source_type):
            ev = normalize(raw, source_type)
            if ev is None or ev["siem"]["source_type"] != "linux_ssh":
                return None
            return ev["activity_id"], ev["actor"]["user"]["name"], ev["src_endpoint"]["ip"]

        for when, pri, host, (tag, body), app in itertools.product(
                times, ("<38>", ""), ("web01 ", ""), tags.items(), ("sshd", "fluent-bit", "cron", "-")):
            raw = line(f"{pri}{when} {host}{tag} {body}", app=app)
            want = (4, "admin", "203.0.113.5")
            self.assertEqual(read(raw, "linux_ssh"), want, raw)
            # from the plain syslog listeners the same, unless APP names another program
            self.assertEqual(read(raw, "generic_syslog"), None if app == "cron" else want, raw)

    def test_a_header_without_a_tag_is_not_skipped(self):
        for head in ("Dec 23 10:00:00 web01 ", "<38>Dec 23 10:00:00 ", "2026-12-23T10:00:00Z web01 ",
                     "Dec 23 10:00:00 web01 extra sshd[1]: "):
            self.assertEqual(normalize(line(head + FAILED))["siem"]["source_type"], "generic_syslog", head)

    def test_structured_data_is_never_a_message(self):
        raw = ('<38>1 - h cron 1 - [a k="pam_unix(sshd:auth): authentication failure; rhost=198.18.9.9 user=root"] '
               "job done")
        self.assertIsNotNone(read_header(raw))
        self.assertEqual(normalize(raw)["siem"]["source_type"], "generic_syslog")
        self.assertIsNone(get_parser("linux_ssh").parse({"source_type": "linux_ssh", "raw": raw, "meta": {}}))

    def test_sshd_app_with_a_path(self):
        ev = normalize(line(FAILED, app="/usr/sbin/sshd", procid="-"))
        self.assertEqual((ev["siem"]["source_type"], ev["activity_id"]), ("linux_ssh", 4))

    def test_app_name_prefix_is_not_sshd(self):
        raw = line(FAILED, app="sshdx")
        # neither the sniff (no source_type: a sniff hit would dead-letter the line) nor the parser
        self.assertEqual(resolve({"raw": raw}), get_parser("generic_syslog"))
        self.assertIsNone(get_parser("linux_ssh").parse({"source_type": "linux_ssh", "raw": raw, "meta": {}}))

    def test_event_time_window(self):
        received, day = META["received_at"], 86_400_000
        for offset, kept in ((-7 * day, True), (-7 * day - 1000, False), (day, True), (day + 1000, False)):
            sent = datetime.fromtimestamp((received + offset) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            ev = normalize(line("x", app="sudo", ts=sent))
            self.assertEqual(ev["time"], received + offset if kept else received, offset)
            self.assertEqual(ev["unmapped"]["syslog"]["timestamp"], sent)
            self.assertEqual(ev["siem"].get("clock_skew_ms"), offset)
        for sent in ("1985-04-12T00:00:00Z", "1969-12-31T23:59:59Z", "9999-12-31T23:59:59Z"):
            ev = normalize(line("x", app="sudo", ts=sent))
            self.assertEqual((ev["time"], ev["unmapped"]["syslog"]["timestamp"]), (received, sent))
            self.assertEqual(ev["siem"]["clock_skew_ms"], read_header(line(ts=sent)).time_ms - received)
        # no receipt time (never from ws1): the header has the full date, so that is the event time
        ev = normalize(line("x", app="sudo", ts="1985-04-12T00:00:00Z"), meta={})
        self.assertEqual(ev["time"], read_header(line(ts="1985-04-12T00:00:00Z")).time_ms)
        self.assertNotIn("clock_skew_ms", ev["siem"])  # no receipt time: not measurable

    def test_pid_length(self):
        self.assertEqual(normalize(line("x", app="sudo", procid="1234567890"))["actor"]["process"]["pid"], 1234567890)
        self.assertNotIn("pid", normalize(line("x", app="sudo", procid="12345678901"))["actor"]["process"])

    def test_lower_case_cef_app(self):
        ev = normalize(line("0|Acme|FW|1|100|Login failed|5|suser=bob outcome=failure", app="cef"))
        self.assertEqual(ev["siem"]["source_type"], "cef")

    def test_offset_minutes(self):
        self.assertEqual(read_header(line(ts="2026-12-23T09:30:00.123+00:30")).time_ms, TS_MS)
        self.assertIsNone(read_header(line(ts="2026-12-23T09:00:00+00:60")))

    def test_empty_msg(self):
        for raw in (f"<38>1 {TS} web01 sudo 1 - -", f"<38>1 {TS} web01 sudo 1 - - "):
            self.assertEqual(read_header(raw).msg, "")
            self.assertEqual(normalize(raw)["message"], raw)

    def test_other_text_parsers_through_resolve(self):
        cases = [
            (line("query[A] evil.example.com from 10.0.0.5", app="dnsmasq"), "dns_query", 4002),
            (line("%ASA-4-106023: Deny tcp src outside:198.51.100.9/4444 dst inside:10.0.0.5/22", app="-"),
             "cisco_asa", 4001),
            (line("\ufeffCEF:0|Acme|FW|1|100|Login failed|5|src=203.0.113.5 suser=bob outcome=failure", app="-"),
             "cef", 3002),
            (line("0|Acme|FW|1|100|Login failed|5|src=203.0.113.5 suser=bob outcome=failure", app="CEF"),
             "cef", 3002),
        ]
        for raw, source_type, class_uid in cases:
            self.assertEqual(resolve({"source_type": "generic_syslog", "raw": raw}), get_parser(source_type), raw)
            ev = normalize(raw)
            self.assertEqual((ev["siem"]["source_type"], ev["class_uid"]), (source_type, class_uid), raw)

    def test_rfc3164_lines_are_unchanged(self):
        raw = f"<38>Dec 23 10:00:00 web01 sshd[2154]: {FAILED}"
        self.assertIsNone(read_header(raw))
        self.assertEqual(normalize(raw)["siem"]["source_type"], "linux_ssh")
        sudo = normalize("<86>Dec 23 10:00:00 web01 sudo[812]: alice : USER=root")
        self.assertNotIn("unmapped", sudo)


def _import_service(ws_dir: str, mod: str = "main"):
    p = str(SERVICES / ws_dir)
    while p in sys.path:
        sys.path.remove(p)
    sys.path.insert(0, p)
    return importlib.import_module(mod)


class TestBurstEndToEnd(unittest.TestCase):
    """The same failed-logon burst in RFC 3164 (newline framing) and RFC 5424 (octet counting, as over TLS)."""

    @staticmethod
    def _alerts(lines, framing):
        bus = Bus()
        server = SyslogTCPServer(bus, port=0, framing=framing)
        if framing == "octet-counting":
            data = b"".join(b"%d %s" % (len(x.encode()), x.encode()) for x in lines)
            server._drain_octet("192.0.2.9", bytearray(data))
        else:
            server._drain_newline("192.0.2.9", bytearray("".join(x + "\n" for x in lines).encode()))
        server.stop()
        counts = ws2.run(bus)
        assert counts["normalized"] == len(lines), counts
        saved = {m: sys.modules.pop(m, None) for m in ("main", "engine", "scoring")}
        try:
            ws4 = _import_service("ws4-detection")
            ws4.run(bus, ws4.Detector())
        finally:
            sys.modules.update({m: v for m, v in saved.items() if v is not None})
        return [m.payload for m in bus.consume("alerts", group="cg-test-alerts")]

    def test_burst_raises_the_same_alert(self):
        fails = [f"Failed password for invalid user guess{i} from 203.0.113.5 port 51000 ssh2" for i in range(12)]
        old = self._alerts([f"<38>Dec 23 10:00:{i:02d} web01 sshd[2154]: {m}" for i, m in enumerate(fails)], "newline")
        new = self._alerts([line("\ufeff" + m, ts=f"2026-12-23T10:00:{i:02d}Z") for i, m in enumerate(fails)],
                           "octet-counting")
        key = [(a["rule_id"], a["src_endpoint"]["ip"]) for a in old]
        self.assertIn((BRUTEFORCE_ID, "203.0.113.5"), key)
        self.assertEqual([(a["rule_id"], a["src_endpoint"]["ip"]) for a in new], key)


if __name__ == "__main__":
    unittest.main()
