"""linux_ssh, cef, dns_query, siemens_netsyslog and ruggedcom_ros date an event by the date in the line.

Before, they used the time of receipt: a line of 31 December that arrived on 1 January was dated 1 January, and one that
waited two hours in a buffer was two hours late. The date is the sender's claim, so the last class here checks, through
WS-2 and WS-4, that a wrong or false clock still moves no event out of a detection window. Synthetic lines, zero infra.

``TestSameAsBefore`` holds the integer arithmetic of ``fit_year`` against the ``datetime`` code that it replaced.

Run: python services/ws2-normalization/test_date_in_the_line.py
"""
from __future__ import annotations

import importlib.util
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(SERVICES))  # for `shared`
sys.path.insert(0, str(HERE))      # ws2 `main` / `parsers` win

from parsers import cef, line_time  # noqa: E402
from parsers.generic_syslog import _MONTHS, clock_ms, fit_year  # noqa: E402
from parsers.line_time import read_date  # noqa: E402
from shared.ocsf import validate  # noqa: E402
import main as ws2  # noqa: E402

#: source type -> (RFC 5424 APP-NAME, tag in front of the message, message)
BODY = {
    "linux_ssh": ("sshd", "sshd[7]: ", "Failed password for root from 203.0.113.5 port 51000 ssh2"),
    "cef": ("-", "", "CEF:0|Acme|Firewall|1.0|100|Auth failure|5|suser=admin src=203.0.113.5 outcome=failure"),
    "dns_query": ("dnsmasq", "dnsmasq[123]: ", "query[A] www.example.com from 10.0.0.5"),
    "siemens_netsyslog": ("-", "", "WBM: User mallory failed to log in from 203.0.113.66."),
    "ruggedcom_ros": ("-", "", "Failed SSH user 'mallory' login attempt 203.0.113.66"),
}


def utc(text):
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


def ms(when):
    return int((utc(when) if isinstance(when, str) else when).timestamp() * 1000)


def bsd(date, source_type):
    """The line with an RFC 3164 header, as the program or device sends it."""
    _, tag, message = BODY[source_type]
    return f"<134>{date} host-1 {tag}{message}"


def ietf(date, source_type):
    app, _, message = BODY[source_type]
    return f"<134>1 {date} host-1 {app} - - - {message}"


def read(raw, received, source_type, **meta):
    """The event of ``raw`` through the whole WS-2 path."""
    if received is not None:
        meta["received_at"] = ms(received)
    event, errors = ws2.normalize_one({"source_type": source_type, "raw": raw,
                                       "meta": {"ingest_id": "i-1", "trace_id": "t-1", **meta}})
    assert event is not None and not errors, (raw, errors)
    assert validate(event) == [], raw
    return event


class LineCase(unittest.TestCase):

    def dated(self, raw, received, source_type, want):
        """``raw`` is dated ``want`` by its line."""
        event = read(raw, received, source_type)
        self.assertEqual(event["time"], ms(want), raw)
        self.assertIs(event["siem"].get("time_from_line"), True, raw)
        return event

    def received(self, raw, received, source_type):
        """``raw`` is dated by its receipt, and says nothing else."""
        event = read(raw, received, source_type)
        self.assertEqual(event["time"], ms(received), raw)
        self.assertNotIn("time_from_line", event["siem"], raw)
        return event


class TestEveryParser(LineCase):

    def test_new_year(self):
        """Written on 31 December, received on 1 January, whether the type is declared or found by the sniff."""
        for source_type in BODY:
            for declared in (source_type, "generic_syslog"):
                for line in (bsd("Dec 31 23:59:57", source_type), ietf("2026-12-31T23:59:57Z", source_type)):
                    event = self.dated(line, "2027-01-01T00:00:02", declared, "2026-12-31T23:59:57")
                    self.assertEqual(event["siem"]["source_type"], source_type)
                    self.assertNotIn("clock_skew_ms", event["siem"])

    def test_the_turn_of_the_year_the_other_way(self):
        # a clock a little fast, or a zone ahead of UTC: next year's date in a line received on 31 December
        for source_type in BODY:
            self.dated(bsd("Jan  1 00:30:00", source_type), "2026-12-31T23:30:01", source_type, "2027-01-01T00:30:00")

    def test_two_hours_in_a_buffer(self):
        for source_type in BODY:
            for line in (bsd("Jun 10 08:00:00", source_type), ietf("2026-06-10T08:00:00.000Z", source_type)):
                event = self.dated(line, "2026-06-10T10:00:00", source_type, "2026-06-10T08:00:00")
                self.assertEqual(event["siem"]["clock_skew_ms"], -7_200_000)

    def test_dates_that_do_not_exist(self):
        for source_type in BODY:
            for date in ("Feb 30 12:00:00", "Dec 31 29:00:00", "Dec 31 23:59:60", "Feb 29 10:00:00"):
                self.received(bsd(date, source_type), "2027-01-01T00:00:02", source_type)

    def test_29_february(self):
        for source_type in BODY:
            self.dated(bsd("Feb 29 23:59:00", source_type), "2028-03-01T00:01:00", source_type, "2028-02-29T23:59:00")

    def test_no_date_in_the_line(self):
        for source_type, (_, tag, message) in BODY.items():
            self.received(tag + message, "2027-01-01T00:00:02", source_type)
            self.received(ietf("-", source_type), "2027-01-01T00:00:02", source_type)

    def test_the_limits_are_those_of_generic_syslog(self):
        now = utc("2026-06-10T12:00:00")
        for source_type in BODY:
            for days, limit in ((-7, -timedelta(days=7)), (1, timedelta(days=1))):
                at, beyond = now + limit, now + limit + timedelta(seconds=1 if days > 0 else -1)
                for make, form in ((bsd, "%b %d %H:%M:%S"), (ietf, "%Y-%m-%dT%H:%M:%SZ")):
                    self.dated(make(at.strftime(form), source_type), "2026-06-10T12:00:00", source_type, at)
                    event = self.received(make(beyond.strftime(form), source_type), "2026-06-10T12:00:00", source_type)
                    self.assertEqual(event["siem"]["clock_skew_ms"], ms(beyond) - ms(now))

    def test_without_a_time_of_receipt(self):
        for source_type in BODY:
            self.dated(ietf("2026-12-31T23:59:57Z", source_type), None, source_type, "2026-12-31T23:59:57")
            event, errors = ws2.normalize_one({"source_type": source_type, "raw": bsd("Dec 31 23:59:57", source_type),
                                               "meta": {"ingest_id": "i-1"}})
            self.assertIsNone(event)
            self.assertEqual(errors, ["no usable time: neither the record nor meta.received_at has one"])


class TestForms(LineCase):
    RECEIVED = "2027-01-01T00:00:02"

    def test_forms_that_are_read(self):
        for text, want in (
                ("Dec 31 23:59:57", "2026-12-31T23:59:57"),                         # RFC 3164, dnsmasq (ctime)
                ("Dec 31 23:59:57.250", "2026-12-31T23:59:57.250"),                 # CEF, all eight forms
                ("Dec 31 23:59:57.250 UTC", "2026-12-31T23:59:57.250"),
                ("Dec 31 23:59:57 GMT", "2026-12-31T23:59:57"),
                ("Dec 31 2026 23:59:57", "2026-12-31T23:59:57"),
                ("Dec 31 2026 23:59:57.250", "2026-12-31T23:59:57.250"),
                ("Dec 31 2026 23:59:57 -0500", "2027-01-01T04:59:57"),
                ("Dec 31 2026 23:59:57.250 GMT+01:00", "2026-12-31T22:59:57.250"),
                ("Jan  1 00:59:57 +0100", "2026-12-31T23:59:57"),                   # the sender's year, not UTC's
                ("2026-12-31T23:59:57Z", "2026-12-31T23:59:57"),                    # rsyslog, syslog-ng, RFC 5424
                ("2027-01-01T00:59:57.123456+01:00", "2026-12-31T23:59:57.123"),
                ("2026-12-31 23:59:57,5", "2026-12-31T23:59:57.500"),
                ("Thu Dec 31 23:59:57 2026", "2026-12-31T23:59:57"),                # logread
                ("Thu 2026-12-31 23:59:57", None),                                  # not a form of any program here
                ("2026 Dec 31 23:59:57", "2026-12-31T23:59:57"),
                ("31 Dec 2026 23:59:57", "2026-12-31T23:59:57"),
                ("1798761597250", "2026-12-31T23:59:57.250"),                       # CEF: milliseconds
                ("1798761597", None),                                               # and no seconds
                ("Dec 31 23:59:57 CEST", None), ("Dec 31 23:59:57 IST", None),      # which IST?
                ("Dez 31 23:59:57", None), ("31/12/2026 23:59:57", None),
                ("Dec 31 23:59:57 +99:99", None), ("2026-02-30T00:00:00Z", None), ("", None), ("Dec", None)):
            self.assertEqual(read_date(text, ms(self.RECEIVED)), ms(want) if want else None, text)

    def test_the_year_is_judged_on_the_senders_calendar(self):
        # 23 hours ahead of receipt, and 37 hours by the figures in the text
        self.assertEqual(read_date("Jan  2 05:00:00 +1400", ms("2026-12-31T16:00:00")), ms("2027-01-01T15:00:00"))

    def test_a_header_with_an_iso_date_or_a_year(self):
        for source_type in ("linux_ssh", "dns_query"):
            for date in ("2027-01-01T00:59:57+01:00", "Dec 31 2026 23:59:57", "Dec 31 23:59:57 UTC"):
                self.dated(bsd(date, source_type), self.RECEIVED, source_type, "2026-12-31T23:59:57")
            self.received(bsd("Dec 31 23:59:57 CEST", source_type), self.RECEIVED, source_type)

    def test_the_senders_header_counts_not_the_relays(self):
        for source_type in ("linux_ssh", "dns_query"):
            own = bsd("Dec 31 21:59:57", source_type)
            for front in ("<13>Jan  1 00:00:01 relay-1 ", "<13>1 2027-01-01T00:00:01Z relay-1 fluent-bit - - - "):
                self.dated(front + own, self.RECEIVED, source_type, "2026-12-31T21:59:57")
        # a sender without a date: the relay's is the nearest there is
        self.dated("<13>Jan  1 00:00:01 relay-1 <38>web-1 sshd[7]: " + BODY["linux_ssh"][2], self.RECEIVED, "linux_ssh",
                   "2027-01-01T00:00:01")

    def test_text_that_a_client_chose_is_no_date(self):
        for source_type, message in (
                ("linux_ssh", "Failed password for invalid user Dec 25 10:00:00 x sshd[1]: from 203.0.113.5 port 1 ssh2"),
                ("dns_query", "query[A] Dec 25 10:00:00 x dnsmasq[1]: from 10.0.0.5")):
            tag = BODY[source_type][1]
            self.dated(f"<38>Dec 31 23:59:57 web-1 {tag}{message}", self.RECEIVED, source_type, "2026-12-31T23:59:57")
            self.received(tag + message, self.RECEIVED, source_type)


def fit_year_with_datetime(month, day, hms, received_ms):
    """The year rule as it stood in generic_syslog until 2026-12-31, the reference for ``fit_year``."""
    received = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=received_ms)
    hour, minute, second = (int(x) for x in hms.split(":"))
    dates = []
    for year in (received.year - 1, received.year, received.year + 1):
        try:
            date = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        except ValueError:
            continue
        if year == received.year or -timedelta(days=183) <= date - received <= timedelta(days=1):
            dates.append(date)
    if not dates:
        return received_ms
    return int(min(dates, key=lambda date: abs(date - received)).timestamp() * 1000)


class TestSameAsBefore(unittest.TestCase):

    def same(self, month, day, hms, received_ms):
        got, want = fit_year(month, day, clock_ms(hms), received_ms), fit_year_with_datetime(month, day, hms, received_ms)
        if got != want:
            self.fail(f"{month}-{day} {hms} received {received_ms}: {got}, before {want}")

    def test_every_day_of_the_year(self):
        """Also days and clock times that do not exist, received on days all over 2023 to 2029 and near the ends of 1970,
        2000 (a leap year), 2100 (none) and 9999."""
        clocks = ("00:00:00", "12:00:00", "23:59:59", "24:00:00", "10:60:00", "23:59:60")
        days = [(m, d) for m in _MONTHS.values() for d in range(33)]
        received = [ms("2023-01-01T00:00:00") + i * 37 * 3_600_000 + i % 3 for i in range(0, 1650, 7)]
        for year in (1970, 2000, 2096, 2100, 9999):
            received += [ms(f"{year}-{at}") for at in ("01-01T00:00:01", "02-28T23:59:59", "03-01T00:00:00", "12-31T23:59:59")]
        for i, at in enumerate(received):
            for j, (month, day) in enumerate(days):
                self.same(month, day, clocks[(i + j) % 6], at)
        self.same(1, 1, "00:00:00", ms("9999-12-31T23:59:59"))      # datetime has no year 10000

    def test_the_edges_of_every_distance(self):
        """One second and one millisecond to either side of each distance that the rule names or that follows from it."""
        for start in range(ms("2026-12-25T00:00:00"), ms("2029-01-05T00:00:00"), 86_400_000 * 5):
            for moment in (0, 43_200_000, 86_399_000):
                now = datetime.fromtimestamp((start + moment) / 1000, timezone.utc)
                for days in (0, 1, 7, 182, 183, 184, 365, 366):
                    for second in (-1, 0, 1):
                        for sign in (-1, 1):
                            date = now + sign * timedelta(days=days) + timedelta(seconds=second)
                            for sub in (0, 1, 999):
                                self.same(date.month, date.day, f"{date:%H:%M:%S}", start + moment + sub)


class TestRememberedTexts(unittest.TestCase):
    """What a date text says is remembered; the year that it does not say is not."""

    def setUp(self):
        line_time._said.cache_clear()

    def test_the_same_text_in_another_year(self):
        for _ in range(2):      # forwards, then again with everything remembered
            # (the last one is the rule's known limit: more than half a year back is read as this year's date)
            for received, want in (("2026-06-10T10:00:01", "2026-06-10T10:00:00"), ("2027-06-10T10:00:01", "2027-06-10T10:00:00"),
                                   ("2027-12-01T00:00:00", "2027-06-10T10:00:00.250"), ("2028-01-02T00:00:00", "2028-06-10T10:00:00")):
                text = "Jun 10 10:00:00" + (".250" if "." in want else "")
                self.assertEqual(read_date(text, ms(received)), ms(want), received)
            for received, want in (("2026-12-31T23:59:58", "2026-12-31T23:59:57"), ("2027-01-01T00:00:02", "2026-12-31T23:59:57"),
                                   ("2027-12-31T23:59:58", "2027-12-31T23:59:57")):
                self.assertEqual(read_date("Dec 31 23:59:57", ms(received)), ms(want), received)
            for received, want in (("2028-02-29T10:00:01", "2028-02-29T10:00:00"), ("2027-02-28T10:00:01", None),
                                   ("2026-06-10T10:00:00", None), ("2032-03-01T00:00:00", "2032-02-29T10:00:00")):
                self.assertEqual(read_date("Feb 29 10:00:00", ms(received)), want and ms(want), received)
            self.assertIsNone(read_date("Jun 10 10:00:00", 0))     # no time of receipt
        self.assertGreater(line_time._said.cache_info().hits, 10)

    def test_a_text_is_read_once(self):
        for i in range(50):
            read_date(" :Jun 10 10:00:00 ", ms("2026-06-10T10:00:01") + i)
        self.assertEqual((line_time._said.cache_info().misses, line_time._said.cache_info().hits), (1, 49))

    def test_a_fixed_number_of_short_texts(self):
        received = ms("2026-06-10T10:00:01")
        for i in range(3000):
            read_date(f"Jun 10 10:00:00.{i:04d}", received)
            read_date(f"no date {i}", received)
        info = line_time._said.cache_info()
        self.assertEqual((info.maxsize, info.currsize), (1024, 1024))
        # a sender picks the length of a CEF field: a long text is read, and not kept
        misses = info.misses
        self.assertEqual(read_date("Jun" + " " * 16 + "10" + " " * 16 + "2026" + " " * 16 + "10:00:00.250 GMT+01:00", received),
                         ms("2026-06-10T09:00:00.250"))
        self.assertIsNone(read_date("1" * 60_000, received))
        self.assertEqual(line_time._said.cache_info().misses, misses)


class TestCef(LineCase):
    RECEIVED = "2027-01-01T00:00:02"

    def line(self, extension, header="<134>Jan  1 00:00:01 relay-1 "):
        return f"{header}CEF:0|Acme|Firewall|1.0|100|Auth failure|5|{extension}"

    def test_which_field_dates_the_event(self):
        """end, else rt, else start, else the syslog header, else the time of receipt."""
        fields = [("end", "Dec 31 2026 23:59:40"), ("rt", "1798761581000"), ("start", "Dec 31 2026 23:59:42.000 UTC")]
        for i, second in enumerate((40, 41, 42)):
            text = " ".join(f"{k}={v}" for k, v in reversed(fields[i:]))
            for extension in (f"{text} src=203.0.113.5 suser=x", f"src=203.0.113.5 suser=x {text}"):
                self.dated(self.line(extension), self.RECEIVED, "cef", f"2026-12-31T23:59:{second}")
        self.dated(self.line("src=203.0.113.5"), self.RECEIVED, "cef", "2027-01-01T00:00:01")
        self.received(self.line("src=203.0.113.5", header=""), self.RECEIVED, "cef")

    def test_the_guide_names_the_same_order(self):
        """docs/guides/syslog-tcp.md, the row of ``cef``: the fields as the parser tries them, then the header."""
        guide = (SERVICES.parent / "docs" / "guides" / "syslog-tcp.md").read_text(encoding="utf-8")
        rows = [ln for ln in guide.splitlines() if ln.startswith("| `cef` |")]
        self.assertEqual(len(rows), 1, rows)
        order = "extension: " + ", else ".join(f"`{key}`" for key in cef._TIME_KEYS) + "; else the syslog header"
        self.assertEqual(rows[0].split("|")[2].strip(), order)

    def test_a_field_that_is_no_date_is_passed_over(self):
        for value in ("", "0", "-1", "soon", "Feb 30 2026 10:00:00", "1798761581", "1798761581000000000", "9" * 60,
                      "Dec 31 2026 23:59:42 CEST"):
            event = self.dated(self.line(f"rt={value} start=1798761582000 src=203.0.113.5"), self.RECEIVED, "cef",
                               "2026-12-31T23:59:42")
            self.assertEqual(event["src_endpoint"]["ip"], "203.0.113.5")

    def test_the_first_field_of_a_name_counts(self):
        self.dated(self.line("rt=1798761581000 src=203.0.113.5 suser=a rt=1798700000000"), self.RECEIVED, "cef",
                   "2026-12-31T23:59:41")
        self.dated(self.line("start=1798761581000 src=203.0.113.5 cs1rt=1798700000000"), self.RECEIVED, "cef",
                   "2026-12-31T23:59:41")

    def test_far_off(self):
        event = self.received(self.line("rt=1000000000000 src=203.0.113.5", header=""), self.RECEIVED, "cef")
        self.assertEqual(event["siem"]["clock_skew_ms"], 1_000_000_000_000 - ms(self.RECEIVED))

    def test_a_far_off_date_leaves_the_place_to_the_next(self):
        good, far, farther = ms(self.RECEIVED) - 2000, 1_000_000_000_000, 4_000_000_000_000
        for fields in (f"end={far} rt={good}", f"end={farther} rt={good}", f"end={far} rt={farther} start={good}"):
            event = self.dated(self.line(f"{fields} src=203.0.113.5"), self.RECEIVED, "cef",
                               datetime.fromtimestamp(good / 1000, timezone.utc))
            self.assertNotIn("clock_skew_ms", event["siem"], fields)
        self.dated(self.line(f"end={far} src=203.0.113.5"), self.RECEIVED, "cef", "2027-01-01T00:00:01")  # the header's
        # none is good: the time of receipt, and the distance of the date that came first
        event = self.received(self.line(f"end={far} rt={farther} src=203.0.113.5", header=""), self.RECEIVED, "cef")
        self.assertEqual(event["siem"]["clock_skew_ms"], far - ms(self.RECEIVED))


class TestCost(unittest.TestCase):
    def test_a_long_line_is_linear(self):
        for part in ("rt=", "rt=Dec 1 ", " end=Dec  1 10:00:00 ", "start=" + "1" * 12 + " ", "rt=" + " " * 40):
            raw = "<134>Dec 31 23:59:57 h CEF:0|a|b|c|d|e|5|" + part * (64_000 // len(part))
            began = time.perf_counter()
            read(raw, "2027-01-01T00:00:02", "cef")
            self.assertLess(time.perf_counter() - began, 2.0, part)


class TestDetectionWindows(unittest.TestCase):
    """A burst or a beacon that is found with right clocks is found with wrong and false ones too."""

    @classmethod
    def setUpClass(cls):
        sys.path.append(str(SERVICES / "ws4-detection"))
        spec = importlib.util.spec_from_file_location("ws4_engine", SERVICES / "ws4-detection" / "engine.py")
        cls.engine = importlib.util.module_from_spec(spec)
        sys.modules["ws4_engine"] = cls.engine
        spec.loader.exec_module(cls.engine)

    def fires(self, rule_id, lines, mode=None):
        """``lines``: (seconds after the start, clock error in seconds, source type, function of the date text -> line)"""
        saved = os.environ.pop("FENGARDE_WINDOW_TIME_SOURCE", None)
        if mode:
            os.environ["FENGARDE_WINDOW_TIME_SOURCE"] = mode
        try:
            rule = next(r for r in self.engine.load_rules(SERVICES.parent / "contracts" / "rules") if r.id == rule_id)
            start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=lines[-1][0] + 5)
            fired = False
            for i, (after, error, source_type, line) in enumerate(lines):
                at = start + timedelta(seconds=after)
                event = read(line((at + timedelta(seconds=error)).strftime("%b %d %H:%M:%S")), at, source_type,
                             ingest_id=f"i-{i}", tenant_id="acme")
                fired |= bool(rule.evaluate(event))
            return fired
        finally:
            os.environ.pop("FENGARDE_WINDOW_TIME_SOURCE", None)
            if saved is not None:
                os.environ["FENGARDE_WINDOW_TIME_SOURCE"] = saved

    BRUTE = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"   # 10 failed logons from one address in 60 s
    BEACON = "f6071829-a3b4-4c53-9d6e-7f8091a2b526"  # 20 connections at a regular interval in an hour

    def test_a_burst(self):
        clocks = {
            "right": lambda i: 0,
            "two hosts, 25 s slow and 25 s fast": lambda i: 25 if i >= 5 else -25,
            "each line 9 s further on": lambda i: 9 * i - 45,
            "a zone of two hours": lambda i: 7200,
            "six minutes fast": lambda i: 360,
            "three days back": lambda i: -3 * 86_400,
            "every line another day": lambda i: -86_400 * (i % 7),
            "years off": lambda i: -86_400 * 90 * (i % 3)}
        for source_type in ("linux_ssh", "cef", "siemens_netsyslog", "ruggedcom_ros"):
            for name, error in clocks.items():
                lines = [(5 * i, error(i), source_type, lambda date, s=source_type: bsd(date, s)) for i in range(10)]
                self.assertTrue(self.fires(self.BRUTE, lines), (source_type, name))
        # the control: with the date of the line as the window's clock (the replay setting) the same burst is lost
        lines = [(5 * i, 25 if i >= 5 else -25, "linux_ssh", lambda date: bsd(date, "linux_ssh")) for i in range(10)]
        self.assertFalse(self.fires(self.BRUTE, lines, mode="event"))

    def test_a_beacon(self):
        def accept(date):
            return f"<134>{date} fw-1 CEF:0|Acme|FW|1|1|Traffic|1|src=10.0.0.5 dst=198.51.100.7 act=allowed"
        for name, error in (("right", lambda i: 0), ("jumping", lambda i: 40 * (i % 3)), ("ten minutes fast", lambda i: 600),
                            ("an hour back", lambda i: -3600)):
            lines = [(60 * i, error(i), "cef", accept) for i in range(21)]
            self.assertTrue(self.fires(self.BEACON, lines), name)

    def test_a_backlog_is_counted_when_it_arrives(self):
        """As before: ten failures of two hours, delivered at once, are one burst; the replay setting counts by date."""
        lines = [(0, -7200 + 720 * i, "linux_ssh", lambda date: bsd(date, "linux_ssh")) for i in range(10)]
        self.assertTrue(self.fires(self.BRUTE, lines))
        self.assertFalse(self.fires(self.BRUTE, lines, mode="event"))
        near = [(0, -7200 + 5 * i, "linux_ssh", lambda date: bsd(date, "linux_ssh")) for i in range(10)]
        self.assertTrue(self.fires(self.BRUTE, near, mode="event"))


if __name__ == "__main__":
    unittest.main()
