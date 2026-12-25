"""Event time of a record that does not say it in full: an RFC 3164 line has no year, some records have no readable time.

The year is that of the time of receipt (``meta.received_at``), except at the turn of the year, and an unreadable time
is the time of receipt. WS-2's own clock never counts, so every test sets that clock: a record parsed later, or parsed
again, must give the same event (test_no_clock_in_parsers.py finds a parser that reads it). Synthetic lines, zero infra.

Run: python services/ws2-normalization/test_syslog_new_year.py
"""
from __future__ import annotations

import contextlib
import copy
import datetime
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(SERVICES.parent / "tools"))  # for the producer fixtures
sys.path.insert(0, str(SERVICES))                   # for `shared`
sys.path.insert(0, str(HERE))                       # ws2 `main` / `parsers` win

from check_rule_producers import FIXTURES  # noqa: E402
from parsers import _REGISTRY, get_parser  # noqa: E402
from parsers.test_extreme_values import leaf_paths, set_path  # noqa: E402
import main as ws2  # noqa: E402


def utc(text):
    return datetime.datetime.fromisoformat(text).replace(tzinfo=datetime.timezone.utc)


def ms(text):
    return int(utc(text).timestamp() * 1000)


@contextlib.contextmanager
def clock(text):
    """WS-2's own clock stands at ``text`` (UTC), whichever way a parser reads it."""
    now = utc(text)

    class Fixed(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    with mock.patch("time.time", lambda: now.timestamp()), mock.patch("datetime.datetime", Fixed):
        yield


def normalize(raw, received, parsed, source_type="generic_syslog"):
    """The event of ``raw`` through the whole WS-2 path. ``received`` None: the record has no time of receipt."""
    meta = {"ingest_id": "i-1", "trace_id": "t-1"}
    if received is not None:
        meta["received_at"] = int(utc(received).timestamp())  # epoch seconds, as WS-1 stamps it
    with clock(parsed):
        event, errors = ws2.normalize_one({"source_type": source_type, "raw": raw, "meta": meta})
    assert not errors, errors
    return event


DATE = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d\d:\d\d:\d\d")


def line(stamp):
    return f"<86>{stamp} web01 sudo[812]: alice : USER=root ; COMMAND=/bin/ls"


class TestYearOfAnRfc3164Line(unittest.TestCase):

    def check(self, stamp, received, parsed, want):
        event = normalize(line(stamp), received, parsed)
        self.assertEqual(event["time"], ms(want), f"{stamp!r} received {received}, parsed {parsed}")
        return event

    def test_31_december_read_on_1_january(self):
        for received in ("2026-12-31T23:59:58", "2027-01-01T00:00:02"):
            event = self.check("Dec 31 23:59:57", received, "2027-01-01T00:00:03", "2026-12-31T23:59:57")
            self.assertNotIn("clock_skew_ms", event["siem"])

    def test_1_january_read_on_31_december(self):
        # A host in Berlin writes local time, which WS-2 reads as UTC: one hour ahead, not a year back.
        event = self.check("Jan  1 00:30:00", "2026-12-31T23:30:01", "2026-12-31T23:30:02", "2027-01-01T00:30:00")
        self.assertEqual(event["siem"]["clock_skew_ms"], 3_599_000)

    def test_backlog_of_three_days_over_new_year(self):
        backlog = [("Dec 30 08:00:00", "2026-12-30T08:00:00"), ("Dec 31 20:00:00", "2026-12-31T20:00:00"),
                   ("Jan  1 09:00:00", "2027-01-01T09:00:00"), ("Jan  2 07:59:00", "2027-01-02T07:59:00")]
        for stamp, want in backlog:
            self.check(stamp, "2027-01-02T08:00:00", "2027-01-02T08:00:05", want)

    def test_29_february(self):
        self.check("Feb 29 10:00:00", "2028-02-29T10:00:01", "2028-02-29T10:00:02", "2028-02-29T10:00:00")
        self.check("Feb 29 23:59:00", "2028-03-01T00:01:00", "2029-01-01T00:00:00", "2028-02-29T23:59:00")
        # no such day within half a year of receipt: not a date, so the time of receipt
        for received in ("2027-03-01T09:00:00", "2026-02-28T23:00:00", "2100-03-01T00:00:00"):
            self.check("Feb 29 10:00:00", received, "2028-02-29T12:00:00", received)

    def test_a_normal_day_in_the_middle_of_the_year(self):
        for parsed in ("2026-06-10T13:55:38", "2027-01-01T00:00:03", "2027-06-10T13:55:38"):
            self.check("Jun 10 13:55:36", "2026-06-10T13:55:37", parsed, "2026-06-10T13:55:36")

    def test_a_line_from_last_week_keeps_its_date(self):
        event = self.check("Jun  3 13:55:36", "2026-06-10T13:55:36", "2027-06-10T13:55:38", "2026-06-03T13:55:36")
        self.assertEqual(event["siem"]["clock_skew_ms"], -7 * 86_400_000)
        self.check("Dec 27 12:00:00", "2027-01-03T12:00:00", "2027-01-03T12:00:01", "2026-12-27T12:00:00")

    def test_an_old_line_keeps_the_current_year(self):
        # seven months, and the whole second half of the year back to 1 January
        for stamp, received, want in (("May 24 08:00:00", "2026-12-24T08:00:00", "2026-05-24T08:00:00"),
                                      ("Jan  2 08:00:00", "2026-07-06T08:00:00", "2026-01-02T08:00:00"),
                                      ("Jan  1 09:00:00", "2026-12-30T08:59:59", "2026-01-01T09:00:00"),
                                      ("Feb 29 10:00:00", "2028-12-24T08:00:00", "2028-02-29T10:00:00")):
            self.check(stamp, received, received, want)

    def test_next_year_only_up_to_one_day_ahead(self):
        self.check("Jan  1 09:00:00", "2026-12-31T09:00:00", "2026-12-31T09:00:00", "2027-01-01T09:00:00")
        self.check("Jan  1 09:00:01", "2026-12-31T09:00:00", "2026-12-31T09:00:00", "2026-01-01T09:00:01")
        # inside the year a clock that runs days ahead changes nothing
        self.check("Jun 13 09:00:00", "2026-06-10T09:00:00", "2026-06-10T09:00:00", "2026-06-13T09:00:00")

    def test_a_backlog_from_before_december_keeps_last_year(self):
        self.check("Nov 28 09:00:00", "2027-01-05T09:00:00", "2027-01-05T09:00:00", "2026-11-28T09:00:00")

    def test_every_time_zone_around_midnight_of_31_december(self):
        """The line has the host's local time, from UTC-12 to UTC+14, and is received one second later."""
        written = utc("2026-12-31T00:00:00")
        for hour in range(48):
            for offset in range(-12, 15):
                now = written + datetime.timedelta(hours=hour)
                local = now + datetime.timedelta(hours=offset)
                received = (now + datetime.timedelta(seconds=1)).replace(tzinfo=None).isoformat()
                self.check(f"{local:%b} {local.day:>2} {local:%H:%M:%S}", received, received,
                           local.replace(tzinfo=None).isoformat())

    def test_a_line_more_than_a_year_old_is_not_recognised(self):
        # Written on 10 June 2025. Nothing in the line says so: it gets the year of receipt.
        self.check("Jun 10 09:00:00", "2026-12-24T09:00:00", "2026-12-24T09:00:00", "2026-06-10T09:00:00")

    def test_without_a_time_of_receipt_there_is_no_event(self):
        """Nothing in the record says which year, so it is refused, each time with the same words."""
        for meta in ({}, *({"received_at": v} for v in (1e300, "soon", float("nan"), None, 0, -1, True))):
            for stamp in ("Dec 31 23:59:57", "Jun 10 13:55:36", "Feb 30 12:00:00"):
                for parsed in ("2027-01-01T00:00:03", "2028-06-10T00:00:00"):
                    with clock(parsed):
                        event, errors = ws2.normalize_one(
                            {"source_type": "generic_syslog", "raw": line(stamp), "meta": meta})
                    self.assertIsNone(event, meta)
                    self.assertEqual(errors, ["no usable time: neither the record nor meta.received_at has one"])


#: The field each source type takes the event time from. A closing connection of zeek_json and suricata_eve is dated
#: by its end; the samples used here do not close one.
OWN_TIME = {
    "active_directory": "TimeCreated", "cloudtrail": "eventTime", "db_audit": "timestamp", "inventory_diff": "seen_at",
    "k8s_audit": "requestReceivedTimestamp", "m365_audit": "CreationTime", "mail_gateway": "ts", "mcp_agent": "ts",
    "modbus_anomaly": "time", "n8n_audit": "ts", "opcua_audit": "time", "suricata_eve": "timestamp",
    "sysmon": "TimeCreated", "vmware_vsphere": "createdTime", "windows_eventlog": "TimeCreated", "zeek_json": "ts"}
#: These read the date in the line (test_date_in_the_line.py has every form).
LINE_TIME = {"cef", "dns_query", "linux_ssh", "ruggedcom_ros", "siemens_netsyslog"}
#: This one does not: its event time is the time of receipt (services/ws2-normalization/INTERFACE.md).
RECEIPT_TIME = {"cisco_asa"}


class TestEverySourceTypeOverNewYear(unittest.TestCase):
    RECEIVED = "2027-01-01T00:00:02"

    def test_the_lists_are_complete(self):
        self.assertEqual(set(OWN_TIME) | LINE_TIME | RECEIPT_TIME | {"generic_syslog"}, set(_REGISTRY))

    def times(self, source_type, raw):
        """The event time of ``raw``, received just after New Year, parsed at once and a year later."""
        return {normalize(copy.deepcopy(raw), self.RECEIVED, parsed, source_type)["time"]
                for parsed in ("2027-01-01T00:00:03", "2028-01-02T00:00:00")}

    def test_records_with_a_time_of_their_own(self):
        for source_type, field in OWN_TIME.items():
            record = next(f["raw"] for f in FIXTURES[source_type] if isinstance(f["raw"], dict)
                          and f["raw"].get("event_type") != "flow" and "duration" not in f["raw"])
            for value, want in (("2026-12-31T23:59:57Z", "2026-12-31T23:59:57"),  # a day before: keeps the old year
                                ("2026-02-30T12:00:00Z", self.RECEIVED), ("2026-12-31T29:00:00Z", self.RECEIVED),
                                ("1970-01-01T00:00:00Z", self.RECEIVED), ("no date", self.RECEIVED),
                                (None, self.RECEIVED)):
                self.assertEqual(self.times(source_type, {**record, field: value}), {ms(want)}, (source_type, value))

    def test_lines_dated_by_their_receipt(self):
        for source_type in RECEIPT_TIME:
            text = next(f["raw"] for f in FIXTURES[source_type] if isinstance(f["raw"], str))
            for stamp in ("Dec 31 23:59:57", "Feb 30 12:00:00", "Dec 31 29:00:00"):
                self.assertEqual(self.times(source_type, DATE.sub(stamp, text)), {ms(self.RECEIVED)}, source_type)


class TestUnreadableTime(unittest.TestCase):
    RECEIVED, PARSED = "2026-12-31T23:59:58", "2027-01-01T06:00:00"

    def test_a_syslog_date_that_does_not_exist(self):
        for stamp in ("Feb 30 12:00:00", "Apr 31 12:00:00", "Dec 31 29:00:00", "Dec 31 23:59:60"):
            event = normalize(line(stamp), self.RECEIVED, self.PARSED)
            self.assertEqual(event["time"], ms(self.RECEIVED), stamp)

    def test_an_unreadable_time_created(self):
        for source_type in ("sysmon", "windows_eventlog"):
            record = next(f["raw"] for f in FIXTURES[source_type] if isinstance(f["raw"], dict))
            for value in ("yesterday", "2026-02-30T12:00:00Z", -1, True, {"SystemTime": "x"}):
                event = normalize({**record, "TimeCreated": value}, self.RECEIVED, self.PARSED, source_type)
                self.assertEqual(event["time"], ms(self.RECEIVED), (source_type, value))

    def test_no_parser_takes_a_time_from_the_clock(self):
        """Every source type, as it is and with each field in turn unreadable, parsed at receipt and a year later."""
        def events(source_type, raw):
            payload = {"source_type": source_type, "raw": raw,
                       "meta": {"received_at": ms(self.RECEIVED), "ingest_id": "i-1", "trace_id": "t-1"}}
            for parsed in (self.RECEIVED, "2028-01-02T00:00:00"):
                with clock(parsed):
                    yield get_parser(source_type).parse(copy.deepcopy(payload))

        for source_type, fixtures in FIXTURES.items():
            for fixture in fixtures:
                raws = [fixture["raw"]]
                for path in leaf_paths(fixture["raw"]) if isinstance(fixture["raw"], dict) else ():
                    raws.append(copy.deepcopy(fixture["raw"]))
                    set_path(raws[-1], path, "no date")
                for raw in raws:
                    at_receipt, later = events(source_type, raw)
                    self.assertEqual(at_receipt, later, (source_type, raw))


if __name__ == "__main__":
    unittest.main()
