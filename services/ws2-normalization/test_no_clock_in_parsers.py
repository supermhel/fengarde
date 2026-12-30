"""No event may depend on when WS-2 parses it: a parser that reads a clock makes this test red.

Two checks, because each misses what the other finds:
* running: every source type and shipper adapter, as it is and with unreadable dates, with and without a time of
  receipt. The interpreter reports each call of a clock function, however it was imported and in whichever module.
* reading the source: parsers/, adapters/ and enrichment/ may not name a clock function, also on a path no sample takes.

Run: python services/ws2-normalization/test_no_clock_in_parsers.py
"""
from __future__ import annotations

import ast
import copy
import datetime
import re
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(SERVICES.parent / "tools"))  # for the producer fixtures
sys.path.insert(0, str(SERVICES))                   # for `shared`
sys.path.insert(0, str(HERE))                       # ws2 `main` / `parsers` win

from adapters import docker_json, fluentbit_journald, fluentbit_winevtlog, winlogbeat  # noqa: E402
from check_rule_producers import FIXTURES  # noqa: E402
from parsers import _REGISTRY, get_parser  # noqa: E402
from parsers.test_extreme_values import leaf_paths, set_path  # noqa: E402
import main as ws2  # noqa: E402

RECEIVED = 1798761602  # 2027-01-01T00:00:02Z
NO_TIME = ["no usable time: neither the record nor meta.received_at has one"]

#: Functions of `time` that read the clock whatever their arguments, and the ones that do so without an argument.
TIME_ALWAYS = {"time", "time_ns", "clock_gettime", "clock_gettime_ns", "monotonic", "monotonic_ns", "perf_counter",
               "perf_counter_ns"}
TIME_WITHOUT_ARGUMENT = {"localtime", "gmtime", "ctime", "asctime", "strftime"}
DATETIME = {"now", "utcnow", "today"}

DATE_3164 = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d\d:\d\d:\d\d")
DATE_5424 = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
#: (RFC 3164 date, ISO date): on New Year's Eve, a day and an hour that do not exist, and no date at all
DATES = (("Dec 31 23:59:57", "2026-12-31T23:59:57"), ("Feb 30 12:00:00", "2026-02-30T12:00:00"),
         ("Dec 31 29:00:00", "2026-12-31T29:00:00"))


def clock_calls(run):
    """The clock functions ``run`` calls, as the interpreter reports them, and its result."""
    seen = []

    def watch(frame, kind, function):
        if kind != "c_call" or frame.f_globals.get("__name__") == "logging":  # a log line has a time of its own
            return
        name, owner = getattr(function, "__name__", ""), getattr(function, "__self__", None)
        if (owner is time and name in TIME_ALWAYS) or (isinstance(owner, type) and issubclass(owner, datetime.date)
                                                       and name in DATETIME):
            seen.append(f"{name} in {Path(frame.f_code.co_filename).name}:{frame.f_lineno}")

    before = sys.getprofile()
    sys.setprofile(watch)
    try:
        result = run()
    finally:
        sys.setprofile(before)
    return seen, result


def clock_names(source: str) -> list:
    """Lines of ``source`` that name a clock function."""
    found = []
    for node in ast.walk(ast.parse(source)):
        hit: object = None
        if isinstance(node, ast.ImportFrom) and node.module == "time":
            hit = [a.name for a in node.names if a.name in TIME_ALWAYS | TIME_WITHOUT_ARGUMENT]
        elif isinstance(node, ast.Attribute) and node.attr in DATETIME | TIME_ALWAYS - {"time"} | {"uuid1"}:
            hit = node.attr
        elif isinstance(node, ast.Attribute) and node.attr in {"time"} | TIME_WITHOUT_ARGUMENT - {"strftime"}:
            hit = node.attr if isinstance(node.value, ast.Name) and "time" in node.value.id else None
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "strftime":
            hit = "strftime" if isinstance(node.func.value, ast.Name) and node.func.value.id.strip("_") == "time" else None
        if hit:
            found.append(f"line {getattr(node, 'lineno', 0)}: {hit}")
    return found


def variants(raw):
    """``raw`` as it is, and with its dates (a text line) or each of its fields in turn (a record) replaced."""
    yield raw
    if isinstance(raw, str):
        for old, iso in DATES:
            yield DATE_5424.sub(iso, DATE_3164.sub(old, raw))
        return
    for path in leaf_paths(raw):
        for value in ("2026-02-30T12:00:00Z", "0001-01-01T00:00:00Z", "no date"):
            changed = copy.deepcopy(raw)
            set_path(changed, path, value)
            yield changed


def samples():
    for source_type, fixtures in FIXTURES.items():
        for fixture in fixtures:
            yield source_type, fixture["raw"]
    yield "generic_syslog", "<86>Dec 31 23:59:57 web01 sudo[812]: alice : USER=root ; COMMAND=/bin/ls"
    yield "generic_syslog", "<86>1 2026-12-31T23:59:57Z web01 sudo 812 - - alice : USER=root ; COMMAND=/bin/ls"
    for adapter in (docker_json, fluentbit_journald, fluentbit_winevtlog, winlogbeat):
        for name, raw in vars(adapter).items():
            if name.endswith("FIXTURE"):
                yield None, raw


class TestNoClock(unittest.TestCase):

    def test_every_source_type_is_covered(self):
        self.assertEqual(set(_REGISTRY) - {source_type for source_type, _ in samples()}, set())

    def test_running(self):
        events = refused = 0
        for source_type, sample in samples():
            for raw in variants(sample):
                for meta in ({"received_at": RECEIVED}, {"received_at": "soon"}, {"received_at": "0001-01-01T00:00:00Z"}, {}):
                    payload = {"raw": raw, "meta": {**meta, "ingest_id": "i-1", "trace_id": "t-1"}}
                    if source_type is not None:
                        payload["source_type"] = source_type
                    seen, (event, errors) = clock_calls(lambda: ws2.normalize_one(copy.deepcopy(payload)))
                    self.assertEqual(seen, [], payload)
                    if meta.get("received_at") == RECEIVED:
                        self.assertNotEqual(errors, NO_TIME, payload)
                    if event is not None:
                        events += 1
                        self.assertGreater(event["time"], 0, payload)
                        self.assertGreater(event["siem"].get("received_ms", 1), 0, payload)
                    elif errors == NO_TIME:
                        refused += 1
        self.assertGreater(events, 1000)
        self.assertGreater(refused, 100)

    def test_reading_the_source(self):
        files = [p for d in ("parsers", "adapters", "enrichment") for p in sorted((HERE / d).rglob("*.py"))
                 if not p.name.startswith("test_") and "test_fixtures" not in p.parts]
        self.assertGreater(len(files), 30)
        for path in files:
            self.assertEqual(clock_names(path.read_text(encoding="utf-8")), [], path.name)


class TestTheseChecksSeeAClock(unittest.TestCase):
    """Negative controls: each way to read a clock is found."""

    def test_running(self):
        from datetime import datetime as moment
        from time import time as seconds
        parser = get_parser("linux_ssh")
        line = {"source_type": "linux_ssh", "meta": {"received_at": RECEIVED},
                "raw": "<38>Dec 31 23:59:57 web01 sshd[9]: Failed password for root from 203.0.113.5 port 22 ssh2"}
        real = type(parser).resolve_sector
        for read in (seconds, time.time, time.time_ns, moment.now, moment.utcnow if sys.version_info < (3, 12)
                     else lambda: moment.now(datetime.timezone.utc), datetime.date.today):
            def clocked(meta, read=read):
                read()
                return real(parser, meta)
            parser.resolve_sector = clocked
            try:
                seen, (event, _) = clock_calls(lambda: ws2.normalize_one(copy.deepcopy(line)))
            finally:
                del parser.resolve_sector
            self.assertIsNotNone(event)
            self.assertEqual(len(seen), 1, read)
        self.assertEqual(clock_calls(lambda: ws2.normalize_one(copy.deepcopy(line)))[0], [])

    def test_reading_the_source(self):
        for source in ("import time\ntime.time()", "import time as _time\n_time.time()", "from time import time",
                       "from time import time as t", "import time\nf = time.time_ns", "import time\ntime.localtime()",
                       "import time\ntime.strftime('%Y')", "from datetime import datetime\ndatetime.now()",
                       "import datetime\ndatetime.datetime.utcnow()", "from datetime import date\ndate.today()",
                       "import uuid\nuuid.uuid1()"):
            self.assertEqual(len(clock_names(source)), 1, source)
        for source in ("datetime.strptime(x, y).strftime('%b')", "event['time'] = 1", "five.time_ms",
                       "datetime.fromtimestamp(v, tz=utc)"):
            self.assertEqual(clock_names(source), [], source)


if __name__ == "__main__":
    unittest.main()
