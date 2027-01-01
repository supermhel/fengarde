#!/usr/bin/env python3
"""Do two trees read every date the same way? python same_dates.py BEFORE_TREE AFTER_TREE [seconds of random cases]

Each tree is loaded in its own process, gets the same cases and prints a digest per block of answers; a block whose digests
differ is asked again and its first differing cases are shown. An answer is the value, or the name of the exception.

  years     every month and day (day 0 to 32) with six clock times (two impossible), received at 9 moments of every day
            from 1995 to 2034 and around New Year and the end of February of 1970, 2000, 2096 to 2104, 2400, 9998, 9999
  edges     for receipts all over 2024 to 2029: dates exactly on, 1 s inside and 1 s outside each distance the rules name
            (1 day ahead, 7, 182, 183 and 184 days either way, a year either way)
  forms     every form of a date text (ISO, year first/last/behind the day, epoch ms, fractions, zones, weekday, spaces,
            colon) and broken ones, against 400 receipts
  random    (until the seconds are over) texts put together at random or damaged, random receipts
  events    whole lines of six source types through normalize_one: the events must be equal
"""
import hashlib
import json
import random
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

DAY = 86_400_000
MON = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
UTC = timezone.utc


def ms(*a):
    return int(datetime(*a, tzinfo=UTC).timestamp()) * 1000


def text(at):
    return f"{MON[at.month - 1]} {at.day:>2} {at:%H:%M:%S}"


def years():
    stamps = [f"{m} {d:>2} {c}" for m in MON for d in range(33)
              for c in ("00:00:00", "09:30:00", "23:59:59", "12:00:00", "24:00:00", "23:59:60")]
    moments = [0, 1, 999, 34_200_000, 43_200_000, 43_200_001, DAY - 1000, DAY - 999, DAY - 1]
    first = ms(1995, 1, 1)
    # every day once per stamp, at a moment that changes with both, so that all nine meet every stamp and every day
    for i, stamp in enumerate(stamps):
        for day in range(40 * 365 + 10):
            yield stamp, first + day * DAY + moments[(i + day) % 9]
    for year in (1970, 1971, 2000, 2096, 2097, 2099, 2100, 2101, 2104, 2400, 2401, 9998, 9999):
        for start, days in ((ms(year, 1, 1), 5), (ms(year, 2, 26), 6), (ms(year, 6, 29), 5), (ms(year, 12, 28), 4)):
            for day in range(days):
                for moment in moments:
                    for stamp in stamps:
                        yield stamp, start + day * DAY + moment


def edges():
    for day in range(6 * 365 + 2):
        for clock in (0, 43_200_000, DAY - 1000):
            for sub in (0, 1, 999):
                received = datetime(2024, 1, 1, tzinfo=UTC) + timedelta(days=day, milliseconds=clock)
                for distance in (1, -1, -7, 7, 182, -182, 183, -183, 184, -184, 365, -365, 366, -366, 0):
                    for second in (-1, 0, 1):
                        yield text(received + timedelta(days=distance, seconds=second)), \
                            int(received.timestamp()) * 1000 + sub


ZONES = ["", " UTC", " GMT", "Z", " +0100", " -0500", " +14:00", " -12:00", " GMT+01:00", " UTC-0330", " +2359", " +2400",
         " +99:99", " CEST", " IST", " utc", "+0545"]
FRACTIONS = ["", ".5", ".250", ",123456", ".999999999", ".1234567890", "."]


def forms_of(at):
    m, d, c, y = MON[at.month - 1], at.day, f"{at:%H:%M:%S}", at.year
    return [f"{m} {d:>2} {c}", f"{m} {d} {c}", f"{m} {d:02d} {c}", f"{m} {d} {y} {c}", f"{y} {m} {d} {c}", f"{d} {m} {y} {c}",
            f"{d} {m} {c}", f"{d}. {m}. {c}", f"{m}. {d} {c}", f"Thu {m} {d} {c}", f"Thu, {d} {m} {y} {c}", f"{at:%Y-%m-%d}T{c}",
            f"{at:%Y-%m-%d} {c}", f"{at:%Y-%m-%d}t{c}", f"{m}  {d}  {c}", f"{m} {d} {at.hour}:{c[3:]}"]


BROKEN = ["", " ", ":", "Dec", "Dec 31", "31/12/2026 23:59:57", "Dez 31 23:59:57", "dec 31 23:59:57", "Feb 30 10:00:00",
          "Feb 29 10:00:00", "Feb 29 2027 10:00:00", "Feb 29 2028 10:00:00", "2027-02-29T10:00:00Z", "2100-02-29T10:00:00Z",
          "Jun  0 10:00:00", "Jun 31 10:00:00", "Jun 99 10:00:00", "Jun 10 24:00:00", "Jun 10 10:60:00", "Jun 10 10:00:60",
          "Jun 10 0000 10:00:00", "Jun 10 9999 23:59:59", "Jun 10 1969 10:00:00", "Jan 1 1970 00:00:00", "Jan 1 1970 00:00:01",
          "0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "0000000000000", "0000000001234", "1798761597250", "1798761597",
          "17987615972500", "9999999999999", "Jun 10 10:00", "Jun 10 10:00:00 2026", "Jun 10 10:00:00 2026 +0100",
          "Jun 10 10:00:00 +0100 2026", "Jun 10 2026 10:00:00 2027", "Thu Jun 10 10:00:00", "Thu Jun 10 10:00:00 2026",
          "\u0661\u0660 Jun 10:00:00", "Jun \u0661\u0660 10:00:00", "Jun 10 10:00:00" + " " * 70, "Jun" + " " * 16 + "10 10:00:00",
          "Jun" + " " * 17 + "10 10:00:00", "Jun" + " " * 16 + "10" + " " * 16 + "10:00:00" + " " * 3 + "x", "1" * 5000,
          "Thursday " + " " * 15 + "2026" + " " * 16 + "Jun" + " " * 16 + "10" + " " * 16 + "10:00:00.123456789 GMT+01:00"]


def receipts(rng, n):
    out = [0, 1, 999, ms(1970, 1, 1, 10), 253_402_300_799_999, ms(9999, 12, 31), ms(2027, 1, 1), ms(2026, 12, 31, 23, 59, 59),
           ms(2028, 2, 29, 12), ms(2028, 3, 1), ms(2100, 2, 28, 23, 59, 59), ms(2026, 6, 10, 10)]
    while len(out) < n:
        out.append(rng.randrange(ms(2020, 1, 1), ms(2033, 1, 1)) // (1000 if len(out) % 2 else 1) * (1000 if len(out) % 2 else 1))
    return out


def forms():
    rng = random.Random(431)
    for received in receipts(rng, 400):
        near = min(max(received, ms(1971, 1, 1)), ms(9998, 1, 1))
        for back in (0, 1000, -3_600_000, DAY, -DAY, 40 * DAY, 200 * DAY, -170 * DAY):
            at = datetime.fromtimestamp((near - back) // 1000, UTC)
            for form in forms_of(at):
                yield form, received
                yield f" :{form} ", received
            for form in forms_of(at)[:12:3]:
                for zone in ZONES:
                    for fraction in FRACTIONS:
                        yield form + fraction + zone, received
        for broken in BROKEN:
            yield broken, received


def rand(seed, count):
    rng = random.Random(seed)
    for _ in range(count):
        kind = rng.random()
        received = rng.choice((rng.randrange(1, 253_402_300_800_000), rng.randrange(ms(2020, 1, 1), ms(2033, 1, 1)),
                               ms(rng.randrange(1971, 2110), 1, 1) + rng.randrange(-3 * DAY, 3 * DAY),
                               ms(rng.randrange(1971, 2110), 3, 1) + rng.randrange(-3 * DAY, 3 * DAY), 0))
        base = min(max(received, ms(1973, 1, 1)), ms(9997, 1, 1))
        at = datetime.fromtimestamp((base + rng.choice((1, 10, 200, 400)) * rng.randrange(-DAY, DAY)) // 1000, UTC)
        value = rng.choice(forms_of(at)) + rng.choice(FRACTIONS) + rng.choice(ZONES)
        if kind < 0.3:
            value = list(value)
            for _ in range(rng.randrange(1, 4)):
                i = rng.randrange(len(value))
                value[i:i + rng.randrange(0, 3)] = rng.choice(["", "0", "9", " ", ":", "-", "3", "T", "Feb", "\t", "z"])
                value = value or [" "]
            value = "".join(value)
        yield value, received


def lines():
    body = {"linux_ssh": "sshd[7]: Failed password for root from 203.0.113.5 port 51000 ssh2",
            "cef": "CEF:0|Acme|Firewall|1.0|100|Auth failure|5|{field}suser=admin src=203.0.113.5 outcome=failure",
            "dns_query": "dnsmasq[123]: query[A] www.example.com from 10.0.0.5",
            "siemens_netsyslog": "WBM: User mallory failed to log in from 203.0.113.66.",
            "ruggedcom_ros": "Failed SSH user 'mallory' login attempt 203.0.113.66",
            "generic_syslog": "cron[1]: started"}
    rng = random.Random(4310)
    for received in receipts(rng, 60):
        near = min(max(received, ms(1971, 1, 1)), ms(9998, 1, 1))
        for back in (0, 1000, -7_200_000, DAY, -DAY, -DAY - 1000, 7 * DAY, 7 * DAY + 1000, 200 * DAY, -170 * DAY):
            at = datetime.fromtimestamp((near - back) // 1000, UTC)
            for stamp in [*forms_of(at), "Feb 29 10:00:00", "Feb 30 10:00:00", "Jun 10 29:00:00"]:
                for source, message in body.items():
                    field = rng.choice(("", f"rt={stamp} ", f"end={rng.choice(BROKEN)} rt={stamp} ", f"start={near - back} "))
                    for declared in (source, "generic_syslog"):
                        yield {"source_type": declared, "raw": f"<134>{stamp} host-1 " + message.replace("{field}", field),
                               "meta": {"ingest_id": "i", "trace_id": "t", **({"received_at": received} if received else {})}}


BLOCKS = {"years": years, "edges": edges, "forms": forms, "events": lines}
SIZE = 20_000


def cases(name):
    return rand(int(name[6:]), SIZE * 5) if name.startswith("random") else BLOCKS[name]()


def child(tree, name, show):
    ws2 = Path(tree) / "services" / "ws2-normalization"
    sys.path[:0] = [str(ws2), str(ws2.parent)]
    if name == "events":
        import logging
        import main
        logging.disable(logging.CRITICAL)
        call = lambda record: main.normalize_one(record)                                        # noqa: E731
    else:
        from parsers.line_time import read_date
        call = lambda case: read_date(*case)                                                    # noqa: E731
    digest, n, dated, raised = hashlib.sha256(), 0, 0, 0
    for case in cases(name):
        try:
            answer = call(case)
        except Exception as err:  # noqa: BLE001 - which exception is part of the answer
            answer = f"raises {type(err).__name__}"
            raised += 1
        result = answer[0] if isinstance(answer, tuple) else answer    # normalize_one: (event, errors)
        dated += result is not None and not isinstance(result, str)
        out = json.dumps(answer, sort_keys=True, default=str)
        if show is not None:
            if n // SIZE == show:
                print(json.dumps([case, answer], default=str, sort_keys=True))
        else:
            digest.update(out.encode())
        n += 1
        if n % SIZE == 0 and show is None:
            print(digest.hexdigest())
            digest = hashlib.sha256()
    if show is None:
        print(digest.hexdigest())
        print(json.dumps({"cases": n, "a time or an event": dated, "an exception": raised}))


def run(tree, name, show=None):
    return subprocess.Popen([sys.executable, __file__, "--child", tree, name, *([str(show)] if show is not None else [])],
                            stdout=subprocess.PIPE, text=True)


def compare(before, after, name):
    a, b = (p.communicate()[0].splitlines() for p in (run(before, name), run(after, name)))
    assert len(a) > 1 and len(b) > 1, f"{name}: a tree gave no answer"
    different = [i for i, (x, y) in enumerate(zip(a, b)) if x != y] or ([0] if len(a) != len(b) else [])
    print(f"[{'FAIL' if different else 'OK'}] {name:10} {a[-1]}", flush=True)
    if different:
        x, y = (p.communicate()[0].splitlines() for p in (run(before, name, different[0]), run(after, name, different[0])))
        for before_line, after_line in [(p, q) for p, q in zip(x, y) if p != q][:5]:
            print("   before", before_line[:400], "\n   after ", after_line[:400])
    return not different


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else None)
        sys.exit()
    began, ok = time.monotonic(), True
    for block in BLOCKS:
        ok &= compare(sys.argv[1], sys.argv[2], block)
    end, seed = time.monotonic() + float(sys.argv[3] if len(sys.argv) > 3 else 60), 0
    while time.monotonic() < end:
        ok &= compare(sys.argv[1], sys.argv[2], f"random{seed}")
        seed += 1
    print(f"[{'OK' if ok else 'FAIL'}] {'no difference' if ok else 'the trees differ'} ({time.monotonic() - began:.0f} s)")
    sys.exit(not ok)
