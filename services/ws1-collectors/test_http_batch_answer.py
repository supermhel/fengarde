"""What the HTTP/JSON ingest answers when only a part of a batch was taken (roadmap E37).

  1. every answer to a processed batch has received, accepted, spooled, skipped, dropped and rate_limited, and they add up
  2. the bus fails in the middle of a batch and the spool is on: still 200, and the answer says how many lines are spooled
  3. a partial 503 or 429 says what a resend does: safe with the key of the first try; without a key every resend stores
     the taken records again, also one that now sends a key (measured here: 6 records become 9)
  4. a batch with rate-limited records is never answered as accepted: 429, also when the others were spooled; 503 stays
     503 when records were dropped, 202 stays 202 when every record was spooled
  5. the fields that were there before are unchanged

Zero-infra (memory bus, ephemeral loopback port). Run: python services/ws1-collectors/test_http_batch_answer.py
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from collectors.http_json_collector import HttpJsonCollector  # noqa: E402
from collectors.spool import BoundedSpool  # noqa: E402

FAILS: list[str] = []
TOKEN = "test-ingest-token-000"
URL = "/v1/ingest?source_type=windows_eventlog"
KEY = "X-Fengarde-Idempotency-Key"
PARTS = ("accepted", "spooled", "skipped", "dropped", "rate_limited")


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class BreakingBus:
    """Takes `room` records, then refuses like a lost connection until `room` is set again."""

    def __init__(self, room):
        self.room = room
        self.ids: list[str] = []

    def produce(self, topic, key, payload):
        if self.room <= 0:
            raise ConnectionError("simulated redis connection refused")
        self.room -= 1
        self.ids.append(payload["meta"]["ingest_id"])


def batch(n, bad=0):
    lines = [json.dumps({"EventID": 4625, "Computer": "WIN-DEV-01", "n": i}) for i in range(n)]
    return "\n".join(lines[:1] + ["not json"] * bad + [""] + lines[1:]).encode()


def post(port, body, key=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("POST", URL, body=body, headers={"Authorization": f"Bearer {TOKEN}", **({KEY: key} if key else {})})
        r = conn.getresponse()
        return r.status, json.loads(r.read())
    finally:
        conn.close()


def answer(bus, *bodies, spool=None, **kw):
    """The answers to `bodies` ((body, key, room to set before it or None) each) from one collector."""
    c = HttpJsonCollector(bus, ingest_token=TOKEN, host="127.0.0.1", port=0, spool=spool, spool_drain_interval_s=3600, **kw)
    c.start()
    try:
        out = []
        for body, key, room in bodies:
            if room is not None:
                bus.room = room
            out.append(post(c.port, body, key))
        return out
    finally:
        c.stop()


def adds_up(what, body, lines):
    check(body.get("received") == lines, f"{what}: received must be the {lines} lines sent, got {body}")
    check(all(isinstance(body.get(p), int) for p in PARTS), f"{what}: every count must be there, got {body}")
    check(sum(body.get(p) or 0 for p in PARTS) == lines, f"{what}: the counts must add up to {lines}, got {body}")


def numbers(body):
    return tuple(body.get(p) for p in PARTS)


def main() -> int:
    # 1. + 5. everything taken: as before, plus the zeros; no note
    [(st, body)] = answer(BreakingBus(99), (batch(3, bad=1), None, None))
    adds_up("all taken", body, 4)
    check(st == 200 and numbers(body) == (3, 0, 1, 0, 0) and "note" not in body, f"all taken: {st} {body}")
    check(len(body["errors"]) == 1 and body["source_type"] == "windows_eventlog" and body["format"] == "ndjson",
          f"the fields from before must stay: {body}")

    with tempfile.TemporaryDirectory() as td:
        # 2. the bus fails after 4 of 10: 200 as before, and the answer names the 6 spooled ones
        spool = BoundedSpool(str(Path(td) / "a.jsonl"), max_bytes=1 << 20)
        [(st, body)] = answer(BreakingBus(4), (batch(10, bad=2), None, None), spool=spool)
        adds_up("bus fails, spool on", body, 12)
        check(st == 200 and numbers(body) == (4, 6, 2, 0, 0), f"bus fails, spool on: {st} {body}")
        check("later delivery" in body.get("note", "") and "do not resend" in body.get("note", ""),
              f"bus fails, spool on: the note must say that nothing needs a resend, got {body}")

        # all spooled: 202 and its note as before
        spool = BoundedSpool(str(Path(td) / "b.jsonl"), max_bytes=1 << 20)
        [(st, body)] = answer(BreakingBus(0), (batch(3), None, None), spool=spool)
        adds_up("all spooled", body, 3)
        check(st == 202 and numbers(body) == (0, 3, 0, 0, 0)
              and body.get("note", "").startswith("accepted for later delivery (bus down)"), f"all spooled: {st} {body}")

        # 4. spooled and rate-limited, nothing on the bus: 429, a 202 would hide the records that were not taken
        for n, key in enumerate((None, "k0")):
            spool = BoundedSpool(str(Path(td) / f"c{n}.jsonl"), max_bytes=1 << 20)
            [(st, body)] = answer(BreakingBus(0), (batch(50), key, None), spool=spool, max_events_per_sec=1)
            adds_up("spooled and rate-limited", body, 50)
            check(st == 429 and body["accepted"] == 0 and body.get("spooled", 0) >= 1 and body.get("rate_limited", 0) >= 1
                  and ("unchanged with the same key" in body.get("note", "")) == bool(key),
                  f"spooled and rate-limited, key={key}: {st} {body}")
            # the bus is back, the spool drains, the whole batch comes again: doubled without a key, not with one
            bus = BreakingBus(99)
            c = HttpJsonCollector(bus, ingest_token=TOKEN, host="127.0.0.1", port=0, spool=spool, spool_drain_interval_s=0.05)
            c.start()
            try:
                st2, _ = post(c.port, batch(50), key)
                t0 = time.time()
                while spool.pending_count() and time.time() - t0 < 5:
                    time.sleep(0.02)
            finally:
                c.stop()
            want = 50 if key else 50 + body["spooled"]
            check(st2 == 200 and len(set(bus.ids)) == want,
                  f"resend after the 429, key={key}: {st2}, {len(set(bus.ids))} ids instead of {want}")

        # dropped, spooled and rate-limited: 503 comes first, as before
        spool = BoundedSpool(str(Path(td) / "e.jsonl"), max_bytes=900)
        [(st, body)] = answer(BreakingBus(0), (batch(50), None, None), spool=spool, max_events_per_sec=10)
        adds_up("dropped, spooled and rate-limited", body, 50)
        check(st == 503 and min(body.get(p, 0) for p in ("spooled", "dropped", "rate_limited")) >= 1
              and "partial accept" in body.get("note", ""), f"dropped, spooled and rate-limited: {st} {body}")

        # on the bus, spooled and rate-limited: 429 as before
        spool = BoundedSpool(str(Path(td) / "f.jsonl"), max_bytes=1 << 20)
        [(st, body)] = answer(BreakingBus(2), (batch(50), None, None), spool=spool, max_events_per_sec=10)
        adds_up("on the bus, spooled and rate-limited", body, 50)
        check(st == 429 and min(body.get(p, 0) for p in ("accepted", "spooled", "rate_limited")) >= 1
              and "partial accept" in body.get("note", ""),
              f"on the bus, spooled and rate-limited: {st} {body}")

        # the spool is full after a few: 503, and the spooled ones are counted as taken
        spool = BoundedSpool(str(Path(td) / "d.jsonl"), max_bytes=900)
        [(st, body)] = answer(BreakingBus(1), (batch(10), None, None), spool=spool)
        adds_up("spool full", body, 10)
        check(st == 503 and body["accepted"] == 1 and body.get("spooled", 0) >= 1 and body.get("dropped", 0) >= 1
              and f"{1 + body.get('spooled', 0)} of 10" in body.get("note", ""), f"spool full: {st} {body}")

    # 3. no spool, 3 of 6 taken, first try without a key: the resend stores the 3 again, with a key or without one
    for key in (None, "k1"):
        bus = BreakingBus(3)
        (st, body), (st2, _) = answer(bus, (batch(6), None, None), (batch(6), key, 99))
        adds_up("503 without a key", body, 6)
        check(st == 503 and numbers(body) == (3, 0, 0, 3, 0) and st2 == 200, f"503 without a key: {st} {body}, then {st2}")
        check(len(set(bus.ids)) == 9, f"6 records, resent with key={key}: 9 ids expected, got {len(set(bus.ids))}")
    note = body.get("note", "")
    check("3 of 6" in note and KEY in note and "again" in note and "first try" in note,
          f"the note must say that any resend doubles the taken records, got {note!r}")
    check("to avoid duplicating" not in note, f"the note must not promise that a key added now helps, got {note!r}")

    # the key was there from the first try: the resend is safe, and the note says so
    bus = BreakingBus(3)
    (st, body), (st2, _) = answer(bus, (batch(6), "k2", None), (batch(6), "k2", 99))
    check(st == 503 and st2 == 200 and len(set(bus.ids)) == 6, f"with a key: {st}, {st2}, {len(set(bus.ids))} ids")
    check("unchanged with the same key" in body.get("note", "") and "again" not in body.get("note", ""), f"with a key: {body}")

    # 429
    for key in (None, "k3"):
        [(st, body)] = answer(BreakingBus(99), (batch(50), key, None), max_events_per_sec=1)
        adds_up("429", body, 50)
        check(st == 429 and body.get("accepted", 0) >= 1 and body.get("rate_limited", 0) >= 1
              and "partial accept" in body.get("note", "")
              and ("unchanged with the same key" in body.get("note", "")) == bool(key), f"429 with key={key}: {st} {body}")

    # nothing taken at all: a resend doubles nothing, no note
    [(st, body)] = answer(BreakingBus(0), (batch(3), None, None))
    adds_up("nothing taken", body, 3)
    check(st == 503 and numbers(body) == (0, 0, 0, 3, 0) and "note" not in body, f"nothing taken: {st} {body}")

    if FAILS:
        for f in FAILS:
            print("[FAIL]", f)
        return 1
    print("[OK] HTTP batch answer: the counts add up to the lines received, spooled lines are named, and the note on a partial "
          "accept says what a resend does")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
