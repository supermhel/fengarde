"""Hardening tests for the HTTP/JSON ingest edge (review findings on PR 142).

Each case reproduces a defect found in review and pins the fix:
  1. a record with absurd nesting or a >4300-digit int is skipped, the batch survives (json-array: clean 400)
  2. Transfer-Encoding: chunked bodies are decoded (and still size-capped)
  3. a partial accept that a client may retry carries a note about the idempotency key
  4. a non-ASCII bearer token gets 401, not a dropped connection
  5. NDJSON splits on \\n only (a raw U+2028 inside a string stays one record)
  6. idle/slow connections cannot exceed the concurrency cap (extra ones get 503 at accept)
  7. extra (plugin) source types are accepted only when configured
  8. request counters stay exact under concurrent requests
  9. Bearer scheme is case-insensitive; query values are decoded once

Zero-infra (memory bus, ephemeral loopback port). Run: python services/ws1-collectors/test_http_json_ingest_hardening.py
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.bus import Bus  # noqa: E402
from collectors.http_json_collector import HttpJsonCollector  # noqa: E402

FAILS: list[str] = []
TOKEN = "test-ingest-token-000"
URL = "/v1/ingest?source_type=windows_eventlog"
REC = {"EventID": 4625, "Computer": "WIN-DEV-01"}


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def start(bus, **kw):
    c = HttpJsonCollector(bus, **{"ingest_token": TOKEN, "host": "127.0.0.1", "port": 0, **kw})
    c.start()
    return c, c.port


def post(port, path, body=b"", headers=None, token=TOKEN, scheme="Bearer"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Authorization": f"{scheme} {token}"} if token is not None else {}
    h.update(headers or {})
    try:
        conn.request("POST", path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        try:
            return r.status, json.loads(data) if data else {}
        except json.JSONDecodeError:
            return r.status, {"_raw": data.decode("utf-8", "replace")}
    finally:
        conn.close()


def raw(port, request: bytes, wait=True) -> bytes:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(request)
    out = b""
    if wait:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    s.close()
    return out


def status_of(resp: bytes) -> int:
    return int(resp.split(b"\r\n", 1)[0].split()[1]) if resp else -1


class BusUpFor:
    """A bus that takes the first ``n`` messages and then is down."""

    def __init__(self, n):
        self.n = n

    def produce(self, topic, key, payload):
        if self.n <= 0:
            raise ConnectionError("bus down (test)")
        self.n -= 1


def status_codes() -> None:
    """Row ingest-http-status-codes: 405, both 403 and which code wins when a request has two faults (the order of the
    table in docs/guides/ingest-http.md, which is compared too)."""
    def ask(port, method, path, *, token=TOKEN, body=b"{}"):
        req = (f"{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n"
               f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
        answer = raw(port, req)
        code, body_text = status_of(answer), answer.partition(b"\r\n\r\n")[2]
        if code not in (200, 501):
            got = json.loads(body_text)
            hint = {404: "not found; POST /v1/ingest", 405: "method not allowed; POST /v1/ingest", 401: "unauthorized"}
            keys = {"error", "errors"} if code == 422 else {"error"}
            check(got.keys() == keys and got["error"] == hint.get(code, got["error"]) != "",
                  f"{method} {path}: {code} with the body {got}")
        return status_of(answer)
    bad_type = "/v1/ingest?source_type=nope"
    text_type = "/v1/ingest?source_type=linux_ssh"
    big, two = b"A" * 500, (json.dumps(REC) + "\n" + json.dumps(REC)).encode()

    c, port = start(Bus(), max_body_bytes=400)
    try:
        for method in ("GET", "PUT", "PATCH", "DELETE"):
            check(ask(port, method, URL) == 405, f"{method} must be 405")
        check(ask(port, "OPTIONS", URL) == 501, "a method outside those is the server's own 501")
        for want, what, got in (
                (405, "wrong path and token", ask(port, "GET", "/x", token="wrong")),
                (404, "wrong token", ask(port, "POST", "/x", token="wrong")),
                (401, "unknown type, body over the cap", ask(port, "POST", bad_type, token="wrong", body=big)),
                (400, "body over the cap", ask(port, "POST", bad_type, body=big)),
                (413, "no usable line", ask(port, "POST", text_type, body=big)),
                (413, "unreadable JSON", ask(port, "POST", URL + "&format=json-array", body=b"[" * 500)),
                (400, "unreadable JSON for a text type", ask(port, "POST", text_type + "&format=json-array", body=b"[")),
                (422, "no usable line", ask(port, "POST", text_type, body=b'{"x": 1}'))):
            check(got == want, f"a request that also has {what} must be {want}, got {got}")
    finally:
        c.stop()

    # 403: the dev switch answers loopback peers only. A real peer cannot be faked here, so the address test is turned.
    from collectors import http_json_collector as hjc
    c, port = start(Bus(), ingest_token=None, dev_loopback=True)
    real = hjc._is_loopback
    try:
        check(post(port, URL, json.dumps(REC).encode(), token=None)[0] == 200, "dev switch: a loopback peer is accepted")
        hjc._is_loopback = lambda ip: False
        for path in (URL, bad_type):
            check(ask(port, "POST", path) == 403, f"dev switch: any other peer is 403 before anything else ({path})")
        check(ask(port, "POST", "/x") == 404, "404 comes before 403")
    finally:
        hjc._is_loopback = real
        c.stop()
    check(not real("192.0.2.1") and not real("::ffff:192.0.2.1") and real("127.0.0.1") and real("::1"), "_is_loopback")

    # outcome of a batch: dropped > rate-limited > all spooled > ok (pull request 428);
    # no record of the text-type batch reaches a dead bus
    from collectors.spool import BoundedSpool
    with tempfile.TemporaryDirectory() as tmp:
        for want, what, bus, kw, path, body in (
                (503, "one accepted, one dropped", BusUpFor(1), {}, URL, two),
                (503, "one spooled, one that no longer fits", BusUpFor(0),
                 {"spool": BoundedSpool(Path(tmp) / "c.jsonl", max_bytes=600)}, URL, two),
                (503, "one dropped, one rate-limited", BusUpFor(0), {"max_events_per_sec": 1}, URL, two),
                (429, "one spooled, one rate-limited", BusUpFor(0),
                 {"max_events_per_sec": 1, "spool": BoundedSpool(Path(tmp) / "a.jsonl")}, URL, two),
                (202, "two spooled", BusUpFor(0), {"spool": BoundedSpool(Path(tmp) / "d.jsonl")}, URL, two),
                (200, "one accepted, one spooled", BusUpFor(1), {"spool": BoundedSpool(Path(tmp) / "b.jsonl")}, URL, two),
                (429, "one accepted, one rate-limited", BusUpFor(9), {"max_events_per_sec": 1}, URL, two),
                (422, "no usable line while the bus is down", BusUpFor(0), {}, text_type, b'{"x": 1}')):
            c, port = start(bus, **kw)
            try:
                got, answer = post(port, path, body)
                keys = {200: {"accepted", "skipped", "errors"}, 202: {"accepted", "spooled", "note"}, 422: {"error", "errors"},
                        429: {"accepted", "rate_limited"}, 503: {"error"}}[want]
                check(got == want and keys <= answer.keys(), f"batch with {what}: {got} {answer}, want {want} with {keys}")
                check("no longer fits" not in what or c.events_spooled == 1, "the small spool must take exactly one record")
            finally:
                c.stop()

    guide = (HERE.parents[1] / "docs" / "guides" / "ingest-http.md").read_text(encoding="utf-8")
    listed = re.findall(r"^\| (\d{3}) \|", guide.split("## Response codes (precedence)")[1].split("\n## ")[0], re.M)
    check(listed == ["405", "404", "401", "403", "400", "413", "422", "503", "429", "202", "200"],
          f"docs/guides/ingest-http.md lists the codes in another order than tested here: {listed}")


def main() -> int:
    # 1. pathological JSON
    bus = Bus()
    c, port = start(bus)
    try:
        good = json.dumps(REC)
        deep = "[" * 200000
        huge = '{"EventID": ' + "9" * 5000 + "}"
        st, body = post(port, URL, f"{good}\n{deep}\n{huge}\n{good}".encode())
        check(st == 200 and body.get("accepted") == 2 and body.get("skipped") == 2,
              f"deep/huge-int lines must be skipped and the batch kept, got {st} {body}")
        st, body = post(port, URL + "&format=json-array", ("[" * 200000).encode())
        check(st == 400, f"json-array with absurd nesting must be a clean 400, got {st}")
        st, body = post(port, URL + "&format=json-array", ("[" + "9" * 5000 + "]").encode())
        check(st == 400, f"json-array with a >4300-digit int must be a clean 400, got {st}")

        # 2. chunked bodies
        payload = (json.dumps(REC) + "\n" + json.dumps(REC)).encode()
        half = len(payload) // 2
        chunked = (f"{half:x}\r\n".encode() + payload[:half] + b"\r\n" +
                   f"{len(payload) - half:x}\r\n".encode() + payload[half:] + b"\r\n0\r\n\r\n")
        req = (f"POST {URL} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}\r\n"
               "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").encode() + chunked
        t0 = time.time()
        resp = raw(port, req)
        check(status_of(resp) == 200 and b'"accepted":2' in resp,
              f"chunked body must decode to 2 records, got {resp[:160]!r}")
        check(time.time() - t0 < 5, "a chunked request must not wait for the socket timeout")
        bad = (f"POST {URL} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}\r\n"
               "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\nabc\r\n0\r\n\r\n").encode()
        check(status_of(raw(port, bad)) == 400, "a malformed chunk size must be a 400")
    finally:
        c.stop()

    c, port = start(Bus(), max_body_bytes=64)
    try:
        big = b"A" * 200
        req = (f"POST {URL} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}\r\n"
               "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").encode() + \
              f"{len(big):x}\r\n".encode() + big + b"\r\n0\r\n\r\n"
        check(status_of(raw(port, req)) == 413, "an oversized chunk must be refused with 413")
    finally:
        c.stop()

    # 3. partial accept note (rate limit after 1 record)
    c, port = start(Bus(), max_events_per_sec=1)
    try:
        body = (json.dumps(REC) + "\n" + json.dumps(REC) + "\n" + json.dumps(REC)).encode()
        st, resp = post(port, URL, body)
        check(st == 429 and resp.get("accepted", 0) >= 1 and "Idempotency-Key" in resp.get("note", ""),
              f"a partial accept must say how to retry safely, got {st} {resp}")
    finally:
        c.stop()

    # 4. non-ASCII token, 9. Bearer case + single decode
    c, port = start(Bus())
    try:
        req = (f"POST {URL} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer caf\xe9\r\n"
               "Content-Length: 0\r\nConnection: close\r\n\r\n").encode("latin-1")
        check(status_of(raw(port, req)) == 401, "a non-ASCII bearer token must get 401, not a dropped connection")
        st, _ = post(port, URL, json.dumps(REC).encode(), scheme="bearer")
        check(st == 200, f"lower-case 'bearer' scheme must be accepted, got {st}")
        st, resp = post(port, "/v1/ingest?source_type=%2577indows_eventlog", json.dumps(REC).encode())
        check(st == 400, f"query values must be decoded once (%2577 -> %77, not 'w'), got {st}")
        st, _ = post(port, "/v1/ingest?source_type=%77indows_eventlog", json.dumps(REC).encode())
        check(st == 200, f"a single percent-encoding must still work, got {st}")

        # 5. U+2028 inside a string
        bus5 = Bus()
    finally:
        c.stop()
    c, port = start(bus5)
    try:
        rec = {"EventID": 4625, "Message": "line one line two\u0085end"}
        st, resp = post(port, URL, (json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
        msgs = bus5.drain("raw.events")
        check(st == 200 and resp.get("accepted") == 1 and resp.get("skipped") == 0 and len(msgs) == 1
              and msgs[0].payload["raw"]["Message"] == rec["Message"],
              f"a raw U+2028/U+0085 inside a JSON string must stay one record, got {st} {resp}")
    finally:
        c.stop()

    # 6. connection cap
    c, port = start(Bus(), max_concurrent=2)
    idle = []
    try:
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", port), timeout=10)
            idle.append(s)
        time.sleep(0.3)
        extra = raw(port, b"")
        check(status_of(extra) == 503, f"a connection over the cap must get 503 at accept, got {extra[:60]!r}")
    finally:
        for s in idle:
            s.close()
        c.stop()

    # 7. extra source types
    c, port = start(Bus(), extra_source_types=("acme_fw",))
    try:
        st, _ = post(port, "/v1/ingest?source_type=acme_fw", json.dumps(REC).encode())
        check(st == 200, f"a configured extra source type must be accepted, got {st}")
    finally:
        c.stop()
    c, port = start(Bus())
    try:
        st, _ = post(port, "/v1/ingest?source_type=acme_fw", json.dumps(REC).encode())
        check(st == 400, f"an unconfigured source type must be 400, got {st}")
    finally:
        c.stop()

    # 8. exact counters under concurrency
    c, port = start(Bus(), max_concurrent=64)
    try:
        def hammer():
            for _ in range(25):
                post(port, URL, b"{}", token="wrong")
        ts = [threading.Thread(target=hammer) for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        check(c.metrics()["http_requests_4xx"] == 200,
              f"200 rejected requests must be counted exactly, got {c.metrics()['http_requests_4xx']}")
    finally:
        c.stop()

    status_codes()

    if FAILS:
        print(f"[FAIL] ws1 HTTP ingest hardening: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws1 HTTP ingest hardening: pathological JSON, chunked bodies, retry note, non-ASCII token, "
          "U+2028 records, connection cap, extra source types, exact counters, Bearer case, single decode")
    return 0


if __name__ == "__main__":
    sys.exit(main())
