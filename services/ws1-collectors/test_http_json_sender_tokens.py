"""ADR-012 amendment S2: per-sender ingest tokens on the HTTP/JSON edge.

  1. the token file format: '<sender_id> <token>' per line, comments/blank lines ignored, malformed = error;
     one sender id on several lines = rotation (each token authenticates as that sender)
  2. a token map that would identify nobody is refused at start (short, shared by two ids, equal to the shared token)
  3. sender tokens alone are enough to start the listener; a request without a valid token is still a 401
  4. only a per-sender token writes meta.sender_auth; the shared token and the dev-loopback mode never do;
     no header can choose it
  5. NEGATIVE CONTROL: with the sender_auth stamp removed from handle_batch, check 4 fails (it is load-bearing)

Zero-infra (memory bus, ephemeral loopback port). Run: python services/ws1-collectors/test_http_json_sender_tokens.py
"""
from __future__ import annotations

import http.client
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.bus import Bus  # noqa: E402
from collectors import http_json_collector as mod  # noqa: E402
from collectors.http_json_collector import HttpJsonCollector, parse_sender_tokens, validate_sender_tokens  # noqa: E402

FAILS: list = []
SHARED = "shared-ingest-token-000"
TOK_A = "per-sender-token-host-a-0001"
TOK_A2 = "per-sender-token-host-a-0002-rotated"
URL = "/v1/ingest?source_type=windows_eventlog"
REC = json.dumps({"EventID": 4625, "Computer": "WIN-DEV-01"})


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def raises(fn) -> bool:
    try:
        fn()
    except ValueError:
        return True
    return False


def post(port, token, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Authorization": f"Bearer {token}"} if token else {}
    h.update(headers or {})
    try:
        conn.request("POST", URL, body=REC.encode(), headers=h)
        r = conn.getresponse()
        r.read()
        return r.status
    finally:
        conn.close()


def metas(bus):
    return [m.payload["meta"] for m in bus.drain("raw.events")]


def main() -> int:
    # 1. file format
    got = parse_sender_tokens("# comment\n\nhost-a  " + TOK_A + "\n  host-b\tper-sender-token-host-b-0002 \n")
    check(got == {"host-a": (TOK_A,), "host-b": ("per-sender-token-host-b-0002",)}, f"parsed map, got {got}")
    check(raises(lambda: parse_sender_tokens("host-a\n")), "a line without a token is an error")
    check(raises(lambda: parse_sender_tokens("host-a a b\n")), "a line with three fields is an error")
    got = parse_sender_tokens(f"host-a {TOK_A}\nhost-a {TOK_A2}\n")
    check(got == {"host-a": (TOK_A, TOK_A2)}, f"rotation: one sender id on two lines holds both tokens, got {got}")
    check(raises(lambda: validate_sender_tokens({"host-a": [TOK_A, TOK_A]}, None)),
          "the same token listed twice for one sender is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": [f"rot-token-{i:010d}" for i in range(5)]}, None)),
          "more than MAX_TOKENS_PER_SENDER tokens is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": []}, None)), "a sender with no token is refused")

    # 2. maps that identify nobody
    check(raises(lambda: validate_sender_tokens({"host-a": "short"}, None)), "a short token is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": TOK_A, "host-b": TOK_A}, None)),
          "one token registered to two senders is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": SHARED + "-padding"}, SHARED + "-padding")),
          "a sender token equal to the shared token is refused")
    check(raises(lambda: validate_sender_tokens({"bad id": TOK_A}, None)), "a malformed sender id is refused")
    check(raises(lambda: HttpJsonCollector(Bus(), ingest_token=None, sender_tokens={"host-a": TOK_A, "x": TOK_A},
                                           host="127.0.0.1", port=0)), "the constructor validates the map")

    # 3 + 4. sender tokens alone; who gets sender_auth
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=None, sender_tokens={"host-a": TOK_A}, host="127.0.0.1", port=0)
    c.start()
    try:
        check(post(c.port, None) == 401, "no token: 401")
        check(post(c.port, SHARED) == 401, "a token that is not registered: 401")
        check(post(c.port, TOK_A[:-1] + "X") == 401, "a near-miss sender token: 401")
        check(post(c.port, TOK_A, {"X-Fengarde-Source": "host-b"}) == 200, "a registered sender token: 200")
        m = metas(bus)
        check(len(m) == 1 and m[0].get("sender_auth") == {"method": "token", "id": "host-a"},
              f"the per-sender token names host-a whatever the source label says, got {m}")
        check(m and m[0].get("source") == "host-b", "the self-label is still recorded, only as a label")
    finally:
        c.stop()

    # rotation: old and new token both authenticate as the SAME sender while both are listed
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=None, sender_tokens={"host-a": (TOK_A, TOK_A2)}, host="127.0.0.1", port=0)
    c.start()
    try:
        check(post(c.port, TOK_A) == 200 and post(c.port, TOK_A2) == 200, "rotation: old and new token accepted")
        m = metas(bus)
        check([x.get("sender_auth") for x in m] == [{"method": "token", "id": "host-a"}] * 2,
              f"rotation: both tokens name host-a, so the sender's keys survive the rollover, got {m}")
    finally:
        c.stop()
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=None, sender_tokens={"host-a": (TOK_A2,)}, host="127.0.0.1", port=0)
    c.start()
    try:
        check(post(c.port, TOK_A) == 401, "rotation: once the old line is removed the old token is a 401")
    finally:
        c.stop()

    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=SHARED, sender_tokens={"host-a": TOK_A}, host="127.0.0.1", port=0)
    c.start()
    try:
        check(post(c.port, SHARED, {"X-Fengarde-Sender-Auth": "host-a"}) == 200, "the shared token still works")
        check(post(c.port, TOK_A) == 200, "a sender token next to the shared token works")
        m = metas(bus)
        check(len(m) == 2 and "sender_auth" not in m[0], f"the shared token never writes sender_auth, got {m[:1]}")
        check(len(m) == 2 and m[1].get("sender_auth") == {"method": "token", "id": "host-a"},
              "the sender token does")
    finally:
        c.stop()

    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=None, dev_loopback=True, host="127.0.0.1", port=0)
    c.start()
    try:
        check(post(c.port, None) == 200, "dev loopback accepts without a token")
        check(all("sender_auth" not in x for x in metas(bus)), "dev loopback never writes sender_auth")
    finally:
        c.stop()

    # 5. negative control: the stamp is load-bearing
    orig = HttpJsonCollector.handle_batch

    def no_stamp(self, *a, **kw):
        kw.pop("sender_id", None)
        return orig(self, *a, **kw)

    HttpJsonCollector.handle_batch = no_stamp
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=None, sender_tokens={"host-a": TOK_A}, host="127.0.0.1", port=0)
    c.start()
    try:
        post(c.port, TOK_A)
        m = metas(bus)
        check(len(m) == 1 and "sender_auth" not in m[0], "NEGATIVE CONTROL: without the stamp no sender_auth appears")
    finally:
        c.stop()
        HttpJsonCollector.handle_batch = orig
    check(mod.SENDER_AUTH_TOKEN == "token", "the stamped method is 'token'")

    if FAILS:
        print(f"[FAIL] ws1 per-sender tokens: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws1 per-sender ingest tokens (ADR-012 S2) PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
