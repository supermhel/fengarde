"""ADR-012 amendment S2: per-sender ingest tokens on the HTTP/JSON edge.

  1. the token file format: '<sender_id> <token>' per line, comments/blank lines ignored, malformed = error;
     one sender id on several lines = rotation (each token authenticates as that sender)
  2. a token map that would identify nobody is refused at start (short, shared by two ids, equal to the shared token)
  3. sender tokens alone are enough to start the listener; a request without a valid token is still a 401
  4. only a per-sender token writes meta.sender_auth; the shared token and the dev-loopback mode never do;
     no header can choose it
  5. NEGATIVE CONTROL: with the sender_auth stamp removed from handle_batch, check 4 fails (it is load-bearing)
  6. review M1 (PR #245): a line written in the wrong order is refused, non-ASCII tokens are refused, and NO error
     text ever contains either column of the offending line (a token must never reach the log)
  7. review M2: a file with a UTF-8 byte-order mark loads; a missing file raises OSError; with a sender token file
     configured, a listener that did not start turns the ws1 health worker red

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
TOK_A = "per-sender-token-host-a-0001-abcdef0123456789"
TOK_A2 = "per-sender-token-host-a-0002-rotated-abcdef0123"
TOK_B = "per-sender-token-host-b-0002-abcdef0123456789"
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


def error_text(fn) -> str:
    try:
        fn()
    except ValueError as exc:
        return str(exc)
    return ""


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
    got = parse_sender_tokens("# comment\n\nhost-a  " + TOK_A + "\n  host-b\t" + TOK_B + " \n")
    check(got == {"host-a": (TOK_A,), "host-b": (TOK_B,)}, f"parsed map, got {got}")
    check(raises(lambda: parse_sender_tokens("host-a\n")), "a line without a token is an error")
    check(raises(lambda: parse_sender_tokens("host-a a b\n")), "a line with three fields is an error")
    got = parse_sender_tokens(f"host-a {TOK_A}\nhost-a {TOK_A2}\n")
    check(got == {"host-a": (TOK_A, TOK_A2)}, f"rotation: one sender id on two lines holds both tokens, got {got}")
    check(raises(lambda: validate_sender_tokens({"host-a": [TOK_A, TOK_A]}, None)),
          "the same token listed twice for one sender is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": [f"rot-token-{i:030d}" for i in range(5)]}, None)),
          "more than MAX_TOKENS_PER_SENDER tokens is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": []}, None)), "a sender with no token is refused")

    # 2. maps that identify nobody
    check(raises(lambda: validate_sender_tokens({"host-a": "short"}, None)), "a short token is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": TOK_A, "host-b": TOK_A}, None)),
          "one token registered to two senders is refused")
    check(raises(lambda: validate_sender_tokens({"host-a": SHARED + "-padding-0123456789"}, SHARED + "-padding-0123456789")),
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

    # 6. review M1: swapped lines, non-ASCII tokens, and error texts that never quote a value
    long_id = "plc-line-3-hall-b-cabinet-07"   # 28 chars: a long, guessable sender id
    cases = {
        "swapped line": f"{TOK_A} host-a\n",
        "swapped line with a long id": f"{TOK_A} {long_id}\n",
        "non-ASCII token": "host-a per-sender-token-host-a-\u00e9\u00e9\u00e9\u00e9-0123456789abcdef\n",
        "short token": "host-a short-token\n",
        "three fields": f"host-a {TOK_A} extra\n",
        "bad id": f"bad/id {TOK_A}\n",
    }
    for label, text in cases.items():
        msg = error_text(lambda: parse_sender_tokens(text))
        fields = text.split()
        check(bool(msg), f"M1: {label} is refused")
        check(not any(f in msg for f in fields), f"M1: the error for '{label}' quotes no field value, got {msg!r}")
        check("line 1" in msg, f"M1: the error for '{label}' names the line number, got {msg!r}")
    for label, tokens, shared in (("duplicate token", {"host-a": TOK_A, "host-b": TOK_A}, None),
                                  ("token equals shared", {"host-a": TOK_A}, TOK_A),
                                  ("swapped map entry", {TOK_A: "host-a"}, None)):
        msg = error_text(lambda: validate_sender_tokens(tokens, shared))
        values = [v for kv in tokens.items() for v in kv]
        check(bool(msg) and not any(v in msg for v in values),
              f"M1: validate error for '{label}' is raised and quotes no id or token, got {msg!r}")

    # 7. review M2: BOM file, missing file, health worker
    import os  # noqa: PLC0415
    import tempfile  # noqa: PLC0415
    with tempfile.TemporaryDirectory() as d:
        bom = os.path.join(d, "tokens.txt")
        with open(bom, "w", encoding="utf-8-sig") as fh:      # what PowerShell 5.1 -Encoding utf8 writes
            fh.write(f"host-a {TOK_A}\r\nhost-b {TOK_B}\r\n")
        got = mod.load_sender_tokens(bom)
        check(got == {"host-a": (TOK_A,), "host-b": (TOK_B,)}, f"M2: a BOM + CRLF file loads, got {got}")
        try:
            mod.load_sender_tokens(os.path.join(d, "missing.txt"))
            check(False, "M2: a missing token file must raise")
        except OSError:
            pass
        check(raises(lambda: mod.load_sender_tokens(bom, TOK_A)),
              "M2: load_sender_tokens also refuses a token equal to the shared token (full validation before 'loaded')")
    import importlib  # noqa: PLC0415
    ws1_main = importlib.import_module("main")

    class _Up:
        def is_running(self):
            return True

    _, (_, h_req) = next(iter(ws1_main.build_health_handlers(_Up(), None, None, http_required=True).items()))
    try:
        h_req({})
        check(False, "M2: health must fail when the sender token file is set but HTTP ingest did not start")
    except RuntimeError as exc:
        check("FENGARDE_INGEST_SENDER_TOKENS_FILE" in str(exc), f"M2: the health error names the cause, got {exc}")
    _, (_, h_opt) = next(iter(ws1_main.build_health_handlers(_Up(), None, None).items()))
    try:
        h_opt({})
    except RuntimeError as exc:
        check(False, f"M2: without a sender token file a missing HTTP listener stays optional, got {exc}")

    if FAILS:
        print(f"[FAIL] ws1 per-sender tokens: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws1 per-sender ingest tokens (ADR-012 S2) PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
