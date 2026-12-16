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
  7. review M2: a file with a UTF-8 byte-order mark loads; a missing file raises OSError
  8. review M2b: the REAL ws1 daemon (subprocess) EXITS with status 2 when a sender token file is configured and the
     listener is refused (swapped line, missing file), and logs no token; with a valid file it stays up and /health
     answers 200 (positive control)
  9. review L4: with an X-Fengarde-Idempotency-Key the authenticated sender is part of ingest_id (a second sender
     with the same key and record gets a different id; the same sender redelivering gets the same id; two identical
     records in one batch get two ids; shared-token ids are unchanged), and under a per-sender token the per-source
     rate bucket is keyed by (sender, label), so one sender cannot drain another's bucket by claiming its label
     (shared-token labels still share, control)
 10. S2 integrity: every per-sender meta carries meta.sender_auth_sig, valid under FENGARDE_SENDER_AUTH_KEY for that
     exact record (the shared token writes none); per-sender tokens without a usable key are refused at construction
     (no key text in the error), and the REAL daemon exits with status 2 instead of starting unsigned; a batch with
     a lone-surrogate record, or a record that cannot be signed, still answers 200 with the other records accepted

Zero-infra (memory bus, ephemeral loopback port). Run: python services/ws1-collectors/test_http_json_sender_tokens.py
"""
from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

KEY = "ws1-test-sender-auth-key-0123456789-abcdef"  # >= 32 characters
os.environ["FENGARDE_SENDER_AUTH_KEY"] = KEY

from shared.bus import Bus  # noqa: E402
from shared import sender_auth  # noqa: E402
from collectors import http_json_collector as mod  # noqa: E402
from collectors import syslog_dispatch  # noqa: E402
from collectors.spool import BoundedSpool  # noqa: E402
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


def run_daemon(tokens_path: str, *, expect_exit: bool, timeout: float = 60.0,
               drop_env: tuple = ()) -> tuple[int | None, str]:
    """Run the real ws1 daemon (main.py) with a sender token file. expect_exit: return its exit code. Otherwise wait
    for /health to answer, return the HTTP status, then stop it. Memory bus, loopback, ephemeral ports."""
    import os  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    import time  # noqa: PLC0415
    from testkit_daemon import LogTail, stop  # noqa: PLC0415
    # PORT=0: the OS picks the health port, read back from the daemon's "serving" log line (concurrent gate runs).
    # FENGARDE_LOG_LEVEL=info: the port is read from an info line, so a quieter level in the caller's shell must not
    # hide it.
    env = {**os.environ, "BUS_BACKEND": "memory", "WS1_SEED_MOCK": "0", "PYTHONUNBUFFERED": "1",
           "FENGARDE_LOG_LEVEL": "info", "FENGARDE_INGEST_SENDER_TOKENS_FILE": tokens_path, "PORT": "0",
           "SYSLOG_UDP_HOST": "127.0.0.1", "SYSLOG_UDP_PORT": "0", "SYSLOG_TCP_HOST": "127.0.0.1",
           "SYSLOG_TCP_PORT": "0", "INGEST_HTTP_HOST": "127.0.0.1", "INGEST_HTTP_PORT": "0"}
    for k in ("FENGARDE_INGEST_TOKEN", "FENGARDE_INGEST_DEV_LOOPBACK", "FENGARDE_PROFILE", *drop_env):
        env.pop(k, None)
    proc = subprocess.Popen([sys.executable, str(HERE / "main.py")], env=env, cwd=str(HERE),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                            errors="replace")
    try:
        if expect_exit:
            try:
                out, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, _ = proc.communicate()
                return None, out
            return proc.returncode, out
        tail = LogTail(proc)
        status = None
        deadline = time.monotonic() + timeout
        port = tail.port("serving", "health_port", timeout=timeout)
        while port is not None and time.monotonic() < deadline and proc.poll() is None:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                conn.request("GET", "/health")
                status = conn.getresponse().status
                conn.close()
                if status == 200:
                    time.sleep(1.0)   # let the 'loaded' line flush
                    break
            except OSError:
                pass
            time.sleep(0.3)
        return status, stop(proc, tail)
    finally:
        if proc.poll() is None:
            proc.kill()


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
    # Whole-value match: a line ending after a valid sender id or token is refused; the plain pair still passes.
    check(validate_sender_tokens({"host-a": TOK_A}, None) == {"host-a": (TOK_A,)}, "a plain id and token pass")
    for end in ("\n", "\r\n", "\r"):
        check(raises(lambda e=end: validate_sender_tokens({"host-a" + e: TOK_A}, None)),
              f"a sender id ending {end!r} is refused")
        check(raises(lambda e=end: validate_sender_tokens({"host-a": TOK_A + e}, None)),
              f"a token ending {end!r} is refused")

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

    setattr(HttpJsonCollector, "handle_batch", no_stamp)  # noqa: B010 (mypy method-assign)
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=None, sender_tokens={"host-a": TOK_A}, host="127.0.0.1", port=0)
    c.start()
    try:
        post(c.port, TOK_A)
        m = metas(bus)
        check(len(m) == 1 and "sender_auth" not in m[0], "NEGATIVE CONTROL: without the stamp no sender_auth appears")
    finally:
        c.stop()
        setattr(HttpJsonCollector, "handle_batch", orig)  # noqa: B010
    check(mod.SENDER_AUTH_TOKEN == "token", "the stamped method is 'token'")

    # 6. review M1: swapped lines, non-ASCII tokens, and error texts that never quote a value
    long_id = "plc-line-3-hall-b-cabinet-07"   # 28 chars: a long, guessable sender id
    cases = {
        "swapped line": f"{TOK_A} host-a\n",
        "swapped line with a long id": f"{TOK_A} {long_id}\n",
        # both columns >= 32 characters: ONLY the id length limit refuses this one (raising MAX_SENDER_ID_LEN to 128
        # would let it through with the token as the sender id), so it pins that limit
        "swapped line with a 32+ char id": f"{TOK_A} plc-line-3-hall-b-cabinet-07-rack-0042\n",
        "id of 32 characters": f"{'a' * 32} {TOK_A}\n",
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

    check(mod.MAX_SENDER_ID_LEN < mod.MIN_SENDER_TOKEN_LEN, "M1: an id can never be long enough to be a token")

    # 7. review M2: BOM file, missing file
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
    # 8. review M2b: the real daemon exits when the configured sender token file refuses the listener
    with tempfile.TemporaryDirectory() as d:
        swapped = os.path.join(d, "swapped.txt")
        with open(swapped, "w", encoding="utf-8") as fh:
            fh.write(f"{TOK_A} host-a\n")
        good = os.path.join(d, "good.txt")
        with open(good, "w", encoding="utf-8") as fh:
            fh.write(f"host-a {TOK_A}\n")
        for label, path in (("swapped line", swapped), ("missing file", os.path.join(d, "missing.txt"))):
            code, out = run_daemon(path, expect_exit=True)
            check(code == 2, f"M2b: ws1 exits with status 2 on a refused sender token file ({label}), got {code}: "
                             f"{out[-600:]}")
            check("FENGARDE_INGEST_SENDER_TOKENS_FILE is set but HTTP/JSON ingest did not start" in out,
                  f"M2b: the exit is logged with its cause ({label})")
            check(TOK_A not in out and "host-a" not in out, f"M2b: the daemon log quotes no token or id ({label})")
        code, out = run_daemon(good, expect_exit=False)
        check(code == 200, f"M2b positive control: with a valid file ws1 stays up and /health is 200, got {code}: "
                           f"{out[-600:]}")
        check("per-sender tokens loaded" in out and TOK_A not in out,
              "M2b positive control: 'loaded' is logged (after validation and start), without the token")

    # 9. review L4: ingest_id and the per-source bucket are per authenticated sender
    def post_idem(port, token, key, source=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        h = {"Authorization": f"Bearer {token}", "X-Fengarde-Idempotency-Key": key}
        if source:
            h["X-Fengarde-Source"] = source
        try:
            conn.request("POST", URL, body=REC.encode(), headers=h)
            r = conn.getresponse()
            r.read()
            return r.status
        finally:
            conn.close()

    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=SHARED + "-padding-0123456789",
                          sender_tokens={"host-a": TOK_A, "host-b": TOK_B}, host="127.0.0.1", port=0)
    c.start()
    try:
        for tok in (TOK_A, TOK_A, TOK_B, SHARED + "-padding-0123456789"):
            post_idem(c.port, tok, "batch-0001", source="host-a")
        ids = [x.get("ingest_id") for x in metas(bus)]
        check(len(ids) == 4 and ids[0] == ids[1], f"L4 positive control: the same sender redelivering gets the same "
                                                  f"ingest_id, got {ids}")
        check(len(ids) == 4 and ids[2] != ids[0], "L4: another sender with the same key, record and label cannot "
                                                  "produce the first sender's ingest_id")
        legacy = mod._deterministic_ingest_id("batch-0001", "0", mod._canonical_json(json.loads(REC)),
                                              "windows_eventlog")
        check(len(ids) == 4 and ids[3] == legacy and ids[3] not in ids[:3],
              "L4: the shared-token id keeps the old formula and differs from every sender-bound id")
        # Review SF2 (PR #272): two byte-identical records in ONE batch under a sender token + key must stay two
        # events (the line ordinal is in the sender digest), and redelivering that batch gives the same two ids.
        def post_twins(port):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request("POST", URL, body=f"{REC}\n{REC}\n".encode(),
                             headers={"Authorization": f"Bearer {TOK_A}", "X-Fengarde-Idempotency-Key": "batch-twins"})
                r = conn.getresponse()
                r.read()
                return r.status
            finally:
                conn.close()

        check(post_twins(c.port) == 200 and post_twins(c.port) == 200, "SF2: the two-record batch is accepted twice")
        tw = [x.get("ingest_id") for x in metas(bus)][len(ids):]  # metas() re-reads the stream: only the new four
        check(len(tw) == 4 and tw[0] != tw[1], f"SF2: two identical records in one batch get two ingest_ids, got {tw}")
        check(len(tw) == 4 and tw[2:] == tw[:2], f"SF2 positive control: redelivering the batch repeats both ids, got {tw}")
    finally:
        c.stop()

    c = HttpJsonCollector(Bus(), ingest_token=SHARED + "-padding-0123456789",
                          sender_tokens={"host-a": TOK_A, "host-b": TOK_B}, host="127.0.0.1", port=0,
                          max_events_per_sec_per_source=1)

    def limited(sender, source="dev-1"):
        rec = [json.loads(REC)]
        return c.handle_batch("windows_eventlog", "ndjson", rec, [], idempotency_key=None, peer_ip="172.21.0.1",
                              source_id=source, sender_id=sender)["rate_limited"]

    check(limited("host-a") == 0, "L4: host-a's first record under label dev-1 passes")
    check(limited("host-a") == 1, "L4 positive control: host-a's bucket for dev-1 is now empty")
    check(limited("host-b") == 0, "L4: host-b claiming the same label dev-1 still has its own bucket")
    check(limited(None) == 0 and limited(None) == 1,
          "L4 control: without a sender token the label alone keys the bucket (shared-token holders share it)")
    check(limited("host-a", source=None) == 0, "L4: host-a without a label has its own per-sender bucket")

    # 10. S2 integrity: ws1 signs sender_auth for the exact record; no key, no per-sender tokens
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=SHARED + "-padding-0123456789",
                          sender_tokens={"host-a": TOK_A}, host="127.0.0.1", port=0)
    c.start()
    try:
        check(post(c.port, TOK_A) == 200 and post(c.port, SHARED + "-padding-0123456789") == 200,
              "integrity setup: per-sender and shared token accepted")
        payloads = [m.payload for m in bus.drain("raw.events")]
    finally:
        c.stop()
    check(len(payloads) == 2, f"integrity setup: two records, got {len(payloads)}")
    if len(payloads) == 2:
        signed_p, shared_p = payloads
        check(sender_auth.verified_sender_auth(KEY.encode(), signed_p) == ("token", "host-a"),
              f"integrity: the per-sender record carries a valid signature, meta={signed_p['meta']}")
        check(sender_auth.verified_sender_auth(b"another-key-that-is-long-enough-0123456", signed_p) is None,
              "integrity: the signature does not verify under another key")
        moved = {**signed_p, "raw": {**signed_p["raw"], "Computer": "WIN-OTHER"}}
        check(sender_auth.verified_sender_auth(KEY.encode(), moved) is None,
              "integrity: the signature does not verify on another record")
        check(sender_auth.SIG_FIELD not in shared_p["meta"] and "sender_auth" not in shared_p["meta"],
              "integrity: the shared token writes neither sender_auth nor a signature")
        # the memory bus already round-trips JSON; the spool writes ensure_ascii=True lines (spool.py), so a
        # non-ASCII record replayed from the spool must still verify
        uni = {**signed_p, "raw": {**signed_p["raw"], "Computer": "WIN-Ü-büro"}}
        uni["meta"] = {**signed_p["meta"], sender_auth.SIG_FIELD: sender_auth.sign(
            KEY.encode(), "token", "host-a", signed_p["meta"], uni["source_type"], uni["raw"])}
        replayed = json.loads(json.dumps(uni, ensure_ascii=True))
        check(sender_auth.verified_sender_auth(KEY.encode(), replayed) == ("token", "host-a"),
              "integrity: a non-ASCII record still verifies after the spool's ensure_ascii JSON round trip")
    # review #283 finding 3: a record holding a lone surrogate (valid JSON in escaped form) is signed like any other,
    # and a record that cannot be signed is skipped on its own: the batch still answers 200 with the rest accepted
    body = "\n".join([json.dumps({"EventID": 1, "Computer": "WIN-A"}), '{"EventID": 2, "Computer": "B\\ud800"}',
                      json.dumps({"EventID": 3, "Computer": "WIN-C"})]).encode()
    real_sign = mod._sender_auth.sign

    def failing_sign(key, method, sid, meta, st, raw):
        if raw.get("EventID") == 3:
            raise ValueError("cannot encode")
        return real_sign(key, method, sid, meta, st, raw)

    for label, patch, want in (("surrogate record", None, (3, 0)), ("signing failure", failing_sign, (2, 1))):
        bus = Bus()
        c = HttpJsonCollector(bus, ingest_token=None, sender_tokens={"host-a": TOK_A}, host="127.0.0.1", port=0)
        if patch is not None:
            mod._sender_auth.sign = patch
        c.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", c.port, timeout=10)
            try:
                conn.request("POST", URL, body=body, headers={"Authorization": f"Bearer {TOK_A}"})
                r = conn.getresponse()
                status, answer = r.status, json.loads(r.read() or b"{}")
            finally:
                conn.close()
            drained = [m.payload for m in bus.drain("raw.events")]
        finally:
            c.stop()
            mod._sender_auth.sign = real_sign
        check(status == 200 and (answer.get("accepted"), answer.get("skipped")) == want,
              f"integrity: {label}: the batch answers 200 with accepted/skipped {want}, drained {status} {answer}")
        check(len(drained) == want[0] and all(sender_auth.verified_sender_auth(KEY.encode(), x) == ("token", "host-a")
                                          for x in drained),
              f"integrity: {label}: every accepted record is on the bus with a valid signature, drained {len(drained)}")
    # re-review R1: a record nested too deep to encode is skipped on its own (RecursionError), the batch goes on
    deep: dict = {"EventID": 9}
    for _ in range(100_000):
        deep = {"a": deep}
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=None, sender_tokens={"host-a": TOK_A}, host="127.0.0.1", port=0)
    deep_out = c.handle_batch("windows_eventlog", "ndjson", [json.loads(REC), deep, json.loads(REC)], [],
                         idempotency_key=None, peer_ip="172.21.0.1", sender_id="host-a")
    deep_got = [m.payload for m in bus.drain("raw.events")]
    check((deep_out["accepted"], deep_out["skipped"]) == (2, 1) and len(deep_got) == 2
          and all(sender_auth.verified_sender_auth(KEY.encode(), x) == ("token", "host-a") for x in deep_got),
          f"integrity: a too-deep record is skipped and the other two are accepted and signed, got {deep_out}")
    # S2 follow-up: the idempotency digest fails closed too. A record too deep to digest is skipped and counted,
    # the rest of the batch goes on (shared token and per-sender token, both with an idempotency key)
    for label, sender in (("shared token", None), ("per-sender token", "host-a")):
        bus = Bus()
        c = HttpJsonCollector(bus, ingest_token=SHARED + "-padding-0123456789", sender_tokens={"host-a": TOK_A},
                              host="127.0.0.1", port=0)
        dig_out = c.handle_batch("windows_eventlog", "ndjson", [json.loads(REC), deep, json.loads(REC)], [],
                                 idempotency_key="batch-0001", peer_ip="172.21.0.1", sender_id=sender)
        kept = [m.payload for m in bus.drain("raw.events")]
        check((dig_out["accepted"], dig_out["skipped"]) == (2, 1) and len(kept) == 2
              and any("cannot be digested" in e for e in dig_out["errors"]),
              f"idempotency digest ({label}): a too-deep record is skipped and counted, the other two accepted, got {dig_out}")
        check(c.events_malformed == 1, f"idempotency digest ({label}): the skip counts as malformed, "
                                       f"got {c.events_malformed}")
        again = c.handle_batch("windows_eventlog", "ndjson", [json.loads(REC), deep, json.loads(REC)], [],
                               idempotency_key="batch-0001", peer_ip="172.21.0.1", sender_id=sender)
        replay = [m.payload["meta"]["ingest_id"] for m in bus.drain("raw.events")][len(kept):]  # drain keeps the stream
        check(again["accepted"] == 2 and replay == [p["meta"]["ingest_id"] for p in kept],
              f"idempotency digest ({label}): a redelivered batch gets the same ingest_ids for the kept records")

    # S2-N1: one per-sender token rotating X-Fengarde-Source labels gets at most MAX_LABELS_PER_SENDER own buckets;
    # further labels share one overflow bucket, so the sender's per-source rate is bounded
    cap = mod.MAX_LABELS_PER_SENDER
    warned: list = []

    class _Log:
        def info(self, *_a, **_k):
            pass

        def warn(self, msg, **fields):
            warned.append((msg, fields))

    c = HttpJsonCollector(Bus(), ingest_token=SHARED + "-padding-0123456789",
                          sender_tokens={"host-a": TOK_A, "host-b": TOK_B}, host="127.0.0.1", port=0,
                          max_events_per_sec_per_source=1, logger=_Log())

    def passes(sender, source):
        return c.handle_batch("windows_eventlog", "ndjson", [json.loads(REC)], [], idempotency_key=None,
                              peer_ip="172.21.0.1", source_id=source, sender_id=sender)["accepted"]

    # the token buckets read a frozen clock here, so no bucket refills while the test runs (no timing dependence)
    real_time = syslog_dispatch.time
    syslog_dispatch.time = types.SimpleNamespace(monotonic=lambda: 1000.0, time=real_time.time)  # type: ignore[assignment]
    try:
        first = sum(passes("host-a", f"dev-{i}") for i in range(cap))
        extra = sum(passes("host-a", f"dev-{i}") for i in range(cap, cap + 30))
        check(first == cap and extra == 1,
              f"S2-N1: {cap} labels get their own bucket, 30 more share one overflow bucket, got {first} + {extra}")
        check(c.metrics()["http_sender_label_overflow"] == 30,
              f"S2-N1: every record routed to the overflow bucket is counted on /metrics, got {c.metrics()}")
        check(len(warned) == 1 and warned[0][1].get("sender") == "host-a" and TOK_A not in repr(warned),
              f"S2-N1: one log line when a sender first reaches the cap, naming the sender and no token, got {warned}")
        # a batch of several records on an overflow label counts every record, not the batch (the bucket is empty
        # here, so all five are rate-limited and still counted). Records skipped before the rate check (a parse
        # error, a non-object, one the digest cannot encode) are never routed to a bucket and are not counted.
        multi = c.handle_batch("windows_eventlog", "ndjson", [json.loads(REC) for _ in range(3)] + ["not-an-object", deep]
                               + [json.loads(REC) for _ in range(2)], ["line 8: not JSON"],
                               idempotency_key="batch-many", peer_ip="172.21.0.1", source_id="dev-many",
                               sender_id="host-a")
        check((multi["rate_limited"], multi["skipped"]) == (5, 3)
              and c.metrics()["http_sender_label_overflow"] == 35,
              f"S2-N1: a batch with 5 good records on an overflow label adds 5 to the counter (skipped records not "
              f"counted), got {multi} {c.metrics()}")
        check(passes("host-b", "dev-x") == 1, "S2-N1: another sender's labels are not affected by host-a's overflow")
        check(c.metrics()["http_sender_label_overflow"] == 35,
              "S2-N1: records on a label with its own bucket are not counted as overflow")
        check(passes("host-a", "dev-0") == 0, "S2-N1 control: a known label keeps its own (now empty) bucket")
        check(sum(passes(None, f"lab-{i}") for i in range(cap + 30)) == cap + 30,
              "S2-N1 control: shared-token labels are not capped (out of scope, unchanged)")
    finally:
        syslog_dispatch.time = real_time  # type: ignore[assignment]

    # A record nested to the deepest depth the parser accepts passes the parse (and the digest), but the event that
    # wraps it cannot be serialised by the bus. That is a bad record: skipped and counted as malformed, the rest of
    # the batch accepted, no bus-down hold (nothing is spooled), with or without an idempotency key.
    lo, hi = 1, 200_000
    while lo < hi:
        mid = (lo + hi + 1) // 2
        try:
            json.loads('{"a":' * mid + "1" + "}" * mid)
            lo = mid
        except RecursionError:
            hi = mid - 1
    deepest = json.loads('{"a":' * lo + "1" + "}" * lo)
    for idem in (None, "batch-deep-01"):
        with tempfile.TemporaryDirectory() as td:
            bus = Bus()
            c = HttpJsonCollector(bus, ingest_token=SHARED + "-padding-0123456789", host="127.0.0.1", port=0,
                                  spool=BoundedSpool(str(Path(td) / "s.jsonl")))
            ser_out = c.handle_batch("windows_eventlog", "ndjson", [json.loads(REC), deepest, json.loads(REC)], [],
                                     idempotency_key=idem, peer_ip="172.21.0.1")
            check((ser_out["accepted"], ser_out["skipped"], ser_out["dropped"], ser_out["spooled"]) == (2, 1, 0, 0)
                  and len(bus.drain("raw.events")) == 2,
                  f"bad payload (depth {lo}, key {idem}): skipped, the other two accepted, nothing spooled, got {ser_out}")
            check(c.events_malformed == 1 and c.events_dropped == 0,
                  f"bad payload (key {idem}): counted as malformed, not dropped, got {c.metrics()}")
            check(c._bus_down_until <= mod.time.monotonic(),
                  f"bad payload (key {idem}): no bus-down hold starts")
            nxt = c.handle_batch("windows_eventlog", "ndjson", [json.loads(REC)], [], idempotency_key=None,
                                 peer_ip="172.21.0.1")
            check(nxt["accepted"] == 1 and nxt["spooled"] == 0,
                  f"bad payload (key {idem}): the next batch goes straight to the bus, got {nxt}")
    os.environ.pop("FENGARDE_SENDER_AUTH_KEY")
    try:
        msg = error_text(lambda: HttpJsonCollector(Bus(), ingest_token=None, sender_tokens={"host-a": TOK_A},
                                                   host="127.0.0.1", port=0))
        check("FENGARDE_SENDER_AUTH_KEY" in msg, f"integrity: per-sender tokens without a key are refused, got {msg!r}")
        msg = error_text(lambda: HttpJsonCollector(Bus(), ingest_token=None, sender_tokens={"host-a": TOK_A},
                                                   host="127.0.0.1", port=0, sender_auth_key="k" * 31))
        check("FENGARDE_SENDER_AUTH_KEY" in msg and "k" * 31 not in msg,
              f"integrity: a key under 32 characters is refused and never quoted, got {msg!r}")
        weak = "abcdefg" * 6  # 42 characters, 7 distinct
        msg = error_text(lambda: HttpJsonCollector(Bus(), ingest_token=None, sender_tokens={"host-a": TOK_A},
                                                   host="127.0.0.1", port=0, sender_auth_key=weak))
        check("FENGARDE_SENDER_AUTH_KEY" in msg and weak not in msg,
              f"integrity: a key with fewer than 8 distinct characters is refused and never quoted, got {msg!r}")
        check(not raises(lambda: HttpJsonCollector(Bus(), ingest_token=SHARED, host="127.0.0.1", port=0)),
              "integrity control: without per-sender tokens no key is needed")
    finally:
        os.environ["FENGARDE_SENDER_AUTH_KEY"] = KEY
    with tempfile.TemporaryDirectory() as d:
        good = os.path.join(d, "good.txt")
        with open(good, "w", encoding="utf-8") as fh:
            fh.write(f"host-a {TOK_A}\n")
        code, out = run_daemon(good, expect_exit=True, drop_env=("FENGARDE_SENDER_AUTH_KEY",))
        check(code == 2, f"integrity: the real daemon exits with status 2 without a key, got {code}: {out[-600:]}")
        check("FENGARDE_SENDER_AUTH_KEY" in out and TOK_A not in out,
              "integrity: the exit names the missing key and quotes no token")

    if FAILS:
        print(f"[FAIL] ws1 per-sender tokens: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws1 per-sender ingest tokens (ADR-012 S2) PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
