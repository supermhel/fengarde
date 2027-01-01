"""WS-6: the console's login session on the inventory API (roadmap C11, ADR-014), over real HTTP.

WS-3 is a stub here that can answer anything, also wrongly, slowly or not at all; tools/test_shared_login.py runs
WS-6 against the real WS-3.

Run: python services/ws6-inventory/test_session_roles.py
"""
from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import app as ws6  # noqa: E402
import session_access  # noqa: E402

FAILS: list[str] = []
MAC_A, MAC_B = "AA:00:00:00:00:01", "BB:00:00:00:00:02"
AT = "2026-01-01T00:00:00+00:00"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


NOT_LOGGED_IN = (401, {"error": "not logged in"})
RBAC_OFF = (404, {"error": "no such path"})


class FakeWs3:
    """GET /auth/me: an identity per token. `answer` replaces every answer: (status, JSON value), raw bytes for the
    socket, or a function of the socket."""

    def __init__(self):
        self.users: dict[str, dict] = {}
        self.answer = None
        self.seen: list[tuple[str, str, dict]] = []     # (method, path, headers) of every request
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                outer.seen.append((self.command, self.path, dict(self.headers)))
                answer = outer.answer
                if callable(answer):
                    return answer(self.connection)
                if isinstance(answer, bytes):
                    return self.connection.sendall(answer)
                if answer is None:
                    token = (self.headers.get("Cookie") or "").partition("fengarde_session=")[2]
                    answer = (200, outer.users[token]) if token in outer.users else NOT_LOGGED_IN
                body = json.dumps(answer[1]).encode()
                self.send_response(answer[0])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.srv.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Service:
    """A fresh WS-6 with one device each for acme and globex, and one key each."""

    def __init__(self, keys: bool = True):
        ws6.STORE = ws6.InventoryStore(":memory:")
        ws6.KEYSTORE = ws6.TenantKeyStore(":memory:")
        ws6._AUTH_WAS_ENABLED = False
        ws6._auth_fail_by_ip.clear()
        self.ws3 = FakeWs3()
        ws6.LOGINS = session_access.LoginService(self.ws3.url)
        for tenant, mac, ip in (("acme", MAC_A, "10.0.0.1"), ("globex", MAC_B, "10.0.0.2")):
            ws6.STORE.upsert({"mac": mac, "ip": ip, "seen_at": AT, "hostname": f"host-{tenant}", "tenant_id": tenant})
            if keys:
                ws6.KEYSTORE.provision(tenant, f"{tenant}-key")
        if keys:
            ws6.KEYSTORE.provision("acme", "acme-ro-key", scope="read_only")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), ws6.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()
        self.ws3.close()
        ws6.LOGINS = None

    def login(self, role: str, tenant: str, **more) -> dict:
        token = f"tok-{len(self.ws3.users)}"
        self.ws3.users[token] = {"username": f"{role}-{tenant}", "role": role, "tenant_id": tenant,
                                 "csrf_token": f"csrf-{token}", "mfa_setup_required": False, "mfa_active": False, **more}
        return {"Cookie": f"fengarde_session={token}", "X-CSRF-Token": f"csrf-{token}"}

    def call(self, path: str, headers: dict | None = None, body: dict | None = None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}", headers=headers or {},
                                     data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())


@contextlib.contextmanager
def right(name: str, role: str):
    """The rights table with another smallest role, to test the customer rule apart from the role rule."""
    old = session_access.RIGHTS[name]
    session_access.RIGHTS[name] = role
    try:
        yield
    finally:
        session_access.RIGHTS[name] = old


def device(mac: str, **more) -> dict:
    return {"mac": mac, "ip": "10.0.0.9", "seen_at": "2026-01-02T00:00:00+00:00", **more}


def stored(tenant: str) -> list[str]:
    return sorted(a["mac"] for a in ws6.STORE.list(tenant_id=tenant))


def test_reads_stay_in_the_customer():
    with Service() as s:
        for role in ("read_only", "analyst"):
            me = s.login(role, "acme")
            for wish in ("", "?tenant_id=acme", "?tenant_id=globex", "?tenant_id=nobody", "?tenant_id=NOT%20AN%20ID"):
                code, body = s.call("/assets" + wish, me)
                check(code == 200 and [a["mac"] for a in body] == [MAC_A], f"{role} GET /assets{wish}: {code} {body}")
            for wish in ("", "?tenant_id=globex"):
                check(s.call(f"/assets/{MAC_A}{wish}", me)[0] == 200, f"{role} own device{wish} must be 200")
                code, body = s.call(f"/assets/{MAC_B}{wish}", me)
                check((code, body) == (404, {"error": "not found"}), f"{role} foreign device{wish}: {code} {body}")
            foreign, missing = s.call(f"/assets/{MAC_B}", me), s.call("/assets/CC:00:00:00:00:03", me)
            check(foreign == missing, f"a foreign device must look like a missing one: {foreign} {missing}")
            check(s.call("/assets/not-a-mac", me)[0] == 404, f"{role} a wrong id must be 404")
            at = "at=2026-01-01T00:00:00%2B00:00"
            check(s.call(f"/assets/resolve?ip=10.0.0.1&{at}", me)[0] == 200, f"{role} resolve own ip")
            for wish in ("", "&tenant_id=globex"):
                check(s.call(f"/assets/resolve?ip=10.0.0.2&{at}{wish}", me)[0] == 404, f"{role} resolve foreign ip{wish}")
            code, body = s.call("/keys?tenant_id=globex", me)
            check(code == 200 and {k["tenant_id"] for k in body["keys"]} == {"acme"}, f"{role} /keys: {code} {body}")


def test_admin_reads_every_customer():
    with Service() as s:
        me = s.login("admin", "acme")
        check([a["mac"] for a in s.call("/assets", me)[1]] == [MAC_A], "admin without a wish: the own customer")
        check([a["mac"] for a in s.call("/assets?tenant_id=globex", me)[1]] == [MAC_B], "admin names a customer")
        check(s.call("/assets?tenant_id=NOT%20AN%20ID", me)[0] == 400, "admin with a malformed customer: 400")
        check({k["tenant_id"] for k in s.call("/keys", me)[1]["keys"]} == {"acme", "globex"}, "admin sees every key's data")


def test_writes_need_the_right():
    with Service() as s:
        for role in ("read_only", "analyst"):
            for tenant in ({}, {"tenant_id": "acme"}, {"tenant_id": "globex"}):
                code, _ = s.call("/assets/upsert", s.login(role, "acme"), device("CC:00:00:00:00:03", **tenant))
                check(code == 403, f"{role} write {tenant} must be 403, got {code}")
        check(stored("acme") == [MAC_A] and stored("globex") == [MAC_B], "a refused write must store nothing")
        admin = s.login("admin", "acme")
        code, body = s.call("/assets/upsert", admin, device("CC:00:00:00:00:03"))
        check(code == 200 and body["tenant_id"] == "acme", f"admin write without a customer: {code} {body}")
        code, body = s.call("/assets/upsert", admin, device("CC:00:00:00:00:04", tenant_id="globex"))
        check(code == 200 and body["tenant_id"] == "globex", f"admin write for a customer: {code} {body}")
        check(s.call("/assets/upsert", admin, device("CC:00:00:00:00:05", tenant_id="Not An Id"))[0] == 400,
              "admin write with a malformed customer: 400")
        check(s.call("/assets/upsert", admin, device("not-a-mac"))[0] == 400, "admin write with a wrong id: 400")


def test_device_and_customer_are_two_rights():
    """The table can give analysts the device right without giving them another customer's devices."""
    with Service() as s, right(session_access.CHANGE_DEVICE, "analyst"):
        me = s.login("analyst", "acme")
        for tenant in ({}, {"tenant_id": ""}, {"tenant_id": None}, {"tenant_id": "acme"}):
            code, body = s.call("/assets/upsert", me, device("CC:00:00:00:00:03", **tenant))
            check(code == 200 and body["tenant_id"] == "acme", f"analyst own write {tenant}: {code} {body}")
        for wish in ("globex", "nobody", "NOT AN ID", 5, ["globex"]):
            code, _ = s.call("/assets/upsert", me, device("CC:00:00:00:00:04", tenant_id=wish))
            check(code == 403, f"analyst write for {wish!r} must be 403, got {code}")
        # the same device id at the other customer: the own record changes, the other one does not
        s.call("/assets/upsert", me, device(MAC_B, hostname="mine"))
        check(ws6.STORE.get(MAC_B, tenant_id="globex")["hostname"] == "host-globex", "the other customer's record changed")
        with right(session_access.CHANGE_CUSTOMER, "analyst"):
            code, _ = s.call("/assets/upsert", me, device("CC:00:00:00:00:04", tenant_id="globex"))
            check(code == 403, f"the customer rule must hold whatever the table says, got {code}")
        check(s.call("/assets/upsert", s.login("read_only", "acme"), device(MAC_A))[0] == 403, "read_only still may not write")
        check("CC:00:00:00:00:04" not in stored("globex"), "a refused write must store nothing")


def test_writes_need_the_csrf_token():
    with Service() as s:
        me, other = s.login("admin", "acme"), s.login("admin", "acme")
        for label, token in (("no", None), ("an empty", ""), ("a wrong", "x"), ("another session's", other["X-CSRF-Token"]),
                             ("a non-ASCII", "\u00e9")):
            headers = {"Cookie": me["Cookie"], **({} if token is None else {"X-CSRF-Token": token})}
            code, _ = s.call("/assets/upsert", headers, device("CC:00:00:00:00:03"))
            check(code == 403, f"write with {label} CSRF token must be 403, got {code}")
        check(stored("acme") == [MAC_A], "a refused write must store nothing")


ROUTES = (("/assets", None), (f"/assets/{MAC_A}", None), ("/keys", None),
          ("/assets/resolve?ip=10.0.0.1&at=2026-01-01", None), ("/assets/upsert", device(MAC_A)))


def test_no_valid_session_no_access():
    for keys in (True, False):      # False: the empty keystore that means "open" while there are no users
        with Service(keys=keys) as s:
            real = s.login("admin", "acme")
            for label, headers in (("no credential", {}), ("unknown token", {"Cookie": "fengarde_session=nope"}),
                                   ("other cookie", {"Cookie": "a=b"}), ("unreadable cookie", {"Cookie": "fengarde_session"}),
                                   ("a wrong key beside a session", {**real, "X-Api-Key": "wrong"})):
                for path, body in ROUTES:
                    code, _ = s.call(path, headers, body)
                    check(code in (401, 429), f"keys={keys} {label} on {path} must be refused, got {code}")


def test_blocked_on_the_next_request():
    with Service() as s:
        ana = s.login("analyst", "acme")
        for _ in range(3):
            check(s.call("/assets", ana)[0] == 200, "setup: the session works")
        check(len(s.ws3.seen) == 3, f"every request must ask WS-3, no cache: {len(s.ws3.seen)} of 3")
        s.ws3.users["tok-0"]["tenant_id"] = "globex"
        check([a["mac"] for a in s.call("/assets", ana)[1]] == [MAC_B], "a new customer counts at once")
        del s.ws3.users["tok-0"]
        check(s.call("/assets", ana)[0] == 401, "a blocked account must be refused on the next request")


NEW = "CC:00:00:00:00:03"


def late_write(s: Service, headers: dict, change, label: str, want: int, customer: str | None, **more):
    """One write whose body is complete only after `change`, which runs when WS-6 has let the headers in."""
    let_in, route = threading.Event(), ws6.Handler._route_post

    def reading(self, *args):
        let_in.set()
        return route(self, *args)

    body = json.dumps(device(NEW, **more)).encode()
    conn = http.client.HTTPConnection("127.0.0.1", s.srv.server_address[1], timeout=10)
    failed = ws6.auth_fail_total()
    with mock.patch.object(ws6.Handler, "_route_post", reading), contextlib.closing(conn):
        conn.putrequest("POST", "/assets/upsert")
        for name, value in {**headers, "Content-Length": str(len(body))}.items():
            conn.putheader(name, value)
        conn.endheaders(body[:10])
        check(let_in.wait(5), f"{label}: setup, the headers are let in before the body is there")
        change()
        conn.send(body[10:])
        got = conn.getresponse().status
    check(got == want, f"{label} while the body arrives: {got}, not {want}")
    where = [t for t in ("acme", "globex", "default") if NEW in stored(t)]
    check(where == ([customer] if customer else []), f"{label}: stored for {where}, not {customer}")
    counted = ws6.auth_fail_total() - failed
    valid = "customer" in label and "revoked" not in label or "RBAC" in label   # refused, but not a failed login
    check(counted == (want == 401 and not valid), f"{label}: counted {counted} times as a failed login")


def test_a_login_counts_when_the_body_is_there():
    """The body can arrive long after the headers, so what WS-3 says after its last byte decides about the write."""
    for keys in (True, False):
        for label, change, want, customer in (
                ("nothing changed", lambda ws3, me: None, 200, "acme"),
                ("blocked", lambda ws3, me: ws3.users.clear(), 401, None),
                ("now an analyst", lambda ws3, me: me.update(role="analyst"), 403, None),
                ("another CSRF token", lambda ws3, me: me.update(csrf_token="new"), 403, None),
                ("enrolment demanded", lambda ws3, me: me.update(mfa_setup_required=True), 403, None),
                ("moved to another customer", lambda ws3, me: me.update(tenant_id="globex"), 401, None),
                ("WS-3 fails", lambda ws3, me: setattr(ws3, "answer", (500, {})), 503, None)):
            with Service(keys=keys) as s:
                headers = s.login("admin", "acme")
                late_write(s, headers, lambda: change(s.ws3, s.ws3.users["tok-0"]), f"keys={keys} {label}", want, customer)
        with Service(keys=keys) as s:   # with keys the missing key is a failed login, without there is none to fail
            late_write(s, s.login("admin", "acme"), lambda: setattr(s.ws3, "answer", RBAC_OFF),
                       "WS-3 has no users any more" + ("" if keys else " (RBAC off, no keys)"), 401, None)


def test_a_key_counts_when_the_body_is_there():
    """The same for an API key: still valid, still allowed to write, still of the same customer."""
    def revoke():
        for row in ws6.KEYSTORE.list_keys():
            ws6.KEYSTORE.revoke(row["key_id"])

    def again(tenant: str, scope: str = "read_write"):
        revoke()
        ws6.KEYSTORE.provision(tenant, "the-key", scope=scope)

    key = {"X-Api-Key": "the-key"}
    for label, before, change, want, customer, more in (
            ("nothing changed", "acme", lambda: None, 200, "acme", {}),
            ("key revoked", "acme", revoke, 401, None, {}),
            ("key now read-only", "acme", lambda: again("acme", "read_only"), 403, None, {}),
            ("key now of another customer", "acme", lambda: again("globex"), 401, None, {}),
            ("key for all, unchanged", "*", lambda: None, 200, "globex", {"tenant_id": "globex"}),
            ("key for all, revoked", "*", revoke, 401, None, {"tenant_id": "globex"}),
            ("key for all, now of one customer", "*", lambda: again("acme"), 401, None, {"tenant_id": "globex"}),
            ("key of one customer, now for all", "acme", lambda: again("*"), 401, None, {"tenant_id": "globex"})):
        for logins in (True, False):
            with Service(keys=False) as s:
                ws6.KEYSTORE.provision(before, "the-key")
                if not logins:
                    ws6.LOGINS = None
                late_write(s, key, change, f"logins={logins} {label}", want, customer, **more)


def test_the_open_demo_counts_when_the_body_is_there():
    """No key and no users: open, until the first key or the first users exist."""
    for logins in (True, False):
        for label, change, want, customer in (
                ("still open", lambda s: None, 200, "acme"),
                ("the first key exists", lambda s: ws6.KEYSTORE.provision("acme", "first"), 401, None),
                *((("users exist", lambda s: setattr(s.ws3, "answer", None), 401, None),) if logins else ())):
            with Service(keys=False) as s:
                s.ws3.answer = RBAC_OFF
                if not logins:
                    ws6.LOGINS = None
                late_write(s, {}, lambda: change(s), f"open demo, logins={logins} {label}", want, customer, tenant_id="acme")


def while_the_store_is_busy(s: Service, asked: int, path: str, headers: dict, body: dict | None, change):
    """The answer to a request that waits for the store longer than an answer about the caller counts."""
    got: list = []
    with mock.patch.object(ws6, "MAX_ANSWER_AGE_S", 0.2, create=True):
        with ws6.STORE.write_lock:
            t = threading.Thread(target=lambda: got.append(s.call(path, headers, body)))
            t.start()
            end = time.monotonic() + 5
            while len(s.ws3.seen) < asked and time.monotonic() < end:
                time.sleep(0.01)
            time.sleep(0.1)     # past the check, now at the store
            change()
            time.sleep(0.4)
        t.join(10)
    return got[0]


def test_no_old_answer_after_a_wait_for_the_store():
    """What WS-3 or the key list said counts for MAX_ANSWER_AGE_S; whoever waited longer is asked about again."""
    def revoke():
        for row in ws6.KEYSTORE.list_keys():
            ws6.KEYSTORE.revoke(row["key_id"])

    for label, by_key, change, want in (("nothing changed", False, lambda s: None, 200),
                                        ("blocked", False, lambda s: s.ws3.users.clear(), 401),
                                        ("key, nothing changed", True, lambda s: None, 200),
                                        ("key revoked", True, lambda s: revoke(), 401)):
        with Service() as s:
            headers = {"X-Api-Key": "acme-key"} if by_key else s.login("admin", "acme")
            code, _ = while_the_store_is_busy(s, 0 if by_key else 2, "/assets/upsert", headers, device(NEW),
                                              lambda c=change, s=s: c(s))
            check(code == want, f"{label} while the write waits for the store: {code}, not {want}")
            check((NEW in stored("acme")) == (want == 200), f"{label}: stored {stored('acme')}")
    with Service() as s:
        code, body = while_the_store_is_busy(s, 1, "/assets", s.login("analyst", "acme"), None, s.ws3.users.clear)
        check(code == 503 and isinstance(body, dict), f"a read that waited too long: {code} {body}")
        check(s.call("/assets", s.login("analyst", "acme"))[0] == 200, "the next read works")


def test_a_key_revoked_while_its_lookup_waits():
    """The lookup of a key waits for the store a second time (last use): that wait counts into the age of the answer."""
    for label, change, want in (("nothing changed", lambda key_id: None, 200),
                                ("revoked", lambda key_id: ws6.KEYSTORE.revoke(key_id), 401)):
        with Service() as s:
            touch, calls = ws6.KEYSTORE._touch_last_used, []

            def busy(key_id, touch=touch, calls=calls, change=change):
                calls.append(key_id)
                if len(calls) == 2:     # the check after the body: the key was found valid, now the store is busy
                    change(key_id)
                    time.sleep(0.4)
                touch(key_id)

            with mock.patch.object(ws6, "MAX_ANSWER_AGE_S", 0.2), mock.patch.object(ws6.KEYSTORE, "_touch_last_used", busy):
                code, _ = s.call("/assets/upsert", {"X-Api-Key": "acme-key"}, device(NEW))
            check(code == want, f"key, {label}: {code}, not {want}")
            check((NEW in stored("acme")) == (want == 200), f"key, {label}: stored {stored('acme')}")


def test_the_clock_starts_with_the_question():
    """The time WS-3 takes to answer is part of the answer's age: the session may have ended right after WS-3 looked."""
    with Service() as s:
        me, answer = s.login("admin", "acme"), (200, s.ws3.users["tok-0"])
        rbac_off = (404, json.dumps(RBAC_OFF[1]))

        def slowly(status: int, text: str):
            def send(conn):
                time.sleep(0.4)
                conn.sendall(b"HTTP/1.0 %d X\r\nContent-Length: %d\r\n\r\n%s" % (status, len(text), text.encode()))
            return send

        with mock.patch.object(ws6, "MAX_ANSWER_AGE_S", 0.2):
            s.ws3.answer = slowly(answer[0], json.dumps(answer[1]))
            check(s.call("/assets", me)[0] == 503, "a read on an answer that is too old when it arrives")
            check(s.call("/assets/upsert", me, device(NEW))[0] == 503, "a write on one")
            ws6.KEYSTORE = ws6.TenantKeyStore(":memory:")
            ws6._AUTH_WAS_ENABLED = False
            s.ws3.answer = slowly(*rbac_off)
            check(s.call("/assets/upsert", {}, device(NEW, tenant_id="acme"))[0] == 503, "the open demo's write on one")
        check(NEW not in stored("acme"), "nothing is stored on an old answer")


def test_a_key_never_writes_for_another_customer():
    """Refused, not stored under the key's own customer: the sender would take the 200 for the customer it named."""
    with Service() as s:
        ws6.KEYSTORE.provision("default", "shared-key")
        ws6.KEYSTORE.provision("*", "all-key")
        for key, tenant, want, customer in (("shared-key", "acme", 403, None), ("acme-key", "globex", 403, None),
                                            ("acme-key", 5, 403, None),
                                            ("shared-key", None, 200, "default"), ("acme-key", "", 200, "acme"),
                                            ("acme-key", "acme", 200, "acme"), ("all-key", "globex", 200, "globex")):
            ws6.STORE = ws6.InventoryStore(":memory:")
            code, body = s.call("/assets/upsert", {"X-Api-Key": key}, device(NEW, tenant_id=tenant))
            where = [t for t in ("acme", "globex", "default") if NEW in stored(t)]
            check(code == want and where == ([customer] if customer else []),
                  f"{key} for {tenant!r}: {code} {body}, stored for {where}")
            check(code != 403 or body["error"] == ws6.OTHER_CUSTOMER["error"], f"the refusal names the reason: {body}")


def test_one_request_counts_once():
    """The limit for failed logins sees one request, whether it fails at its headers or after its body."""
    with Service() as s:
        failed = ws6.auth_fail_total()
        for headers in ({"X-Api-Key": "wrong"}, {}, {"Cookie": "fengarde_session=nope"}):
            check(s.call("/assets/upsert", headers, device(NEW))[0] == 401, f"setup: {headers} is refused")
        check(ws6.auth_fail_total() - failed == 3, f"3 failed requests counted {ws6.auth_fail_total() - failed} times")
        check(s.call("/assets/upsert", {"X-Api-Key": "acme-key"}, device(NEW))[0] == 200, "setup: a good key")
        check(ws6.auth_fail_total() - failed == 3, "a good request must not count")


def drip(head: bytes, piece: bytes):
    """Sends `head`, then `piece` every 0.1 s: each read is quick, the whole answer never ends."""
    def run(sock):
        with contextlib.suppress(OSError):
            sock.sendall(head)
            for _ in range(100):
                sock.sendall(piece)
                time.sleep(0.1)
    return run


def test_any_other_answer_means_no_access():
    good = {"username": "x", "role": "admin", "tenant_id": "acme", "csrf_token": "csrf-tok-0", "mfa_setup_required": False}
    other_paths: list = []

    class Elsewhere(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            other_paths.append(dict(self.headers))
            body = json.dumps(good).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    elsewhere = ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)
    threading.Thread(target=elsewhere.serve_forever, daemon=True).start()
    ok = b"HTTP/1.0 200 OK\r\n"
    text = json.dumps(good).encode()
    redirect = b"HTTP/1.0 %d X\r\nLocation: http://127.0.0.1:%d/auth/me\r\nContent-Length: 0\r\n\r\n"
    wrong = {
        "500": (500, good), "502": (502, good), "503": (503, {}), "403": (403, good), "429": (429, {}), "204": (204, good),
        "404 that is not WS-3's": (404, {"error": "nope"}), "404 without JSON": b"HTTP/1.0 404 X\r\n\r\nno such path",
        "301": redirect % (301, elsewhere.server_address[1]), "302": redirect % (302, elsewhere.server_address[1]),
        "307": redirect % (307, elsewhere.server_address[1]),
        "HTML": ok + b"Content-Type: text/html\r\n\r\n<html>login</html>", "empty": ok + b"\r\n", "cut off": ok + b"\r\n" + text[:-9],
        "not HTTP": b"\x00\x01garbage\r\n\r\n", "no answer": lambda sock: None, "list": (200, [good]), "null": (200, None),
        "string": (200, "admin"), "too long": (200, {**good, "x": "y" * 20_000}),
        # a whole identity first: only the limits on size and time tell these from a good answer
        "identity, then 20 kB": ok + b"\r\n" + text + b" " * 20_000, "identity, then no end": drip(ok + b"\r\n" + text, b" "),
        "identity, cut before its stated end": ok + b"Content-Length: %d\r\n\r\n" % (len(text) + 1) + text,
        "deeply nested": ok + b"\r\n" + b"[" * 16_000,
        "slow": lambda sock: time.sleep(3), "trickling body": drip(ok + b"\r\n", b" "), "trickling header": drip(ok, b"X: y\r\n"),
        "unknown role": (200, {**good, "role": "superuser"}), "malformed customer": (200, {**good, "tenant_id": "Not An Id"}),
        "MFA flag as text": (200, {**good, "mfa_setup_required": "false"}),
        **{f"no {k}": (200, {n: v for n, v in good.items() if n != k}) for k in good},
        **{f"empty {k}": (200, {**good, k: ""}) for k in good}, **{f"null {k}": (200, {**good, k: None}) for k in good},
        **{f"{k} as list": (200, {**good, k: ["admin"]}) for k in good}}
    before = session_access.TIMEOUT_S
    session_access.TIMEOUT_S = 0.4
    try:
        for keys in (True, False):
            with Service(keys=keys) as s:
                me = s.login("admin", "acme")
                s.ws3.answer = (200, good)
                check(s.call("/assets", me)[0] == 200, "setup: the good answer works")
                for label, answer in wrong.items():
                    s.ws3.answer = answer
                    for path, body in (ROUTES[0], ROUTES[-1]):
                        begin = time.monotonic()
                        got = s.call(path, me, body)
                        check(got == (503, session_access.UNAVAILABLE), f"keys={keys} {label} on {path}: {got}")
                        check(time.monotonic() - begin < 1.5, f"{label}: took {time.monotonic() - begin:.1f} s")
                    if not keys:
                        check(s.call("/assets")[0] == 503, f"{label}, no credential, no keys: must not count as the open demo")
                s.ws3.answer = None
                check(s.call("/assets", me)[0] == 200, "the session works again once WS-3 answers")
                s.ws3.close()
                for path, body in ROUTES:
                    check(s.call(path, me, body)[0] == 503, f"WS-3 down, {path}")
                if keys:
                    check(s.call("/assets", {"X-Api-Key": "acme-key"})[0] == 200, "an API key does not need WS-3")
                    check(s.call("/assets")[0] == 401, "no credential, WS-3 down: 401")
                else:
                    check(s.call("/assets")[0] == 503, "no credential, no keys, WS-3 down: not open")
                s.ws3 = FakeWs3()   # for __exit__
    finally:
        session_access.TIMEOUT_S = before
        elsewhere.shutdown()
        elsewhere.server_close()
    check(not other_paths, f"a redirect must not be followed, least of all with the cookie: {other_paths}")


def test_the_cookie_goes_to_ws3_only():
    """One fixed request, nothing of the caller's but the session cookie, no proxy, no log line with it."""
    saved = {k: os.environ.get(k) for k in ("http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")}
    out, real_out = io.StringIO(), sys.stdout
    try:
        with Service() as s:
            me = s.login("admin", "acme")
            os.environ.update(http_proxy="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9", no_proxy="", NO_PROXY="")
            direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            sys.stdout = out
            for answer in (None, (500, {}), NOT_LOGGED_IN, b"tok-0 fengarde_session=tok-0\r\n\r\n"):
                s.ws3.answer = answer
                for path, body in (("/assets?tenant_id=acme", None), ("/assets/upsert", device(MAC_A))):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{s.srv.server_address[1]}{path}", data=body and json.dumps(body).encode(),
                        headers={**me, "Cookie": f"other=secret; {me['Cookie']}", "X-Forwarded-Host": "evil", "Authorization": "x"})
                    with contextlib.suppress(urllib.error.HTTPError):
                        direct.open(req, timeout=10).close()
            sys.stdout = real_out
            # 4 answers x 2 routes, and the one write that is let in asks again once its body is there
            check(len(s.ws3.seen) == 9, f"the proxy variables must not count: {len(s.ws3.seen)} of 9 requests at WS-3")
            for method, path, headers in s.ws3.seen:
                names = {k.lower() for k in headers}
                check((method, path) == ("GET", "/auth/me"), f"one fixed request: {method} {path}")
                check(headers.get("Cookie") == "fengarde_session=tok-0", f"the session cookie alone: {headers.get('Cookie')}")
                check(names == {"host", "accept", "accept-encoding", "cookie"}, f"nothing else of the caller's: {names}")
            log = out.getvalue()
            check("login check at WS-3 failed" in log and "tok-0" not in log and "secret" not in log, f"the log: {log[-300:]}")
    finally:
        sys.stdout = real_out
        for k, v in saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v


def test_ws3_without_users():
    """RBAC off at WS-3: there are no logins, and API keys count as before."""
    for keys in (True, False):
        with Service(keys=keys) as s:
            s.ws3.answer = RBAC_OFF
            for headers in ({}, {"Cookie": "fengarde_session=old"}):
                check(s.call("/assets", headers)[0] == (401 if keys else 200), f"keys={keys}, no users, {headers}")
            if keys:
                check(s.call("/assets", {"X-Api-Key": "acme-key"})[0] == 200, "no users: a key works")
    with Service() as s:    # the last key revoked: closed for good, also without users
        s.ws3.answer = RBAC_OFF
        s.call("/assets")
        ws6.KEYSTORE = ws6.TenantKeyStore(":memory:")
        check(s.call("/assets")[0] == 401, "a revoked last key must not open the service")


def test_api_keys_work_as_before():
    with Service() as s:
        key, ro = {"X-Api-Key": "acme-key"}, {"X-Api-Key": "acme-ro-key"}
        check([a["mac"] for a in s.call("/assets?tenant_id=globex", key)[1]] == [MAC_A], "a key stays in its customer")
        code, body = s.call("/assets/upsert", key, device("CC:00:00:00:00:03"))
        check(code == 200 and body["tenant_id"] == "acme", f"a key's write needs no CSRF token: {code} {body}")
        check(s.call("/assets/upsert", ro, device(MAC_A)) == (403, {"error": "this key is read-only"}), "read-only key")
        # a key beside a session: the key decides, so an admin's cookie does not widen it
        both = {**s.login("admin", "globex"), **key}
        check({a["tenant_id"] for a in s.call("/assets?tenant_id=globex", both)[1]} == {"acme"}, "the key decides, not the cookie")
    # no WS3_AUTH_URL: an empty keystore is the open demo, and a cookie changes nothing
    with Service(keys=False) as s:
        me = s.login("read_only", "acme")
        ws6.LOGINS = None
        check(s.call("/assets")[0] == 200, "sessions off, no key: the demo stays open")
        check([a["mac"] for a in s.call("/assets?tenant_id=globex", me)[1]] == [MAC_B], "sessions off: the cookie is ignored")


def test_admin_second_factor():
    with Service() as s:
        for path, body in ROUTES:
            code, answer = s.call(path, s.login("admin", "acme", mfa_setup_required=True), body)
            check(code == 403 and answer.get("error") == "mfa_setup_required", f"password-only admin on {path}: {code}")


def start(**env) -> tuple[int, str]:
    """`serve()` in its own process with these settings."""
    code = ("import sys; sys.path[:0] = ['.', '..']\n"
            "import app; app.ThreadingHTTPServer = lambda *a: type('S', (), {'serve_forever': lambda s: print('SERVING', "
            "app.LOGINS is not None)})()\n"
            "app.serve(port=0)")
    base = {k: v for k, v in os.environ.items() if not k.startswith(("FENGARDE_", "REDIS_", "BUS_", "WS3_"))}
    r = subprocess.run([sys.executable, "-c", code], cwd=HERE, env={**base, **env}, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


def test_start():
    for label, env, logins in (("nothing set", {}, False), ("empty", {"WS3_AUTH_URL": ""}, False),
                               ("set, WS-3 not up yet", {"WS3_AUTH_URL": "http://127.0.0.1:1"}, True),
                               ("https", {"WS3_AUTH_URL": "https://ws3.internal:8013/"}, True)):
        rc, out = start(**env)
        check(rc == 0 and f"SERVING {logins}" in out, f"{label}: {rc} {out[-400:]}")
    for bad in ("ws3-indexer:8013", "ftp://ws3:8013", "http://", "http://ws3:notaport", "http://user:hidden@ws3:8013",
                "http://ws3:8013/api", "http://ws3:8013?x=1", "file:///etc/passwd"):
        rc, out = start(WS3_AUTH_URL=bad)
        check(rc == 1 and "WS3_AUTH_URL is not an address" in out and "SERVING" not in out, f"{bad}: {rc} {out[-400:]}")
        check("hidden" not in out, "the refusal must not print the value")
    pw = "r" * 16
    prod = {"FENGARDE_PROFILE": "prod", "FENGARDE_API_KEY": "k" * 24, "BUS_BACKEND": "redis",
            "REDIS_USERNAME": "ws6-inventory", "REDIS_PASSWORD": pw,
            "REDIS_URL": f"redis://ws6-inventory:{pw}@127.0.0.1:1/0"}
    rc, out = start(**prod)
    check(rc == 0 and "SERVING" in out, f"prod needs no new setting: {rc} {out[-400:]}")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] ws6 session roles: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws6 session roles: customer and role on every route, CSRF, second factor, no access without a "
          "credential or a complete answer from WS-3, blocked at once, cookie to WS-3 only, keys as before, start")
    return 0


if __name__ == "__main__":
    sys.exit(main())
