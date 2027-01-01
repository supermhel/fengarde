"""WS-3 judges a write by the access its caller has when the body is there (INTERFACE.md, Auth).

Real HTTP: the headers and half of the body arrive, the account changes, the rest arrives. Every route that changes
something is in ROUTES; test_every_write_route_is_listed compares that with triage_api.ROUTE_INVENTORY.

Run: python services/ws3-indexer/test_late_write.py
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "tools"))

from test_session_end import NEW_PASSWORD, World  # noqa: E402
from router import route  # noqa: E402
from shared import mfa  # noqa: E402
import admin_api  # noqa: E402
import inventory_write  # noqa: E402
import redis_rights  # noqa: E402
import rules_view  # noqa: E402
import triage_api  # noqa: E402

rules_view.TENANTS_DIR = Path(tempfile.mkdtemp()) / "tenants"
RULE = rules_view.list_rule_summaries(None)[0]["id"]
SECOND = "second-password-1"
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class Case(World):
    """root and boss are admins; boss writes, root changes the account of boss."""

    def __init__(self, store: str):
        super().__init__(store)
        self.users.create_user("boss", SECOND, role="admin", tenant_id="acme")
        for doc in ({"alert_id": "a-1", "tenant_id": "acme", "time": 1750000000000, "level": "high", "rule_title": "r",
                     "score": 70, "event_ids": []},
                    {"incident_id": "inc-1", "tenant_id": "acme", "first_seen": 1750000000000,
                     "last_seen": 1750000001000, "member_alert_ids": ["a-1"], "entity_type": "actor", "entity_value": "x"}):
            index, doc_id = route(doc)
            self.store.index(index, doc_id, doc)
        self.devices: list[dict] = []

        def ws6(obs):
            self.devices.append(obs)
            return 200, dict(obs)
        inventory_write._upsert = ws6
        self.root, self.boss = self.login("root"), self.login("boss", SECOND)
        self.asked = 0
        resolve = self.sessions.resolve

        def counted(token):
            self.asked += token == self.boss["token"]
            return resolve(token)
        self.sessions.resolve = counted

    def state(self) -> str:
        """Everything a route here can change, without what a login or a check writes."""
        users = [tuple(r[k] for k in r.keys() if k != "last_login_at")
                 for r in self.users.db.execute("SELECT * FROM users ORDER BY username")]
        tenants = {p.name: p.read_text(encoding="utf-8") for p in sorted(rules_view.TENANTS_DIR.glob("*"))}
        return repr((users, tenants, self.devices, self.store._indices))

    def late(self, method: str, path: str, body: dict, meanwhile, who: dict | None = None, headers: dict | None = None):
        """Sends half of the body, waits until WS-3 has judged the headers, runs `meanwhile`, sends the rest.
        Returns (status, the state before the rest was sent)."""
        data = json.dumps(body).encode()
        headers = {k: v for k, v in (who or {}).items() if k != "token"} if headers is None else headers
        head = [f"{method} {path} HTTP/1.1", "Host: x", f"Content-Length: {len(data)}", "Connection: close",
                *(f"{k}: {v}" for k, v in headers.items())]
        before = self.asked
        with socket.create_connection(("127.0.0.1", self.srv.server_port), timeout=10) as s:
            s.sendall("\r\n".join(head).encode() + b"\r\n\r\n" + data[:len(data) // 2])
            end = time.monotonic() + 5
            while who is not None and self.asked == before and time.monotonic() < end:
                time.sleep(0.01)
            time.sleep(0.1)     # it asks a few times, then waits for the body
            meanwhile()
            state = self.state()
            s.sendall(data[len(data) // 2:])
            answer = b""
            while chunk := s.recv(4096):
                answer += chunk
        return int(answer.split()[1]), state


USER = {"username": "eve", "password": NEW_PASSWORD, "role": "admin"}
# (method, inventory path): (real path, body)
ROUTES: dict[tuple[str, str], tuple[str, dict]] = {
    ("POST", "/users"): ("/users", USER),
    ("PATCH", "/users/{username}"): ("/users/ana", {"role": "admin"}),
    ("PUT", "/rules/{rule_id}/enabled"): (f"/rules/{RULE}/enabled", {"enabled": False}),
    ("POST", "/inventory/assets"): ("/inventory/assets", {"mac": "AA:BB:CC:DD:EE:FF"}),
    ("POST", "/alerts/{alert_id}/triage"): ("/alerts/a-1/triage", {"status": "closed"}),
    ("POST", "/alerts/{alert_id}/report"): ("/alerts/a-1/report", {"unused": "x"}),
    ("POST", "/incidents/{incident_id}/report"): ("/incidents/inc-1/report", {"unused": "x"}),
    ("POST", "/auth/mfa/enable"): ("/auth/mfa/enable", {"password": SECOND}),
    ("POST", "/auth/mfa/verify"): ("/auth/mfa/verify", {"password": SECOND, "totp_code": "000000"}),
}
NO_ACCESS_BEFORE = {("POST", "/auth/login"), ("POST", "/auth/logout")}   # no access to repeat; logout reads no body


def changes(w: Case) -> dict:
    def patch(**body):
        def run():
            code = w.call("PATCH", "/users/boss", w.root, body)[0]
            check(code == 200, f"PATCH /users/boss {sorted(body)}: {code}")
        return run

    def off_and_on():
        patch(disabled=True)()
        patch(disabled=False)()
    return {"disabled": patch(disabled=True), "disabled and enabled again": off_and_on, "demoted": patch(role="read_only"),
            "new password": patch(password=NEW_PASSWORD), "logged out": lambda: w.call("POST", "/auth/logout", w.boss),
            "other customer": lambda: w.set_account("boss", "tenant_id", "globex")}


def _real_code(w: Case, key, body: dict) -> dict:
    """A code that would count, so that only the access decides."""
    if key == ("POST", "/auth/mfa/verify"):
        w.users.enable_totp("boss", "JBSWY3DPEHPK3PXP")
        return {**body, "totp_code": mfa.generate_code("JBSWY3DPEHPK3PXP")}
    return body


def test_a_write_counts_only_with_the_access_of_now(store):
    for key, (path, body) in ROUTES.items():
        with Case(store) as w:
            w_body = _real_code(w, key, body)
            code, state = w.late(key[0], path, w_body, lambda: None, w.boss)
            check(code in (200, 201) and w.state() != state, f"{store} {key}: control, nothing changed: must write, got {code}")
        for f in rules_view.TENANTS_DIR.glob("*"):
            f.unlink()
        for label in ("disabled", "disabled and enabled again", "demoted", "new password", "logged out", "other customer"):
            with Case(store) as w:
                w_body = _real_code(w, key, body)
                code, state = w.late(key[0], path, w_body, changes(w)[label], w.boss)
                check(code == 401 and w.state() == state, f"{store} {key}, {label}: must refuse and write nothing: {code}")


def test_a_wrong_csrf_token_never_reaches_the_body(store):
    with Case(store) as w:
        for key, (path, body) in ROUTES.items():
            code, _, _ = w.call(key[0], path, {**w.boss, "X-CSRF-Token": "wrong"}, body)
            check(code == 403, f"{store} {key}: wrong CSRF token: {code}")


def test_a_second_factor_that_is_gone(store):
    """An admin who must have a second factor loses it while the body arrives."""
    os.environ["FENGARDE_REQUIRE_ADMIN_MFA"] = "true"
    try:
        for key, (path, body) in ROUTES.items():
            if "mfa" in key[1]:
                continue        # the way to a second factor stays open
            with Case(store) as w:
                w.set_account("boss", "totp_active", 1)
                w.sessions.mark_mfa(w.boss["token"])
                code, state = w.late(key[0], path, body, lambda: w.set_account("boss", "totp_active", 0), w.boss)
                check(code == 403 and w.state() == state, f"{store} {key}: second factor gone: {code}")
    finally:
        del os.environ["FENGARDE_REQUIRE_ADMIN_MFA"]


def test_a_change_during_the_slow_hash(store):
    """The password hash takes long too; what happens meanwhile counts as well."""
    real = admin_api.hash_password
    for method, path, body in (("POST", "/users", USER), ("PATCH", "/users/ana", {"password": "a-late-password"}),
                               ("PATCH", "/users/boss", {"password": "a-late-password"})):
        with Case(store) as w:
            def slow(password):
                admin_api.hash_password = real
                hashed = real(password)
                changes(w)["new password"]()
                seen.append(w.state())
                return hashed
            seen: list[str] = []
            admin_api.hash_password = slow
            try:
                code = w.call(method, path, w.boss, body)[0]
            finally:
                admin_api.hash_password = real
            check(code == 401 and [w.state()] == seen, f"{store} {method} {path}: changed during the hash: {code}")
            check(w.users.verify_login("boss", NEW_PASSWORD) is not None, f"{store} {method} {path}: the admin's password stays")


def test_the_password_check_of_the_second_factor_routes(store):
    """It takes as long as a hash: a change during it counts, too."""
    for key in (("POST", "/auth/mfa/enable"), ("POST", "/auth/mfa/verify")):
        with Case(store) as w:
            path, body = ROUTES[key]
            body = _real_code(w, key, body)
            real, seen = w.users.verify_login, []

            def slow(*a):
                row = real(*a)
                w.users.verify_login = real
                changes(w)["new password"]()
                seen.append(w.state())
                return row
            w.users.verify_login = slow
            code = w.call(*key, w.boss, body)[0]
            check(code == 401 and [w.state()] == seen, f"{store} {key}: changed during the password check: {code}")


def _during(owner, name: str, run, call: int = 1, first: bool = False):
    """`run` happens when owner.name has done its work for the `call`th time, before its caller goes on; with `first`
    before it starts."""
    real, calls = getattr(owner, name), []

    def wrapped(*a, **kw):
        calls.append(1)
        now = len(calls) == call
        if now and first:
            run()
        result = real(*a, **kw)
        if now and not first:
            run()
        return result
    setattr(owner, name, wrapped)
    return lambda: setattr(owner, name, real)


def test_a_change_during_the_last_read(store):
    """Each of these routes reads something after its first check; a change during that read counts, too."""
    def reads(w: Case):
        return ((("POST", "/alerts/{alert_id}/triage"), w.store, "find_alert_versioned"),
                (("POST", "/alerts/{alert_id}/report"), w.store, "find_alert"),
                (("POST", "/alerts/{alert_id}/report"), triage_api.reporting, "generate_report"),
                (("POST", "/incidents/{incident_id}/report"), w.store, "find_incident"),
                (("POST", "/incidents/{incident_id}/report"), triage_api.nis2_template, "build_incident_report"),
                (("PUT", "/rules/{rule_id}/enabled"), rules_view, "list_rule_summaries"),
                (("PUT", "/rules/{rule_id}/enabled"), rules_view, "set_rule_enabled"))
    for n in range(7):
        for label in ("disabled", "demoted", "new password", "logged out", "other customer", None):
            with Case(store) as w:
                (rules_view.TENANTS_DIR / "acme.yml").write_text("disabled_rules: []\n", encoding="utf-8")
                key, owner, name = reads(w)[n]
                seen: list[str] = []

                def run():
                    if label:
                        changes(w)[label]()
                    seen.append(w.state())
                undo = _during(owner, name, run, first=name == "set_rule_enabled")    # it reads the file, then writes
                try:
                    code = w.call(key[0], ROUTES[key][0], w.boss, ROUTES[key][1])[0]
                finally:
                    undo()
                want = 401 if label else 200
                check(code == want and len(seen) == 1 and (w.state() == seen[0]) == bool(label),
                      f"{store} {key}, {label} during {name}: {code}, want {want}")


def test_triage_asks_on_every_attempt(store):
    """Another writer was faster, so WS-3 reads and decides again: with the access of then."""
    key = ("POST", "/alerts/{alert_id}/triage")
    for where in ("the second read", "the lost write"):
        with Case(store) as w:
            real, lost, seen = w.store.index_cas, [], []

            def change():
                changes(w)["disabled"]()
                if where == "the lost write":   # an ended session must not learn that the alert is gone
                    w.store._indices.clear()
                seen.append(w.state())

            def cas(*a):
                if lost:
                    return real(*a)
                lost.append(1)
                if where == "the lost write":
                    change()
                return False
            w.store.index_cas = cas
            if where == "the second read":
                _during(w.store, "find_alert_versioned", change, call=2)
            code = w.call(key[0], ROUTES[key][0], w.boss, ROUTES[key][1])[0]
            check(code == 401 and [w.state()] == seen, f"{store} {key}: disabled during {where}: {code}")


def test_check_write_and_end_of_the_sessions_are_one_step(store):
    """No other change of an account gets in between: the last check, the write and the end of the sessions hold the lock."""
    def steps(w: Case):
        end = (w.sessions, "invalidate_user")
        return ((("POST", "/users"), ((w.users, "create_user"),)),
                (("PATCH", "/users/{username}"), ((w.users, "update_user"), end)),
                (("POST", "/auth/mfa/enable"), ((w.users, "provision_totp"), end)),
                (("POST", "/auth/mfa/verify"), ((w.users, "verify_totp"), end)))
    for n in range(4):
        with Case(store) as w:
            key, todo = steps(w)[n]
            path, body = ROUTES[key]
            body = _real_code(w, key, body)
            seen: list[tuple[str, bool]] = []

            def note(name: str) -> None:
                def try_it():
                    free.append(w.users._write_lock.acquire(blocking=False))
                    if free[0]:
                        w.users._write_lock.release()
                free: list[bool] = []
                other = threading.Thread(target=try_it)     # the lock lets its own thread in again
                other.start()
                other.join()
                seen.append((name, not free[0]))

            def watch(owner, name: str) -> None:
                real = getattr(owner, name)

                def wrapped(*a, **kw):
                    note(name)
                    return real(*a, **kw)
                setattr(owner, name, wrapped)
            for owner, name in ((w.sessions, "resolve"), *todo):
                watch(owner, name)
            code = w.call(key[0], path, w.boss, body)[0]
            names = [name for name, _ in seen]
            last_check = names.index(todo[0][1]) - 1 if todo[0][1] in names else -1
            held = [(name, held) for name, held in seen[max(last_check, 0):] if held]
            want = ["resolve", *(name for _, name in todo)]
            check(code in (200, 201) and [name for name, _ in held][:len(want)] == want,
                  f"{store} {key}: must hold the account lock for {want}, {code}: {seen}")


def test_a_failed_attempt_counts_once(store):
    with Case(store) as w:
        wrong = {"password": "not-the-password"}
        count = lambda: len(w.limiter._attempts.get("mfa:boss", []))  # noqa: E731
        code, _ = w.late("POST", "/auth/mfa/enable", wrong, lambda: None, w.boss)
        failures = [e for e, _ in w.audit.entries if e == "mfa_reauth_failure"]
        check((code, count(), len(failures)) == (401, 1, 1), f"{store}: one wrong password: {code}, {count()}, {failures}")
        for password in ("not-the-password", SECOND):   # an ended session learns nothing about the password
            w.boss = w.login("boss", SECOND)
            code, _ = w.late("POST", "/auth/mfa/enable", {"password": password}, changes(w)["logged out"], w.boss)
            check((code, count()) == (401, 1), f"{store}: an ended session asks for no password: {code}, {count()}")


def test_a_key_that_changed(store):
    """Without users the key decides."""
    if store != "memory":
        return
    os.environ["FENGARDE_API_KEY"] = "first-key"
    try:
        for key, (path, body) in ROUTES.items():
            if not key[1].startswith(("/alerts", "/incidents")):
                continue        # needs users
            with Case(store) as w:
                w.srv.RequestHandlerClass = triage_api.make_handler(w.store, audit_log=w.audit)  # type: ignore[arg-type]

                def new_key():
                    os.environ["FENGARDE_API_KEY"] = "second-key"
                for change, want in ((new_key, 401), (lambda: None, 200)):
                    os.environ["FENGARDE_API_KEY"] = "first-key"
                    code, state = w.late(key[0], path, body, change, headers={"X-Api-Key": "first-key"})
                    check(code == want and (w.state() == state) == (want == 401), f"key, {key}: {code}, want {want}")
    finally:
        del os.environ["FENGARDE_API_KEY"]


def test_ws3s_redis_user_may_end_sessions(store):
    """Every command of a disable and of a reset is granted to the ws3 user on the session keys."""
    if store != "redis":
        return
    with Case(store) as w:
        w.sessions.r.sent.clear()
        changes(w)["disabled and enabled again"]()
        used = {c.split()[0].lower() for c in w.sessions.r.sent}
        ws3 = next(s for s in redis_rights.SERVICES if s.user == "ws3-indexer")
        may = ws3.patterns()["fengarde:session:*"] | ws3.without_key()
        check({"scan", "del"} <= used <= may, f"redis rights: used {sorted(used)}, missing {sorted(used - may)}")


def test_every_write_route_is_listed(store):
    writes = {(m, p) for m, p, *_ in triage_api.ROUTE_INVENTORY if m != "GET"}
    check(writes == set(ROUTES) | NO_ACCESS_BEFORE, f"write routes without a case here: {writes ^ (set(ROUTES) | NO_ACCESS_BEFORE)}")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            for store in ("memory", "redis"):
                fn(store)
    if FAILS:
        print(f"[FAIL] late write: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print(f"[OK] late write: {len(ROUTES)} routes refuse and write nothing when the account, session, second factor or key "
          "changed before the body was there; both session stores")
    return 0


if __name__ == "__main__":
    sys.exit(main())
