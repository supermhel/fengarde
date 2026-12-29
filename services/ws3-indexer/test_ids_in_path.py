"""Every route with an id in its path finds exactly that id, whatever characters it holds (real HTTP, MemoryStore).

An id holds what a log's author wrote: an AWS ARN has a slash, a Windows account a backslash, and a name typed at a
login prompt can be anything. The same through the real nginx: services/ws7-dashboard/live_id_routes_check.py.

Run: python services/ws3-indexer/test_ids_in_path.py
"""
from __future__ import annotations

import http.client
import json
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from router import route  # noqa: E402
from shared.users import UserStore  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
import triage_api  # noqa: E402

T = 1750000000000
IDS = ("plain", "acme:actor:arn:aws:iam::123456789012:user/alice:1", "corp\\bob", "two words", "müller/漢字", "a%2Fb",
       "a%252Fb", "a%zz", "q?id=x", "h#f", "a+b", "x/graph", "x/triage", "/lead", "trail/", "two//", "one/../up", "..", "-")
FOREIGN = "globex-secret"
#: (method, before, after, body, which record the answer is about)
ROUTES = (
    ("GET", "/alerts/", "/triage", None, lambda b: b.get("note")),
    ("POST", "/alerts/", "/triage", {"status": "triaged"}, lambda b: b.get("note")),
    ("POST", "/alerts/", "/report", None, lambda b: b.get("alert_id")),
    ("GET", "/alerts/", "/report", None, lambda b: b.get("alert_id")),
    ("GET", "/incidents/", "/graph", None, lambda b: b.get("incident_id")),
    ("GET", "/incidents/", "/evidence", None, lambda b: b.get("incident_id")),
    ("POST", "/incidents/", "/report", None, lambda b: str(b.get("report_id")).removesuffix(":incident-report")),
    ("GET", "/entities/", "", None, lambda b: b.get("entity_id")),
)


def seed(store, tenant, i):
    for doc in (
        {"alert_id": i, "tenant_id": tenant, "time": T, "level": "high", "rule_title": "r", "score": 70,
         "event_ids": [], "triage": {"status": "new", "note": i}},
        {"incident_id": i, "tenant_id": tenant, "first_seen": T, "last_seen": T, "member_alert_ids": [i],
         "entity_type": "actor", "entity_value": i},
        {"version": 2, "incident_id": i, "tenant_id": tenant, "nodes": [], "edges": [], "tactic_sources": []},
        {"entity_id": i, "entity_type": "actor", "tenant_id": tenant, "entity_value": i, "first_seen_ms": T,
         "last_seen_ms": T, "attributes": {}}):
        index, doc_id = route(doc)
        store.index(index, doc_id, doc)


class TestIdsInPath(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        store, users = MemoryStore(), UserStore(":memory:")
        for i in IDS:
            seed(store, "acme", i)
        seed(store, "globex", FOREIGN)
        for name, role, tenant in (("ana", "analyst", "acme"), ("root", "admin", "default"),
                                   ("corp/bob", "analyst", "acme"), ("a%2Fb", "analyst", "acme")):
            users.create_user(name, "pw-long-enough-1", role=role, tenant_id=tenant)
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store, users_db=users))
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ana, cls.root = cls.login("ana"), cls.login("root")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    @classmethod
    def ask(cls, method, target, headers=None, body=None):
        """Sends `target` byte for byte; urllib would tidy it up."""
        c = http.client.HTTPConnection("127.0.0.1", cls.srv.server_address[1], timeout=20)
        c._validate_path = lambda *_: None
        c._encode_request = lambda r: r.encode("utf-8")
        c.request(method, target, body=None if body is None else json.dumps(body), headers=headers or {})
        r = c.getresponse()
        answer, cls.cookie = json.loads(r.read()), r.getheader("Set-Cookie")
        c.close()
        return r.status, answer

    @classmethod
    def login(cls, name):
        code, body = cls.ask("POST", "/auth/login", None, {"username": name, "password": "pw-long-enough-1"})
        assert code == 200, body
        return {"Cookie": cls.cookie.split(";")[0], "X-CSRF-Token": body["csrf_token"]}

    def test_each_id_finds_its_own_record(self):
        for i in IDS:
            for method, before, after, body, said in ROUTES:
                for target in (f"{before}{quote(i, safe='')}{after}", f"{before}-{after}?{urlencode({'id': i})}",
                               f"/api/v1{before}{quote(i, safe='')}{after}"):
                    with self.subTest(method=method, target=target):
                        code, answer = self.ask(method, target, self.ana, body)
                        self.assertEqual((code, said(answer)), (200, i))

    def test_unencoded_utf8_is_read_as_utf8(self):
        for target in ("/entities/müller%2F漢字", "/entities/-?id=müller/漢字"):
            code, answer = self.ask("GET", target, self.ana)
            self.assertEqual((code, answer.get("entity_id")), (200, "müller/漢字"))

    def test_another_tenants_record_stays_closed(self):
        for method, before, after, body, _ in ROUTES:
            for target in (f"{before}{FOREIGN}{after}", f"{before}%67lobex-secret{after}", f"{before}-{after}?id={FOREIGN}",
                           f"{before}x%2F..%2F{FOREIGN}{after}", f"{before}x/../{FOREIGN}{after}",
                           f"{before}{FOREIGN}%00{after}", f"{before}-{after}?id={FOREIGN}&tenant_id=globex"):
                with self.subTest(method=method, target=target):
                    code, answer = self.ask(method, target, self.ana, body)
                    self.assertEqual(code, 404)
                    self.assertNotIn("globex", json.dumps(answer))

    def test_a_decoded_slash_is_never_a_route(self):
        for target in ("/alerts%2Fplain%2Ftriage", "/alerts/plain%2Ftriage", "/incidents/plain%2Fgraph", "/entities%2Fplain",
                       "/auth%2Fcheck", "/api%2Fv1%2Falerts", "/x%2F..%2Falerts", "/%61lerts"):
            with self.subTest(target=target):
                self.assertEqual(self.ask("GET", target, self.ana), (404, {"error": "no such path"}))

    def test_checks_hold_for_every_way_to_write_an_id(self):
        for i in ("plain", "x/triage", "one/../up"):
            for method, before, after, body, _ in ROUTES:
                for target in (f"{before}{quote(i, safe='')}{after}", f"{before}-{after}?{urlencode({'id': i})}"):
                    with self.subTest(method=method, target=target):
                        self.assertEqual(self.ask(method, target, None, body)[0], 401)
                        if method == "POST":
                            self.assertEqual(self.ask(method, target, {"Cookie": self.ana["Cookie"]}, body)[0], 403)
        for target in ("/users/ana", "/users/-?id=ana", "/users/%61na"):
            self.assertEqual(self.ask("PATCH", target, self.ana, {"role": "admin"})[0], 404)

    def test_an_id_that_is_not_one_is_a_400(self):
        for target in ("/alerts/%ff/triage", "/alerts/-/triage?id=%ff", "/alerts/-/triage?id=plain&id=x", "/alerts/-/triage?id=",
                       "/alerts//triage"):
            with self.subTest(target=target):
                self.assertEqual(self.ask("GET", target, self.ana)[0], 400)

    def test_admin_routes_decode_once(self):
        for target, name in (("/users/corp%2Fbob", "corp/bob"), ("/users/-?id=corp/bob", "corp/bob"), ("/users/a%252Fb", "a%2Fb")):
            code, answer = self.ask("PATCH", target, self.root, {"role": "read_only"})
            self.assertEqual((code, answer.get("username")), (200, name), target)
        self.assertEqual(self.ask("PUT", "/rules/no%2Fsuch/enabled", self.root, {"enabled": False}),
                         (404, {"error": "rule not found"}))


if __name__ == "__main__":
    unittest.main()
