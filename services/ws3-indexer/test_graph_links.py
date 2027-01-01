"""ADR-012 WP 9: GET /incidents/{id}/graph names the hashed keys behind each link.

Pure-function cases for graph_links.annotate_links plus the real HTTP route
over a MemoryStore (zero infra). The stored graph doc must stay what WS-8
emitted (the annotation is response-only), a graph without links is served
byte-for-byte as stored, and a cross-tenant alert never contributes a key.

Run: python services/ws3-indexer/test_graph_links.py
"""
from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from storage.memory import MemoryStore  # noqa: E402
from router import route  # noqa: E402
from shared.users import UserStore  # noqa: E402
import graph_links  # noqa: E402
import triage_api  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


H1, H2, H3 = "a" * 16, "b" * 16, "c" * 16


def _alert(aid, ev, keys, tenant="default"):
    return {"alert_id": aid, "tenant_id": tenant, "time": 1750000000000, "level": "high",
            "rule_title": "r", "event_ids": [ev], "causal_keys": keys}


def _k(ns, role, h, trust="observed"):
    return {"ns": ns, "role": role, "h": h, "scope_trust": trust}


def _graph(links, tenant="default"):
    return {"version": 2, "incident_id": "inc-1", "tenant_id": tenant, "nodes": [], "edges": [],
            "tactic_sources": [], "links": links, "links_truncated": False}


def _link(f, t, basis, order="forward", trust="observed"):
    return {"from_event_id": f, "to_event_id": t, "basis": basis, "order": order,
            "from_ts_ms": 1, "to_ts_ms": 2, "trust": trust}


def test_same_process_keys_are_self_on_both_sides():
    a = _alert("a-1", "ev-1", [_k("proc", "self", H1), _k("proc", "parent", H3)])
    b = _alert("a-2", "ev-2", [_k("proc", "self", H1, "asserted"), _k("proc", "parent", H3)])
    lk = graph_links.annotate_links(_graph([_link("ev-1", "ev-2", "same_process")]), [a, b])["links"][0]
    check(lk["keys"] == [{"ns": "proc", "h": H1, "from_role": "self", "to_role": "self",
                          "from_trust": "observed", "to_trust": "asserted"}],
          f"same_process names the shared self key only, got {lk['keys']}")


def test_process_tree_keys_follow_ws8_roles():
    parent = _alert("a-p", "ev-p", [_k("proc", "self", H1), _k("proc", "parent", H3)])
    child = _alert("a-c", "ev-c", [_k("proc", "parent", H1, "asserted"), _k("proc", "self", H2)])
    out = graph_links.annotate_links(_graph([_link("ev-p", "ev-c", "process_tree")]), [parent, child])
    lk = out["links"][0]
    check(lk["keys"] == [{"ns": "proc", "h": H1, "from_role": "self", "to_role": "parent",
                          "from_trust": "observed", "to_trust": "asserted"}],
          f"process_tree link must name exactly the parent self == child parent key, got {lk['keys']}")
    check(lk["from_alert_ids"] == ["a-p"] and lk["to_alert_ids"] == ["a-c"], f"alert ids wrong: {lk}")


def test_symmetric_flow_and_agent_keys():
    a = _alert("a-1", "ev-1", [_k("flow", "member", H2), _k("agent", "member", H3, "declared")])
    b = _alert("a-2", "ev-2", [_k("flow", "self", H2), _k("agent", "member", H3, "declared")])
    out = graph_links.annotate_links(_graph([_link("ev-1", "ev-2", "network_flow"),
                                             _link("ev-1", "ev-2", "agent_session", trust="declared")]), [a, b])
    check([k["h"] for k in out["links"][0]["keys"]] == [H2], f"flow key missing: {out['links'][0]}")
    check(out["links"][0]["keys"][0]["ns"] == "flow", "flow link must only list flow keys")
    check([k["h"] for k in out["links"][1]["keys"]] == [H3], f"agent key missing: {out['links'][1]}")
    check(out["links"][1]["keys"][0]["to_trust"] == "declared", "declared trust must be carried as is")


def test_no_match_gives_empty_keys_and_never_drops_the_link():
    a = _alert("a-1", "ev-1", [_k("proc", "self", H1)])
    b = _alert("a-2", "ev-2", [_k("proc", "parent", H2)])  # different h: no shared key
    out = graph_links.annotate_links(_graph([_link("ev-1", "ev-2", "process_tree"),
                                             _link("ev-9", "ev-8", "network_flow")]), [a, b])
    check(len(out["links"]) == 2, "annotation must never drop a link")
    check(out["links"][0]["keys"] == [], f"unequal h must not be listed: {out['links'][0]}")
    check(out["links"][1]["keys"] == [] and out["links"][1]["from_alert_ids"] == [],
          "endpoints not among the alerts give empty keys and ids")
    # wrong role direction: child self == parent parent is NOT a process_tree key
    c = _alert("a-3", "ev-3", [_k("proc", "parent", H1)])
    d = _alert("a-4", "ev-4", [_k("proc", "self", H1)])
    out2 = graph_links.annotate_links(_graph([_link("ev-3", "ev-4", "process_tree")]), [c, d])
    check(out2["links"][0]["keys"] == [], "reversed roles must not be reported as the link's key")
    # same role on both ends: self/self and parent/parent are not a parent -> child key
    for role in ("self", "parent"):
        e = _alert("a-5", "ev-5", [_k("proc", role, H1)])
        f = _alert("a-6", "ev-6", [_k("proc", role, H1)])
        out3 = graph_links.annotate_links(_graph([_link("ev-5", "ev-6", "process_tree")]), [e, f])
        check(out3["links"][0]["keys"] == [], f"proc {role}/{role} must not be listed as a process_tree key")


def test_logon_and_malformed_keys_ignored_and_input_not_mutated():
    a = _alert("a-1", "ev-1", [_k("logon", "self", H1), {"ns": "proc"}, "junk", _k("proc", "self", 5)])
    b = _alert("a-2", "ev-2", [_k("logon", "member", H1)])
    g = _graph([_link("ev-1", "ev-2", "logon_session")])
    snap = json.dumps(g, sort_keys=True)
    out = graph_links.annotate_links(g, [a, b, None, "x"])
    check(out["links"][0]["keys"] == [], "logon has no basis: never listed")
    check(json.dumps(g, sort_keys=True) == snap, "annotate_links must not mutate its input")
    keyless = {"version": 2, "incident_id": "i", "nodes": [], "edges": []}
    check(graph_links.annotate_links(keyless, [a]) is keyless, "graph without links is returned unchanged")


def test_provenance_matches_ws8_rule():
    check(graph_links.provenance_event_id({"event_ids": ["e1", "e2"], "alert_id": "a"}) == "e1", "first event id")
    check(graph_links.provenance_event_id({"event_ids": [], "alert_id": "a"}) == "a", "falls back to alert id")
    check(graph_links.provenance_event_id({}) is None, "nothing to match on")


def _serve(store):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, json.loads(r.read().decode())


def _put(store, doc):
    idx, doc_id = route(doc)
    store.index(idx, doc_id, doc)


def _login(port, user, pw):
    data = json.dumps({"username": user, "password": pw}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/auth/login", data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.headers.get("Set-Cookie").split(";")[0]


def _get_cookie(url, cookie):
    req = urllib.request.Request(url, headers={"Cookie": cookie})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read().decode())


def test_route_incident_of_another_tenant_contributes_nothing():
    """The incident doc with the graph's id belongs to ANOTHER tenant and lists this tenant's alerts as members:
    the incident-tenant guard alone must stop it (the per-alert filter would let these alerts through)."""
    store = MemoryStore()
    _put(store, _alert("a-p", "ev-p", [_k("proc", "self", H1)]))
    _put(store, _alert("a-c", "ev-c", [_k("proc", "parent", H1)]))
    _put(store, {"incident_id": "inc-1", "tenant_id": "other", "first_seen": 1, "last_seen": 2,
                 "member_alert_ids": ["a-p", "a-c"], "entity_type": "actor", "entity_value": "u"})
    _put(store, _graph([_link("ev-p", "ev-c", "process_tree")]))
    srv, port = _serve(store)
    try:
        code, body = _get(f"http://127.0.0.1:{port}/incidents/inc-1/graph")
        lk = body["links"][0]
        check(code == 200 and lk["keys"] == [] and lk["from_alert_ids"] == [] and lk["to_alert_ids"] == [],
              f"a foreign-tenant incident must contribute no keys or alert ids: {code} {lk}")
    finally:
        srv.shutdown(); srv.server_close()


def test_route_store_error_serves_unannotated_graph():
    """A transient store error during the annotation must not 500 a readable graph."""
    store = MemoryStore()
    g = _graph([_link("ev-p", "ev-c", "process_tree")])
    _put(store, g)
    _put(store, {"incident_id": "inc-1", "tenant_id": "default", "first_seen": 1, "last_seen": 2,
                 "member_alert_ids": ["a-p"], "entity_type": "actor", "entity_value": "u"})

    def boom(_ids):
        raise ConnectionError("alerts index unavailable")
    store.find_alerts = boom  # type: ignore[method-assign]
    srv, port = _serve(store)
    try:
        code, body = _get(f"http://127.0.0.1:{port}/incidents/inc-1/graph")
        check(code == 200, f"store error during annotation must still serve 200, got {code}")
        check(body.get("links") == g["links"], f"the unannotated stored links must be served: {body.get('links')}")
    finally:
        srv.shutdown(); srv.server_close()


def test_route_with_rbac_on_annotates_for_the_own_tenant():
    store = MemoryStore()
    _put(store, _alert("a-p", "ev-p", [_k("proc", "self", H1)], tenant="acme"))
    _put(store, _alert("a-c", "ev-c", [_k("proc", "parent", H1)], tenant="acme"))
    _put(store, {"incident_id": "inc-1", "tenant_id": "acme", "first_seen": 1, "last_seen": 2,
                 "member_alert_ids": ["a-p", "a-c"], "entity_type": "actor", "entity_value": "u"})
    _put(store, _graph([_link("ev-p", "ev-c", "process_tree")], tenant="acme"))
    users = UserStore(":memory:")
    users.create_user("acme_ro", "pw", role="read_only", tenant_id="acme")
    users.create_user("globex_ro", "pw", role="read_only", tenant_id="globex")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store, users_db=users))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        code, body = _get_cookie(f"http://127.0.0.1:{port}/incidents/inc-1/graph", _login(port, "acme_ro", "pw"))
        check(code == 200 and [k["h"] for k in body["links"][0]["keys"]] == [H1],
              f"RBAC on, own tenant: the key must be named, got {code} {body.get('links')}")
        try:
            code2, _ = _get_cookie(f"http://127.0.0.1:{port}/incidents/inc-1/graph", _login(port, "globex_ro", "pw"))
        except urllib.error.HTTPError as e:
            code2 = e.code
        check(code2 == 404, f"RBAC on, other tenant: the graph must 404 before any annotation, got {code2}")
    finally:
        srv.shutdown(); srv.server_close()


def test_route_annotates_response_only_and_gates_tenant():
    store = MemoryStore()
    _put(store, _alert("a-p", "ev-p", [_k("proc", "self", H1)]))
    _put(store, _alert("a-c", "ev-c", [_k("proc", "parent", H1)]))
    # a foreign-tenant alert with the same event id and key must not contribute
    _put(store, _alert("a-x", "ev-c", [_k("proc", "parent", H1)], tenant="other"))
    _put(store, {"incident_id": "inc-1", "tenant_id": "default", "first_seen": 1, "last_seen": 2,
                 "member_alert_ids": ["a-p", "a-c", "a-x"], "entity_type": "actor", "entity_value": "u"})
    g = _graph([_link("ev-p", "ev-c", "process_tree")])
    _put(store, g)
    stored_before = json.dumps(store.find_incident_graph("inc-1")[1], sort_keys=True)
    srv, port = _serve(store)
    try:
        code, body = _get(f"http://127.0.0.1:{port}/incidents/inc-1/graph")
        check(code == 200, f"graph route must be 200, got {code}")
        lk = body["links"][0]
        check([k["h"] for k in lk["keys"]] == [H1], f"route must name the shared key: {lk}")
        check(lk["to_alert_ids"] == ["a-c"], f"foreign-tenant alert must not appear: {lk}")
        check("causal" not in json.dumps(body["links"]), "the route must not add causal wording")
        check(json.dumps(store.find_incident_graph("inc-1")[1], sort_keys=True) == stored_before,
              "the stored graph doc must stay what WS-8 emitted")

        # a graph without links is served as stored, no lookups added
        store2 = MemoryStore()
        plain = {"version": 2, "incident_id": "inc-2", "tenant_id": "default", "nodes": [],
                 "edges": [], "tactic_sources": []}
        _put(store2, plain)
        srv2, port2 = _serve(store2)
        try:
            code2, body2 = _get(f"http://127.0.0.1:{port2}/incidents/inc-2/graph")
            check(code2 == 200 and body2 == plain, f"keyless graph must be served unchanged: {body2}")
        finally:
            srv2.shutdown(); srv2.server_close()
    finally:
        srv.shutdown(); srv.server_close()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    if FAILS:
        print(f"FAIL ({len(FAILS)}):")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print(f"OK: {len(tests)} graph-links tests")
