"""Related incidents on GET /incidents/{id} (owner decision 2026-12-25: show, don't store).

Checks: linked by a shared alert only, chains named as chains, strictly one tenant (the same alert id
in two tenants), limits that say so, nothing written, and 10,000 incidents of one tenant answered
without reading them all.

Run: python services/ws3-indexer/test_related_incidents.py
"""
from __future__ import annotations

import copy
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import related_incidents as ri  # noqa: E402
import triage_api  # noqa: E402
from router import route  # noqa: E402
from shared.users import UserStore  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
from storage.opensearch import OpenSearchStore  # noqa: E402

FAILS: list[str] = []
T0 = 1750000000000


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def inc(name, members, tenant="acme", seen=0, **extra):
    return {"incident_id": f"{tenant}:ip:{name}:20271", "tenant_id": tenant, "entity_type": "ip", "entity_value": name,
            "first_seen": T0, "last_seen": T0 + seen, "tactics": ["TA0001", "TA0008"], "severity": 60,
            "member_alert_ids": list(members), "member_count": len(members), "truncated": False, **extra}


class CountingStore(MemoryStore):
    """MemoryStore that counts the lookups and the documents they return, and refuses writes when told to."""

    def __init__(self, docs=()):
        super().__init__()
        self.searches = self.returned = 0
        self.sealed = False
        for d in docs:
            self.index(*route(d), d)
        self.sealed = True

    def index(self, *a, **k):
        if self.sealed:
            raise AssertionError("a read wrote to the store")
        return super().index(*a, **k)

    def find_incidents_by_alerts(self, *a, **k):
        self.searches += 1
        hits = super().find_incidents_by_alerts(*a, **k)
        self.returned += len(hits)
        return hits


def names(res):
    return [r["entity_value"] for r in res["related_incidents"]]


def test_direct_and_chain():
    a, b, c = inc("a", ["1", "2"]), inc("b", ["2", "3"], seen=5), inc("c", ["3", "4"], seen=9)
    lone = inc("lone", ["9"])
    store = CountingStore([a, b, c, lone])
    before = copy.deepcopy(a)
    res = ri.related(store, a)
    check(names(res) == ["b", "c"], f"b directly, c over b, lone never: {names(res)}")
    rb, rc = res["related_incidents"]
    check(rb["link"] == "direct" and rb["shared_alert_ids"] == ["2"] and rb["shared_alert_count"] == 1
          and "via_incident_id" not in rb, f"direct link names the shared alert: {rb}")
    check(rc["link"] == "chain" and rc["via_incident_id"] == b["incident_id"] and rc["shared_alert_ids"] == ["3"],
          f"a chain is not shown as a direct link: {rc}")
    check("member_alert_ids" not in rb and "tenant_id" not in rb, "a related incident is a short row, not the document")
    check(res["related_incidents_cut"] == [], "nothing cut")
    check(a == before, "the stored incident is not changed")
    check(names(ri.related(store, lone)) == [], "an incident alone has none")
    # the same user or address without a shared alert is not a link (the NAT case)
    nat = [inc("nat", ["n1"]), inc("nat", ["n2"], first_seen=T0 + 86_400_000)]
    nat[1]["incident_id"] += "x"
    check(names(ri.related(CountingStore(nat), nat[0])) == [], "a shared entity alone never links")


def test_tenants():
    mine, other = inc("a", ["same", "x"]), inc("secret-host", ["same", "x"], tenant="globex")
    store = CountingStore([mine, other])
    res = ri.related(store, mine)
    check(res == {"related_incidents": [], "related_incidents_cut": []},
          f"the same alert id in another tenant leaves no trace: {res}")
    check(store.returned == 0, "the other tenant's incident is not even read")
    # it cannot use up a limit either: more foreign incidents than the limit, one own incident behind them
    foreign = [inc(f"f{i}", ["same"], tenant="globex", seen=1000 + i) for i in range(ri.MAX_RELATED + 5)]
    res = ri.related(CountingStore([mine, inc("b", ["same"]), *foreign]), mine)
    check(names(res) == ["b"] and res["related_incidents_cut"] == [],
          f"foreign incidents never fill the limit: {names(res)[:3]}, {res['related_incidents_cut']}")
    # a store that forgets the tenant is caught by the second check
    leaky = CountingStore([mine, other])
    leaky.find_incidents_by_alerts = lambda t, a, *, exclude, limit: [other]  # type: ignore[method-assign]
    check(names(ri.related(leaky, mine)) == [], "link_campaigns checks the tenant again")
    for tenant in (None, "", " "):
        doc = {**mine, "tenant_id": tenant}
        check(ri.related(CountingStore([mine, inc("b", ["same"])]), doc)["related_incidents"] == [],
              f"an incident with tenant {tenant!r} has none")


def test_limits():
    hub = inc("hub", ["h"])
    n = ri.MAX_RELATED
    res = ri.related(CountingStore([hub, *(inc(f"s{i}", ["h"], seen=i) for i in range(n))]), hub)
    check(len(res["related_incidents"]) == n and res["related_incidents_cut"] == [], "exactly the limit is not a cut")
    res = ri.related(CountingStore([hub, *(inc(f"s{i}", ["h"], seen=i) for i in range(n + 1))]), hub)
    check(len(res["related_incidents"]) == n and res["related_incidents_cut"] == ["max_incidents"],
          f"one more is cut, and said: {len(res['related_incidents'])}, {res['related_incidents_cut']}")
    check(names(res)[0] == f"s{n}" and "s0" not in names(res), "the newest are kept")
    chain = [inc(f"c{i:03}", [str(i), str(i + 1)]) for i in range(60)]
    store = CountingStore(chain)
    res = ri.related(store, chain[0])
    check(store.searches == ri.MAX_SEARCHES and res["related_incidents_cut"] == ["max_searches"]
          and len(res["related_incidents"]) == ri.MAX_SEARCHES,
          f"a very long chain stops and says so: {store.searches}, {res['related_incidents_cut']}")
    res = ri.related(CountingStore([hub, inc("t", ["h"], truncated=True)]), hub)
    check(res["related_incidents_cut"] == ["member_list_cut"], "a related incident with a cut member list is said")
    res = ri.related(CountingStore([hub]), {**hub, "truncated": True})
    check(res["related_incidents_cut"] == ["member_list_cut"], "so is the opened one")
    many = inc("many", [f"m{i:03}" for i in range(200)])
    row = ri.related(CountingStore([many, inc("b", many["member_alert_ids"])]), many)["related_incidents"][0]
    check(len(row["shared_alert_ids"]) == ri.SHARED_ALERTS_SHOWN and row["shared_alert_count"] == 200,
          "few shared ids are listed, the count is the full one")


def test_aged_member_list():
    """The real WS-8 correlator on a fake clock: an incident that lost an alert by age is said, one that did not is not."""
    sys.path.append(str(HERE.parent / "ws8-correlation"))
    from correlator import Correlator
    from shared.allowlist import Allowlist
    from shared.window import DequeWindowCounter
    for horizon_s in (3600, 86400, 7 * 86400):
        # the last alert comes 90 %, then 110 % of the horizon after the first
        for share, lost in ((0.9, False), (1.1, True)):
            clock = [1766649600.0]
            c = Correlator(DequeWindowCounter(), allowlist=Allowlist([]), horizon_s=horizon_s, now_fn=lambda t=clock: t[0])
            for i, at in enumerate((0, 0.5, share)):
                clock[0] = 1766649600.0 + at * horizon_s
                out = c.ingest_alert({"alert_id": f"a{i}", "score": 10, "tenant_id": "acme", "time": int(clock[0] * 1000),
                                      "mitre": {"tactic": f"TA000{1 + i % 2}"}, "actor": {"user": {"name": "u"}}})
            root = out[0]
            check(("a0" not in root["member_alert_ids"]) == lost, f"premise {horizon_s}/{share}: {root['member_alert_ids']}")
            want = ["member_list_aged"] if lost else []
            check(ri.related(CountingStore([root]), root)["related_incidents_cut"] == want,
                  f"opened incident, horizon {horizon_s}, {share}: {want}")
            other = inc("other", ["a2"])
            check(ri.related(CountingStore([root, other]), other)["related_incidents_cut"] == want,
                  f"a related incident, horizon {horizon_s}, {share}: {want}")
            if lost:   # the known gap: seen from the incident that still lists a0, nothing can be found or said
                other = inc("other", ["a0"])
                check(ri.related(CountingStore([root, other]), other)
                      == {"related_incidents": [], "related_incidents_cut": []}, "documented gap, changed? fix the texts")
    for odd in ({"incident_id": "x"}, {"incident_id": "x:0"}, {"first_seen": None}, {"last_seen": "9"}, {}):
        check(not ri._aged({**({"incident_id": "t:ip:a:5", "first_seen": 0, "last_seen": 9} if odd else {}), **odd}),
              f"an odd document raises nothing: {odd}")


def test_two_versions_of_one_incident():
    a = inc("a", ["1"])
    old, new = inc("b", ["1"]), inc("b", ["1", "2"], first_seen=T0 + 86_400_000)
    c = inc("c", ["2"])
    res = ri.related(CountingStore([a, old, new, c]), a)
    check(names(res) == ["b", "c"], f"two stored versions are one incident, the larger one counts: {names(res)}")


def test_ten_thousand():
    crowd = [inc(f"h{i}", [f"a{i}", f"b{i}"], seen=i) for i in range(10_000)]
    a, b = inc("a", ["x", "y"]), inc("b", ["y"])
    store = CountingStore([*crowd, a, b])
    t = time.perf_counter()
    res = ri.related(store, a)
    took = time.perf_counter() - t
    check(names(res) == ["b"] and store.searches == 1 and store.returned == 1,
          f"10,000 unrelated incidents are not read: {store.searches} searches, {store.returned} documents")
    print(f"     10,002 incidents in memory: {store.searches} lookup, {took * 1000:.0f} ms")


def _get(port, path, cookie=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Cookie": cookie} if cookie else {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _serve(store, users=None):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store, users_db=users))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_http():
    a, b = inc("a", ["same"]), inc("b", ["same"])
    other = inc("secret-host", ["same"], tenant="globex")
    store = CountingStore([a, b, other])
    srv, port = _serve(store)
    try:
        for iid in (a["incident_id"], quote(a["incident_id"], safe="")):
            code, body = _get(port, f"/api/v1/incidents/{iid}")
            check(code == 200 and {k: body.get(k) for k in a} == a and names(body) == ["b"],
                  f"stored fields plus the related ones, id plain or encoded ({iid}): {code}")
            check("globex" not in json.dumps(body) and "secret-host" not in json.dumps(body), "no trace of the other tenant")
        check(_get(port, "/incidents/nope")[0] == 404, "an unknown id is 404")
        code, body = _get(port, "/incidents")
        check(code == 200 and all("related_incidents" not in i for i in body["incidents"]),
              "the list does not carry related incidents")
    finally:
        srv.shutdown()

    users = UserStore(":memory:")
    users.create_user("bob", "correct-horse-battery", tenant_id="globex", role="read_only")
    srv, port = _serve(store, users)
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/auth/login", method="POST",
                                     data=json.dumps({"username": "bob", "password": "correct-horse-battery"}).encode())
        with urllib.request.urlopen(req, timeout=5) as r:
            cookie = r.headers["Set-Cookie"].split(";")[0]
        check(_get(port, f"/incidents/{a['incident_id']}")[0] == 401, "no session: 401")
        foreign = _get(port, f"/incidents/{a['incident_id']}?tenant_id=acme", cookie)
        check(foreign == _get(port, "/incidents/nope", cookie) and foreign[0] == 404,
              f"another tenant's incident answers exactly like an unknown one: {foreign}")
        code, body = _get(port, f"/incidents/{other['incident_id']}", cookie)
        check(code == 200 and body["related_incidents"] == [] and body["related_incidents_cut"] == []
              and "acme" not in json.dumps(body), f"the other tenant sees its own incident alone: {body}")
    finally:
        srv.shutdown()


def test_opensearch_query():
    store = OpenSearchStore.__new__(OpenSearchStore)
    calls = []
    store._request = lambda m, p, b=None: calls.append((m, p, b)) or {  # type: ignore[method-assign]
        "hits": {"hits": [{"_source": {"incident_id": "i"}}]}}
    got = store.find_incidents_by_alerts("acme", ["x"], exclude=["root"], limit=7)
    method, path, body = calls[0]
    check(got == [{"incident_id": "i"}] and method == "POST" and path.startswith("/incidents-*/_search"), "one search")
    check("allow_partial_search_results=false" in path, "a missing shard is an error, not an empty answer")
    flt = body["query"]["bool"]["filter"]
    check({"term": {"tenant_id": "acme"}} in flt and {"terms": {"member_alert_ids": ["x"]}} in flt,
          f"tenant and alerts are both in the query: {flt}")
    check(body["query"]["bool"]["must_not"] == [{"terms": {"incident_id": ["root"]}}] and body["size"] == 7,
          "known incidents are left out, the limit is passed on")
    mapping = json.loads((HERE.parent.parent / "contracts/opensearch-mappings/incidents.json").read_text(encoding="utf-8"))
    props = mapping["template"]["mappings"]["properties"]
    check(all(props[f]["type"] == "keyword" for f in ("tenant_id", "member_alert_ids", "incident_id")),
          "the fields it searches are already mapped as keyword")


if __name__ == "__main__":
    for fn in (test_direct_and_chain, test_tenants, test_limits, test_aged_member_list, test_two_versions_of_one_incident,
               test_ten_thousand, test_http, test_opensearch_query):
        fn()
    if FAILS:
        print(f"[FAIL] ws3 related incidents: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print("[OK] ws3 related incidents: shared alert only, one tenant, limits said, nothing written")
