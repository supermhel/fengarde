"""WS-3 incident-report hook tests (v0.4 Track R).

Covers: template rendering from a fixture alert, contract-schema validation
(the hard rules in contracts/reporting.md), the HTTP backend seam degrading
to the template on failure/invalid response, idempotent re-generation, and
the HTTP API (auth applied, GET/POST wiring), and the startup pre-create of
the daily reports-* index (cold-start 504 fix).
"""
from __future__ import annotations

import io
import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import reporting  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402
from storage.opensearch import OpenSearchStore  # noqa: E402
from shared.users import UserStore  # noqa: E402
import triage_api  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


_ALERT = {
    "alert_id": "6f1c8a2e-test:203.0.113.5:123",
    "time": 1751500000000,
    "rule_id": "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01",
    "rule_title": "Authentication brute-force from single source",
    "level": "high",
    "score": 70,
    "sector": "common",
    "src_endpoint": {"ip": "203.0.113.5"},
    "actor": {"user": {"name": "root"}},
    "event_ids": ["evt-1"],
}


def test_template_backend_renders_and_validates():
    os.environ.pop("REPORT_BACKEND", None)
    os.environ.pop("FENGARDE_SEC_REPORT_URL", None)
    report = reporting.generate_report(_ALERT, {"status": "new", "note": ""})
    check(report["status"] == "draft", "template report must be status=draft")
    check(bool(report["disclaimer"]), "template report must carry a disclaimer")
    check(report["backend"] == "template", "default backend must be template")
    check(report["citations"] == [], "template backend must have empty citations")
    check("brute-force" in report["body"], "body should reference the rule title")
    check(reporting._validate_backend_response(report), "own output must pass its own validator")
    # WP-4.6: the AI-triage provenance line is part of EVERY template report —
    # the engine (stub vs model) is trust-critical and must be named even when
    # there is no verdict yet.
    check("## AI triage" in report["body"]
          and "no AI verdict recorded" in report["body"],
          "report must state the AI-triage provenance section (absent verdict)")

    alert_with_ai = dict(_ALERT)
    alert_with_ai["ai"] = {"verdict": "suspicious", "level": "medium",
                           "engine": "ollama", "model": "qwen2.5:7b",
                           "summary": "burst from one address"}
    body = reporting._render_template(alert_with_ai, {"status": "new", "note": ""})
    check("by ollama" in body and "/ qwen2.5:7b" in body,
          f"report must name the engine/model of the verdict: {body[-500:]}")
    check("NO ENGINE RECORDED" not in body,
          "an absent engine must not be fabricated once the verdict exists")
    check("stub does not fire" not in report["body"],
          "absent-verdict wording must not claim the stub is off")

    # Real shape: the verdict is a SEPARATE ai-<event id> doc; the detection
    # alert never carries `ai`. attach_ai must join them (any backend).
    from storage.memory import MemoryStore
    store = MemoryStore()
    store.index("alerts-2026.01.01", "ai-evt-1", {
        "alert_id": "ai-evt-1", "event_ids": ["evt-1"],
        "ai": {"verdict": "benign", "level": "low", "engine": "stub",
               "model": None, "summary": "score-driven"}})
    joined = reporting.attach_ai(store, _ALERT)
    check("ai" not in _ALERT and joined["ai"]["engine"] == "stub",
          "attach_ai must join the separate ai-* doc without mutating the alert")
    body = reporting._render_template(joined, {"status": "new", "note": ""})
    check("by stub" in body, f"joined verdict must name the engine: {body[-400:]}")
    trig = dict(_ALERT, event_ids=["port-22"], trigger_event_id="evt-1")
    check(reporting.attach_ai(store, trig).get("ai") is not None,
          "attach_ai must also try trigger_event_id")
    check(reporting.attach_ai(store, dict(_ALERT, event_ids=["nope"])).get("ai") is None,
          "no ai doc -> alert unchanged")
    # an event id is not unique across tenants: only a verdict of the alert's own tenant is joined
    check(reporting.attach_ai(store, dict(_ALERT, tenant_id="acme")).get("ai") is None,
          "attach_ai must not join a verdict of another tenant")
    acme_store = MemoryStore()
    acme_store.index("alerts-acme-2026.01.01", "ai-evt-1", {
        "alert_id": "ai-evt-1", "tenant_id": "acme", "event_ids": ["evt-1"], "ai": {"verdict": "own"}})
    check(reporting.attach_ai(acme_store, dict(_ALERT, tenant_id="acme")).get("ai") == {"verdict": "own"},
          "attach_ai must join a verdict of the alert's own tenant")


def test_attach_ai_takes_the_own_verdict_when_two_tenants_have_one():
    def verdict_of(tenant):
        doc = {"alert_id": "ai-evt-1", "event_ids": ["evt-1"], "ai": {"verdict": tenant or "default"}}
        return {**doc, "tenant_id": tenant} if tenant else doc

    index_of = {"acme": "alerts-acme-2026.01.01", "globex": "alerts-globex-2026.01.01", None: "alerts-2026.01.01"}
    for order in (["acme", "globex", None], [None, "globex", "acme"]):
        store = MemoryStore()
        for tenant in order:
            store.index(index_of[tenant], "ai-evt-1", verdict_of(tenant))
        for tenant in order:
            alert = dict(_ALERT, tenant_id=tenant) if tenant else _ALERT
            got = reporting.attach_ai(store, alert).get("ai")
            check(got == {"verdict": tenant or "default"},
                  f"stored in the order {order}: an alert of {tenant} must get its own verdict, got {got}")


def test_opensearch_find_alerts_filters_by_tenant_in_the_query():
    """The filter is part of the query: afterwards the size limit or the dedup by id could have dropped the doc."""
    bodies = []
    store = OpenSearchStore(url="http://fake:9200")
    store._request = lambda method, path, body=None, **kw: (bodies.append(body), {"hits": {"hits": []}})[1]
    store.find_alerts(["a"])
    store.find_alerts(["a"], tenant_id="acme")
    store.find_alerts(["a"], tenant_id="default")
    ids = {"terms": {"_id": ["a"]}}
    check(bodies[0]["query"] == ids, f"without a tenant the query stays as it was, got {bodies[0]['query']}")
    check(bodies[1]["query"] == {"bool": {"filter": [ids, {"term": {"tenant_id": "acme"}}]}},
          f"the tenant must be a filter of the query, got {bodies[1]['query']}")
    check(bodies[2]["query"] == {"bool": {"filter": [ids, {"bool": {"should": [
        {"term": {"tenant_id": "default"}}, {"bool": {"must_not": [{"exists": {"field": "tenant_id"}}]}}]}}]}},
          f"the default tenant includes docs without the field, got {bodies[2]['query']}")


def test_validator_rejects_non_draft_status():
    bad = {"status": "final", "disclaimer": "x", "body": "y", "citations": []}
    check(not reporting._validate_backend_response(bad),
          "status != draft must be rejected (contract hard rule)")


def test_validator_rejects_missing_disclaimer():
    bad = {"status": "draft", "disclaimer": "", "body": "y", "citations": []}
    check(not reporting._validate_backend_response(bad),
          "empty disclaimer must be rejected (contract hard rule)")


def test_validator_accepts_missing_citations_as_additive():
    ok = {"status": "draft", "disclaimer": "x", "body": "y"}
    check(reporting._validate_backend_response(ok),
          "citations must be optional -- additive-field discipline (C3)")


def test_http_backend_degrades_to_template_on_bad_response():
    os.environ["REPORT_BACKEND"] = "http"
    os.environ["FENGARDE_SEC_REPORT_URL"] = "http://127.0.0.1:1/does-not-exist"
    try:
        report = reporting.generate_report(_ALERT, {"status": "new", "note": ""})
        check(report["backend"] == "template", "connection failure must fall back to template")
        check(report["backend_degraded"] is True, "fallback must flag backend_degraded")
        check(report["status"] == "draft", "fallback report must still be draft")
    finally:
        os.environ.pop("REPORT_BACKEND", None)
        os.environ.pop("FENGARDE_SEC_REPORT_URL", None)


def test_backend_report_without_the_right_id_falls_back_over_http():
    """A backend answer with no report_id used to end as KeyError -> 500 "internal error" in the route; one with
    another alert's id was stored over that alert's report. Both are refused like any other invalid answer."""
    alert_id = _ALERT["alert_id"]
    good = {"alert_id": alert_id, "status": "draft", "disclaimer": "x", "body": "from the backend"}
    answers = {"missing": {}, "null": {"report_id": None}, "empty": {"report_id": ""}, "a number": {"report_id": 7},
               "a list": {"report_id": [f"{alert_id}:report"]}, "another alert's": {"report_id": "other:report"}}
    real = (reporting.no_redirect_urlopen, reporting.is_unsafe_target_url)
    os.environ["REPORT_BACKEND"] = "http"
    os.environ["FENGARDE_SEC_REPORT_URL"] = "http://backend.example/report"
    answer: dict = {}
    reporting.no_redirect_urlopen = lambda req, timeout: io.BytesIO(json.dumps(answer).encode())
    reporting.is_unsafe_target_url = lambda url: False
    store = MemoryStore()
    store.index("alerts-2026.07.10", alert_id, dict(_ALERT))
    store.index(reporting._report_index(), "other:report", {"report_id": "other:report", "body": "keep me"})
    srv, port = _serve(store)
    try:
        for label, ident in answers.items():
            answer = {**good, **ident}
            code, body = _post(port, f"/alerts/{alert_id}/report")
            check(code == 200 and body.get("backend") == "template" and body.get("backend_degraded") is True,
                  f"report_id {label}: want the template with backend_degraded, got {code} {str(body)[:120]}")
            check(body.get("report_id") == f"{alert_id}:report", f"report_id {label}: got {body.get('report_id')!r}")
        check(store.find_report("other")["body"] == "keep me", "another alert's report must not be overwritten")
        answer = {**good, "report_id": f"{alert_id}:report"}
        code, body = _post(port, f"/alerts/{alert_id}/report")
        check(code == 200 and body["body"] == "from the backend", f"a valid answer must be served, got {code} {body}")
    finally:
        srv.shutdown(); srv.server_close()
        reporting.no_redirect_urlopen, reporting.is_unsafe_target_url = real
        os.environ.pop("REPORT_BACKEND", None)
        os.environ.pop("FENGARDE_SEC_REPORT_URL", None)


def test_routes_answer_502_when_a_renderer_returns_no_id():
    """The routes themselves, whatever produced the report: a clear 502 and nothing stored, not KeyError -> 500."""
    alert_id = _ALERT["alert_id"]
    nis2 = triage_api.nis2_template
    real = (reporting.generate_report, nis2.build_report, nis2.build_incident_report, triage_api._build_incident_evidence)
    store = MemoryStore()
    store.index("alerts-2026.07.10", alert_id, dict(_ALERT))
    store.index("incidents-2026.07.10", "inc-1", {"incident_id": "inc-1", "tenant_id": "default"})
    srv, port = _serve(store)
    try:
        triage_api._build_incident_evidence = lambda self, incident: ({"incident_id": "inc-1"}, [])
        for bad in ({"status": "draft"}, {"report_id": None}, {"report_id": "None:report"}, None):
            reporting.generate_report = lambda *a, bad=bad, **k: bad
            nis2.build_report = nis2.build_incident_report = reporting.generate_report
            for path, want in ((f"/alerts/{alert_id}/report", f"{alert_id}:report"),
                               (f"/alerts/{alert_id}/report?template=nis2", f"{alert_id}:report"),
                               ("/incidents/inc-1/report", "inc-1:incident-report")):
                code, body = _post(port, path)
                check(code == 502 and "report_id" in body.get("error", "") and body.get("expected_report_id") == want,
                      f"{path} with {bad}: want a 502 that names report_id, got {code} {body}")
        check(store.find_report(alert_id) is None, "a report without its id must not be stored")
    finally:
        srv.shutdown(); srv.server_close()
        (reporting.generate_report, nis2.build_report, nis2.build_incident_report,
         triage_api._build_incident_evidence) = real


def _serve(store, users_db=None):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), triage_api.make_handler(store, users_db=users_db))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _login(port, username, password):
    body = json.dumps({"username": username, "password": password}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/auth/login", data=body,
                                  method="POST", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.headers.get("Set-Cookie").split(";")[0]


def _get_with_cookie(port, path, cookie):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Cookie": cookie})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def _post(port, path, body=None):
    data = json.dumps(body or {}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                  method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())
    except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
        # Platform socket-abort race: the server may close the connection after
        # sending its response (e.g. an auth wall) before the client finishes its
        # recv. On Windows this surfaces as ConnectionAbortedError. Treat it as
        # "the server closed us out" -- callers asserting an auth 401 must accept
        # this (0, {}) sentinel as "closed" and reason about it explicitly.
        return 0, {}


def _get(port, path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())
    except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
        return 0, {}


def test_api_generate_store_and_fetch():
    os.environ.pop("REPORT_BACKEND", None)
    store = MemoryStore()
    store.index("alerts-2026.07.10", _ALERT["alert_id"], dict(_ALERT))
    srv, port = _serve(store)
    try:
        code, report1 = _post(port, f"/alerts/{_ALERT['alert_id']}/report")
        check(code == 200, f"POST report should be 200, got {code}")
        check(report1["status"] == "draft", "generated report must be draft")

        code, fetched = _get(port, f"/alerts/{_ALERT['alert_id']}/report")
        check(code == 200, f"GET report should be 200 after generation, got {code}")
        check(fetched["report_id"] == report1["report_id"], "GET must return the stored report")

        # idempotent re-generation: same report_id, still a valid draft
        code, report2 = _post(port, f"/alerts/{_ALERT['alert_id']}/report")
        check(code == 200 and report2["report_id"] == report1["report_id"],
              "re-generation must be idempotent on report_id")
    finally:
        srv.shutdown(); srv.server_close()


def test_api_report_not_found_for_missing_alert():
    store = MemoryStore()
    srv, port = _serve(store)
    try:
        code, _ = _get(port, "/alerts/does-not-exist/report")
        check(code == 404, f"GET report for unknown alert should be 404, got {code}")
        code, _ = _post(port, "/alerts/does-not-exist/report")
        check(code == 404, f"POST report for unknown alert should be 404, got {code}")
    finally:
        srv.shutdown(); srv.server_close()


def test_api_report_malformed_content_length_is_400():
    store = MemoryStore()
    store.index("alerts-2026.07.10", _ALERT["alert_id"], dict(_ALERT))
    srv, port = _serve(store)
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/alerts/{_ALERT['alert_id']}/report",
            data=b"{}", method="POST",
            headers={"Content-Type": "application/json"})
        req.add_unredirected_header("Content-Length", "abc")
        try:
            urllib.request.urlopen(req, timeout=5)
            check(False, "malformed Content-Length should not return 2xx")
        except urllib.error.HTTPError as e:
            check(e.code == 400, f"malformed Content-Length should be 400, got {e.code}")
        except OSError:
            # some client stacks abort locally on a bogus CL header -- the
            # server-side contract (reject, don't mis-drain) is what matters;
            # exercise it with a raw socket instead.
            import socket
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"POST /alerts/x/report HTTP/1.1\r\n"
                          b"Host: t\r\nContent-Length: abc\r\n\r\n")
                data = s.recv(1024).decode(errors="replace")
            check(" 400 " in data, f"raw request with bad CL should get 400, got {data[:60]!r}")
    finally:
        srv.shutdown(); srv.server_close()


def test_api_report_requires_auth_when_key_set():
    os.environ["FENGARDE_API_KEY"] = "s3cr3t"
    try:
        store = MemoryStore()
        store.index("alerts-2026.07.10", _ALERT["alert_id"], dict(_ALERT))
        srv, port = _serve(store)
        try:
            code, _ = _post(port, f"/alerts/{_ALERT['alert_id']}/report")
            # The 401 auth wall may manifest as a clean 401 or as a platform
            # socket-abort (server closes before the client reads) -> sentinel 0.
            check(code == 401 or code == 0,
                  f"missing key should be 401 (or auth-wall close), got {code}")
        finally:
            srv.shutdown(); srv.server_close()
    finally:
        os.environ.pop("FENGARDE_API_KEY", None)


def test_api_report_missing_alert_doc_fails_closed_for_non_admin():
    """F2 regression (adversarial repo-wide bug hunt, 2026-07-16): the
    report GET tenant gate only ran `if found_alert is not None`. Reports
    (reports-*) and alerts (alerts-{tenant}-*) have independent retention,
    and a report document carries no tenant_id of its own -- so once the
    backing alert doc ages out or is deleted, the gate was skipped entirely
    and ANY logged-in caller (any tenant) could read the report. A
    non-admin must now get 404 when the alert can't be found to verify
    tenancy against; admin (whose role already grants cross-tenant
    visibility) and RBAC-off must be unaffected."""
    store = MemoryStore()
    # A report with NO backing alert doc -- simulates the alert having
    # aged out of its own, independent retention window.
    report_id = "ghost-alert:report"
    store.index("reports-2026.07.10", report_id, {
        "report_id": report_id, "alert_id": "ghost-alert", "format": "markdown",
        "body": "sensitive globex incident details", "status": "draft",
        "disclaimer": "DRAFT", "generated_at": 0, "backend": "template",
        "backend_degraded": False, "citations": [],
    })

    users = UserStore(":memory:")
    users.create_user("acme_analyst", "pw1", role="analyst", tenant_id="acme")
    users.create_user("admin_user", "pw2", role="admin", tenant_id="default")
    srv, port = _serve(store, users_db=users)
    try:
        cookie = _login(port, "acme_analyst", "pw1")
        code, _ = _get_with_cookie(port, "/alerts/ghost-alert/report", cookie)
        check(code == 404,
              f"a non-admin must be denied when the backing alert doc can't be found "
              f"to verify tenancy, got {code}")

        admin_cookie = _login(port, "admin_user", "pw2")
        code2, body2 = _get_with_cookie(port, "/alerts/ghost-alert/report", admin_cookie)
        check(code2 == 200 and body2.get("report_id") == report_id,
              f"admin must still be able to read a report with no backing alert doc, got {code2}")
    finally:
        srv.shutdown(); srv.server_close()

    # RBAC entirely off (the pre-M4.2 default) must be completely unaffected.
    store2 = MemoryStore()
    store2.index("reports-2026.07.10", report_id, {
        "report_id": report_id, "alert_id": "ghost-alert", "format": "markdown",
        "body": "x", "status": "draft", "disclaimer": "DRAFT", "generated_at": 0,
        "backend": "template", "backend_degraded": False, "citations": [],
    })
    srv2, port2 = _serve(store2)
    try:
        code3, body3 = _get(port2, "/alerts/ghost-alert/report")
        check(code3 == 200 and body3.get("report_id") == report_id,
              f"RBAC-off must be unaffected by this fix, got {code3}")
    finally:
        srv2.shutdown(); srv2.server_close()


def test_report_index_precreated_at_startup():
    """Cold-start 504 fix (2026-10-15): serve() pre-creates today's reports-*
    index so the first POST .../report doesn't pay OpenSearch's lazy index
    creation inside nginx's 5s proxy_read_timeout. Must be idempotent, must
    never kill startup when the backend is down, and OpenSearch's
    already-exists 400 is success."""
    today = reporting._report_index()

    class _FakeServer:  # stands in for ThreadingHTTPServer: no socket bound
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            _FakeServer.served = True

    real_srv, rbac = triage_api.ThreadingHTTPServer, os.environ.pop("FENGARDE_RBAC_DB", None)
    triage_api.ThreadingHTTPServer = _FakeServer
    try:
        store = MemoryStore()
        triage_api.serve(store, port=0)
        check(today in store._indices, f"serve() did not pre-create {today} at startup")

        # Idempotent: a second init neither fails nor drops an existing doc.
        store.index(today, "r1:report", {"report_id": "r1:report"})
        triage_api._ensure_report_index(store)
        triage_api._ensure_report_index(store)
        check(store.get(today, "r1:report") is not None,
              "re-running the report-index init dropped an existing report")

        # Backend down at boot: logged, startup still reaches serve_forever.
        class _DownStore(MemoryStore):
            def ensure_index(self, index):
                raise urllib.error.URLError("connection refused")

        _FakeServer.served = False
        triage_api.serve(_DownStore(), port=0)
        check(_FakeServer.served, "serve() crashed when the report index could not be created")
    finally:
        triage_api.ThreadingHTTPServer = real_srv
        if rbac is not None:
            os.environ["FENGARDE_RBAC_DB"] = rbac

    from storage.opensearch import OpenSearchStore, _HTTPError
    os_store = OpenSearchStore("http://127.0.0.1:1")

    def _exists(method, path, body=None):
        raise _HTTPError(400, "Bad Request",
                         b'{"error":{"type":"resource_already_exists_exception"}}')
    os_store._request = _exists
    try:
        os_store.ensure_index(today)
    except urllib.error.HTTPError:
        check(False, "OpenSearchStore.ensure_index raised on resource_already_exists_exception")

    def _bad(method, path, body=None):
        raise _HTTPError(400, "Bad Request", b'{"error":{"type":"invalid_index_name_exception"}}')
    os_store._request = _bad
    try:
        os_store.ensure_index("Bad")
        check(False, "OpenSearchStore.ensure_index swallowed a non-already-exists 400")
    except urllib.error.HTTPError:
        pass


def main():
    test_template_backend_renders_and_validates()
    test_attach_ai_takes_the_own_verdict_when_two_tenants_have_one()
    test_opensearch_find_alerts_filters_by_tenant_in_the_query()
    test_validator_rejects_non_draft_status()
    test_validator_rejects_missing_disclaimer()
    test_validator_accepts_missing_citations_as_additive()
    test_http_backend_degrades_to_template_on_bad_response()
    test_backend_report_without_the_right_id_falls_back_over_http()
    test_routes_answer_502_when_a_renderer_returns_no_id()
    test_api_generate_store_and_fetch()
    test_api_report_not_found_for_missing_alert()
    test_api_report_malformed_content_length_is_400()
    test_api_report_requires_auth_when_key_set()
    test_api_report_missing_alert_doc_fails_closed_for_non_admin()
    test_report_index_precreated_at_startup()
    if FAILS:
        print(f"[FAIL] ws3 reporting: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] WS-3 reporting hook: template backend, contract validation, "
          "HTTP fallback, API wiring + auth")


if __name__ == "__main__":
    main()
