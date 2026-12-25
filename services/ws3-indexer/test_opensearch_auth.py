"""S3: OpenSearchStore sends HTTP basic auth when OPENSEARCH_USERNAME is set, and nothing otherwise.

The hardened profile turns the OpenSearch security plugin on and gives WS-3 its own
fengarde_indexer user (infra/docker-compose.hardened.yml). Every request path (`_request`,
`bulk_index`, `bulk_write`) must carry the credential; the demo profile (variables unset) must
send no Authorization header at all, byte for byte the pre-S3 requests.

A real loopback HTTP server records the headers; no OpenSearch needed.

Run: python services/ws3-indexer/test_opensearch_auth.py
"""
from __future__ import annotations

import base64
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from storage.opensearch import OpenSearchStore  # noqa: E402

FAILS: list[str] = []
SEEN: list[tuple[str, str, str | None]] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


class _Handler(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        SEEN.append((self.command, self.path.split("?")[0], self.headers.get("Authorization")))
        if self.path.split("?")[0] == "/_bulk":
            body = {"errors": False, "items": [{"index": {"status": 201, "_id": "a1"}}]}
        else:
            body = {"acknowledged": True}
        data = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_PUT = do_POST = _answer

    def log_message(self, *_a) -> None:  # keep test output quiet
        pass


def _exercise(url: str) -> None:
    store = OpenSearchStore(url=url, timeout=5)
    store._request("GET", "/_cluster/health")
    store.bulk_index([("alerts-x", "a1", {"x": 1})])
    store.bulk_write([("index", "alerts-x", "a1", {"x": 1})])


def run() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    saved = {k: os.environ.pop(k, None) for k in ("OPENSEARCH_USERNAME", "OPENSEARCH_PASSWORD")}
    try:
        # demo profile: no variables -> no header on any path
        _exercise(url)
        check(len(SEEN) == 3, f"expected 3 requests without auth, saw {len(SEEN)}")
        check(all(auth is None for _m, _p, auth in SEEN),
              f"demo profile must send no Authorization header, saw {SEEN}")

        # hardened profile: every path carries Basic <user:password>
        SEEN.clear()
        os.environ["OPENSEARCH_USERNAME"] = "fengarde_indexer"
        os.environ["OPENSEARCH_PASSWORD"] = "pa:ss-Word_1"
        _exercise(url)
        want = "Basic " + base64.b64encode(b"fengarde_indexer:pa:ss-Word_1").decode("ascii")
        check(len(SEEN) == 3, f"expected 3 requests with auth, saw {len(SEEN)}")
        paths = sorted(p for _m, p, _a in SEEN)
        check(paths == ["/_bulk", "/_bulk", "/_cluster/health"], f"unexpected request paths {paths}")
        for method, path, auth in SEEN:
            check(auth == want, f"{method} {path}: Authorization {auth!r}, want {want!r}")

        # a username with an empty password still sends the header (OpenSearch then answers 401)
        SEEN.clear()
        os.environ["OPENSEARCH_PASSWORD"] = ""
        OpenSearchStore(url=url, timeout=5)._request("GET", "/")
        check(SEEN and SEEN[0][2] == "Basic " + base64.b64encode(b"fengarde_indexer:").decode("ascii"),
              f"empty password must still send the username, saw {SEEN}")
    finally:
        server.shutdown()
        for k, v in saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v


if __name__ == "__main__":
    run()
    if FAILS:
        print("[FAIL] OpenSearch basic auth:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] OpenSearch basic auth: header on _request, bulk_index and bulk_write when "
          "OPENSEARCH_USERNAME is set; none when unset")
