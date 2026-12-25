"""S3b d: OpenSearchStore verifies OpenSearch's certificate against OPENSEARCH_CA_FILE.

The hardened profile serves OpenSearch over HTTPS with FENGARDE's own CA
(infra/opensearch/hardened-certs.sh) and gives WS-3 the public ca.pem. What must hold:

- the right CA and host name: requests succeed on every path and still carry basic auth;
- a certificate from another CA: refused before any request reaches the server;
- a host name the certificate does not name: refused (host names are checked, not only chains);
- https without OPENSEARCH_CA_FILE: the system trust store, so a private CA is refused (an https
  URL never means "skip verification");
- OPENSEARCH_CA_FILE set to a missing file: the store refuses to start.

A real TLS server on loopback, with throwaway certificates made by the openssl command line for
this run only (deleted afterwards). Without openssl the test says SKIP.

Run: python services/ws3-indexer/test_opensearch_tls.py
"""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from storage.opensearch import OpenSearchStore  # noqa: E402

FAILS: list[str] = []
SEEN: list[tuple[str, str | None]] = []
ENV_KEYS = ("OPENSEARCH_CA_FILE", "OPENSEARCH_USERNAME", "OPENSEARCH_PASSWORD")


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


class _Handler(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        SEEN.append((self.path, self.headers.get("Authorization")))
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

    def log_message(self, *_a) -> None:
        pass


def _openssl(cwd: Path, *args: str) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _make_ca(d: Path, name: str) -> None:
    _openssl(d, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out",
             f"{name}.pem", "-days", "2", "-subj", f"/CN={name}",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-addext", "subjectKeyIdentifier=hash")


def _make_certs(d: Path) -> None:
    _make_ca(d, "ca")
    _make_ca(d, "rogue")
    (d / "ext.cnf").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"
                               "keyUsage=critical,digitalSignature,keyEncipherment\n"
                               "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n", encoding="ascii")
    _openssl(d, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr",
             "-subj", "/CN=localhost")
    _openssl(d, "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "2",
             "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf")


def _fails(url: str) -> bool:
    """True when the store refuses (an exception) and the server saw nothing."""
    SEEN.clear()
    try:
        OpenSearchStore(url=url, timeout=5)._request("GET", "/_cluster/health")
    except Exception:  # noqa: BLE001 - any refusal counts; the point is "no request went through"
        return not SEEN
    return False


def run(d: Path) -> None:
    _make_certs(d)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(d / "srv.pem"), str(d / "srv.key"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    good, by_ip = f"https://localhost:{port}", f"https://127.0.0.1:{port}"
    try:
        # Right CA + right host name: all three request paths work and keep basic auth.
        os.environ["OPENSEARCH_CA_FILE"] = str(d / "ca.pem")
        os.environ["OPENSEARCH_USERNAME"] = "fengarde_indexer"
        os.environ["OPENSEARCH_PASSWORD"] = "pw"
        store = OpenSearchStore(url=good, timeout=5)
        store._request("GET", "/_cluster/health")
        store.bulk_index([("alerts-x", "a1", {"x": 1})])
        store.bulk_write([("index", "alerts-x", "a1", {"x": 1})])
        check(len(SEEN) == 3, f"right CA: expected 3 requests, saw {len(SEEN)}")
        check(all(auth and auth.startswith("Basic ") for _p, auth in SEEN), "right CA: basic auth kept")

        os.environ["OPENSEARCH_CA_FILE"] = str(d / "rogue.pem")
        check(_fails(good), "a certificate from another CA must be refused")

        os.environ["OPENSEARCH_CA_FILE"] = str(d / "ca.pem")
        check(_fails(by_ip), "a host name the certificate does not name must be refused")

        os.environ.pop("OPENSEARCH_CA_FILE")
        check(_fails(good), "https without OPENSEARCH_CA_FILE uses the system store and refuses a private CA")

        os.environ["OPENSEARCH_CA_FILE"] = str(d / "missing.pem")
        try:
            OpenSearchStore(url=good, timeout=5)
            check(False, "a missing OPENSEARCH_CA_FILE must stop the store at start-up")
        except (OSError, ssl.SSLError):
            pass
    finally:
        server.shutdown()


def main() -> None:
    if shutil.which("openssl") is None:
        print("[SKIP] OpenSearch TLS: no openssl command to make throwaway certificates")
        return
    saved = {k: os.environ.pop(k, None) for k in ENV_KEYS}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp))
    finally:
        for k, v in saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v
    if FAILS:
        print("[FAIL] OpenSearch TLS:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] OpenSearch TLS: OPENSEARCH_CA_FILE verified (right CA + host name pass on every path with "
          "basic auth; other CA, wrong host name, system store and a missing CA file all refused)")


if __name__ == "__main__":
    main()
