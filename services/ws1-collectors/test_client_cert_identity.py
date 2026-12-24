"""ADR-012 S2-M: a TLS client certificate that ws1 verified identifies the sender (mTLS HTTP ingest, syslog over TLS).

Zero-infra: memory bus, real listeners on ephemeral loopback ports, a test PKI generated at run time
(``tls_testcerts.py``, nothing committed). Every connection is a real TLS handshake through Python's ssl module
(OpenSSL). Run: python services/ws1-collectors/test_client_cert_identity.py

  1. configuration refused at start (fail closed, before any port is bound): a missing setting, an unreadable file,
     a client-CA file with no CA, a CRL file with no CRL, a context that does not REQUIRE a client certificate, a
     bearer token or the dev switch next to the certificate, no usable FENGARDE_SENDER_AUTH_KEY, syslog over TLS with
     newline framing; no error text quotes the key
  2. HTTP mTLS: two certificates from ONE peer address (and behind one X-Forwarded-For gateway) give two senders,
     ``meta.sender_auth = {"method": "mtls", "id": <CN>}``, each signed so WS-2's check accepts it
  3. HTTP negatives, none of which ever writes a sender_auth: no client certificate, a certificate from another CA
     with the same CN, an expired one, one not yet valid, one without the clientAuth usage, a revoked one (CRL), a
     plaintext client on the TLS port (handshake refused, counted); a verified certificate whose subject has no CN,
     two CNs or a CN outside the id character class, incl. a trailing newline (403, counted); a 65-character CN;
     one address holding its connection cap (handshake never finished) cannot take a further slot (counted)
  4. spoofed identity on a valid connection: X-Forwarded-For, X-Fengarde-Source, a bearer token of another sender,
     a ``sender_auth`` in the record body: the sender stays the certificate's CN, the body claim stays body data
  5. NEGATIVE CONTROLS: with ws1's CN check replaced by "accept anything", a connection that carries no verified
     certificate (a CERT_OPTIONAL context forced past the constructor) is accepted as a sender (the check is
     load-bearing); the real check refuses the same connection with 403
  6. syslog over TLS (RFC 5425, octet-counting): two certificates give ``syslog_tls`` senders alpha and beta, signed;
     no certificate / another CA / expired / not yet valid / serverAuth-only / revoked: handshake refused, nothing
     produced; a CN that is no id: connection
     closed before any frame, nothing produced; a certificate that expires while the connection is open: closed,
     no frame after that produced; a sender's deterministic ingest_id differs from another sender's for the same line
     and from any plaintext line's (domain separated); stop() closes a connection still in its handshake; the
     daemon's syslog-TLS listener has its own dispatcher (UDP traffic cannot spend its rate budget)
  7. the REAL ws1 daemon (subprocess): with INGEST_MTLS_* and SYSLOG_TLS_* set it stays up (/health 200) and the
     mTLS port accepts a certificate POST; a missing client CA, or no FENGARDE_SENDER_AUTH_KEY, makes it EXIT with
     status 2 with "is configured but did not start" (the operator asked for authenticated ingest), also when only
     SYSLOG_TLS_HOST / SYSLOG_TLS_PORT are set; the key never reaches its output
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

KEY = "ws1-test-client-cert-key-0123456789-abcdef"  # >= 32 characters, >= 8 distinct
os.environ["FENGARDE_SENDER_AUTH_KEY"] = KEY

from shared.bus import Bus  # noqa: E402
from shared import sender_auth  # noqa: E402
from collectors import http_json_collector as http_mod  # noqa: E402
from collectors import syslog_tcp_server as tcp_mod  # noqa: E402
from collectors.http_json_collector import HttpJsonCollector  # noqa: E402
from collectors.syslog_dispatch import build_raw_event  # noqa: E402
from collectors.syslog_tcp_server import SyslogTCPServer  # noqa: E402
from collectors.tls_identity import build_server_context, cert_sender_id  # noqa: E402
from tls_testcerts import DAY, TestPKI  # noqa: E402
from testkit_daemon import LogTail, stop  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID  # noqa: E402

FAILS: list = []
URL = "/v1/ingest?source_type=windows_eventlog"
REC = {"EventID": 4625, "Computer": "WIN-DEV-01"}
SYSLOG_LINE = b"<134>Jun 10 13:55:36 wks-a app[1]: hello over tls"
GATEWAY = "172.21.0.1"


def check(cond, msg):
    print(f"[{'OK' if cond else 'FAIL'}] {msg}")
    if not cond:
        FAILS.append(msg)


def refused(fn, exc=ValueError) -> str:
    """The error text when ``fn`` raises ``exc``, else '' (so a missing refusal fails the check)."""
    try:
        fn()
    except exc as e:
        return str(e) or type(e).__name__
    return ""


def wait_for(cond, timeout=5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


def post(port, ctx, record=None, headers=None):
    """POST one record over TLS; (status, body) or (None, exception name) when the handshake or the read fails."""
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    try:
        conn.request("POST", URL, body=json.dumps(record or REC).encode(), headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read()
    except (OSError, http.client.HTTPException) as exc:
        return None, type(exc).__name__
    finally:
        conn.close()


def plaintext_post(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("POST", URL, body=json.dumps(REC).encode())
        return conn.getresponse().status
    except (OSError, http.client.HTTPException) as exc:
        return type(exc).__name__
    finally:
        conn.close()


def frame(line: bytes) -> bytes:
    return str(len(line)).encode() + b" " + line


def syslog_send(port, ctx, frames, *, pause=0.0):
    """Connect, send octet-counted frames, close. Returns None, or the exception name when the server refused."""
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        tls = ctx.wrap_socket(raw, server_hostname="127.0.0.1")
    except OSError as exc:
        raw.close()
        return type(exc).__name__
    try:
        for f in frames:
            tls.sendall(f)
            if pause:
                time.sleep(pause)
        try:
            tls.settimeout(0.5)
            tls.recv(1)  # TLS 1.3: a refused client certificate arrives as an alert on the first read
        except (socket.timeout, ssl.SSLWantReadError):
            pass
        return None
    except OSError as exc:
        return type(exc).__name__
    finally:
        tls.close()


class Fresh:
    """The memory bus keeps a topic's history (``drain`` is not destructive): ``new()`` returns only the messages
    produced since the previous call."""

    def __init__(self, bus):
        self.bus, self.seen = bus, 0

    def new(self) -> list:
        msgs = self.bus.drain("raw.events")
        out, self.seen = msgs[self.seen:], len(msgs)
        return out


def signed_ok(meta, payload) -> bool:
    return sender_auth.verified_sender_auth(sender_auth.load_key(KEY), payload) == (
        meta["sender_auth"]["method"], meta["sender_auth"]["id"])


def main() -> int:
    tmp = tempfile.TemporaryDirectory()
    pki = TestPKI(tmp.name)
    alpha, beta = pki.client("alpha"), pki.client("beta")
    rogue = pki.client("alpha", ca=pki.ca_b)
    expired = pki.client("alpha", before=-30 * DAY, after=-DAY)
    future = pki.client("alpha", before=DAY, after=30 * DAY)
    server_only = pki.client("alpha", eku=ExtendedKeyUsageOID.SERVER_AUTH)
    revoked = pki.client("alpha")
    no_cn = pki.leaf(pki.ca_a, org="FENGARDE test")
    two_cn = pki.leaf(pki.ca_a, "alpha", "beta")
    bad_cn = pki.client("alpha beta")
    nl_cn = pki.client("alpha\n")
    crl = pki.crl_pem(revoked=[revoked])
    S = pki.server

    # 1. configuration refused at start ----------------------------------------------------------------------
    check(bool(refused(lambda: build_server_context(None, S.key_pem, pki.ca_a.pem))),
          "1 a missing server certificate setting is refused")
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, ""))),
          "1 a missing client CA setting is refused")
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, str(Path(tmp.name) / "nope.pem")),
                       OSError)), "1 an unreadable client CA file is refused (OSError)")
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, alpha.pem))),
          "1 a client CA file that holds only a leaf certificate (no CA) is refused")
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem, crl_file=pki.ca_b.pem))),
          "1 a CRL file that holds no CRL is refused")
    crl_plus_ca = str(Path(tmp.name) / "crl-plus-ca.pem")
    Path(crl_plus_ca).write_bytes(Path(crl).read_bytes() + Path(pki.ca_b.pem).read_bytes())
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem, crl_file=crl_plus_ca))),
          "1 a CRL file that also holds a certificate is refused (it would become a trust anchor)")
    stale = pki.crl_pem(last=-10 * DAY, next_=-DAY)
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem, crl_file=stale))),
          "1 a CRL past its nextUpdate is refused at start (OpenSSL would refuse every sender while ws1 looks up)")
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem,
                                                    crl_file=pki.crl_pem(pki.ca_b)))),
          "1 a CRL issued by another CA than the client CA is refused at start")
    two_cas = str(Path(tmp.name) / "two-cas.pem")
    Path(two_cas).write_bytes(Path(pki.ca_a.pem).read_bytes() + Path(pki.ca_b.pem).read_bytes())
    both_crls = str(Path(tmp.name) / "both-crls.pem")
    Path(both_crls).write_bytes(Path(crl).read_bytes() + Path(pki.crl_pem(pki.ca_b)).read_bytes())
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, two_cas, crl_file=crl)))
          and not refused(lambda: build_server_context(S.pem, S.key_pem, two_cas, crl_file=both_crls)),
          "1 two CAs in the client CA file: a CRL of only one is refused, a CRL of each is accepted")
    # review of #322 (re-review): key identifiers decide, not raw name bytes
    ca_a2 = pki.ca(pki.ca_a.cert.subject.rfc4514_string().split("=", 1)[1])   # rollover reusing CA A's name
    rollover = str(Path(tmp.name) / "rollover-cas.pem")
    Path(rollover).write_bytes(Path(pki.ca_a.pem).read_bytes() + Path(ca_a2.pem).read_bytes())
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, rollover, crl_file=crl))),
          "1 a CA rollover reusing the subject name, with only the old CA's CRL: refused at start (key identifiers)")
    two_old = str(Path(tmp.name) / "two-old-crls.pem")
    Path(two_old).write_bytes(Path(crl).read_bytes() + Path(pki.crl_pem()).read_bytes())
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, rollover, crl_file=two_old))),
          "1 the same rollover with TWO CRLs of the old CA: still refused (key ids compared per CRL, not as a set)")
    stale_and_fresh = str(Path(tmp.name) / "stale-and-fresh.pem")
    Path(stale_and_fresh).write_bytes(Path(pki.crl_pem(last=-10 * DAY, next_=-DAY)).read_bytes()
                                      + Path(crl).read_bytes())
    check(not refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem, crl_file=stale_and_fresh)),
          "1 a stale CRL next to a current one of the SAME CA: accepted (OpenSSL uses the current one)")
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem,
                                                    crl_file=pki.crl_pem(last=DAY, next_=8 * DAY)))),
          "1 a CRL that is not valid yet (thisUpdate in the future) is refused at start")
    from cryptography import x509 as cx509  # noqa: PLC0415
    from cryptography.x509.name import _ASN1Type  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415
    printable = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, pki.ca_a.cert.subject.get_attributes_for_oid(
        NameOID.COMMON_NAME)[0].value, _type=_ASN1Type.PrintableString)])
    warned: list = []
    check(not refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem,
                                                   crl_file=pki.crl_pem(issuer_name=printable))),
          "1 the CRL's issuer name in another string type than the CA's, same key identifier: accepted (no false "
          "refusal)")
    check(not refused(lambda: build_server_context(S.pem, S.key_pem, pki.ca_a.pem,
                                                   crl_file=pki.crl_pem(issuer_name=printable, aki=False),
                                                   warn=warned.append)) and len(warned) == 1,
          "1 the same without key identifiers: accepted with a start warning (cannot be decided without "
          "OpenSSL's name normalisation)")
    trusted = str(Path(tmp.name) / "trusted-ca-b.pem")
    Path(trusted).write_text(Path(pki.ca_a.pem).read_text() + Path(pki.ca_b.pem).read_text().replace(
        "CERTIFICATE-----", "TRUSTED CERTIFICATE-----"))
    check(bool(refused(lambda: build_server_context(S.pem, S.key_pem, trusted, crl_file=crl))),
          "1 a CA stored as TRUSTED CERTIFICATE is counted too: without its CRL, refused at start")
    ctx = build_server_context(S.pem, S.key_pem, pki.ca_a.pem)
    check(ctx.verify_mode == ssl.CERT_REQUIRED and ctx.minimum_version >= ssl.TLSVersion.TLSv1_2,
          "1 the server context requires a client certificate and TLS >= 1.2")
    optional = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    optional.verify_mode = ssl.CERT_OPTIONAL
    check(bool(refused(lambda: HttpJsonCollector(Bus(), ingest_token=None, tls_context=optional, port=0))),
          "1 HTTP: a context with CERT_OPTIONAL is refused")
    check(bool(refused(lambda: HttpJsonCollector(Bus(), ingest_token="shared-ingest-token-000", tls_context=ctx,
                                                 port=0))), "1 HTTP: a bearer token next to the certificate is refused")
    check(bool(refused(lambda: HttpJsonCollector(Bus(), ingest_token=None, tls_context=ctx, dev_loopback=True,
                                                 port=0))), "1 HTTP: the dev switch next to the certificate is refused")
    os.environ.pop("FENGARDE_SENDER_AUTH_KEY")
    try:
        msg = refused(lambda: HttpJsonCollector(Bus(), ingest_token=None, tls_context=ctx, port=0))
        check(bool(msg) and KEY not in msg, "1 HTTP: no usable FENGARDE_SENDER_AUTH_KEY is refused (key not quoted)")
        msg = refused(lambda: SyslogTCPServer(Bus(), port=0, framing="octet-counting", tls_context=ctx))
        check(bool(msg), "1 syslog TLS: no usable FENGARDE_SENDER_AUTH_KEY is refused")
    finally:
        os.environ["FENGARDE_SENDER_AUTH_KEY"] = KEY
    check(bool(refused(lambda: SyslogTCPServer(Bus(), port=0, framing="newline", tls_context=ctx))),
          "1 syslog TLS: newline framing is refused (RFC 5425 is octet-counting)")
    check(bool(refused(lambda: SyslogTCPServer(Bus(), port=0, framing="octet-counting", tls_context=optional))),
          "1 syslog TLS: a context with CERT_OPTIONAL is refused")

    # 2.-4. HTTP mTLS --------------------------------------------------------------------------------------
    bus = Bus()
    fresh = Fresh(bus)
    crl_ctx = build_server_context(S.pem, S.key_pem, pki.ca_a.pem, crl_file=crl)
    c = HttpJsonCollector(bus, ingest_token=None, tls_context=crl_ctx, host="127.0.0.1", port=0,
                          trusted_proxies="127.0.0.1/32")
    c.start()
    try:
        st_a = post(c.port, pki.client_context(alpha), headers={"X-Forwarded-For": GATEWAY})
        st_b = post(c.port, pki.client_context(beta), headers={"X-Forwarded-For": GATEWAY})
        check(st_a[0] == 200 and st_b[0] == 200, f"2 alpha and beta are accepted ({st_a[0]}, {st_b[0]})")
        msgs = fresh.new()
        metas = [m.payload["meta"] for m in msgs]
        check([m.get("sender_auth") for m in metas] == [{"method": "mtls", "id": "alpha"},
                                                         {"method": "mtls", "id": "beta"}],
              "2 two certificates behind ONE gateway address give two senders, named by their CN")
        check(all(m.get("shipper_ip") == GATEWAY for m in metas),
              "2 both carry the same gateway shipper_ip (the address names nobody)")
        check(len(msgs) == 2 and all(signed_ok(m.payload["meta"], m.payload) for m in msgs),
              "2 each sender_auth carries a valid ws1 signature (WS-2's single gate accepts it)")

        cases = [("no client certificate", None), ("another CA, same CN", rogue), ("expired", expired),
                 ("not yet valid", future), ("serverAuth-only usage", server_only), ("revoked (CRL)", revoked)]
        for label, issued in cases:
            before = c.tls_handshake_failed
            st = post(c.port, pki.client_context(issued))
            counted = wait_for(lambda: c.tls_handshake_failed == before + 1)
            check(st[0] is None and counted and not fresh.new(),
                  f"3 {label}: handshake refused, counted, nothing produced ({st})")
        before = c.tls_handshake_failed
        st = plaintext_post(c.port)
        check(st != 200 and wait_for(lambda: c.tls_handshake_failed == before + 1) and not fresh.new(),
              f"3 a plaintext HTTP client on the TLS port: refused, counted, nothing produced ({st})")
        for label, issued in (("no CN", no_cn), ("two CNs", two_cn), ("a CN outside the id class", bad_cn),
                              ("a CN with a trailing newline", nl_cn)):
            before = c.tls_cert_rejected
            st = post(c.port, pki.client_context(issued))
            check(st[0] == 403 and c.tls_cert_rejected == before + 1 and not fresh.new(),
                  f"3 verified certificate with {label}: 403, counted, nothing produced ({st[0]})")
        check(post(c.port, pki.client_context(pki.client("alpha")))[0] == 200 and len(fresh.new()) == 1,
              "3 positive control: a fresh unrevoked alpha certificate passes the CRL check")
        valid = {"notBefore": "Jan  1 00:00:00 2000 GMT", "notAfter": "Jan  1 00:00:00 2999 GMT"}
        check(cert_sender_id(dict(valid, subject=((("commonName", "a" * 64),),)))[0] == "a" * 64
              and cert_sender_id(dict(valid, subject=((("commonName", "a" * 65),),)))[0] is None
              and cert_sender_id(dict(valid, subject=((("commonName", "alpha\n"),),)))[0] is None,
              "3 cert_sender_id: 64 characters pass, 65 characters and a trailing newline do not")

        spoof = dict(REC, sender_auth={"method": "mtls", "id": "beta"},
                     siem={"sender": {"auth": {"method": "mtls", "id": "beta"}}})
        st = post(c.port, pki.client_context(alpha), record=spoof,
                  headers={"X-Forwarded-For": "10.66.6.6", "X-Fengarde-Source": "beta",
                           "Authorization": "Bearer per-sender-token-host-b-0002-abcdef0123456789"})
        msgs = fresh.new()
        check(st[0] == 200 and len(msgs) == 1 and msgs[0].payload["meta"]["sender_auth"] == {"method": "mtls",
                                                                                               "id": "alpha"},
              "4 headers, a bearer token and a body claim naming beta: the sender stays the certificate's alpha")
        check(len(msgs) == 1 and msgs[0].payload["raw"].get("sender_auth") == {"method": "mtls", "id": "beta"}
              and signed_ok(msgs[0].payload["meta"], msgs[0].payload),
              "4 the body claim is only record data (signed as part of the record, never meta)")
        m = c.metrics()
        check(m.get("http_tls_handshake_failed") == c.tls_handshake_failed and "http_tls_cert_rejected" in m,
              "metrics: the TLS counters are exported")
    finally:
        c.stop()
    bus = Bus()
    fresh = Fresh(bus)
    c = HttpJsonCollector(bus, ingest_token=None, tls_context=ctx, host="127.0.0.1", port=0,
                          max_connections_per_peer=2, handshake_timeout_s=30)
    c.start()
    holders = []
    try:
        holders = [socket.create_connection(("127.0.0.1", c.port), timeout=5) for _ in range(2)]
        assert c._server is not None  # set by start()
        peers = c._server._peer_conns  # noqa: SLF001 -- the per-address slots the server has handed out
        held = wait_for(lambda: peers.get("127.0.0.1") == 2)
        st = post(c.port, pki.client_context(alpha))
        refused_peer = wait_for(lambda: c.conn_refused_peer == 1)
        for h in holders:
            h.close()
        holders = []
        # A closed client socket frees its slot only once the server's connection thread has noticed it. A POST
        # sent before that is refused too (and counted), so wait for the server to hand the slots back.
        let_go = wait_for(lambda: not peers)
        ok_after = post(c.port, pki.client_context(alpha))[0] == 200
        timed_out = [w for w, done in (("the server holding both slots", held), ("the refusal count", refused_peer),
                                       ("the server freeing the slots", let_go)) if not done]
        check(held and st[0] is None and refused_peer and let_go and ok_after and len(fresh.new()) == 1
              and c.metrics().get("http_conn_refused_peer") == 1,
              "3 an address holding its connection cap without finishing a handshake gets no further slot "
              f"(counted); once it lets go, a certificate POST passes ({st}; timed out waiting for: {timed_out or 'nothing'})")
    finally:
        for h in holders:
            h.close()
        c.stop()
    pm = HttpJsonCollector(Bus(), ingest_token=None, tls_context=ctx, port=0, metrics_prefix="mtls_http_").metrics()
    check(set(pm) and all(k.startswith("mtls_http_") for k in pm),
          "metrics: the client-certificate listener's counters carry their own prefix (mtls_http_*)")

    # 5. NEGATIVE CONTROL: the CN check is load-bearing ------------------------------------------------------
    weak = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    weak.load_cert_chain(S.pem, S.key_pem)
    weak.load_verify_locations(pki.ca_a.pem)
    weak.verify_mode = ssl.CERT_OPTIONAL   # forced past the constructor below: no client certificate needed
    real_require = http_mod.require_client_cert
    http_mod.require_client_cert = lambda ctx: None
    try:
        bus = Bus()
        fresh = Fresh(bus)
        c = HttpJsonCollector(bus, ingest_token=None, tls_context=weak, host="127.0.0.1", port=0)
    finally:
        http_mod.require_client_cert = real_require
    c.start()
    try:
        st = post(c.port, pki.client_context(None))
        check(st[0] == 403 and not fresh.new(),
              "5 with no certificate on a CERT_OPTIONAL context the real CN check refuses (403, nothing produced)")
        real_check = http_mod.cert_sender_id
        http_mod.cert_sender_id = lambda peercert, now=None: ("alpha", "")
        try:
            st = post(c.port, pki.client_context(None))
            leaked = [m.payload["meta"].get("sender_auth") for m in fresh.new()]
        finally:
            http_mod.cert_sender_id = real_check
        check(st[0] == 200 and leaked == [{"method": "mtls", "id": "alpha"}],
              "5 NEGATIVE CONTROL: with the CN check mutated to accept anything, a certificate-less request becomes "
              "sender alpha (so the check is load-bearing)")
    finally:
        c.stop()

    # 6. syslog over TLS -------------------------------------------------------------------------------------
    bus = Bus()
    fresh = Fresh(bus)
    s = SyslogTCPServer(bus, host="127.0.0.1", port=0, framing="octet-counting", tls_context=crl_ctx,
                        idle_timeout_s=5)
    s.start()
    try:
        sent_a = syslog_send(s.port, pki.client_context(alpha), [frame(SYSLOG_LINE), frame(SYSLOG_LINE)])
        # Each connection has its own server thread: without this wait beta's frame can be produced before alpha's.
        wait_for(lambda: s.events_produced >= 2)
        sent_b = syslog_send(s.port, pki.client_context(beta), [frame(SYSLOG_LINE)])
        check(sent_a is None and sent_b is None, "6 alpha and beta connect and send")
        wait_for(lambda: s.events_produced >= 3)
        msgs = fresh.new()
        auth = [m.payload["meta"].get("sender_auth") for m in msgs]
        check(auth == [{"method": "syslog_tls", "id": "alpha"}] * 2 + [{"method": "syslog_tls", "id": "beta"}],
              f"6 every frame carries its connection's certificate sender (syslog_tls): {auth}")
        check(len(msgs) == 3 and all(signed_ok(m.payload["meta"], m.payload) for m in msgs)
              and all(m.payload["raw"] == SYSLOG_LINE.decode() for m in msgs),
              "6 each frame is signed by ws1 and carries the line unchanged")
        for label, issued in (("no client certificate", None), ("another CA, same CN", rogue),
                              ("expired", expired), ("not yet valid", future),
                              ("serverAuth-only usage", server_only), ("revoked (CRL)", revoked)):
            before = s.events_tls_handshake_failed
            syslog_send(s.port, pki.client_context(issued), [frame(SYSLOG_LINE)])
            counted = wait_for(lambda: s.events_tls_handshake_failed == before + 1)
            time.sleep(0.1)
            check(counted and not fresh.new(),
                  f"6 {label}: handshake refused, counted, nothing produced")
        before = s.events_tls_handshake_failed
        for _ in range(20):
            with socket.create_connection(("127.0.0.1", s.port), timeout=5) as plain:
                plain.sendall(frame(SYSLOG_LINE))
                plain.settimeout(2)
                try:
                    plain.recv(64)
                except OSError:
                    pass
        counted = wait_for(lambda: s.events_tls_handshake_failed == before + 20)
        check(counted and not fresh.new() and wait_for(lambda: not s._conns),
              "6 20 plaintext clients on the TLS port: refused, counted, nothing produced, and no socket left "
              f"behind in the connection set ({len(s._conns)})")
        before = s.events_tls_cert_rejected
        syslog_send(s.port, pki.client_context(bad_cn), [frame(SYSLOG_LINE)])
        syslog_send(s.port, pki.client_context(nl_cn), [frame(SYSLOG_LINE)])
        check(wait_for(lambda: s.events_tls_cert_rejected == before + 2) and not fresh.new(),
              "6 a CN that is no sender id (a space, a trailing newline): connection closed before any frame, counted, "
              "nothing produced")
        real_time = tcp_mod.time
        later = type("_Later", (), {"time": staticmethod(lambda: real_time.time() + 3650 * 86400),
                                    "sleep": staticmethod(real_time.sleep),
                                    "monotonic": staticmethod(real_time.monotonic)})
        tcp_mod.time = later  # type: ignore[assignment]
        try:
            syslog_send(s.port, pki.client_context(alpha), [frame(SYSLOG_LINE)])
            expired_closed = wait_for(lambda: s.events_tls_cert_expired == 1)
        finally:
            tcp_mod.time = real_time
        time.sleep(0.1)
        check(expired_closed and not fresh.new(),
              "6 a certificate that expired while the connection was open: closed, its frame not produced")
        m = s.metrics()
        check("tcp_syslog_tls_handshake_failed" in m and "tcp_syslog_tls_cert_expired" in m,
              "metrics: the syslog TLS counters are exported")
    finally:
        s.stop()
    ev_a = build_raw_event("same line", deterministic_id=True, sender_auth=("syslog_tls", "alpha", KEY.encode()))
    ev_b = build_raw_event("same line", deterministic_id=True, sender_auth=("syslog_tls", "beta", KEY.encode()))
    ev_a2 = build_raw_event("same line", deterministic_id=True, sender_auth=("syslog_tls", "alpha", KEY.encode()))
    ev_plain = build_raw_event("same line", deterministic_id=True)
    check(ev_a["meta"]["ingest_id"] == ev_a2["meta"]["ingest_id"] != ev_b["meta"]["ingest_id"]
          and ev_plain["meta"]["ingest_id"] not in (ev_a["meta"]["ingest_id"], ev_b["meta"]["ingest_id"])
          and "sender_auth" not in ev_plain["meta"],
          "6 deterministic ids: the same sender repeats its id, another sender (or no sender) gets another")
    forged_line = json.dumps(["sender-v1", "syslog_tls", "alpha", "generic_syslog", "same line"],
                             separators=(",", ":"))
    check(build_raw_event(forged_line, deterministic_id=True)["meta"]["ingest_id"] != ev_a["meta"]["ingest_id"],
          "6 a plaintext line spelling out alpha's digest input does not get alpha's ingest_id (domain separated)")
    bus = Bus()
    s = SyslogTCPServer(bus, host="127.0.0.1", port=0, framing="octet-counting", tls_context=ctx,
                        handshake_timeout_s=30)
    s.start()
    stall = socket.create_connection(("127.0.0.1", s.port), timeout=10)
    try:
        def in_handshake() -> bool:  # the server has wrapped the socket and waits for a ClientHello
            with s._conn_lock:  # noqa: SLF001
                return any(isinstance(x, ssl.SSLSocket) for x in s._conns)  # noqa: SLF001
        stalled = wait_for(in_handshake)
        t0 = time.monotonic()
        s.stop()
        stall.settimeout(5)
        try:
            closed = stall.recv(1) == b""
        except ConnectionError:
            closed = True
        except socket.timeout:
            closed = False
        check(stalled and closed and time.monotonic() - t0 < 5,
              f"6 stop() closes a connection still in its TLS handshake ({time.monotonic() - t0:.1f}s)")
    finally:
        stall.close()
    import main as ws1_main  # noqa: PLC0415
    from shared.log import get_logger  # noqa: PLC0415
    saved = {k: os.environ.get(k) for k in ws1_main.SYSLOG_TLS_SWITCH_ENV + ws1_main.MTLS_SWITCH_ENV}
    try:
        for k in saved:
            os.environ.pop(k, None)
        os.environ.update({"SYSLOG_TLS_CERT_FILE": S.pem, "SYSLOG_TLS_KEY_FILE": S.key_pem,
                           "SYSLOG_TLS_CLIENT_CA_FILE": pki.ca_a.pem, "SYSLOG_TLS_HOST": "127.0.0.1",
                           "SYSLOG_TLS_PORT": "0", "INGEST_MTLS_CERT_FILE": S.pem,
                           "INGEST_MTLS_KEY_FILE": S.key_pem, "INGEST_MTLS_CLIENT_CA_FILE": pki.ca_a.pem,
                           "INGEST_MTLS_HOST": "127.0.0.1", "INGEST_MTLS_PORT": "0"})
        udp_side = SyslogTCPServer(Bus(), port=0, max_events_per_sec=1)
        started = ws1_main.start_client_cert_listeners(Bus(), get_logger("ws1-test"), max_events_per_sec=1)
        try:
            got = dict(started)
            check(set(got) == {"mtls-http", "syslog-tls"}
                  and got["syslog-tls"].dispatcher is not udp_side.dispatcher
                  and "tls_events_produced" in got["syslog-tls"].metrics(),
                  "6 the daemon's syslog-TLS listener owns its dispatcher: its rate budget and counters "
                  "(tls_events_*) are not the unauthenticated listeners'")
            check(got["mtls-http"].max_connections_per_peer == 0
                  and got["syslog-tls"].max_connections_per_peer == got["syslog-tls"].max_connections,
                  "6 the per-address caps on both certificate listeners are off by default (NAT / gateway senders "
                  "share one address)")
        finally:
            for _l, listener in started:
                listener.stop()
        os.environ["INGEST_MTLS_MAX_CONN_PER_PEER"] = "3"
        os.environ["SYSLOG_TLS_MAX_CONN_PER_PEER"] = "5"
        started = ws1_main.start_client_cert_listeners(Bus(), get_logger("ws1-test"), max_events_per_sec=1)
        try:
            check(dict(started)["mtls-http"].max_connections_per_peer == 3
                  and dict(started)["syslog-tls"].max_connections_per_peer == 5,
                  "6 INGEST_MTLS_MAX_CONN_PER_PEER=3 and SYSLOG_TLS_MAX_CONN_PER_PEER=5 reach their listeners")
        finally:
            for _l, listener in started:
                listener.stop()
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    check(cert_sender_id({"subject": ((("commonName", "alpha"),),), "notBefore": "Jan  1 00:00:00 2000 GMT",
                          "notAfter": "Jan  1 00:00:00 2001 GMT"})[0] is None,
          "6 cert_sender_id refuses a certificate outside its validity period (resumed-session guard)")

    # 7. the real daemon -------------------------------------------------------------------------------------
    # Every port is 0: the OS picks them and the daemon's own log lines announce them (no probe-then-bind race, so
    # concurrent gate runs on one machine cannot collide). FENGARDE_LOG_LEVEL=info keeps those info lines printed
    # whatever level the caller's shell sets.
    def daemon_env(**extra):
        env = {**os.environ, "BUS_BACKEND": "memory", "WS1_SEED_MOCK": "0", "PYTHONUNBUFFERED": "1",
               "FENGARDE_LOG_LEVEL": "info", "PORT": "0", "SYSLOG_UDP_HOST": "127.0.0.1", "SYSLOG_UDP_PORT": "0",
               "SYSLOG_TCP_HOST": "127.0.0.1", "SYSLOG_TCP_PORT": "0", "INGEST_HTTP_HOST": "127.0.0.1",
               "INGEST_HTTP_PORT": "0", "INGEST_MTLS_HOST": "127.0.0.1", "INGEST_MTLS_PORT": "0",
               "INGEST_MTLS_CERT_FILE": S.pem, "INGEST_MTLS_KEY_FILE": S.key_pem,
               "INGEST_MTLS_CLIENT_CA_FILE": pki.ca_a.pem, "SYSLOG_TLS_HOST": "127.0.0.1",
               "SYSLOG_TLS_PORT": "0", "SYSLOG_TLS_CERT_FILE": S.pem, "SYSLOG_TLS_KEY_FILE": S.key_pem,
               "SYSLOG_TLS_CLIENT_CA_FILE": pki.ca_a.pem, "SYSLOG_TLS_CRL_FILE": crl}
        for k in ("FENGARDE_INGEST_TOKEN", "FENGARDE_INGEST_DEV_LOOPBACK", "FENGARDE_PROFILE",
                  "FENGARDE_INGEST_SENDER_TOKENS_FILE", "SYSLOG_EXTRA_LISTENERS"):
            env.pop(k, None)
        env.update(extra)
        return {k: v for k, v in env.items() if v is not None}

    proc = subprocess.Popen([sys.executable, str(HERE / "main.py")], env=daemon_env(), cwd=str(HERE),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                            errors="replace")
    tail = LogTail(proc)
    try:
        ports = {"mtls": tail.port("client-certificate HTTP ingest listening"),
                 "tls": tail.port("syslog over TLS listening"),
                 "health": tail.port("serving", "health_port")}
        healthy = None not in ports.values() and wait_for(
            lambda: _health(ports["health"]) == 200 or proc.poll() is not None, timeout=60)
        healthy = healthy and proc.poll() is None and _health(ports["health"]) == 200
        st = post(ports["mtls"], pki.client_context(alpha)) if healthy else (None, "not up")
        refused_st = post(ports["mtls"], pki.client_context(None)) if healthy else (None, "not up")
        tls_ok = healthy and syslog_send(ports["tls"], pki.client_context(alpha), [frame(SYSLOG_LINE)]) is None
    finally:
        out = stop(proc, tail)
    check(healthy and st[0] == 200 and refused_st[0] is None and tls_ok,
          f"7 the real daemon with both listeners: /health 200, a certificate POST 200, a certificate-less one "
          f"refused, syslog over TLS accepts ({st[0]}, {refused_st}, {tls_ok})")
    check(KEY not in out, "7 the signing key never reaches the daemon's output")
    for label, extra in (("a missing client CA (HTTP)", {"INGEST_MTLS_CLIENT_CA_FILE": ""}),
                         ("a missing server key (syslog TLS)", {"SYSLOG_TLS_KEY_FILE": ""}),
                         ("no FENGARDE_SENDER_AUTH_KEY", {"FENGARDE_SENDER_AUTH_KEY": None}),
                         ("only SYSLOG_TLS_HOST / SYSLOG_TLS_PORT set",
                          {"SYSLOG_TLS_CERT_FILE": "", "SYSLOG_TLS_KEY_FILE": "", "SYSLOG_TLS_CLIENT_CA_FILE": "",
                           "SYSLOG_TLS_CRL_FILE": ""})):
        env = daemon_env(**extra)
        env = {k: v for k, v in env.items() if v}
        ran = subprocess.run([sys.executable, str(HERE / "main.py")], env=env, cwd=str(HERE),
                             capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        out = ran.stdout + ran.stderr
        check(ran.returncode == 2 and KEY not in out and "is configured but did not start" in out,
              f"7 {label}: the daemon exits with status 2, saying which listener did not start ({ran.returncode})")

    tmp.cleanup()
    print()
    if FAILS:
        print(f"FAILED: {len(FAILS)} check(s)")
        return 1
    print("[OK] ADR-012 S2-M client-certificate identity: all checks passed")
    return 0


def _health(port) -> int | None:
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn.request("GET", "/health")
        st = conn.getresponse().status
        conn.close()
        return st
    except OSError:
        return None


if __name__ == "__main__":
    sys.exit(main())
