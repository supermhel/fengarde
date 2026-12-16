"""ADR-012 S2-M: sender identity from a TLS client certificate that ws1 itself verified.

Two ws1 listeners use this module:

* the client-certificate HTTP ingest listener (``INGEST_MTLS_*``, method ``mtls``): a second ``HttpJsonCollector``
  that speaks HTTPS and requires a client certificate on every connection;
* syslog over TLS (RFC 5425, ``SYSLOG_TLS_*``, method ``syslog_tls``): a ``SyslogTCPServer`` with octet-counting
  framing (RFC 5425 section 4.3) and a required client certificate.

What ws1 checks, at the TLS handshake (OpenSSL, before any byte of the request is read):

* the client presented a certificate (``CERT_REQUIRED``: no certificate, no connection);
* it chains to a CA in the operator's client-CA file, inside its validity period, usable for TLS client
  authentication (OpenSSL's ``ssl_client`` purpose: a certificate whose extended key usage leaves out ``clientAuth``
  is refused), and RFC 5280-conformant (``VERIFY_X509_STRICT``);
* when a CRL file is configured, the leaf is not revoked (``VERIFY_CRL_CHECK_LEAF``).

Then, per request (HTTP) or per connection (syslog), ``cert_sender_id``:

* the sender id is the certificate's subject common name (CN): exactly one, 1-64 characters of
  ``[A-Za-z0-9._:@-]``. A subject with no CN, two CNs or other characters identifies nobody: the request is refused
  (HTTP 403) or the connection closed (syslog); ws1 never substitutes another field;
* the validity period is checked again against the clock, so a resumed TLS session cannot outlive the certificate,
  and a syslog connection is closed when its certificate expires.

The id never comes from a peer address, a header, the record body or a self-label. On the bus it becomes
``meta.sender_auth = {"method": "mtls" | "syslog_tls", "id": <CN>}``, signed with ``FENGARDE_SENDER_AUTH_KEY``
exactly like a token identity (``shared/sender_auth.py``), so WS-2's signature check stays the single gate.

The client-CA file is the sender registry: every certificate it vouches for names a sender. Use a CA that issues
only FENGARDE sender certificates. A corporate or public CA would let any holder of any certificate it signed speak as
the CN on that certificate. The same holds for any intermediate CA below it: OpenSSL accepts a chain through a sub-CA,
so give the sender CA ``pathLenConstraint=0`` and issue no intermediates from it (ws1 does not limit the chain length:
Python before 3.13 cannot read the verified chain).

With a CRL file, OpenSSL needs a current CRL for EVERY CA in the client-CA file: a certificate from a CA without one
("unable to get CRL") and every certificate once the CRL is past its nextUpdate are refused. Replace the CRL before
nextUpdate and restart ws1. The CRL file holds CRLs only: a certificate in it is refused at start.

Rotation: issue a new certificate with the SAME CN before the old one expires, switch the sender to it; both name the
same sender, so its evidence keys stay equal across the rollover. Revocation: put the certificate on the CA's CRL,
replace the CRL file and restart ws1 (the CRL is read at start; a restart also drops open syslog connections). A CA
rollover: put the old and the new CA in the client-CA file (with a CRL file: a CRL of each CA in it), move senders
over, then remove the old CA and restart.
Not built: OCSP, CRL reload without a restart, certificate pinning by fingerprint.
"""
from __future__ import annotations

import base64
import calendar
import re
import socket
import ssl
import time
from typing import List, Optional, Tuple

#: ADR-012 S2 method names stamped into ``meta.sender_auth`` by the two listeners.
METHOD_MTLS = "mtls"
METHOD_SYSLOG_TLS = "syslog_tls"
#: X.520 ub-common-name; well under WS-2's 128-character cap on a copied sender id.
MAX_CERT_SENDER_ID_LEN = 64
# fullmatch, not match + "$": "$" also matches before a trailing newline, which let a CN "alpha\n" through.
_CERT_ID_RE = re.compile(r"[A-Za-z0-9._:@\-]{1,%d}" % MAX_CERT_SENDER_ID_LEN)
#: A client that has not finished the handshake after this long is dropped (it holds a connection slot meanwhile).
DEFAULT_HANDSHAKE_TIMEOUT_S = 10.0


def build_server_context(cert_file: Optional[str], key_file: Optional[str], client_ca_file: Optional[str],
                         crl_file: Optional[str] = None, *, what: str = "TLS", warn=None) -> ssl.SSLContext:
    """A server ``SSLContext`` that REQUIRES a client certificate chained to ``client_ca_file``.

    Raises ValueError (a setting is missing, the CA file holds no CA certificate, the CRL file holds no CRL) or
    OSError / ssl.SSLError (a file is unreadable or not PEM). Messages name the setting, never file contents."""
    if not cert_file or not str(cert_file).strip():
        raise ValueError(f"{what}: the server certificate file is not set")
    if not key_file or not str(key_file).strip():
        raise ValueError(f"{what}: the server key file is not set")
    if not client_ca_file or not str(client_ca_file).strip():
        raise ValueError(f"{what}: the client CA file is not set")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    # No session tickets (TLS 1.3 and 1.2): a resumed session would skip certificate verification. It also spares
    # senders that never read (most syslog senders) unread TLS 1.3 tickets, which made their close arrive as a
    # connection reset. TLS 1.2 session-id resumption is not configurable from Python: cert_sender_id re-checks the
    # validity period on every request, and the CRL only changes with a restart, which empties the session cache.
    ctx.num_tickets = 0
    ctx.options |= ssl.OP_NO_TICKET
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    ctx.load_verify_locations(cafile=client_ca_file)
    if ctx.cert_store_stats().get("x509_ca", 0) < 1:
        raise ValueError(f"{what}: the client CA file holds no CA certificate")
    if crl_file:
        before = ctx.cert_store_stats().get("x509", 0)
        ctx.load_verify_locations(cafile=crl_file)
        stats = ctx.cert_store_stats()
        if stats.get("crl", 0) < 1:
            raise ValueError(f"{what}: the CRL file holds no CRL")
        if stats.get("x509", 0) != before:
            # load_verify_locations would trust a certificate found in the CRL file like one in the CA file
            raise ValueError(f"{what}: the CRL file holds a certificate (CRLs only; CA certificates go in the "
                             "client CA file)")
        for message in check_crl_coverage(client_ca_file, crl_file, what=what):
            if warn is not None:
                warn(message)
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return ctx


# -- CRL sanity at start (review of #322) ------------------------------------------------------------------------
# With VERIFY_CRL_CHECK_LEAF, OpenSSL refuses EVERY certificate of a CA that has no current CRL: a stale CRL (past
# nextUpdate) or one issued by another CA would leave ws1 up and healthy while it refuses all senders. ws1 checks both
# at start and refuses to start instead. Stdlib only (the image has no cryptography package): a minimal DER walk over
# the fields needed, the issuer Name compared byte for byte with each CA's subject Name.

def _der(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """``(tag, content_start, content_end)`` of the DER element at ``pos``."""
    if pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag, first = buf[pos], buf[pos + 1]
    if first < 0x80:
        start, length = pos + 2, first
    else:
        n = first & 0x7F
        if not 1 <= n <= 4 or pos + 2 + n > len(buf):
            raise ValueError("bad DER length")
        start, length = pos + 2 + n, int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
    if start + length > len(buf):
        raise ValueError("truncated DER")
    return tag, start, start + length


def _pem_ders(path: str, *labels: str) -> List[bytes]:
    with open(path, "rb") as fh:
        text = fh.read().decode("ascii", "replace")
    out: List[bytes] = []
    for label in labels:
        out += [base64.b64decode("".join(b.split()))
                for b in re.findall(rf"-----BEGIN {label}-----(.*?)-----END {label}-----", text, re.S)]
    return out


_OID_SKI = bytes.fromhex("06 03 55 1d 0e")   # 2.5.29.14 subjectKeyIdentifier
_OID_AKI = bytes.fromhex("06 03 55 1d 23")   # 2.5.29.35 authorityKeyIdentifier


def _extensions(buf: bytes, start: int, end: int) -> dict:
    """``{oid_tlv_bytes: extnValue content}`` of a DER ``Extensions`` SEQUENCE spanning ``buf[start:end]``."""
    out = {}
    p = start
    while p < end:
        _, es, ee = _der(buf, p)                  # Extension
        oid_end = _der(buf, es)[2]
        q = oid_end
        tag, vs, ve = _der(buf, q)
        if tag == 0x01:                           # critical BOOLEAN
            q = ve
            tag, vs, ve = _der(buf, q)
        out[buf[es:oid_end]] = buf[vs:ve]
        p = ee
    return out


def _ca_subject_and_ski(cert_der: bytes) -> Tuple[bytes, Optional[bytes]]:
    _, cs, _ = _der(cert_der, 0)              # Certificate (a TRUSTED CERTIFICATE starts the same way)
    _, p, tbs_end = _der(cert_der, cs)        # tbsCertificate
    tag, _, end = _der(cert_der, p)
    if tag == 0xA0:                           # [0] version
        p = end
    for _skip in range(4):                    # serialNumber, signature, issuer, validity
        p = _der(cert_der, p)[2]
    _, _, end = _der(cert_der, p)             # subject
    subject, p = cert_der[p:end], end
    p = _der(cert_der, p)[2]                  # subjectPublicKeyInfo
    ski = None
    while p < tbs_end:
        tag, s, e = _der(cert_der, p)
        if tag == 0xA3:                       # [3] extensions
            _, xs, xe = _der(cert_der, s)
            value = _extensions(cert_der, xs, xe).get(_OID_SKI)
            if value is not None:
                _, ks, ke = _der(value, 0)    # OCTET STRING keyIdentifier
                ski = value[ks:ke]
        p = e
    return subject, ski


def _der_time(tag: int, raw: bytes) -> float:
    s = raw.decode("ascii")
    if tag == 0x17:                           # UTCTime YYMMDDHHMMSSZ
        year = int(s[:2])
        s = ("19" if year >= 50 else "20") + s
    if not s.endswith("Z") or len(s) != 15:
        raise ValueError("unsupported time encoding")
    return float(calendar.timegm(time.strptime(s[:14], "%Y%m%d%H%M%S")))


def _crl_fields(crl_der: bytes) -> Tuple[bytes, float, Optional[float], Optional[bytes]]:
    """``(issuer Name DER, thisUpdate, nextUpdate or None, authority key id or None)``."""
    _, cs, _ = _der(crl_der, 0)               # CertificateList
    _, p, tbs_end = _der(crl_der, cs)         # tbsCertList
    tag, _, end = _der(crl_der, p)
    if tag == 0x02:                           # version
        p = end
    p = _der(crl_der, p)[2]                   # signature
    _, _, end = _der(crl_der, p)              # issuer
    issuer, p = crl_der[p:end], end
    tag, s, e = _der(crl_der, p)              # thisUpdate
    this_update, p = _der_time(tag, crl_der[s:e]), e
    next_update = aki = None
    while p < tbs_end:
        tag, s, e = _der(crl_der, p)
        if tag in (0x17, 0x18) and next_update is None:
            next_update = _der_time(tag, crl_der[s:e])
        elif tag == 0xA0:                     # [0] crlExtensions
            _, xs, xe = _der(crl_der, s)
            value = _extensions(crl_der, xs, xe).get(_OID_AKI)
            if value is not None:
                _, qs, qe = _der(value, 0)    # AuthorityKeyIdentifier SEQUENCE
                q = qs
                while q < qe:
                    t, ks, ke = _der(value, q)
                    if t == 0x80:             # [0] keyIdentifier
                        aki = value[ks:ke]
                    q = ke
        p = e
    return issuer, this_update, next_update, aki


def check_crl_coverage(client_ca_file: str, crl_file: str, *, what: str = "TLS",
                       now: Optional[float] = None) -> List[str]:
    """Refuse (ValueError) what would make OpenSSL refuse EVERY sender while ws1 looks healthy, as far as it can be
    known without verifying signatures: a CRL past its nextUpdate or not yet valid (thisUpdate in the future); and a
    CA in the client-CA file that certainly has no CRL: its subject key identifier matches no CRL's authority key
    identifier although every CRL carries one (a CA rollover that reuses the subject name). Returns
    warnings for what it cannot decide (no key identifiers to compare and no byte-equal issuer name: names may
    match after OpenSSL's normalisation). Not checked: a CRL's signature (one signed by another key than its CA's is
    accepted here and refused by OpenSSL). A CRL without nextUpdate is a warning (OpenSSL accepts it, RFC 5280 asks
    for one). Messages name the problem, never a certificate value."""
    now = time.time() if now is None else now
    try:
        cas = [_ca_subject_and_ski(d) for d in _pem_ders(client_ca_file, "CERTIFICATE", "TRUSTED CERTIFICATE")]
        crls = [_crl_fields(d) for d in _pem_ders(crl_file, "X509 CRL")]
    except (ValueError, IndexError, UnicodeDecodeError) as exc:
        raise ValueError(f"{what}: cannot read the client CA or CRL file ({type(exc).__name__})") from None
    warnings: List[str] = []

    def current(this_update: float, next_update: Optional[float]) -> bool:
        return this_update <= now and (next_update is None or next_update > now)

    for issuer, this_update, next_update, aki in crls:
        if next_update is None:
            warnings.append(f"{what}: a CRL in the CRL file has no nextUpdate (ws1 cannot tell when it goes stale)")
        if current(this_update, next_update):
            continue
        # OpenSSL uses the best CRL of an issuer: a stale or early one next to a current one of the SAME issuer is
        # harmless (same key identifier, or same issuer name when neither has one)
        if any(current(t, n) for i, t, n, k in crls
               if (k == aki if aki is not None and k is not None else i == issuer)):
            continue
        if this_update > now:
            raise ValueError(f"{what}: a CRL in the CRL file is not valid yet (thisUpdate in the future): OpenSSL "
                             "would refuse every sender")
        raise ValueError(f"{what}: a CRL in the CRL file is past its nextUpdate: OpenSSL would refuse every "
                         "sender; publish a fresh CRL")
    akis = {aki for _i, _t, _n, aki in crls if aki is not None}
    # every CRL carries a key identifier (several CRLs of one CA share one: compare per CRL, not set size)
    all_have_aki = bool(crls) and all(aki is not None for _i, _t, _n, aki in crls)
    issuers = {issuer for issuer, _t, _n, _a in crls}
    missing = undecided = 0
    for subject, ski in cas:
        if ski is not None and ski in akis:
            continue
        if ski is not None and all_have_aki:
            missing += 1          # key identifiers on both sides, none matches: certainly no CRL for this CA
        elif subject not in issuers:
            undecided += 1
    if missing:
        raise ValueError(f"{what}: {missing} CA certificate(s) in the client CA file have no CRL in the CRL file "
                         "(no CRL carries their key identifier): OpenSSL would refuse every sender of those CAs")
    if undecided:
        warnings.append(f"{what}: {undecided} CA certificate(s) in the client CA file may have no CRL in the CRL "
                        "file (no key identifier or byte-equal issuer name to compare); their senders are refused "
                        "if so")
    return warnings


def crl_next_update(crl_file: str) -> Optional[float]:
    """The earliest nextUpdate in the CRL file (epoch seconds), for the start log; None if unreadable."""
    try:
        times = [n for _i, _t, n, _a in (_crl_fields(d) for d in _pem_ders(crl_file, "X509 CRL")) if n]
    except (OSError, ValueError, IndexError, UnicodeDecodeError):
        return None
    return min(times) if times else None


def require_client_cert(ctx) -> None:
    """Refuse a context that would let a connection through without a verified client certificate."""
    if not isinstance(ctx, ssl.SSLContext) or ctx.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("a client-certificate listener needs an SSLContext with verify_mode CERT_REQUIRED")


def cert_validity(peercert) -> Optional[Tuple[float, float]]:
    """``(not_before, not_after)`` in epoch seconds from ``SSLSocket.getpeercert()``, or None if unreadable."""
    try:
        return (ssl.cert_time_to_seconds(peercert["notBefore"]), ssl.cert_time_to_seconds(peercert["notAfter"]))
    except (KeyError, TypeError, ValueError):
        return None


def cert_sender_id(peercert, now: Optional[float] = None) -> Tuple[Optional[str], str]:
    """``(sender_id, "")`` from a VERIFIED peer certificate (``getpeercert()`` of a CERT_REQUIRED socket), else
    ``(None, reason)``. The reason is a fixed phrase, never a certificate value (it may reach a response or a log)."""
    if not isinstance(peercert, dict) or not peercert:
        return None, "no verified client certificate"
    cns = [value for rdn in peercert.get("subject", ()) for (key, value) in rdn if key == "commonName"]
    if len(cns) != 1:
        return None, "the client certificate subject must carry exactly one CN"
    if not isinstance(cns[0], str) or not _CERT_ID_RE.fullmatch(cns[0]):
        return None, (f"the client certificate CN is not a usable sender id (1-{MAX_CERT_SENDER_ID_LEN} characters "
                      "of [A-Za-z0-9._:@-])")
    validity = cert_validity(peercert)
    if validity is None:
        return None, "the client certificate validity period is unreadable"
    now = time.time() if now is None else now
    if not validity[0] <= now <= validity[1]:
        return None, "the client certificate is outside its validity period"
    return cns[0], ""


def server_handshake(sock: socket.socket, ctx: ssl.SSLContext,
                     timeout_s: float = DEFAULT_HANDSHAKE_TIMEOUT_S, on_wrapped=None) -> ssl.SSLSocket:
    """Wrap an accepted socket and run the server handshake on the CALLING thread (a connection thread, never the
    accept loop, so a slow client holds only its own slot). Raises OSError (ssl.SSLError, timeout) on failure, with
    the socket closed. ``on_wrapped(tls)`` runs before the handshake: wrapping detaches ``sock``, so a caller that
    closes connections on stop must track the TLS socket from then on."""
    sock.settimeout(timeout_s)
    try:
        tls = ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
    except BaseException:
        sock.close()
        raise
    try:
        if on_wrapped is not None:
            on_wrapped(tls)
        tls.do_handshake()
    except BaseException:
        tls.close()
        raise
    return tls
