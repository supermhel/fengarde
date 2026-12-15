- ws1 can name a sender by a TLS client certificate it verifies itself (ADR-012 S2-M): an HTTPS ingest
  listener with mTLS (`INGEST_MTLS_*`, port 8555) and syslog over TLS (`SYSLOG_TLS_*`, RFC 5425, port
  6514). The certificate must chain to the operator's client CA (TLS 1.2+, strict X.509, `clientAuth`,
  optional CRL read at start); its subject CN becomes `meta.sender_auth = {method: mtls | syslog_tls,
  id}`, signed like a per-sender token id, and ws4 now accepts both methods for `observed` causal keys.
  Hardened profile: opt-in overlay `infra/docker-compose.mtls.yml` (`make up-hardened MTLS=1`,
  `make rotate-hardened MTLS=1`), strict-check row `client-cert-ingest`. Proven zero-infra with real TLS
  on loopback (`services/ws1-collectors/test_client_cert_identity.py`, `tools/test_sender_trust_s2.py`
  section g): no certificate, a rogue CA, expired, not yet valid, serverAuth-only, revoked, plaintext and
  spoofed headers never give an id. Not booted on a live stack; a proxy-verified certificate, OCSP and CRL
  reload without restart are not built.
