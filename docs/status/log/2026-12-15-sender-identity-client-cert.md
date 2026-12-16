---
date: 2026-12-15
area: [causal-keys, hardened-access]
prs: [322]
claims: [sender-identity-client-cert, sender-identity-by-credential]
---
# ws1 names a sender by a TLS client certificate (ADR-012 S2-M)

Recorded after the fact by the SSOT split M2 from PR #322's changelog fragment (`changelog.d/wp-s2m-mtls.added.md`)
and claim rows `sender-identity-client-cert` and `sender-identity-by-credential`; no run was repeated for this entry.

| Item | Evidence | Level |
|---|---|---|
| HTTPS ingest with mTLS (`INGEST_MTLS_*`, port 8555) and syslog over TLS (`SYSLOG_TLS_*`, RFC 5425, port 6514); a verified client certificate's subject CN becomes `meta.sender_auth`, and ws4 accepts both methods for `observed` causal keys | `services/ws1-collectors/test_client_cert_identity.py`, `tools/test_sender_trust_s2.py` section g, real TLS on loopback | PROVEN (zero infra) |
| No certificate, a rogue CA, expired, not yet valid, serverAuth-only, revoked, plaintext and spoofed headers never give an id | same tests | PROVEN (zero infra) |
| Hardened profile: opt-in overlay `infra/docker-compose.mtls.yml` (`make up-hardened MTLS=1`), strict-check row `client-cert-ingest` | the overlay and the strict check | BUILT, not booted on a live stack |
| A proxy-verified certificate, OCSP, CRL reload without restart | none | NOT BUILT |

`sender-identity-client-cert` moved from NOT TESTED to PASS (gate).
