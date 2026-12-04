- ADR-012 S2: ws1 now signs `meta.sender_auth` (`meta.sender_auth_sig`, HMAC-SHA256 under the new
  `FENGARDE_SENDER_AUTH_KEY`, `services/shared/sender_auth.py`) and WS-2 copies the sender id only with a
  valid signature. Before, WS-2 accepted any `meta.sender_auth` it read from `raw.events`, whoever wrote it.
  The signature covers the sender and the record it was stamped on (ingest_id, tenant_id, received_at,
  source_type, raw record); a missing or wrong one is dropped and counted (`sender_auth_rejected` on WS-2's
  `/metrics`). Design note: ADR-012 "Integrity on the bus" (signing chosen over Redis ACLs alone).
- **Upgrade note:** an install that uses `FENGARDE_INGEST_SENDER_TOKENS_FILE` must set
  `FENGARDE_SENDER_AUTH_KEY` (at least 32 characters, the same value in ws1 and ws2-normalization; the base
  compose file passes it to both). Without it ws1 exits with status 2 at start; with the key missing or
  different in WS-2, evidence keys stay `asserted`. Installs without per-sender tokens need nothing.
- `tools/check_open_surfaces.py`: new row `sender-auth-integrity` says which of these refusals a
  configuration triggers (never prints the key).
- Tests: `services/ws2-normalization/test_sender_stamp.py` (12 forged variants dropped and counted, a
  genuine value copied, no key or a short key copies nothing), `services/ws1-collectors/test_http_json_sender_tokens.py`
  (section 10: the signature verifies for that record only and survives the spool's JSON round trip; no key
  refuses per-sender tokens, and the real daemon exits with status 2), `tools/test_sender_trust_s2.py` (f):
  real ws1 -> WS-2 -> ws4, bus-written and moved values give `asserted` keys, with a WS-2 mutant that skips
  the check, `tools/test_check_open_surfaces.py` (the row's five cases). Not measured on a live stack.
