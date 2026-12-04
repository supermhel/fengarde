- ADR-012 S2: ws1 now signs `meta.sender_auth` (`meta.sender_auth_sig`, HMAC-SHA256 under the new
  `FENGARDE_SENDER_AUTH_KEY`, `services/shared/sender_auth.py`) and WS-2 copies the sender id only with a
  valid signature. Before, WS-2 accepted any `meta.sender_auth` it read from `raw.events`, whoever wrote it.
  The signature covers the sender and the record it was stamped on (ingest_id, tenant_id, received_at,
  source_type, raw record), not the other meta fields (shipper_ip, source, shipper, trace_id and the like).
  WS-2 checks it on the payload as received, before a shipper adapter rewrites the record; a missing,
  malformed or wrong one is dropped and counted (`sender_auth_rejected` on WS-2's `/metrics`). A record ws1
  cannot sign is skipped like a malformed one, and the rest of the batch is accepted. Design note: ADR-012
  "Integrity on the bus" (signing chosen over Redis ACLs alone).
- Hardened profile: `tools/hardened_env.py` generates `FENGARDE_SENDER_AUTH_KEY` (48 characters, letter
  or digit first) and `infra/docker-compose.hardened.yml` requires it (`:?`) for ws1 and
  ws2-normalization only. `make rotate-hardened` rotates it only on request
  (`ROTATE_ARGS="--only FENGARDE_SENDER_AUTH_KEY"`): events signed with the old key and still queued then
  read `asserted`.
- **Upgrade notes:** an install that uses `FENGARDE_INGEST_SENDER_TOKENS_FILE` must set
  `FENGARDE_SENDER_AUTH_KEY` (at least 32 characters, 8 of them distinct, the same value in ws1 and ws2-normalization; the base
  compose file passes it to both). Without it ws1 exits with status 2 at start; with the key missing or
  different in WS-2, evidence keys stay `asserted`. Installs without per-sender tokens need nothing.
  **Hardened profile:** it now requires `FENGARDE_SENDER_AUTH_KEY` (also with an empty sender list), so an
  existing `infra/hardened.env` refuses to render until you add the line (`hardened_env.py` never
  overwrites), for example `echo "FENGARDE_SENDER_AUTH_KEY=$(openssl rand -hex 24)" >> infra/hardened.env`.
- `tools/check_open_surfaces.py`: new row `sender-auth-integrity` says which of these refusals a
  configuration triggers (never prints the key); per-sender tokens without the key in ws1, or without
  the same key in ws2-normalization, are OPEN, so `make up-hardened` stops first.
- Tests: `services/ws2-normalization/test_sender_stamp.py` (14 forged variants dropped and counted, a
  genuine value copied, also in each shipper shape an adapter rewrites, no key or a short key copies nothing), `services/ws1-collectors/test_http_json_sender_tokens.py`
  (section 10: the signature verifies for that record only and survives the spool's JSON round trip; a
  lone-surrogate record or a signing failure skips one record, never the batch; no key
  refuses per-sender tokens, and the real daemon exits with status 2), `tools/test_sender_trust_s2.py` (f):
  real ws1 -> WS-2 -> ws4, bus-written and moved values give `asserted` keys, with a WS-2 mutant that skips
  the check, `tools/test_check_open_surfaces.py` (the row's cases, the hardened profile with per-sender
  tokens reads CLOSED, the key reaches ws1 and ws2 only), `tools/test_rotate_hardened.py` (rotated
  only with `--only`). Not measured on a live stack.
