---
date: 2026-12-04
area: [causal-keys, hardened-access, pipeline-core]
prs: [283]
migrated: true
---
# ADR-012 S2 sender-auth integrity on the bus (2026-12-04, branch wp/s2-sender-auth-integrity, PR #283, merged on 2026-12-04)

Moved verbatim from `SSOT.md` section 1 (old line 21) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **ADR-012 S2 sender-auth integrity on the bus (2026-12-04, branch `wp/s2-sender-auth-integrity`, PR #283, merged on 2026-12-04)** | ws1 signs `meta.sender_auth` (`meta.sender_auth_sig`, HMAC-SHA256 under `FENGARDE_SENDER_AUTH_KEY`, at least 32 characters with 8 distinct, ws1 and ws2 only; `services/shared/sender_auth.py`) over the sender, ingest_id, tenant_id, received_at, source_type and the record; WS-2 checks it on the payload as received (before shipper adapters) and copies the sender id only with a valid signature, else drops and counts it (`sender_auth_rejected`). Fails closed: ws1 exits 2 with per-sender tokens and no usable key, WS-2 without the same key copies nothing; `check_open_surfaces` row `sender-auth-integrity` is OPEN for both. Hardened profile generates and requires the key; `make rotate-hardened` rotates it only with `--only`. **Proven zero-infra** (`test_sender_stamp.py`, `test_http_json_sender_tokens.py` section 10, `test_sender_trust_s2.py` (f), `test_check_open_surfaces.py`, `test_rotate_hardened.py`); **the accept path runs live on every PR** (required CI job `hardened-boot`: the profile requires the key, `tools/hardened_live_check.py` checks that a per-sender token's event is indexed with `siem.sender.auth.id`); the forgery paths on the bus are zero-infra only. Unsigned meta fields (shipper_ip, source, shipper, trace_id) are not covered. ADR-012 "Integrity on the bus". |
