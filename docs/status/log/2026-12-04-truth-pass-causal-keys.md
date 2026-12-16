---
date: 2026-12-04
area: [causal-keys]
prs: [266, 272, 237, 283, 245, 234, 243]
claims: [causal-key-linked, sender-identity-by-credential, causal-real-capture, cap-agent-session, sender-auth-signed,
  causal-keyed-coverage]
---
# Truth pass 2026-12-04: causal evidence keys

State on main `f83662fd`. "CI run 47411476305" is the CI run on `063bc3d4`, the main just before #286 (a
README, docs and docstring pass); its `full-gate` job runs the whole `run_all_tests.sh`, and every job named here
passed in it.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #266 (S12) | WS-2's `mcp_agent` parser stamps `siem.key_scope.runtime`; WS-4 scopes the `agent` key by [agent runtime, sender], so two hosts with one agent name and session never link; the key is `declared` and never makes a link causal | `tools/test_agent_session_keys.py` (raw MCP records through real WS-2 -> WS-4 -> WS-8), `tools/test_sender_trust_s2.py` case (e) and its mutation, `services/ws4-detection/test_causal_keys_alert.py` (gate, `full-gate`) | PROVEN |
| #272 (S2 L3) | A flow record with no host from a token-authenticated sender is scoped by (sensor, sender), so a sensor whose address changes keeps its flow links; unauthenticated flows keep the peer-ip fallback | `services/ws4-detection/test_causal_keys_alert.py` (gate, `full-gate`) | PROVEN |
| #283 (S2, integrity on the bus) | ws1 signs `meta.sender_auth` (HMAC-SHA256 under `FENGARDE_SENDER_AUTH_KEY`, over the sender and the record it was stamped on) and WS-2 copies the sender id only with a valid signature; a record written straight onto `raw.events`, under a wrong key or with a signature moved from another record gets `asserted` keys and is counted in `sender_auth_rejected` | `services/ws2-normalization/test_sender_stamp.py` (14 forged variants), `services/ws1-collectors/test_http_json_sender_tokens.py` section 10, `tools/test_sender_trust_s2.py` (f) with a WS-2 mutant that skips the check (gate) | PROVEN (zero-infra) |
| #283 live | The accept path runs on every PR: the hardened profile requires the key for ws1 and ws2-normalization, and the required job `hardened-boot` checks that a per-sender token's event is indexed with `siem.sender.auth.id` (ws1 signed, WS-2 verified) and shared-token events carry none | `tools/hardened_live_check.py` in `hardened-boot` (CI run 47411476305) | PROVEN |
| #283 forgery on the bus | The refusal paths (unsigned, wrong key, moved signature) and the observed/asserted grade of the keys | zero-infra tests only, no live run | ASSUMED on a live stack |
| #245 (S2) | Causal keys read `observed` only for a sender identified by credential (a per-sender ingest token, `siem.sender`), never by address; `FENGARDE_WS1_DIRECT` is retired. Behind one shared gateway address two per-sender tokens give two observed identities; the shared token and a spoofed UDP source stay `asserted` | `tools/test_sender_trust_s2.py` (real ws1 listeners -> WS-2 -> ws4 key builder; four ws4 mutants turn it red), `eval/twin/test_causal_gate_wiring.py` (e) (gate, `full-gate`); the live accept path is the #283 live row | PROVEN (zero-infra) |
| #234 (B4) | `eval/twin/keyed_coverage.py` reports keyed coverage per source and per rule family, with a reason for every unkeyed alert. On the synthetic twin 161 of 297 attack alerts carry a key (0.5421) and 143 a key ws8 can link (0.4815), the numbers since the twin logon fix and S12 (2026-12-03) | `eval/twin/test_keyed_coverage.py` (a ws4 mutant that drops process keys turns the ratchet red), the causal coverage rows of `eval/SCORECARD.md` (gate, `full-gate`) | PROVEN (synthetic twin) |
| #243 (S13) | `docs/proposals/2026-12-reconstructed-process-links.md`: a separately labelled "reconstructed process link" tier for records that carry a PID only; the owner accepted it with amendments on 2026-12-02. A design record: nothing in `services/`, `contracts/`, `eval/` or the console implements it, and ADR-012 does not carry the amendment yet | the proposal's status line; `grep -i reconstructed docs/adr/012-causal-evidence-keys.md` finds nothing | PROVEN (design only, not built) |
| #237 (RD1) | `lab/windows/sandbox/`: a Windows Sandbox kit that captures real Sysmon and Fluent Bit telemetry from binaries the owner stages (nothing is downloaded) | `tools/test_lab_sandbox.py`, static checks only (gate, `full-gate`) | PROVEN (static) |
| #237 | A capture made with the kit, labelled and graded | none in the repo; `causal-real-capture` stays NOT TESTED | ASSUMED: not run |

The ADR-012 S2 amendment (sender identity by credential) is still Proposed; the owner decides.
