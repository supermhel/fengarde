---
date: 2026-12-04
area: [causal-keys]
prs: [266, 272, 237]
claims: [causal-key-linked, sender-identity-by-credential, causal-real-capture]
---
# Truth pass 2026-12-04: causal evidence keys

State on main `3664cd0c`; "CI run 47344555255" is the CI run on that commit (`full-gate` = the whole
`run_all_tests.sh`).

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #266 (S12) | WS-2's `mcp_agent` parser stamps `siem.key_scope.runtime`; WS-4 scopes the `agent` key by [agent runtime, sender], so two hosts with one agent name and session never link; the key is `declared` and never makes a link causal | `tools/test_agent_session_keys.py` (raw MCP records through real WS-2 -> WS-4 -> WS-8), `tools/test_sender_trust_s2.py` case (e) and its mutation, `services/ws4-detection/test_causal_keys_alert.py` (gate, `full-gate`) | PROVEN |
| #272 (S2 L3) | A flow record with no host from a token-authenticated sender is scoped by (sensor, sender), so a sensor whose address changes keeps its flow links; unauthenticated flows keep the peer-ip fallback | `services/ws4-detection/test_causal_keys_alert.py` (gate, `full-gate`) | PROVEN |
| #237 (RD1) | `lab/windows/sandbox/`: a Windows Sandbox kit that captures real Sysmon and Fluent Bit telemetry from binaries the owner stages (nothing is downloaded) | `tools/test_lab_sandbox.py`, static checks only (gate, `full-gate`) | PROVEN (static) |
| #237 | A capture made with the kit, labelled and graded | none in the repo; `causal-real-capture` stays NOT TESTED | ASSUMED: not run |

The ADR-012 S2 amendment (sender identity by credential) is still Proposed; the owner decides.
