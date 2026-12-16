---
date: 2026-12-03
area: [causal-keys]
prs: [266]
migrated: true
---
# ADR-012 agent_session key scope (roadmap S12, 2026-12-03, branch wp/s12-agent-session-scope, merged as PR #266)

Moved verbatim from `SSOT.md` section 1 (old line 34) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **ADR-012 agent_session key scope (roadmap S12, 2026-12-03, branch `wp/s12-agent-session-scope`, merged as PR #266)** | `services/ws2-normalization/parsers/mcp_agent.py` stamps `siem.key_scope = {sensor: "mcp_agent", runtime: <agent id>}` when the MCP session id is canonical and an agent id is present (no agent id, no key); `services/ws4-detection/causal_alert.py` scopes the `agent` key by `[siem.key_scope.runtime, siem.sender ip or source]` (ADR-012: tenant + agent runtime; the runtime is a self-reported name, the sender keeps two machines apart), never by a host; Contract A gains the additive `siem.key_scope.runtime`. Test `tools/test_agent_session_keys.py` (gate): raw MCP records through the real WS-2 -> WS-4 -> WS-8 put one `declared` agent key on each alert and form an `agent_session` link graded key-linked, declared by the agent, never causal (also forced to observed + forward); controls: another runtime, a second session or no agent id give no link, nor do two sender hosts with the same agent and session. `eval/twin/causal_links.DECLARED_BASES` excludes declared links from grading in code (test `eval/twin/test_causal_links.py` (e)). **Measured, seed 7, synthetic twin, on top of the twin logon fix (PR #268):** keyed coverage 161 of 297 (0.5421, was 144), keyed_linkable 143 of 297 (0.4815, was 126; the 17 more carry a declared agent key only), unkeyed 136, `mcp_agent` 17/17, family `agent` 17/17, 0 `scope_missing`; agent_session links ai_to_ot 1, supply_chain_ci 2; the pooled causal gate is unchanged. Demo fixture `fixtures-ai-ot.json` regenerated: one agent_session link per incident, declared by the agent. |
