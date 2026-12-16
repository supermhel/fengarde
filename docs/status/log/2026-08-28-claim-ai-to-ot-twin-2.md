---
date: 2026-08-28
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: AI-to-OT twin: attack chain emitted in RAW source formats parses through the REAL parsers

Moved verbatim from `SSOT.md` section 2 (old line 178) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| AI-to-OT twin: attack chain emitted in RAW source formats parses through the REAL parsers | **Proven (zero-infra)** | `eval/twin/scenario.py` — 7-step chain (external_content → n8n_execution → agent_mcp_tool_call → credential_use → modbus_write → plc_state_change → process_anomaly), 6/7 through real parsers with parser-derived `type_uid` (n8n_audit 600301, mcp_agent 600302, modbus_anomaly 400106); `external_content` honestly reported as a GAP (no `web_access` parser), never faked; same seed → identical sequence. |
