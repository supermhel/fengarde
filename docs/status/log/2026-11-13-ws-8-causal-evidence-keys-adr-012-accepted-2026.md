---
date: 2026-11-13
area: [causal-keys]
prs: []
migrated: true
---
# WS-8 causal-evidence-keys ADR-012, ACCEPTED 2026-11-13 by blanket owner decision (drafted 2026-11-06, docs only, no code) [historical: written before any code; implemented since, see the 2026-11-26 causal-graph row at the top]

Moved verbatim from `SSOT.md` section 1 (old line 45) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WS-8 causal-evidence-keys ADR-012, ACCEPTED 2026-11-13 by blanket owner decision (drafted 2026-11-06, docs only, no code)** [historical: written before any code; implemented since, see the 2026-11-26 causal-graph row at the top] | `docs/design/adr/012-causal-evidence-keys.md` (Status when written: Proposed; now Accepted; builds on ADR-011) says a graph link is "causal" only when both alerts carry an equal process/logon/flow/agent-session key, order does not contradict it (ADR-011) and every hop is keyed; everything else stays entity-linked or time-ordered. Verified facts: no parser reads any ProcessGuid/LogonId (Sysmon keeps `ProcessId` + `ParentImage`, not `ParentProcessId`); `flow_id` is read by nobody on main (n8n reads `workflowId`); the repo's one real Windows record is a transcribed Windows Server Fluent Bit specimen whose keys sit only in `Message`, and the current parser extracts no process identity from it. Measured: 0 of 494 twin events (11 storylines, seed 7) author ProcessGuid/LogonId/flow keys, so true key-level links = 0 and a causal-link metric cannot run until keyed storylines are built. Proposes OCSF `actor.process.uid`/`parent_process`/`actor.session.uid`/`connection_info.uid`, alert `causal_keys`, `incident.graph` optional `links[]`, and a key-shuffle control. **Not done when written (2026-11-06; sign-off, contract, parser, alert, graph and eval code have all landed since, see the 2026-11-26 row at the top):** no owner sign-off, no code, contract or eval change; EVTX corpus absent locally; no Windows Sysmon capture exists (still true). |
