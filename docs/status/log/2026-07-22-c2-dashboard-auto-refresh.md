---
date: 2026-07-22
area: [console]
prs: []
migrated: true
---
# C2 dashboard auto-refresh (v0.5, done)

Moved verbatim from `SSOT.md` section 1 (old line 125) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| C2 dashboard auto-refresh (v0.5, done) | `services/ws7-dashboard/index.html` (retired 2026-10-20; the React console in `services/ws7-dashboard/app/` replaced it) polls `/api/alerts` every 10s, only when data is LIVE (mock mode has nothing to poll) and the tab is visible (`document.hidden` guard), and skips the DOM rebuild entirely when the fetched alert set is byte-identical to what's on screen (protects an in-progress, unsaved triage-note edit from being clobbered by a background re-render). SSE/WebSocket push was considered and deliberately deferred — polling against the existing nginx proxy adds zero new endpoints/failure modes. Live-verified on Docker Desktop. |
