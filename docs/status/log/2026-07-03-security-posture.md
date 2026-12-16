---
date: 2026-07-03
area: [hardened-access]
prs: []
migrated: true
---
# Security posture

Moved verbatim from `SSOT.md` section 1 (old line 138) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Security posture | Stored-XSS in dashboard: **fixed** (`35f80fc`). Poison-message DLQ, input validation, prompt bounds: **fixed** (`a60e6d4`). Opt-in auth (v0.4 Track S, see row above) — no auth is still the *default*, same trade-off as before, now with a real opt-in path. **CodeQL's first-ever live scan (2026-07-18/19) found 5 HIGH alerts, all fixed at the design level, zero dismissed** (`958ed5a`): tenant_id path-injection in `rules_view.py` closed by never letting request data into a path expression (trusted-dir glob + stem match — two intermediate "sanitize the constructed path" attempts still left taint, correctly re-flagged); the RBAC first-boot admin password redesigned to operator-supplied via `FENGARDE_ADMIN_PASSWORD` (service never generates/logs/stores plaintext; env unset + empty store = fail-closed, loud warning). Open CodeQL alert count on `main`: 0. |
