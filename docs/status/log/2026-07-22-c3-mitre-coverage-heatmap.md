---
date: 2026-07-22
area: [detection]
prs: []
migrated: true
---
# C3 MITRE coverage heatmap (v0.5, done)

Moved verbatim from `SSOT.md` section 1 (old line 126) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| C3 MITRE coverage heatmap (v0.5, done) | `tools/validate_rules.py` gained an optional `mitre: {framework?, tactic, technique}` shape check (ATT&CK/ATT&CK-ICS/ATLAS id patterns); `services/ws4-detection/main.py::make_alert` now passes the rule's `mitre` block onto every alert (additive field, `contracts/opensearch-mappings/alerts.json` mapping_version bumped to 3 to index it as keyword); the dashboard's new "Coverage" view (`services/ws7-dashboard/index.html` (retired 2026-10-20; the React console in `services/ws7-dashboard/app/` replaced it)) renders a tactic x technique heatmap shaded by real alert counts, reading `GET /api/rules` (new nginx proxy to ws3-indexer's existing `/rules` route) plus live alerts. Untagged rules are listed separately, not hidden. Live-verified end-to-end on Docker Desktop: `common_bruteforce`'s real fired alert showed "1 alert" under T1110/TA0006. **Two real, previously-undetected bugs found and fixed while verifying this live** (not introduced by this work, just never live-tested before): (1) `services/ws3-indexer/rules_view.py` and `webhooks.py` computed their `contracts/` path via a fixed parent-count (`_HERE.parent.parent`) that's correct on a host checkout but wrong inside the container's flatter layout, so `GET /rules` (M4.3) and outbound webhook config loading had returned empty/nothing on every live Docker deployment since they shipped — fixed with the same dual-path-probe helper `ws4-detection/main.py` already used, and the ws3-indexer Dockerfile was also missing a `COPY contracts` entirely (present on ws4-detection, absent on ws3-indexer) so the directory wasn't even there to find. (2) the dashboard's `getAlerts()` never mapped `rule_id` from the OpenSearch alert document into the JS alert object, so the heatmap (and any future feature joining alerts to rules) silently couldn't match a fired alert back to its rule; fixed by passing the field through. |
