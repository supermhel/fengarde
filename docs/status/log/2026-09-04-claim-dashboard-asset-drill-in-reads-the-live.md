---
date: 2026-09-04
area: [console, inventory-ot]
prs: [92]
migrated: true
---
# Proven vs. claim: Dashboard asset drill-in reads the live single-device record, not just the possibly-stale list snapshot

Moved verbatim from `SSOT.md` section 2 (old line 224) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Dashboard asset drill-in reads the live single-device record, not just the possibly-stale list snapshot | **Proven (browser-verified live), shipped 2026-09-04, PR #92 MERGED 2026-09-10** | `services/ws7-dashboard/index.html` (retired 2026-10-20; the React console in `services/ws7-dashboard/app/` replaced it) + `test_phase5_asset_detail.py`. `GET /assets/{mac}` existed as an unwired WS-6 contract route since before this dashboard file did; `showAsset()` now renders the `/assets?limit=200` snapshot immediately (no blank/loading flash), then replaces it with the live single-device read once resolved, falling back to the snapshot — never blanking — on failure; the panel visibly labels which one is on screen. Live-verified both paths in a real browser (unreachable API → "list snapshot" badge with the original row data kept; a fresh mocked single-device response → "live device record" badge with fresh data), zero console errors either way. |
