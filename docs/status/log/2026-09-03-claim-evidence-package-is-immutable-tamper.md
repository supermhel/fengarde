---
date: 2026-09-03
area: [evidence]
prs: []
migrated: true
---
# Proven vs. claim: Evidence package (WP-3-B) is immutable + tamper-evident and speaks contracts/reporting.md

Moved verbatim from `SSOT.md` section 2 (old line 185) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Evidence package (WP-3-B) is immutable + tamper-evident and speaks `contracts/reporting.md` | **Proven (zero-infra)** | `services/ws3-indexer/evidence_package.py` + `test_evidence_package.py` (wired). Merkle hash-chain (incident → alerts → events → optional graph, `prev_hash` links), `verify_evidence_package()` fails on any content mutation / reorder / incident-swap / chain-head edit naming the block; deterministic `package_id` per incident content (same inputs → byte-identical package + same id). `to_reporting_payload()` returns the reporting.md request schema (keys `alert`/`triage`/`events`/`requested_at`, `events` populated) — the seam that turns the forward-looking empty `events` field into a real provenance-linked payload, with no new cross-repo contract. Delivered standalone (no WS-3 route consumes it yet — honest scope). |
