---
date: 2026-09-04
area: [inventory-ot]
prs: [92]
migrated: true
---
# Proven vs. claim: OT-criticality exposure scoring (contracts/scoring.yaml, scaffolded inert since WP-2-F) is actually wired to a real signal

Moved verbatim from `SSOT.md` section 2 (old line 225) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| OT-criticality `exposure` scoring (`contracts/scoring.yaml`, scaffolded inert since WP-2-F) is actually wired to a real signal | **Proven (zero-infra), shipped 2026-09-04, PR #92 MERGED 2026-09-10** | `services/ws4-detection/scoring.py::load_ot_criticality()` + `test_exposure_scoring.py`. Reads every `contracts/ot-points/<device-id>.yml`'s `points[].criticality` (distinguished from `README.md`/`writer-categories.yml` by shape, not filename; a malformed file warns and is skipped, never crashes detection) into a `{wire_address: criticality}` table `Scorer` loads once. Only `asset_criticality` is wired — `internet_exposure`/`tenant_tier` stay inert by explicit documented design, since no network-topology or tenant-tier config source exists anywhere in this repo yet, so `enabled: true` can't be misread as activating all three. Mutation-verified: a real ot-points sample address (`40001`, `criticality: high`) scores exactly 10 points higher than an address no ot-points file mentions, on both `score()` and `routing_score()`; forcing `enabled=False` on the same scorer collapses the gap back to zero. **Independent-review-found regression, fixed same PR**: the original single-rule fix fully hid an ungated rule's exposure score whenever it co-fired alongside any gated rule of the same weight/level (round-1 finding); the general co-firing case (mixed gated+ungated) needed a second, broader fix (round-2 finding) — see the Phase 5 row in §1 for both review rounds. |
