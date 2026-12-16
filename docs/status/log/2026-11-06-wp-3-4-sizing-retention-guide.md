---
date: 2026-11-06
area: [performance, pipeline-core]
prs: []
migrated: true
---
# WP-3.4 sizing & retention guide (2026-11-06, branch wp/3.4-sizing-retention, docs only)

Moved verbatim from `SSOT.md` section 1 (old line 49) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WP-3.4 sizing & retention guide (2026-11-06, branch `wp/3.4-sizing-retention`, docs only)** | New `docs/guides/sizing.md` from `benchmark/loadtest.md` measured numbers ONLY: ~150 events/s sustained 12 min by one WS-4 replica (§5c, no loss but not flat-lag at the edge), three WS-4 replicas: 100 events/s as a 12-min soak (§4d), and 300 events/s only as a 40-second ramp step (§5b, not a soak), both on ONE contended laptop (i5-8365U, 8 vCPU/7.9 GB VM, OS heap 512 MB); supporting points 60 (12-min soak) and 500/s (§7a: event path no loss but WS-8 lagging + Redis 94% core — not steady state). No extrapolation: the not-measured list is restated with the benchmark's own wording (idle host, >12 min, multi-node OpenSearch, >500-800 events/s, Windows-heavy mix), and storage sizing tells the operator to measure their own avg doc bytes rather than inventing a number. Retention tabulated from `contracts/opensearch-mappings/ism-*.json`: events-common 90d; `events-dc-*` 7d warm (force_merge 1 seg) → 90d delete; `events-bank-*` PCI 30d warm (force_merge+read_only) → 400d delete; alerts 365d; incidents 365d; reports 365d; how they attach (ism_template index patterns, applied by provision.sh, age-based, no write alias) and that unmatched indices are outside retention (`incident-graphs*`, `entities*` and `assets*` have no ISM policy and are unbounded). **Corrected 2026-12-02 (S7):** WS-3 does not write an `assets` index at all (WS-6 keeps the inventory in SQLite); `incident-graphs*` and `entities*` stay without a policy on purpose, because they are flat one-document-per-id indices and an age-based ISM delete would drop live data (needs date-bucketing first, roadmap S7b); `tools/test_ism_coverage.py` (gate, tier fast) now fails when WS-3 writes any index family with neither a policy nor a reasoned exemption. |
