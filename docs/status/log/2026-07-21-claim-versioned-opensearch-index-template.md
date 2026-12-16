---
date: 2026-07-21
area: [pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: Versioned OpenSearch index-template migration (tools/migrate_opensearch.py, M4.6)

Moved verbatim from `SSOT.md` section 2 (old line 217) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Versioned OpenSearch index-template migration (`tools/migrate_opensearch.py`, M4.6) | **Proven live (2026-07-21)** | Still wire-format tested via a fake transport (`tools/test_migrate_opensearch.py`), and now additionally exercised against a real OpenSearch 2.13 cluster by `services/ws3-indexer/storage/test_opensearch_live.py::_test_migrate_live` (`make test-live`): `plan()`/`apply()` PUT all 5 templates for real, a second `plan()` reports zero drift, and `mapping_version` round-trips through the live cluster. |
