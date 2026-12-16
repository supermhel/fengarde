---
date: 2026-11-04
area: [parsers]
prs: []
migrated: true
---
# OCSF version assessment (WP-4.2, 2026-11-04): parsers emit metadata.version 1.1.0; upstream latest at claim time 1.8.0 (2026-03-16), 1.9.0 already out (2026-08-03) — read-only, no change made

Moved verbatim from `SSOT.md` section 1 (old line 70) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **OCSF version assessment (WP-4.2, 2026-11-04): parsers emit `metadata.version` 1.1.0; upstream latest at claim time 1.8.0 (2026-03-16), 1.9.0 already out (2026-08-03) — read-only, no change made** | `docs/design/ocsf-version-assessment.md`. Verified: the version is one hardcoded string in the single shared envelope builder `Parser.base_event()` (`services/ws2-normalization/parsers/base.py:193`); no parser sets its own, no code reads or validates it (schema `contracts/ocsf-event.schema.json:23` types it as plain string; ws3-indexer has zero reads; OpenSearch mappings map it as keyword; no test asserts it — repo grep for `1.1.0` hits only base.py, the schema description, the ws7 demo fixtures and `eval/llm_triage/labelled_cases.json`). Upstream 1.1.0 (2024-01-25) → 1.8.0 (2026-03-16) shipped seven minor releases (1.2.0..1.8.0) with exactly one flagged breaking change (1.8.0 `file_hash_t` regex removal — no parser emits a file hash) and no renumbering of any class/activity_id FENGARDE uses; all nine Contract A classes remain valid. The real divergence is semantic, not mechanical: restricted profile with project-local activity_ids (1002, 3003 ext. 5136), `status` string instead of `status_id`. Recommendation: keep 1.1.0 until a real mapping pass; owner decides. No schema/parser/code change made. |
