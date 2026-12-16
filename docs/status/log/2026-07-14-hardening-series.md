---
date: 2026-07-14
area: [pipeline-core, detection, parsers]
prs: []
migrated: true
---
# Hardening series (2026-07-14/15, post-rebrand)

Moved verbatim from `SSOT.md` section 1 (old line 135) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Hardening series (2026-07-14/15, post-rebrand) | Deep-audit P0/P1/P2 pass, all zero-infra-gated: **P0** (`9e2745b`) window-poisoning/NaN poison-pill fixes, memory-window redelivery dedup + idle-key eviction, parser registry routing rewrite (unreachable parsers fixed, ambiguous payloads dead-lettered), shared `status_from_outcome()`; **P1** (`c84c8f6`,`625f4f8`,`7e354bb`) `/health` 503-on-bus-deaf + compose healthchecks, slowloris timeouts, dashboard/inventory loopback binds, OpenSearch transient-retry, `timeutil.to_epoch_ms` (FILETIME/ISO), rule tuning + `tools/dlq_peek.py`; **P2** (`b645b13`,`7ea6010`) `in`/`contains` operators (fail-closed, no regex), IPv6/ASA-severity parser tail, anti-dormancy gate now per-event (group_by/distinct_field satisfiable on an event matching the rule's own selection). Rebrand ARGUS→FENGARDE (`717f4ed`); dashboard fully English (#1). |
