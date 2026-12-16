---
date: 2026-07-04
area: [detection]
prs: []
migrated: true
---
# Rule engine

Moved verbatim from `SSOT.md` section 1 (old line 127) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Rule engine | Boolean grammar + comparison operators (`gt/gte/lt/lte/ne`) + allowlist suppression (`not_in`) + time-of-day predicate (`outside_hours`), class_uid prefilter buckets. Two CI gates on `contracts/rules/`: `tools/validate_rules.py` (B4) and `tools/check_rule_producers.py` (A6 anti-dormancy — v0.4: now runs the real enrich() step too, not just parsers). Grammar documented in `contracts/sigma-convention.md`. **v0.4 lesson**: a rule sharing `class_uid` with another source's producer needs an explicit `siem.source_type` selection or it can mis-fire/pool counters across sources — see `contracts/detection-coverage.md`'s "Cross-source rule scoping" note |
