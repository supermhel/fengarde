---
date: 2026-07-04
area: [detection]
prs: []
migrated: true
---
# Proven vs. claim: Every shipped rule has a real producer (no dormant rules)

Moved verbatim from `SSOT.md` section 2 (old line 203) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Every shipped rule has a real producer (no dormant rules) | **Proven** | `tools/check_rule_producers.py` in `run_all_tests.sh` — found and fixed `bank_db_priv_esc` dormancy (class 6005 had no emitting parser until the DB-audit parser) |
