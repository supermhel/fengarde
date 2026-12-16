---
date: 2026-08-28
area: [governance]
prs: []
migrated: true
---
# Proven vs. claim: Lane-coverage meta-guard actually gates (never-cut WP-0.1-A)

Moved verbatim from `SSOT.md` section 2 (old line 190) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Lane-coverage meta-guard actually gates (never-cut WP-0.1-A) | **Proven** | `tools/check_lane_coverage.py` — 6 assertions + `--self-test`; every assertion proven to turn RED under a real injected violation (delete fuzz harness / remove KILL_TARGETS entry / drop a rule from scorecard / add an unwired live test / add a bare HTTP listener / diverge a pin) then restored to green; wired into `run_all_tests.sh` as HARD FAIL (both normal + self-test modes); `ALL TESTS PASS` exit 0 with it inline in the gate. |
