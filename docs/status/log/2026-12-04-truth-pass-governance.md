---
date: 2026-12-04
area: [governance]
prs: [269]
claims: [why-honest]
---
# Truth pass 2026-12-04: governance

| Item | On main now | Evidence | Level |
|---|---|---|---|
| Required checks | Branch protection on `main` requires `contract-tests`, `quality`, `attack-scorecard`, `docker-build`, `redis-integration`, `gitleaks`, `pip-audit`, `actionlint` and `hardened-boot` (added on 2026-12-04, after #269) | `gh api repos/supermhel/fengarde/branches/main/protection/required_status_checks`, read on 2026-12-04 | PROVEN |
| This truth pass | `SSOT.md` section 1 is as of main `063bc3d4`. The rows that still said "not merged" for merged PRs (#251, #266, #222, #218, #217, #248, #214, #213) now say "merged as PR #N". Three remain, all next to the lines #286 edits and corrected when this lands after #286: the P1 row (#232), which #286 itself corrects, the S2 row's L3/L4 follow-up (#272) and the S2 integrity row (#283). Every PR merged from 2026-12-02 to 2026-12-04 has a row in one of the `2026-12-04-truth-pass-*` entries | `python tools/ssot.py --report`: 10 legacy section 1 rows said "not merged" before, 3 after (one of them added by #283) | PROVEN |

Open PRs (#286, #282) are described in their own PRs, not here.
