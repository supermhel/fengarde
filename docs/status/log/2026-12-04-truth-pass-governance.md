---
date: 2026-12-04
area: [governance]
prs: [269, 257]
claims: [why-honest]
---
# Truth pass 2026-12-04: governance

| Item | On main now | Evidence | Level |
|---|---|---|---|
| Required checks | Branch protection on `main` requires `contract-tests`, `quality`, `attack-scorecard`, `docker-build`, `redis-integration`, `gitleaks`, `pip-audit`, `actionlint` and `hardened-boot` (added on 2026-12-04, after #269) | `gh api repos/supermhel/fengarde/branches/main/protection/required_status_checks`, read on 2026-12-04 | PROVEN |
| #257 | `CHANGELOG.md` by fragments: a PR adds a file in `changelog.d/` and leaves `CHANGELOG.md` alone; only a release PR folds the fragments in | `tools/changelog.py --check`, `tools/test_changelog.py` (gate, `full-gate`); the `changelog-guard` CI job on pull requests (green in run 47418604826, on the first head of PR #290) | PROVEN |
| This truth pass | `SSOT.md` section 1 is as of main `f83662fd`. The rows that still said "not merged" for merged PRs (#251, #266, #222, #218, #217, #248, #214, #213) now say "merged as PR #N"; #286 corrected the P1 row (#232), and after #286 landed the P2 row (#286), the S2 row's L3/L4 follow-up (#272) and the S2 integrity row (#283) were corrected too. Of the 57 PRs merged from 2026-12-02 up to #286, all but 15 have a row in one of the `2026-12-04-truth-pass-*` entries; #257, #245, #243, #241, #233 and #234 were added after the review of this pass. Not covered: #209, #211 and #227 (dependency bumps), #221 (B3), #225 (the 2026-12-02 truth pass), #226 (S10), #228 (R3), #229 (R4), #230 (R5), #231 (R6), #235 (S8), #242 (C1), #248 (S5), #253 and #268; #221, #226, #229, #242, #248 and #268 have an older section 1 row of their own | `python tools/ssot.py --report`: 11 legacy section 1 rows said "not merged" before, 0 after; `gh pr list --state merged` against `grep` of the log for the coverage | PROVEN |

Open PRs are described in their own PRs, not here.
