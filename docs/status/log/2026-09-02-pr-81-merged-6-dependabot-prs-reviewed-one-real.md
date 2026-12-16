---
date: 2026-09-02
area: [entity-resolution, supply-chain]
prs: [81]
migrated: true
---
# PR #81 merged; 6 dependabot PRs reviewed, one real bug found and fixed, repo cleaned up (2026-09-02)

Moved verbatim from `SSOT.md` section 1 (old line 90) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| PR #81 merged; 6 dependabot PRs reviewed, one real bug found and fixed, repo cleaned up (2026-09-02) | **PR #81 (Phase 2 entity-plane) MERGED to `main`** (`0198134`) after all 20 review-round defects were fixed and live-verified (see the Phase 2 row below for the full account) — merge was blocked on `mergeStateStatus: BLOCKED` (1 required approving review, 0 present) until the owner approved and merged manually; branch-protection review gates are enforced for real on this repo, not just documented. **6 open dependabot PRs (#82-#87) reviewed and merged**, all single-line SHA-pinned GitHub Actions bumps (`softprops/action-gh-release`, `docker/setup-buildx-action`, `github/codeql-action/init`, `github/codeql-action/upload-sarif`, `sigstore/cosign-installer`) except one: **PR #84 broke CI on its own** — `github/codeql-action`'s `init` and `analyze` steps in the same workflow (`.github/workflows/codeql.yml`) must be pinned to the SAME release or CodeQL hard-errors; the dependabot PR bumped only `init` to v4.37.9, leaving `analyze` on v4.37.8, and its own `analyze` job failed live with `Loaded a configuration file for version '4.37.9', but running version '4.37.8'`. Fixed by hand on the PR's branch (bumped `analyze` to match), re-verified green, merged. **Root cause closed, not just patched**: `.github/dependabot.yml` had no `groups:` entry for `github/codeql-action/*`, so each pinned reference bumps independently — added one (PR #87) so future `init`/`analyze` bumps land together, correct by construction. All 6 CI-verified green before merge (`gh pr checks`), no findings in the other 5. **Repo-wide branch/worktree cleanup on request** ("still a lot of branches, delete and keep main only"): every local branch except `main` deleted (all were already merged or their remote counterpart already gone), the 2 remaining merged-but-undeleted remote branches (`fix/ws3-cas-refresh-race`, `phase2-entity-plane`, both `delete_branch_on_merge: false` on this repo) deleted, and 5 orphaned local git worktrees from prior sessions (all clean, no uncommitted work — verified via `git status` before removal) pruned. `git branch -r` now lists only `origin/main`. |
