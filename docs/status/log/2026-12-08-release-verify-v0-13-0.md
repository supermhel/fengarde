---
date: 2026-12-08
area: [supply-chain]
prs: [247, 273, 274, 276, 277, 278, 280, 289, 292]
claims: [release-verify]
supersedes: 2026-12-04-truth-pass-supply-chain
---
# v0.13.0 verified by hand; the post-tag trigger did not fire

The owner pushed tag `v0.13.0` (annotated tag object `a8ebe0c1`, commit `6bfee469`, the #289 merge). Release run
48033428302 (event `push`, `v0.13.0`) succeeded: build-and-sign and provenance passed, and the GitHub release is
published with its three assets. The `workflow_run` trigger in `verify-release.yml` that should have followed it never
fired. The workflow's run list holds no `workflow_run` run at all, not even a skipped one, so the job's `if:` was never
evaluated. The file was on the default branch, the chain was one level deep, the `workflows:` name matched the Release
workflow's `name:` exactly, and there was no branch filter. GitHub's documentation for `workflow_run` names no rule
that explains this, and says nothing about upstream runs started by a tag push. The cause is not known.

This entry supersedes the 2026-12-04 supply-chain truth pass for its two #247 rows (below). That entry's other rows
(#280, and Dependabot #273, #274, #276, #277, #278) stand unchanged; they are summarized below and stay PROVEN as
recorded there.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #247 | `.github/workflows/verify-release.yml` checks a release's cosign signatures and SLSA provenance, pinned to this repository and the exact tag; on demand for any tag, and (since #292) on PRs that edit it or `release.yml` through `verify-release-selftest.yml` | v0.13.0: run 48035839289 (`workflow_dispatch`, started by hand on 2026-12-08, main `41250fdf`, cosign v3.1.5): tarball bundle and provenance `Verified OK`, `configSource` at `refs/tags/v0.13.0`, 10 images each matched to the provenance, 4 negative controls rejected | PROVEN for v0.13.0 (manual run) |
| #247 | The automatic run after a tag push (the `workflow_run` trigger) | no run started for the v0.13.0 tag push (Release run 48033428302) | FAILED for v0.13.0 |
| #292 | `verify-release.yml` is called through `workflow_call` (the `workflow_run` trigger is removed); `verify-release-selftest.yml` makes that call on PRs that edit either workflow, with the same `uses:`, the same job permissions (`contents: read`, `packages: read`) and the latest release's tag as input, replacing the old `pull_request` trigger | self-test run 48052586545 on #292 (head `9e7e8ca3`, 2026-12-08, jobs `latest` and `verify / verify`) against v0.13.0: tarball bundle and provenance `Verified OK`, `configSource` at `refs/tags/v0.13.0`, 10 images `OK`, 4 negative controls rejected; the earlier `pull_request` run 48037800959 on #292 (head `978873ed`) also passed against v0.13.0 | PROVEN for the called path (PR run) |
| #292 | `release.yml` gains a last job, `verify` (`needs: [build-and-sign, provenance]`, `if: github.event_name == 'push'`), that makes the same call with the pushed tag | that job's `needs:` and `if:` have not run yet: the first tag push after this change is their first real test | ASSUMED until the next tag |
| #280 | CI tool locks keep their environment markers; `tools/check_lock_markers.py` fails a lock whose markers differ | as in the superseded entry | PROVEN |
| #273, #274, #276, #277, #278 | Dependabot bumps (cosign-installer 4.1.4, action-gh-release 3.0.5, cyclonedx-bom 9.0.1, hypothesis 6.170.27, coverage 7.18.0) | as in the superseded entry | PROVEN |

README "What is real", SECURITY.md, REPRODUCE.md and claim row `release-verify` now cite run 48035839289 and say the
v0.13.0 check was started by hand. `verify` runs after the release is published, so a red `verify` means the
published release must be investigated and, if the mismatch is real, yanked.
