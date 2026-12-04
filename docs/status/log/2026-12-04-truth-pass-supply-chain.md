---
date: 2026-12-04
area: [supply-chain]
prs: [247, 280, 273, 274, 276, 277, 278]
claims: [release-verify]
---
# Truth pass 2026-12-04: supply chain

State on main `f83662fd`. "CI run 47411476305" is the CI run on `063bc3d4`, the main just before #286 (a
README, docs and docstring pass); its `full-gate` job runs the whole `run_all_tests.sh`, and every job named here
passed in it.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #247 | `.github/workflows/verify-release.yml` checks a release's cosign signatures and SLSA provenance, pinned to this repository and the exact tag, after every tag-push release and on PRs that edit it (against the latest release) | run 47285339014 (2026-12-04, on Dependabot #273) verified the latest release | PROVEN for the latest release |
| #247 | The run that follows a new tag push | the v0.13.0 release PR merged (#289, main `6bfee469`), but the tag `v0.13.0` is not pushed yet, so the post-tag verify-release run for v0.13.0 is pending | ASSUMED: pending (v0.13.0) |
| #280 | CI tool locks keep the environment markers that Dependabot relocks dropped; `tools/check_lock_markers.py` fails a lock whose markers differ from the recorded uv output | `tools/check_lock_markers.py`, `tools/test_check_lock_markers.py` (gate, `full-gate`) | PROVEN |
| #273, #274, #276, #277, #278 | Dependabot: `sigstore/cosign-installer` 4.1.4, `softprops/action-gh-release` 3.0.5, `cyclonedx-bom` 9.0.1, `hypothesis` 6.170.27, `coverage` 7.18.0 (markers kept) | merged; `pip-audit`, `quality`, `actionlint` and `full-gate` green in CI run 47411476305 | PROVEN |
