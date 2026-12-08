- **Release verification after a tag push.** `verify-release.yml` was meant to start after every tag-push Release
  run through a `workflow_run` trigger. For the v0.13.0 tag push it never fired: no run at all, not even a skipped
  one. The file was on the default branch, the chain was one level deep and there was no branch filter, and GitHub's
  documentation names no rule that explains this. `release.yml` now calls `verify-release.yml` directly as its last
  job (`verify`, `workflow_call` with the pushed tag, after the provenance is attached, tag pushes only, read-only
  token), and the `workflow_run` trigger is removed. Not tested yet: the first tag push after this change is its
  first real run. YAML parses and `actionlint` runs in CI; a PR that edits `verify-release.yml` still runs it against
  the latest release.
- v0.13.0 was verified by hand: run 48035839289 (`workflow_dispatch`, 2026-12-08). Tarball and provenance
  `Verified OK`, `configSource` at `refs/tags/v0.13.0`, all 10 images matched to the provenance, and 4 negative
  controls rejected. README "What is real", SECURITY.md, REPRODUCE.md and claim row `release-verify` now cite it and
  say it was started by hand. New status log entry `docs/status/log/2026-12-08-release-verify-v0-13-0.md`
  supersedes the 2026-12-04 supply-chain truth pass.
