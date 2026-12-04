- **Changelog entries are now fragments.** A PR adds `changelog.d/<pr-or-branch>.<type>.md` and no longer edits
  `CHANGELOG.md`, so merges stop putting every other open PR into conflict. `tools/changelog.py --check` runs in the
  gate, `--build <version>` folds the fragments into `CHANGELOG.md` at release time, and the CI job
  `changelog-guard` (part of the required `contract-tests` check) fails a PR that edits `CHANGELOG.md` unless it is
  a release PR. PRs numbered up to #272 are only warned; PRs opened after #257 merges use `changelog.d/`. See
  `changelog.d/README.md`.
