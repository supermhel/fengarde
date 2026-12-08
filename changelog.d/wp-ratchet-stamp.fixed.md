- **Ratchet: a stale baseline stamp is no longer silent (RATCHET-STAMP, from the review of #268).** The
  `fingerprint` block of `eval/twin/baseline_scenarios.json` says which inputs the atoms were measured on, but
  `ratchet.py check` never compared it with the current inputs, so a stamp from an older system passed without a
  word. `check` now prints `[OK] ratchet stamp current` or a `[STALE-STAMP]` line with the stamped and current input
  digests, the refresh date, the input files modified, added or removed since the refresh, and the first commit
  after the refresh that changed one of them (where git history is present), plus a GitHub warning annotation; the
  same goes into `ratchet_report.latest.json` as `stamp`. The verdict stays with the atoms, which `check`
  re-measures from artifacts that must carry the current fingerprint, so CI stays deterministic: a stale stamp alone
  does not fail a PR. A refresh now records `refreshed_at`, `refreshed_on` (the commit it ran on) and a per-file
  input manifest (`eval/twin/fingerprint.py` `input_digests`); `ratchet.py refresh --restamp --reason ...`
  re-stamps a baseline whose atoms all equal the current measurement and appends a `restamp` history entry, and
  `ratchet.py guard` rejects a stamp change with no history entry. Proven by `eval/twin/test_ratchet.py` (planted
  stale stamp with and without a manifest, the report field, the commit line, a mutant `check` that skips the
  comparison, restamp refusals, the guard). Not covered: a stamp written before this change has no manifest, so
  until the next refresh or restamp `check` can name the commit but not the changed files.
