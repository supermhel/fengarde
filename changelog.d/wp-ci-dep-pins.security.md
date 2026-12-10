- **CI: filelock in the pip-audit lock raised from 4.2.4 to 4.4.1** (advisories fixed in 4.3.0). Relocked per
  CONTRIBUTING.md "Dependabot relocks"; only filelock and its hashes changed in
  `.github/ci-requirements/pip-audit.txt`.
- **CI: the one-minute-path job is now hash-pinned** (Scorecard Pinned-Dependencies). PyYAML 6.0.2 and the
  setuptools build backend install from the new `.github/ci-requirements/one-minute-path.txt` with
  `--require-hashes`, then `pip install --no-deps --no-build-isolation -e .`; a new `pip check` step fails the job if
  `pyproject.toml` gains a dependency the lock lacks (it does not catch a newer version). The `fengarde-demo` and
  offline `fengarde-verify` steps are unchanged. This job now tests the locked install, not the newcomer's.
- **CI: new `newcomer-path.yml` workflow** runs the README's literal `pip install -e .` (unpinned, newest PyYAML 6.x
  and setuptools from PyPI), `fengarde-demo` and `fengarde-verify` weekly, on demand and on PRs that touch the
  packaging inputs, on Python 3.11 (the README minimum) and 3.12. Not a required check. It is the one accepted
  Scorecard Pinned-Dependencies finding for this path.
- **Docs: the gap snapshot's Pinned-Dependencies finding (2) is updated** in `docs/security/openssf-baseline-gap.md`:
  the required job is hash-locked, and the unpinned newcomer command moved to `newcomer-path.yml`, still an accepted
  exception. The `try-one-minute` claim note says which job tests what. Code-scanning alert #120 (`ci.yml`) closes
  after the Scorecard workflow re-runs on `main`; that run is expected to raise one new finding for
  `newcomer-path.yml`.
