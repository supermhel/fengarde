- **CI: filelock in the pip-audit lock raised from 4.2.4 to 4.4.1** (advisories fixed in 4.3.0). Relocked per
  CONTRIBUTING.md "Dependabot relocks"; only filelock and its hashes changed in
  `.github/ci-requirements/pip-audit.txt`.
- **CI: the one-minute-path job is now hash-pinned** (Scorecard Pinned-Dependencies). PyYAML 6.0.2 and the
  setuptools build backend install from the new `.github/ci-requirements/one-minute-path.txt` with
  `--require-hashes`, then `pip install --no-deps --no-build-isolation -e .`; a new `pip check` step fails the job if
  `pyproject.toml` gains a dependency the lock lacks. The `fengarde-demo` and offline `fengarde-verify` steps are
  unchanged.
- **Docs: the gap snapshot's Pinned-Dependencies finding (2) is marked resolved** in
  `docs/security/openssf-baseline-gap.md`, and the `try-one-minute` claim note describes the hash-locked install.
  Code-scanning alert #120 closes after the Scorecard workflow re-runs on `main`.
