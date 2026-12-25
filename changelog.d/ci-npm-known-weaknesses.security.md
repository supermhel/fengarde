- **CI: the npm packages are now checked for known weaknesses**, as the Python packages already were. The new job
  `npm-audit` runs `tools/check_npm_audit.py` over every tracked `package-lock.json` (the console and its browser tests).
  Any known weakness fails, whatever its severity and in dev packages too. A registry that cannot be reached fails as
  "could not be checked". So does one that answers without advisory data: each run first checks that npm reports a package
  version known to be weak. On 2026-12-25 there was no finding. The job is not a required check, and it has not run in CI
  yet; the failures were planted locally (`docs/guides/ci-gates.md`).
