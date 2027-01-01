- **CI: the npm packages are now checked for known weaknesses**, as the Python packages already were. The new job
  `npm-audit` runs `tools/check_npm_audit.py` over every tracked `package-lock.json` (the console and its browser tests).
  Any known weakness fails, whatever its severity and in dev packages too. A registry that cannot be reached fails as
  "could not be checked". So does one that answers without advisory data: a package version known to be weak is added to a
  copy of each lock file, and the same answer has to name it. It runs on pull requests, on `main` and once a week. On
  2026-12-25 there was no finding. An unreadable or outdated `package-lock.json` and a lock file of another kind
  (npm-shrinkwrap, Yarn, pnpm, Bun, Deno) also fail as "could not be checked".
  So does a lock file entry that npm would skip or ask about wrongly: no valid name, no exact version, or an address that is
  not the archive of the stated name and version on registry.npmjs.org. A `package.json` that names packages needs a lock file. The job is not a required
  check, and it has not run in CI yet; the failures were planted locally (`docs/guides/ci-gates.md`).
