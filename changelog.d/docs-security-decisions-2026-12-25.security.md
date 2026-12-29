- **`SECURITY.md` names concrete times for a reported vulnerability:** acknowledgement within 5 business days, a first
  assessment within 14 days, a fix or publication within 90 days, counted from the day the report arrives.
  `SECURITY-INSIGHTS.yml` says the same.
- **Release tags (`v*`) can no longer be moved or deleted**, by anybody, while the tag ruleset "Release tags" is active,
  and the sign-off check `dco` is now required on `main`. `GOVERNANCE.md` says what is still open: the protection of
  `main` does not bind the admin account.
- **OpenSSF Baseline gap analysis:** VM-01.01 is met, which makes 17 of the 19 Level 2 requirements. AC-01.01, AC-03.01,
  BR-06.01 and LE-01.01 have new facts and stay partial.
- **Silver review:** `vulnerability_report_credit` does not apply. The owner stated on 2026-12-25 that nobody outside the
  project reported a security problem in the last 12 months. `crypto_weaknesses` is answered with a written
  reason for HMAC-SHA-1 in one-time codes, `implement_secure_design` with the reason why the demo profile has no login and
  a table of the design principles with the limit of each. The form is not filled in, so whether it accepts the two
  reasons is open. 1 criterion still needs the owner. `dependency_monitoring` names the
  new npm check and says that container images are not scanned. `documentation_roadmap` is met by `ROADMAP.md`.
- **Threat assessment:** the row on changed records says that sealing and its second copy ran on live stacks, the copy never
  with a real second drive.
- New guide `docs/guides/signing-a-release.md`: how the maintainer signs the next release tag with an SSH key on Windows,
  and how a user checks it. No tag is signed yet, and v0.1.0 to v0.13.0 stay unsigned. The commands were tried with
  Git 2.43 on Linux and a throwaway key, not on Windows and not against GitHub.
- `MAINTAINERS.md` and `GOVERNANCE.md` say openly that no second person could merge or release within a week.
