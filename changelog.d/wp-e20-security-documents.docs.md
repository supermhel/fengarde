- **Security documents against the OpenSSF Baseline (F3, F4, F5, F6, F9).** New in `docs/security/`:
  `actors-and-actions.md` (who can do what, with the authentication that is enforced and its default),
  `external-interfaces.md` (index of ports, web paths, outgoing connections, files and command-line tools) and
  `threat-assessment.md` (dated, twelve risks, renewed before each release; the step is in `changelog.d/README.md`).
  `CONTRIBUTING.md` "Dependencies" says how dependencies are obtained and tracked, and sets six rules for choosing a
  new one; the packages already in use were not checked against them one by one. `SECURITY.md` says where
  vulnerabilities are published, and that no GitHub advisory has been published so far. Five rows in
  `openssf-baseline-gap.md` go to MET.
  The documents were checked by hand against the code; only the WS-3 route list is tied to it by a test.
