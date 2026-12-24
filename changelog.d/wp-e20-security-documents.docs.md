- **Security documents against the OpenSSF Baseline (F3, F4, F5, F6, F9).** New in `docs/security/`:
  `actors-and-actions.md` (who can do what, with the authentication that is enforced and its default),
  `external-interfaces.md` (index of ports, web paths, outgoing connections, files and command-line tools) and
  `threat-assessment.md` (dated, twelve risks, renewed before each release; the step is in `changelog.d/README.md`).
  `CONTRIBUTING.md` "Dependencies" says how dependencies are obtained and tracked; its criteria for choosing one are a
  proposal, not approved yet. `SECURITY.md` says where vulnerabilities are published, and that no GitHub advisory has
  been published so far. The rows in `openssf-baseline-gap.md` are updated: four go to MET, DO-06.01 stays PARTIAL.
  The documents were checked by hand against the code; only the WS-3 route list is tied to it by a test.
