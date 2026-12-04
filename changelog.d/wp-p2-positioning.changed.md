- README hero and intro follow positioning decision (d) (roadmap P2): FENGARDE's own category
  leads ("Security evidence pipeline for IT, OT and AI agents"), and "SIEM" is the comparison
  anchor ("An open-source SIEM alternative that keeps going after the alert"). A new intro
  paragraph says what it shares with a SIEM and where it falls short today: throughput measured
  at laptop scale only, and the repo's own 58 rules. Each limit names its next step, and the
  Performance section gets a "Next" line; the hero nav links "Try it". Two new
  register rows in `docs/claims.yml`: `hero-siem-anchor` (PASS, manual: the SIEM job, not scale or
  breadth; the pipeline core runs in the gate, OpenSearch and the console in the L1 live run) and `intro-limits`. The `siem.*` contract fields and `siem-*` container
  names are not renamed. `SSOT.md` describes the repo the same way. Two docstrings that still
  said "46 rules" in the present tense now say "every rule" or "most rules"; dated measurements
  on the 46-rule build keep their number. Proven by `claims.py --check`, `check_counts.py`,
  `test_claims.py`, `build_site.py --check` and `run_all_tests.sh`.
- README "What is real" covers the features merged since 2026-12-02, each backed by a register row
  (now 70): sender identity by credential (S2, row `sender-identity-by-credential`; per-sender
  tokens in the hardened profile and a signed sender id are not merged and not claimed), agent
  session links (S12, `cap-agent-session`), the hardened profile (S3/S3b, `hardened-profile-config`,
  booted by the required CI job `hardened-boot`), ISM retention for every WS-3 index (S7,
  `ops-ism-retention`) and the release signature and provenance check (`release-verify`, green
  against v0.12.0). The Performance section adds the CI runner envelope (S4, `perf-ci-envelope`),
  labelled as runner numbers, not server hardware. Review fixes on #286: `hero-siem-anchor` is
  `manual`, because OpenSearch and the console are proven by the L1 live run and not the gate; the
  limits paragraph and Performance name their next steps; the hero nav links "Try it"; NIS2 is
  spelled out at first use.
