- README hero and intro follow positioning decision (d) (roadmap P2): FENGARDE's own category
  leads ("Security evidence pipeline for IT, OT and AI agents"), and "SIEM" is the comparison
  anchor ("An open-source SIEM alternative that keeps going after the alert"). A new intro
  paragraph says what it shares with a SIEM and where it falls short today: throughput measured
  at laptop scale only, and the repo's own 58 rules. Each limit names its next step. Two new
  register rows in `docs/claims.yml`: `hero-siem-anchor` (PASS, gate: the SIEM job end to end,
  not scale or breadth) and `intro-limits`. The `siem.*` contract fields and `siem-*` container
  names are not renamed. `SSOT.md` describes the repo the same way. Two docstrings that still
  said "46 rules" in the present tense now say "every rule" or "most rules"; dated measurements
  on the 46-rule build keep their number. Proven by `claims.py --check`, `check_counts.py`,
  `test_claims.py`, `build_site.py --check` and `run_all_tests.sh`.
