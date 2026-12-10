- **OpenSSF Scorecard and OSPS Baseline gap analysis (dated snapshot 2026-12-09).**
  `docs/security/openssf-baseline-gap.md` records the Scorecard result read from the public API
  (8.7/10, commit `2fa40983`) with each check's score, reason, what would raise it, and whether
  that is agent or owner work. It also checks every OSPS Baseline v2026.08.28 Level 1 and Level 2
  requirement against repository evidence. Level 1 is not yet met: 20 of 24 requirements are MET
  and 4 are PARTIAL. Of the 19 requirements Level 2 adds, 11 are MET and 8 are PARTIAL. Each
  PARTIAL row has a path to yes and an owner for it. Code-Review stays at 0 until a second
  reviewer qualifies (roadmap decision 7).
- The README note under the badges no longer calls the remaining Scorecard findings "accepted
  trade-offs, not gaps". It now points to the gap analysis.
- Not covered: the branch-protection read failed on the network during this pass. Rows that
  depend on it cite the last recorded read (SSOT.md §1, 2026-11-26).
