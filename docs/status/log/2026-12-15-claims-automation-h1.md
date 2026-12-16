---
date: 2026-12-15
area: [governance]
prs: [320]
claims: [callout-opensearch, cap-chaos, cap-console, cap-static-demo, eval-detection, hero-siem-anchor, intro-limits, notdone-parsers, notdone-prometheus, notdone-s7]
---
# Claim register H1: ten hand-run or unchecked rows move onto checks

Recorded after the fact by the SSOT split M2 from PR #320's changelog fragment (`changelog.d/wp-h1-claims.changed.md`)
and the claim rows it changed; no run was repeated for this entry.

| Item | Evidence | Level |
|---|---|---|
| `callout-opensearch`, `notdone-parsers`, `notdone-s7`, `cap-static-demo`, `intro-limits` run in the gate | `tools/test_claim_guards.py` (tier fast) | PROVEN (gate) |
| `hero-siem-anchor`, `cap-console`, `notdone-prometheus`, `cap-chaos` run in CI job `container-smoke` | first run, CI 49471941192 (2026-12-15), passed every new step; the four rows cite it | PROVEN (CI) |
| `eval-detection` runs in the scheduled Nightly Eval workflow | `docs/claims.yml` row `eval-detection` | PROVEN (nightly CI) |
| `notdone-parsers` and `notdone-s7` move from NOT TESTED to PASS: a gate check shows the parsers are still missing | `docs/claims.yml`, `tools/test_claim_guards.py` | PROVEN (gate) |
| A `runs_in: manual` row names its last recorded run and why it is not automated; other rows may carry neither. Rows other work packages own are exempt: `RECORD_PENDING` in `tools/claims.py` (six ids at #320, five on 2026-12-16), a list meant only to shrink (adding an id is a review matter, not checked) | `tools/claims.py --check`, `tools/test_claims.py` (ten new cases) | PROVEN (gate) |

Still manual at #320, each with a reason: `cap-ha`, `intro-built-for`, `perf-ci-envelope`, `try-make-demo` (`cap-ha`
and `intro-built-for` moved to live-ci on 2026-12-16 in #327). No README claim changed.
