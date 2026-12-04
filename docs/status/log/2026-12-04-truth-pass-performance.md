---
date: 2026-12-04
area: [performance]
prs: [263]
claims: [perf-live, perf-ci-envelope, intro-limits]
---
# Truth pass 2026-12-04: performance

State on main `f83662fd`.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #263 (S4) | `.github/workflows/capacity-envelope.yml` (manual start) runs the live load test on a GitHub-hosted runner and reports a capacity envelope; `tools/capacity_envelope.py` reads the runner specs and builds the verdict | workflow runs 47021925131 and 47028314574 (2026-12-03), recorded in `benchmark/loadtest.md` section 8 and `benchmark/raw/ci-envelope-2026-12-03-run*`; `tools/test_capacity_envelope.py` (gate) | PROVEN (recorded runs) |
| #263 result | On a 4 vCPU runner, run 2 held through 1,200 events/s and not at 1,600 (WS-4 falls behind first; the runner's CPU is full); both runs held a 500 events/s soak. These are CI runner numbers, not a server envelope | the same two runs | PROVEN for that runner |

`perf-live` stays INSUFFICIENT: there is no run on named server hardware.
