---
date: 2026-12-11
area: [demo]
prs: []
claims: [try-make-demo]
---
# Live checks 2026-12-11: `make demo` on a quiet host with the OpenSearch start period

Recorded run: `docs/reports/live-checks-2026-12-11.md` section 4, main `5004f333`, three compose projects on fresh
volumes, images built beforehand (16-20 s, not timed), host quiet (no test gate running, 2.5-6.0 GB of 15.3 GB RAM
free). It adds to `2026-12-08-live-checks-demo` and corrects none of its rows.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| none | `make demo` on a quiet host with the `start_period: 180s` healthcheck: first alert in `alerts-*` 50.9 s, 44.6 s and 54.2 s after `docker compose up`; `up` exit 0 in every run; OpenSearch healthy at 38.6-46.5 s and still the critical path. `try-make-demo` stays FAIL by the owner's decision: the console was not timed, and no cold build or fresh clone was run | recorded run 2026-12-11, section 4 | PROVEN (recorded run, images prebuilt) |

The slow-boot case the start period is for did not occur, so the fix is still proven by its config test only.
