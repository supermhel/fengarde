---
date: 2026-12-08
area: [demo]
prs: []
claims: [try-make-demo]
supersedes: 2026-12-04-truth-pass-demo
---
# Live checks 2026-12-08: `make demo` on a busy host, and the OpenSearch start period

Recorded run: `docs/live-checks-2026-12-08.md` section 1, main `e2f87ad3`, three compose projects on fresh
volumes, images built, host busy (about 1.1 GB of 15.3 GB RAM free). It adds to the #250 row of
`2026-12-04-truth-pass-demo`; every row of that entry stands as written there.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| this PR | `make demo` on a busy host: run 1 aborted (`up` exit 1, "dependency failed to start": OpenSearch took 172 s to start, its healthcheck allowed about 100 s, ws3 never started, no alert); runs 2 and 3 reached the first alert in 188 s and 180 s; `try-make-demo` stays FAIL | recorded run 2026-12-08, section 1 | PROVEN (recorded run) |
| this PR | The demo profile's OpenSearch healthcheck has `start_period: 180s` (the hardened profile already had 300 s), so a slow boot no longer aborts `up`; it does not make the demo faster | `tools/test_check_open_surfaces.py` `test_opensearch_start_period` (gate), failed with the line removed | PROVEN (config); the slow boot with the fix in place was not reproduced |
