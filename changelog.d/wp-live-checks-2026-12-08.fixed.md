- `infra/docker-compose.yml`: the demo profile's OpenSearch healthcheck gets `start_period: 180s`. On a busy
  host OpenSearch took 172 s to start, its healthcheck (10 retries every 10 s, no start period) marked it
  unhealthy at about 100 s, and `make demo` / `docker compose up` aborted with "dependency failed to start":
  ws3-indexer never started and no alert ever appeared (live run 2026-12-08,
  `docs/reports/live-checks-2026-12-08.md`). Failed probes in the start period no longer count, so a slow boot no
  longer aborts the start. It does not make the demo faster: a fast boot was already healthy on its first
  good probe, and on that host the time to the first alert is still about 3 minutes, most of it OpenSearch
  starting. The hardened profile already had `start_period: 300s`. Proven by
  `tools/test_check_open_surfaces.py` (`test_opensearch_start_period`), which fails when either profile's
  start period is missing or under 180 s; the slow boot itself was not reproduced with the fix in place.
