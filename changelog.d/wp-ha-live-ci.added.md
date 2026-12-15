- **CI job `ha-live`: the HA profile, booted and killed in CI.** The job boots the HA profile on fresh volumes:
  a Redis primary with two replicas and three Sentinels, a 3-node OpenSearch cluster, and the app services on
  Sentinel. It then runs `make ha-verify`, which kills the Redis master twice. `tools/sentinel_failover_live.py`
  checks that WS-4's window counter keeps its state, and `tools/chaos_failover_test.py` checks that every acked
  write survives. Last, it kills one OpenSearch node while WS-3 keeps indexing
  (`test_opensearch_ha_failover_live.py`). The job runs on pushes to main, on manual runs, and on PRs that touch
  what the profile boots (new `changes` output `ha`). It is not a required check. On failure it uploads the
  service logs, with the Redis password scrubbed.
- The two `ha-verify` tools now time each promotion, from the `docker kill` to Sentinel's `+switch-master`
  (new `tools/ha_promotion.py`, which reads the Docker daemon's log timestamps). They fail outside the 5-7 s the
  README claims (5 <= t < 8 s). Under `FENGARDE_E2E_STRICT=1`, the two tools and the OpenSearch kill test treat
  a skip as a failure. Tests: `tools/test_ha_promotion.py` (gate, tier fast).
