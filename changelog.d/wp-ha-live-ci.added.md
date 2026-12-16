- **CI job `ha-live`: the HA profile, booted and killed in CI.** The job boots the HA profile on fresh volumes:
  a Redis primary with two replicas and three Sentinels, a 3-node OpenSearch cluster, and the app services on
  Sentinel. It then runs `make ha-verify`, which kills the Redis master twice. `tools/sentinel_failover_live.py`
  checks that WS-4's window counter keeps its state, and `tools/chaos_failover_test.py` checks that every acked
  write survives. Last, it kills one OpenSearch node and checks that WS-3's multi-node store still indexes
  through a survivor (`test_opensearch_ha_failover_live.py`). The job runs on pushes to main, on manual runs, and on PRs that touch
  what the profile boots: infra, mappings, any service, the HA tools (new `changes` output `ha`). It is not a
  required check. On failure or cancel it uploads the service logs, with the Redis password scrubbed.
- The two `ha-verify` tools now time each promotion (new `tools/ha_promotion.py`). The clock runs from the
  killed container's exit to the first Sentinel `+switch-master`, both stamped by the Docker daemon. A
  promotion of 8 s or more fails. Outside the 5-7 s seen so far (under 5 s, or from 7 s up to 8 s) it passes
  with a GitHub `::warning::` annotation. Before each kill, the tools wait until the master lists both replicas
  as `online`, as the recorded runs waited for them. Under
  `FENGARDE_E2E_STRICT=1`, the two tools and the OpenSearch kill test treat a skip as a failure. Tests:
  `tools/test_ha_promotion.py` (gate, tier fast).
- Claim register (`docs/claims.yml`): `cap-ha` and `intro-built-for` move from a recorded run (`manual`) to
  `live-ci`, citing CI job `ha-live` and its first green run (49611876435: promotions 6.29 s and 6.21 s,
  21 of 21 acked writes kept, OpenSearch node kill passed).
- README, HA profile row: the claim now states what CI enforces, "promotion under 8 s, CI-enforced: measured
  6.2-6.3 s in CI run 49611876435", instead of the 2026-10-23 recorded run's "5-7 s in each of five consecutive
  master kills". The 420 `NOREPLICAS` refusals are marked as that recorded run's.
  `check_lane_coverage.py` drops `test_opensearch_ha_failover_live.py` from its not-in-CI allowlist; the
  comments in `ci.yml` and `SSOT.md` that said `make ha-verify` stays out of CI now say it runs in `ha-live`.
