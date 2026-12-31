- `docs/reports/live-checks-2026-12-24-cloud.md`: the demo start and the live stack under load, measured on a
  shared cloud virtual machine (4 vCPU). The demo alert reaches OpenSearch 21-25 s after `compose up`, or 77.8 s
  after `git clone` with nothing built, but never shows in the console, because its events are dated June 2025.
  In 5 of 21 first starts the alert was lost.
- `benchmark/loadtest.md` section 11: the live stack with 60 rules and evidence sealing. 100 events/s with three
  WS-4 replicas held for 12 minutes. 500 events/s held without the sealer (WS-10) and did not hold with it: WS-3
  fell behind, no message was lost. One run each. `tools/test_claim_guards.py` knows the new section's host.
- `docs/guides/sizing.md` carries these numbers in table and prose; the laptop's stay as older measurements.
- `docs/claims.yml` row `perf-live`: INSUFFICIENT to PASS, by the owner's decision that a shared cloud machine
  counts if the text says so. 100 events/s for 12 minutes, one run; 500 did not hold with sealing on.
