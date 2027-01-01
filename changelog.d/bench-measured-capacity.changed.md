- Claim `perf-measured-capacity` and its table in `docs/guides/sizing.md` now state the current stack (60 rules, evidence sealing on)
  on a shared 4-vCPU cloud machine instead of a busy laptop with a 46-rule build, and go from INSUFFICIENT to PASS: 100 events/s with
  three WS-4 replicas and 150 with one held for 12 minutes, 300 in a 40-second step; 500 for 12 minutes did not hold. The runs were repeated on `a27545ff`
  with the member records of incidents, with the same result. The
  laptop figures stay in `benchmark/loadtest.md` and below the table.
