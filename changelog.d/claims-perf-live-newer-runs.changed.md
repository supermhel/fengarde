- Claim `perf-live` (`docs/claims.yml`) now names commit `dfacdb69` (the services of `main` with its changed bus code) and the earlier
  runs on `d5206c32` and `a53149d1`: 100 events/s held for 12 minutes in all three runs, 500 did not hold in any of four on the two older
  commits (409 to 467 stored a second), on shared 4-vCPU cloud machines.
  `try-make-demo` gets the cloud report as evidence; its status stays FAIL.
- `tools/check_counts.py`: the rule count in `perf-live` must equal the count its raw file recorded for every WS-4 container, as
  for `perf-zero-infra`. While the row is PASS it must also equal the repo's count.
