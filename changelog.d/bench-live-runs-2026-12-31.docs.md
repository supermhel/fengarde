- The live stack was measured again, on the code with pull requests 429, 430 and 432 and the cheaper date reading, by a rule committed before the
  runs: 100 and 150 events/s held for 12 minutes, 300 to 500 held in 40-second steps, 500 for 12 minutes did not hold (loadtest section 11n).
- The register rows `perf-live` and `perf-measured-capacity` stay INSUFFICIENT: pull requests 434 and 436 changed the sealer after those runs, and without Docker
  434 made sealing small batches 8.8% dearer (loadtest section 11o). Most of that is taken back by a cheaper check; the rows wait for
  a live series, and the exit of `perf-live` says what it has to contain.
- The zero-infra figures come from new runs on the same code (loadtest section 10d), and the row `perf-zero-infra` fails without a 25% margin: below the
  lower end of its range twice in a row, while the recorded code still reaches it on the same day.
- New guards tie the CPU cost of reading dates in the sizing guide, and the order of the CEF date fields in the syslog guide, to the raw files and the parser.
