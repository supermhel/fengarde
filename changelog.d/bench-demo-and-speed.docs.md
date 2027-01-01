- `docs/reports/demo-and-speed-2026-12-24-cloud.md`: demo start and full-stack speed measured again on a shared cloud
  machine. The alert was there in 38 of 38 first starts; in the console 21 s after the demo command (median of 10 cold
  starts, slowest 21.3 s), one other start took 51 s. 100 events/s with evidence sealing held for 12 minutes; 500 did not
  (409 and 439 stored a second; the older code reached 430 on the same evening). No claim status changed by these runs.
- `benchmark/loadtest.md` sections 11g and 11h, `docs/guides/sizing.md`: the live stack's figures now cover all runs of the day (500
  events/s stored 409 to 467 a second in four runs), and the sealer's memory is no longer called flat: under load it grows until
  Python's full garbage collection frees the data of finished checkpoints.
