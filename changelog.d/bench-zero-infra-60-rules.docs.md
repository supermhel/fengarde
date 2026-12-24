- `benchmark/loadtest.md` section 10: the zero-infra load test with the current 60 rules, run twice on a
  shared cloud virtual machine (4 vCPU), with load, CPU steal and free memory recorded before, during and
  after each run. Medians of the realistic mix, run 1 / run 2: normalize 13,315 / 12,816 events/s, detect
  12,891 / 14,243. End to end, 2,000 events/s were held for 10 seconds, the highest rate offered; longer or
  faster was not tried at a paced rate. Peak memory 98 MB. It is a different machine from the laptop of section 1,
  so it does not show a speed-up. No claim status changed. `tools/test_claim_guards.py` knows the new
  section's host.
- `benchmark/loadtest.md` (closing section) and `docs/guides/sizing.md`: "no load run with today's 60 rules" now
  says live-stack run, because section 10 is one without Docker. The note of claim row `intro-limits` names the
  shared cloud machine as the third host; its claim and status are unchanged.
