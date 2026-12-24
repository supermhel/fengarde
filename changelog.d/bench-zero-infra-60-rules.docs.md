- `benchmark/loadtest.md` section 10: the zero-infra load test with the current 60 rules, run twice on a
  shared cloud virtual machine (4 vCPU), with load, CPU steal and free memory recorded before, during and
  after each run. Medians of the realistic mix, run 1 / run 2: normalize 13,315 / 12,816 events/s, detect 12,891 / 14,243,
  end to end 2,000 sustained (the highest rate offered), 98 MB peak. It is a different machine from the laptop
  of section 1, so it does not show a speed-up. No claim status changed. `tools/test_claim_guards.py` knows the
  new section's host.
