- Claim `perf-zero-infra` (`docs/claims.yml`, table in `docs/guides/sizing.md`) now states the 2026-12-24 run and
  goes from INSUFFICIENT to PASS: 60 rules, one shared 4-vCPU cloud machine, idle inside the guest, physical host
  unknown; ~13,000 events/s normalize, ~13,000 to 14,000 detect, 2,000 end to end for 10 s (the highest rate
  offered), under 100 MB for 20,000 events. The owner accepted "idle inside the guest" for this row on
  2026-12-24; its exit had asked for an idle host. The earlier laptop figures (46 rules: ~2,100, ~4,500, 500)
  stay in `benchmark/loadtest.md` section 1 and are not part of the claim. This is another machine, not a
  speed-up, and not server hardware.
