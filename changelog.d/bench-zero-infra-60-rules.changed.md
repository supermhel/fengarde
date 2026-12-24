- Claim `perf-zero-infra` (`docs/claims.yml`, table in `docs/guides/sizing.md`) now states the 2026-12-24 run and
  goes from INSUFFICIENT to PASS: 60 rules, one shared 4-vCPU cloud machine, idle inside the guest, physical host
  unknown, without Docker, Redis or OpenSearch, evidence sealing off; ~12,800 events/s normalize, ~12,800 detect
  (the slower median of each stage), 2,000 end to end for 10 s (the highest rate offered), under 100 MB for 20,000
  events. The owner accepted "idle inside the guest" for this row on
  2026-12-24; its exit had asked for an idle host. The earlier laptop figures (46 rules: ~2,100, ~4,500, 500)
  stay in `benchmark/loadtest.md` section 1 and are not part of the claim. This is another machine, not a
  speed-up, and not server hardware.
- `tools/check_counts.py`: the rule count in `perf-zero-infra` must equal `rules` in the raw file the row records, so
  a new count cannot be typed without a new run. While the row is PASS it must also equal the repo's count; the
  message names the row, the raw file, the command and the other way out (INSUFFICIENT). A wrong count on the site
  now names its page. It compares the number of rules, not their content.
