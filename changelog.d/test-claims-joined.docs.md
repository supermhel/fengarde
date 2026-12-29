- `docs/guides/shipping/docker.md`: Vector's Docker source loses lines without an outage when a container writes to stdout and
  stderr at nearly the same moment (1 to 16 of 400 in six runs, none with one stream). Repeat with
  `python tools/shipping_proof.py docker-streams`.
- The demo times now say which console page they hold for: one opened once the alert exists, or one that was already open.
- `tools/test_measured_figures.py` (new, in the fast gate) recomputes the speed tables of `docs/guides/sizing.md`, the tables of
  `benchmark/loadtest.md` sections 11g, 11j and 11k, the outage table of `docs/guides/homelab.md` and what the visit-counter recording shows
  from the committed raw files. Its last case changes every figure in them once and wants a failure each time. It found two wrong
  figures, now corrected: 9.8 instead of 9.9 hours in the outage table, and one sealer memory value taken without mapped files.
- The tables on harmless failed logons (`docs/guides/running-the-stack.md`) and on the word check of the labelling tool
  (`docs/guides/labelling.md`) have rows in the claim register. `tools/test_failed_logon_page.py` (new, in the fast gate)
  tries the first page's numbers, repeats, allowlist example and switched-off rule on the real detector.
- The zero-infra figures were measured again on 2026-12-29 on today's code (`docs/guides/sizing.md`, loadtest section 10b): ~15,300 events/s
  normalize, ~20,500 detect, and about 101 MB of memory at 20,000 events instead of under 100 MB. The higher rates come from a faster cloud
  machine; side by side, normalize is about 10% slower than on 2026-12-24.
- The speed and sealer rows of the claim register name the sealer change of pull request 407 and rest on a recorded before and after comparison
  (`benchmark/raw/cloud-2026-12-29-sealer-cost/`): no cost change seen with the second copy off.
