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
- The zero-infra figures were measured again on 2026-12-29 and, after pull request 430, on 2026-12-30 (`docs/guides/sizing.md`, loadtest sections
  10b and 10c): ~11,000 to ~16,000 events/s normalize and ~15,200 to ~20,800 detect on a shared cloud machine, 2,000 end to end held, and about 101 MB
  of memory at 20,000 events instead of under 100 MB. Side by side, pull request 430 made normalize about 7% slower.
- The speed and sealer rows of the claim register name the sealer change of pull request 407 and rest on a recorded before and after comparison
  (`benchmark/raw/cloud-2026-12-29-sealer-cost/`): no cost change seen with the second copy off.
- After the merge of pull requests 429, 430 and 432 their cost was compared without Docker (`benchmark/raw/cloud-2026-12-30-after-429-430-432/`, loadtest
  section 11l). WS-2 needs about 8% more CPU per event, because it reads the date of every sshd line now. `perf-live` and `perf-measured-capacity` are
  therefore INSUFFICIENT until a live run on the new code; `perf-zero-infra` and `sealer-verify-time-linux` have new recorded figures.
- The guides no longer call the sealer's memory growth an open fault: pull request 432 fixed it. The older figures stay as history,
  measured before it, and the memory before and after the fix is now recorded from raw files (section 11l). The memory for one checkpoint
  has a limit since (its own entry).
- `docs/guides/reproduce.md` and `docs/security/threat-assessment.md` say that sealing ran on a live stack by hand (2026-12-24), not that it never did.
- The tables of `docs/guides/redis-users.md` and `docs/guides/syslog-tcp.md` ("Which time an event gets") have rows in the claim register, and
  the hardened profile's table of surfaces covers the check for shared Redis users (`tools/test_check_open_surfaces.py`).
