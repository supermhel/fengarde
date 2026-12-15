- `eval/real/rd1_capture_grade.py`: grades a real RD1 Windows capture through the reconstructed-link gate (truth from
  Sysmon ProcessGuid, proposal 6.1) and the causal-link gate (truth from the Security audit trail in record order). It
  refuses a capture whose checksums do not match. It refuses to write output that carries a value of the capture's
  Computer field or of its listed identity fields (accounts, domains, SIDs, addresses, host names, GUIDs). The first
  run, on the Windows Sandbox capture of 2026-12-10, is in `eval/real/rd1-grade-2026-12-10.json`. Both gates say
  `insufficient_n` (one machine; 2 reconstructed links and 1 causal link, all correct). Only 3 of the 12 proposal 6.3
  controls ran, so no cell can pass yet. The `mirror` control failed its pooled bar on a baseline that the cold-host
  guard holds down. Claims rows `reconstructed-real-capture` and `causal-real-capture` move from NOT TESTED to
  INSUFFICIENT. Proven by `eval/real/test_rd1_capture_grade.py` on a fabricated capture. The real capture is not in the
  repo.
