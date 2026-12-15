- `eval/real/rd1_capture_grade.py`: grades a real RD1 Windows capture through the reconstructed-link gate (truth from
  Sysmon ProcessGuid, proposal 6.1) and the causal-link gate (truth from the Security audit trail in record order). It
  refuses a capture whose checksums do not match and refuses to write output carrying a host, account or SID string
  from the capture. The first run, on the Windows Sandbox capture of 2026-12-10, is in
  `eval/real/rd1-grade-2026-12-10.json`. Both gates say `insufficient_n` (one machine; 2 reconstructed links and 1
  causal link, all correct). The `mirror` control did not hold on that capture. Claims rows `reconstructed-real-capture`
  and `causal-real-capture` move from NOT TESTED to INSUFFICIENT. Proven by `eval/real/test_rd1_capture_grade.py` on a
  fabricated capture. The real capture is not in the repo.
