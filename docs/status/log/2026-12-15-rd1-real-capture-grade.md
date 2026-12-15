---
date: 2026-12-15
area: [causal-keys]
prs: [321]
claims: [reconstructed-real-capture, causal-real-capture, causal-key-linked, cap-causal-graph, why-evidence]
---
# First real capture graded through the reconstructed and causal gates: insufficient_n

The RD1 Windows Sandbox capture of 2026-12-10 (one machine, 16 318 records, 4000 churn processes) went through
both gates with `eval/real/rd1_capture_grade.py`. The capture stays local; the aggregate result and file hashes are in
`eval/real/rd1-grade-2026-12-10.json`.

| Item | Evidence | Level |
|---|---|---|
| Reconstructed links vs Sysmon ProcessGuid (proposal 6.1) | 2 links emitted, 2 correct (Wilson LB 0.34); 22 gradable of 4060; one host | INSUFFICIENT (insufficient_n) |
| Causal links vs Security audit in record order | 12 alerts, 1 process_tree link, matched; gate needs 40 links, 4 storylines, 2 bases | INSUFFICIENT (insufficient_n) |
| Raw controls on real data | shift_1h and drop_exits hold; mirror does not (9 wrong links through same-image PID reuse) | FINDING, owner decision |
| Grader can say no | `eval/real/test_rd1_capture_grade.py` on a fabricated capture | PROVEN |

Path to yes: a kit change so the churn runs under a parent the capture sees after the cold-host guard, a second
machine, a host without 4689, an owner decision on the `mirror` bar, and real Suricata or Zeek data (RD2).
