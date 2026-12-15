---
date: 2026-12-15
area: [causal-keys]
prs: [321]
claims: [reconstructed-real-capture, causal-real-capture, causal-key-linked, cap-causal-graph, why-evidence]
---
# First real capture graded through the reconstructed and causal gates: insufficient_n

The RD1 Windows Sandbox capture of 2026-12-10 (one machine, 16 318 records, 4006 cmd.exe churn starts on 575 PIDs) went through
both gates with `eval/real/rd1_capture_grade.py`. The capture stays local; the aggregate result, file hashes and the facts cited here are in
`eval/real/rd1-grade-2026-12-10.json`.

| Item | Evidence | Level |
|---|---|---|
| Reconstructed links vs Sysmon ProcessGuid (proposal 6.1) | 2 links emitted, 2 correct (Wilson LB 0.34); 22 gradable of 4060; one host | INSUFFICIENT (insufficient_n) |
| Causal links vs Security audit in record order | 12 alerts, 1 process_tree link (net.exe -> net1.exe), matched; audit and Sysmon truth agree on 22 of 22; gate needs 40 links, 4 storylines, 2 bases | INSUFFICIENT (insufficient_n) |
| Raw controls on real data | 3 of 12 ran. shift_1h and drop_exits hold. mirror fails the pooled bar (9 vs 2), but the cold-host guard suppresses the baseline; on children outside the guard in both runs it is 0 vs 1. Root cause: an exit that arrives before its start is dropped | FINDING; controls_ok stays false |
| Grader can say no | `eval/real/test_rd1_capture_grade.py` on a fabricated capture: no Sysmon in the reconstructed runs (spy through grade()), forged ProcessGuid graded wrong, strict precision, audit rules, two-sided pairing, missing controls block a pass | PROVEN |

Path to yes: a kit change so the churn runs under a parent the capture sees after the cold-host guard, a second
machine, a host without 4689, `mirror` re-measured on a baseline the guard does not suppress plus a tracker decision
on exits that arrive before their start, the other 9 controls run on real records, and real Suricata or Zeek data (RD2).
