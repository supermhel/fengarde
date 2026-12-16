---
date: 2026-12-15
area: [causal-keys]
prs: [324]
---
# RD1 Windows capture kit shaped so a capture yields gradable process links (not run yet)

Recorded after the fact by the SSOT split M2 from PR #324's changelog fragment
(`changelog.d/wp-rd1-kit-gradable.changed.md`); the PR changed no claim row and no run was repeated for this entry.

The 2026-12-10 capture graded `insufficient_n`: most children descended from the capture script, whose own start
was never in the stream, and 20 of the 22 gradable children fell inside the tracker's 60 s cold-host guard. The kit
now waits for Fluent Bit and 75 s more, then starts a separate workload (`lab/windows/fblab-workload.ps1`) with five
attack-shaped storylines, two swap shapes, three 12-level chains and paced churn units.

| Item | Evidence | Level |
|---|---|---|
| On simulated captures, both reconstructed cells reach n >= 300 from 2 machines with no cold-host children; every planned process raises its planned rule; the old design fails | `lab/windows/test_capture_kit.py` (tier fast) | PROVEN (simulated captures only) |
| The workload and `run-lab.ps1` refuse to run without their confirm switches, and the refusals come first | `tools/test_lab_sandbox.py` | PROVEN (gate, static check of the scripts) |
| A real capture with the new kit, the real-record controls, a `network_flow` truth basis, a per-storyline grader split | none | NOT RUN / NOT BUILT |
