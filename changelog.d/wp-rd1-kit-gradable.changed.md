- **RD1 Windows capture kit: shaped so a capture yields gradable process links (not run yet).**
  The 2026-12-10 capture graded `insufficient_n`: 3495 of 4060 children descended from the capture script, whose own
  start was never in the stream, and 20 of the 22 gradable children fell inside the tracker's 60 s cold-host guard.
  The capture (Windows Sandbox and lab VM alike, now sharing `lab/windows/fblab-common.ps1`) waits until Fluent Bit
  has written a marker and then 75 s more, and only then starts `lab/windows/fblab-workload.ps1` as a fresh process
  (it refuses to run without the capture scripts' `-ConfirmLabRun`). The workload plays five attack-shaped storylines
  (encoded PowerShell, `schtasks /create`, `net user /add`, `wevtutil cl`, `vssadmin delete shadows`, `sc create`, a
  `-ma lsass` string, `Clear-EventLog`; all local and reverted, 10 both-alerted parent/child pairs each), two swap
  shapes under a holder process that outlives the capture, three 12-level chains alerted only at both ends, and 600
  nested churn units from 12 renamed `cmd.exe`/`whoami.exe` copies paced so each 4688 pairs with exactly one Sysmon 1
  (it cannot stop Windows from reusing a process id for another image within a second; the tracker drops such a start
  as a redelivery). `-NoExitAudit` (sandbox and `run-lab.ps1`) captures a host without 4689 for the
  `lifetime_untracked` cell. `run-lab.ps1` now needs `-ConfirmLabMachine` and runs the same capture on a second
  machine; it stops if the first audit-policy backup fails, never shrinks a log, and `-Undo` also restores log sizes
  and removes storyline accounts, tasks, services and a leftover holder; `-Storylines` is limited to 20. `DONE.txt`
  now also requires the workload's 4688 after the guard, every storyline node, swap shape and deep chain level in both
  channels, and the churn's records. Proven on simulated captures only by `lab/windows/test_capture_kit.py` (fast
  tier): through the real grader both reconstructed cells reach n >= 300 from 2 machines with no cold-host children,
  the per-storyline causal grade misses only the second basis, every planned process raises exactly its planned rule,
  the capture holds the shapes three real-record controls need (ancestor_chain c and d, swap as the twin picks it),
  the workload's scripts match the model, and the old design, a 10 s warm-up, a short chain, a quick swap child and an
  exiting holder all fail. A real run, the real-record controls themselves, a `network_flow` truth basis and a
  per-storyline split in the grader are still open. `tools/test_lab_sandbox.py` follows the split files and now also
  checks the workload's and `run-lab.ps1`'s refusals come first.
