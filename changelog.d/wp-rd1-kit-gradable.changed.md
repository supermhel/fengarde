- **RD1 Windows capture kit: shaped so a capture yields gradable process links (not run yet).**
  The 2026-12-10 capture graded `insufficient_n`: 3495 of 4060 children descended from the capture script, whose own
  start was never in the stream, and 20 of the 22 gradable children fell inside the tracker's 60 s cold-host guard.
  The capture (Windows Sandbox and lab VM alike, now sharing `lab/windows/fblab-common.ps1`) waits until Fluent Bit
  has written a marker and then 75 s more, and only then starts `lab/windows/fblab-workload.ps1` as a fresh process:
  five attack-shaped storylines (encoded PowerShell, `schtasks /create`, `net user /add`, `wevtutil cl`, `vssadmin
  delete shadows`, `sc create`, a `-ma lsass` string, `Clear-EventLog`; all local and reverted, 10 both-alerted
  parent/child pairs each), three `cmd.exe` chains 12 levels deep, and 600 nested churn units from 12 renamed
  `cmd.exe`/`whoami.exe` copies paced so a pid is never reused within the same second. `-NoExitAudit` (sandbox and
  `run-lab.ps1`) captures a host without 4689 for the `lifetime_untracked` cell; `run-lab.ps1` now needs
  `-ConfirmLabMachine`, runs the same capture on a second machine and `-Undo` also restores log sizes and removes the
  storyline accounts, tasks and services. `DONE.txt` now also requires the workload's 4688 after the guard, every
  storyline node in both channels, and the churn's records. Proven on simulated captures only by
  `lab/windows/test_capture_kit.py` (fast tier): through the real grader both reconstructed cells reach n >= 300 from
  2 machines with no cold-host children, the per-storyline causal grade misses only the second basis, every storyline
  node raises its planned rule, and the old design and a 10 s warm-up both fail. The capture also holds the shapes
  three of the real-record controls need (a chain of 9+ levels, a child with two alerted ancestors, a parent with
  exactly one leaf child started 2 s or more later), checked after the guard, with a negative for the chain and the
  late leaf child. A real run, the 9 missing controls and a `network_flow` truth basis are still open; the grader
  still grades a capture as one storyline. `tools/test_lab_sandbox.py` follows the split files.
