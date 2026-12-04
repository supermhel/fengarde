- Windows lab capture (RD1 follow-up): process exits (Security 4689) are now audited in the sandbox kit and in
  `lab/windows/run-lab.ps1` (undone by `-Undo`), and the sandbox kit adds a bounded PID-churn phase whose checks
  gate `DONE.txt`. Checked statically; not yet run in a sandbox or on a lab VM.
