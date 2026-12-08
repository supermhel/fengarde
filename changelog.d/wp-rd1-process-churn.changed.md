- Windows lab capture (RD1 follow-up): process exits (Security 4689) are now audited in the sandbox kit and in
  `lab/windows/run-lab.ps1` (undone by `-Undo`), and the sandbox kit adds a bounded PID-churn phase whose checks
  gate `DONE.txt`. First runs in Windows Sandbox showed that `DONE.txt` could appear with every logon step failed;
  logons now use `LogonUser` and an explicit-credential process, a failed step makes the run `INCOMPLETE`, and the
  gate counts the lab account's own logon records. Every churn process now needs its own exit record in both
  channels (4689 paired by process id, Sysmon 5 by ProcessGuid), and CI runs the counting and waiting functions.
  `run-lab.ps1` has not been run on a lab VM.
