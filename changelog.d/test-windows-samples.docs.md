- Real Windows records from a GitHub-hosted runner (`.github/workflows/windows-samples.yml`, started by hand): Fluent Bit 4.2.8 with
  the committed Windows config unchanged, and Winlogbeat 8.19.3 (OSS). Eleven scrubbed samples (Security 4624, 4625, 4688 from
  both shippers, System 7045, Sysmon 1, 3, 5, 11 from the Sysmon built into Windows Server 2025), an aggregate per EventID and parser, and the time stamps of four events around a clock change,
  which `test_adapters.py` replays. Not covered: the Sysinternals Sysmon, Winlogbeat 7, a switch the machine passed by itself.
- The claim that `FENGARDE_WINEVTLOG_TZ` dates records from both sides of a clock change exactly is marked FAIL: read
  afterwards, Fluent Bit prints the same text for both passes of the repeated autumn hour.
