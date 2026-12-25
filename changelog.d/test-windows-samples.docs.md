- Real Windows records from a GitHub-hosted runner (`.github/workflows/windows-samples.yml`, started by hand or by a push to its test branch): Fluent Bit 4.2.8 with
  the committed Windows config unchanged, and Winlogbeat 8.19.3 (OSS). Eleven scrubbed samples (Security 4624, 4625, 4688 from
  both shippers, System 7045, Sysmon 1, 3, 5, 11 from the Sysmon built into Windows Server 2025), an aggregate per EventID and parser, and the time stamps of four events around a clock change,
  which `test_adapters.py` replays. Not covered: the Sysinternals Sysmon, Winlogbeat 7, a switch the machine passed by itself.
- With `FENGARDE_WINEVTLOG_TZ` set, the second pass of the repeated autumn hour is dated one hour early; the claim that
  records from both sides of a clock change are dated exactly is marked FAIL for it.
