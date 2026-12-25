- Real Windows records from a GitHub-hosted runner (`.github/workflows/windows-samples.yml`, run by hand): Fluent Bit 4.2.8 with
  the committed Windows config unchanged, and Winlogbeat 8.19.3 (OSS). Seven scrubbed samples (Security 4624, 4625, 4688 from
  both shippers, System 7045), an aggregate per EventID and parser, and the time stamps of four events around a clock change,
  which `test_adapters.py` replays. Not covered: Sysmon, Winlogbeat 7, a switch the machine passed by itself.
- With `FENGARDE_WINEVTLOG_TZ` set, the second pass of the repeated autumn hour is dated one hour early; the claim says so now.
