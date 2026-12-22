- Shipping and input-adapter guides: Fluent Bit `winevtlog` read across a real DST switch on one Windows host (4.2.8,
  `System` and `Application`, 436 records). With `FENGARDE_WINEVTLOG_TZ` unset the 50 records from before the switch
  were dated 3600 s late; with `Europe/Berlin` all 436 were exact. Not covered: the repeated autumn hour, `Security`
  and Sysmon channels, Winlogbeat.
- ADR-012: records what Sysmon `LogonGuid` looks like on real captures and its limits (all-zero on Security 4624 for
  local logons; shared across machine launches from one image). No decision changes: `logon_session` stays unclaimed.
