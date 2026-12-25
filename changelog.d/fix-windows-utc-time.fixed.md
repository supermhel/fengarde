- Windows shipping recipe (Fluent Bit): records are dated right on both sides of a clock change, also when they are read
  afterwards, and without `FENGARDE_WINEVTLOG_TZ`. The recipe renders the event as XML, and the new `windows_utc.lua` takes the
  time from it in UTC. To get this, replace `fluent-bit-windows.conf` and put `windows_utc.lua` next to it; WS-2 is unchanged and
  records from the older recipe mean what they meant (`docs/guides/shipping/windows.md`).
