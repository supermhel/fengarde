- Windows shipping recipe (Fluent Bit): records are dated right on both sides of a clock change, also when they are read
  afterwards, and without `FENGARDE_WINEVTLOG_TZ`. The recipe renders the event as XML, and the new `windows_utc.lua` takes the
  time from it in UTC. To get this, replace `fluent-bit-windows.conf` and put `windows_utc.lua` next to it; WS-2 is unchanged and
  records from the older recipe are still read (`docs/guides/shipping/windows.md`).
- `FENGARDE_WINEVTLOG_TZ` with the older Windows recipe: in the repeated autumn hour the offset Fluent Bit printed now chooses the
  pass, so a record read live is dated exactly; before, the second pass was dated an hour early. Read afterwards both passes
  print the same text, and one of them is still an hour off (now the first, late).
