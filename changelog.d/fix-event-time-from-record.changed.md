- WS-2: the time of an event never comes from WS-2's own clock any more, so a record parsed again gives the same event.
  A record that has neither a readable time of its own nor a usable `meta.received_at` is now dead-lettered with the
  error `no usable time: neither the record nor meta.received_at has one`; before, it got the moment of parsing. The
  collectors stamp every record, so this concerns only your own producers that write to `raw.events` directly. Your own
  producers of `assets.updates` need no change: a sighting without `seen_at` is dated by the moment WS-6 announces the device.
  A date up to 1970 (the year 1 of an unset clock) or after 9999 counts as unreadable. An RFC
  5424 line without a time of receipt keeps the date in its header. The rule is in `contracts/bus-topics.md`, "Event
  time comes from the record", and holds for plugin parsers too: `time` 0 means "no time".
- Proven by `services/ws2-normalization/test_no_clock_in_parsers.py` (fails when a parser, adapter or enrichment step
  calls or names a clock function) and `services/ws2-normalization/test_syslog_new_year.py` (every source type over New
  Year and with dates that do not exist, parsed at two times). `linux_ssh`, `cisco_asa`, `cef`, `dns_query`,
  `siemens_netsyslog` and `ruggedcom_ros` are dated by their receipt, as before: they do not read the date in the line.
