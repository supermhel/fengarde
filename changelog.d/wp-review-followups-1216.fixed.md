- The PLC twin's Modbus/TCP success responses now start with the function code, and the OCSF contract validator
  matches `\d` against ASCII digits only, so an IP address written with other Unicode digits is rejected.
- The `cisco_asa` parser no longer copies an address written with non-ASCII digits into an event (found by its
  fuzz job once the validator was stricter).
- An IP address in a syslog HOSTNAME written with non-ASCII digits is no longer used as the sender's address, and
  `linux_ssh`, `cisco_asa` and `dns_query` check the collector's IP before copying it into an event (a dual-stack
  `::ffff:a.b.c.d` address now becomes `a.b.c.d` instead of dead-lettering the event).
- ADR-012 S13 wording corrected: another sender's churn can push a sender's dropped-host entries down to an equal
  share of that table (the docs said it forgets only its own), and a host dropped while future-dated links nothing
  until its clock passes that time.
