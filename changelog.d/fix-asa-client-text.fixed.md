- Cisco ASA (`services/ws2-normalization/parsers/cisco_asa.py`): the message number now decides the outcome of a line and
  where its source and destination stand; neither is taken from a user name or URL in the message, and the reading time
  grows only with the length of the line. What is not certain is left out or Unknown. Proven by
  `test_asa_message_numbers.py` with formats from Cisco's message guide; not tested on a real device.
- Cisco ASA, what reads differently: a message without a known outcome is now Unknown (OCSF activity 0, status
  `Unknown`) instead of Accept, for example `710005` (discarded) and `419002`; rejected and failed logons (`113005`,
  `113015`, `109006`, `109034`, `611102`) are now denials. A message number the parser does not know gives no address from
  the text: its source is the sender of the log line, and it does not count for port scan, sweep or beaconing alerts
  (`docs/guides/shipping/network-gear.md`).
