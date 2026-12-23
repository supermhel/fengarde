- WS-2 reads RFC 5424 syslog headers: `generic_syslog`, `linux_ssh` and `cef` now parse such lines, which were
  dead-lettered before, and a failed-logon burst raises the same brute-force alert as in RFC 3164. Proven by
  `services/ws2-normalization/test_rfc5424.py` with lines in this format, not with a running syslog-ng.
