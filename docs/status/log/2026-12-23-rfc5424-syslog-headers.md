---
date: 2026-12-23
area: [parsers, pipeline-core]
prs: []
claims: [notdone-syslog]
---
# RFC 5424 syslog headers are read

Before: an sshd failed logon, a sudo line and a CEF line with an RFC 5424 header were dead-lettered; dnsmasq and
Cisco ASA lines already worked. One shared header reader (`services/ws2-normalization/parsers/rfc5424.py`) is now
used by `generic_syslog`, `linux_ssh` and `cef`. Proven by `services/ws2-normalization/test_rfc5424.py`, including
the same brute-force alert as for RFC 3164. The lines are written to the format, not captured: no syslog-ng was run.
