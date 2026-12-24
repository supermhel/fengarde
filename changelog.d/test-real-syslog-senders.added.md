- `tools/real_sender_check.py` runs rsyslog, syslog-ng, Fluent Bit and Vector (container images by digest) with the
  configuration files of the shipping guides and real `sshd` logins against ws1's listeners, and checks the events and the
  brute-force alert. It needs Docker and is run by hand, not in the gate. It does not start the compose stack. Results:
  `docs/reports/real-syslog-senders-2026-12-24.md`.
- Sender configurations for syslog over TLS and HTTPS with a client certificate (`docs/guides/shipping/tls-senders.md`), and for
  RFC 5424 with rsyslog and syslog-ng (`docs/guides/shipping/network-gear.md`), all run with the real programs.
