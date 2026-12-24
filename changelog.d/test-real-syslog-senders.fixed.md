- Logins on hosts with OpenSSH 9.8 or newer (Debian 13) are read when they come as plain syslog. These hosts log as
  `sshd-session[pid]:`, which ws2 took for a generic message, so no failed logon and no brute-force alert came out of rsyslog or
  syslog-ng in RFC 3164. Proven by `services/ws2-normalization/test_real_sender_lines.py` with the lines real senders produced.
- Generic syslog events: a message of several lines keeps its words apart (before, `line one` and `line two` became
  `line oneline two`), and rsyslog's RFC 5424 output no longer leaves a space in front of the message.
- `docs/guides/shipping/configs/fluent-bit-docker.conf` starts again: `DB` and `storage.type` stood in the wrong section.
- The two one-line examples in `docs/guides/ingest-http.md` work: Vector refused the old one, and Fluent Bit sent msgpack with it.
- syslog-ng and Vector recipes send a message of several lines as one event, and syslog-ng reconnects after 5 s instead of 60.
- **If you copied a configuration from the guides, replace it; an upgrade of FENGARDE does not change your senders.** Replace a copied
  syslog-ng TCP or Vector journald configuration with the corrected one from `docs/guides/shipping/configs/`, and copied Fluent Bit
  journald and Docker configurations too.
