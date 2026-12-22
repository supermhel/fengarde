- Console, Sources view (English and German): the text no longer says syslog over TLS (RFC 5425) is not
  implemented. It says the listener is off by default, what it needs (the mTLS overlay, port 6514, which is
  published on 127.0.0.1 only by default, a client certificate, octet-counting framing) and that it has not been
  run on a live stack. The hardened profile guide says that syslog-ng's `syslog()` driver sends RFC 5424 headers,
  which `generic_syslog` does not read. The demo console in
  `docs/console` is rebuilt, and `tools/console_e2e/check.mjs` checks the new text in both languages.
