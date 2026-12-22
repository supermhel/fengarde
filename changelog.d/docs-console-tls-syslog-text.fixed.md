- Console, Sources view (English and German): the text no longer says syslog over TLS (RFC 5425) is not
  implemented. It says the listener is off by default, what it needs (the mTLS overlay, port 6514, a client
  certificate, octet-counting framing) and that it has not been run on a live stack. The demo console in
  `docs/console` is rebuilt. The matching checks in `tools/console_e2e/check.mjs` were updated but not run
  (they need a live stack).
