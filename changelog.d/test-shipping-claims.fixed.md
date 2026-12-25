- `docs/guides/shipping/configs/fluent-bit-docker.conf`: Fluent Bit did not start with it (`DB` and `storage.type` stood
  under `[FILTER]`). If you copied it since 2026-11-11, take it again.
- Shipping guide: a sender over plain TCP syslog loses every record of an outage in which packets are silently dropped, with a
  disk queue too, while ws1 closes silent connections after 30 seconds. Raise `SYSLOG_TCP_IDLE_TIMEOUT_S` above the longest gap to
  survive, or use an HTTP recipe. The guide had this as not covered. Proven by `tools/shipping_proof.py outage-dropped`.
