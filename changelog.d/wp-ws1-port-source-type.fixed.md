- **ws1 HTTP ingest: text-line source types no longer dead-letter every record.** `POST /v1/ingest` with
  `source_type=linux_ssh` (or `generic_syslog`, `cisco_asa`, `dns_query`, `cef`) and records like `{"message": line}`
  returned 200/202, then WS-2 dead-lettered every record: the JSON object became `raw`, and those parsers read `raw`
  as a string. Now a bare JSON string or the first string `message` / `raw` / `line` becomes `raw`; journald and
  Docker shaped records still pass through to WS-2's adapters; a record with no usable line makes the request a 422
  with nothing produced (`http_text_line_rejected`). A per-sender signature covers the unwrapped line. Proven by
  `services/ws1-collectors/test_port_source_type.py`, including the control that the old object-as-raw shape
  dead-letters in WS-2.
