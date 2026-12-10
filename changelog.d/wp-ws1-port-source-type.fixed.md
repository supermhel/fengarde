- **ws1 HTTP ingest: text-line source types no longer dead-letter every record.** `POST /v1/ingest` with
  `source_type=linux_ssh` (or `generic_syslog`, `cisco_asa`, `dns_query`, `cef`) and records like `{"message": line}`
  returned 200/202, then WS-2 dead-lettered every record: the JSON object became `raw`, and those parsers read `raw`
  as a string. Now a bare JSON string or the first string `message` / `raw` / `line` becomes `raw`; journald and
  Docker records pass through only when WS-2's adapters will rewrite them (`collectors/adapter_mirror.py`,
  drift-checked against the adapters); a record with no usable line, a journald/Docker object the adapters would
  decline, an embedded line feed or a line over 64 KiB makes the request a 422 with nothing produced
  (`http_text_line_rejected`). A per-sender signature covers the unwrapped line. Proven zero-infra by
  `services/ws1-collectors/test_port_source_type.py`, including the control that the old object-as-raw shape
  dead-letters in WS-2 and every shape that gets a 200 normalizing in WS-2. Not run against a live stack.
