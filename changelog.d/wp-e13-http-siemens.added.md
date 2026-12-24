- ws1 HTTP ingest (`POST /v1/ingest`) accepts `source_type=siemens_netsyslog` and `ruggedcom_ros`, the two Siemens
  types a syslog port already accepts. They are text-line types: send the line as a JSON string or as an object with
  `message`, `raw` or `line`. Tenant, per-sender identity, the 64 KiB line cap, the body cap and the rate limit are
  the ones every type has. Send the syslog header too: the Siemens rules group on the hostname in the line. Proven by
  `services/ws1-collectors/test_port_source_type.py` on synthetic lines; no device or relay was used.
