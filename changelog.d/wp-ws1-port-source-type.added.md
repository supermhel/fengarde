- **ws1: one syslog port per product (`SYSLOG_EXTRA_LISTENERS`).** Optional extra UDP/TCP listeners, each declared
  for one text-line parser, e.g. `5516/udp=cisco_asa,5517/tcp=linux_ssh`: every line on that port carries the
  declared `source_type` instead of `generic_syslog`. Mapped by port, not by sender address, because behind a relay
  every line has the relay's address. Only text-line types (`cef`, `cisco_asa`, `dns_query`, `generic_syslog`,
  `linux_ssh`, `siemens_netsyslog`) are accepted; a bad spec or a failed bind is logged and makes `/health` answer 503. The extra ports
  share the main listener's token buckets, spool and counters (with no main listener running they get their own
  dispatcher without a spool; each extra TCP port has its own connection budget); `/metrics` adds `syslog_extra_listeners*` and
  `syslog_declared_events_produced_<type>`. Recipe: `docs/guides/shipping/network-gear.md`. A port declared
  `siemens_netsyslog` sends every line to the Siemens parser first, so SCALANCE sentences on a facility other than
  local0 are no longer left to the generic path (HTTP still refuses that type).
- **WS-2: declared text-line fallback.** When the parser of a declared text-line type declines a line, WS-2 now
  handles it as an unidentified syslog line (content sniff, then `generic_syslog`) instead of dead-lettering it,
  marks it `unmapped.declared_source_type` and counts it in `declared_text_fallback`. JSON-shaped lines, structured
  types and raising parsers dead-letter as before.
- Proven zero-infra by `services/ws1-collectors/test_port_source_type.py` (env grammar and refusals, allowlist equal
  to ws2's, stamping on real UDP/TCP sockets, shared dispatcher, `/health`, the fallback with a negative control, and
  a line on an extra port reaching the declared parser through WS-2). Not run on the live stack or a real appliance.
