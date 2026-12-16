- `services/ws2-normalization/parsers/siemens_netsyslog.py`: a WS-2 parser for Siemens SCALANCE and RUGGEDCOM
  RX1400 security syslog, written from the message templates in Siemens Industry Online Support doc 109805218
  (V1.0, 12/2021). Logon, logoff, failed and default-account logons map to Authentication (3002), account
  create/delete and password changes to Account Change (3003), SCALANCE firewall ACCEPT/REJECT/DROP records to
  Network Activity (4001, activity 7/6). RFC 3164, RFC 5424 (one or more structured-data elements) and header-less
  lines. Lines it does not model return None and are dead-lettered. Ingest: the ws1 syslog listener (directly or
  through a relay that keeps the facility and hostname). WS-2 routes a line from `generic_syslog` by content: the
  firewall record and the RUGGEDCOM records by their distinct shapes, a plain SCALANCE sentence only when the
  parser fully parses it, its facility is local0 and its interface word is a documented one. HTTP ingest does not
  accept this source type (400; these devices ship over syslog). Proven by `parsers/test_siemens_netsyslog.py` (every mapped
  category plus negatives, routing, look-alike lines that stay generic, multi-SD framing, a forged-field case),
  `test_siemens_syslog_e2e.py` (ws1 syslog dispatcher -> WS-2 -> WS-4, both rules fire) and the WS-2 contract
  test. Not covered: every line is synthetic (documentation and reserved addresses, made-up users); no device
  capture was available, and the document's text is not copied. A port can also be declared `siemens_netsyslog`
  (`SYSLOG_EXTRA_LISTENERS`, added in the same release), which reads every line there with this parser.
- `contracts/rules/ot_netdevice_failed_logon_burst.yml` (5 failed logins on one device in 5 minutes, T1110) and
  `contracts/rules/ot_netdevice_default_credential_logon.yml` (the device's default account logged in, level
  medium; Siemens calls the message a hint that the default setup may be unchanged, so the alert asks for a
  password check and the ATT&CK-ICS T0812 tag is marked possible), both experimental. Proven by
  `services/ws4-detection/test_siemens_netdevice_rules.py`, `test_siemens_syslog_e2e.py` and
  `eval/attack/fire_check.py`: both fire on their producer fixture; the burst rule holds its boundary probe, the
  default-account rule its near-miss probe. No storyline exercises them yet (dated waivers in
  `eval/adversarial/technique_waivers.yaml`). Counts: 22 parsers, 60 rules (53 stable, 7 experimental),
  57 MITRE-tagged.
- `docs/claims.yml` row `notdone-s7`: note added. S7-1200/1500 CPU messages are user-defined in the PLC program
  (LSyslog library, Siemens doc 51929235), so there is no fixed vendor list to parse; the row stays NOT TESTED.
