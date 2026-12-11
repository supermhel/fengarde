---
date: 2026-12-08
area: [parsers, detection]
prs: []
claims: [cap-parsers, cap-rules, notdone-s7]
---
# Siemens SCALANCE / RUGGEDCOM syslog parser and two network-device rules (synthetic lines only)

Roadmap PX2 was the S7/PROFINET parser, deferred because the vendor vocabulary was thought to sit behind a Siemens
login. Both Siemens documents download without a login in a browser. Doc 51929235 (LSyslog library) shows the
S7-1200/1500 CPU messages are defined in each PLC program, so there is no fixed list to parse and `notdone-s7` stays
NOT TESTED. Doc 109805218 V1.0 (12/2021) does list a fixed security-event vocabulary for SCALANCE and RUGGEDCOM
RX1400 network components.

New parser `siemens_netsyslog` (22 parsers): logon, logoff, failed and default-account logons map to 3002, account
create/delete and password changes to 3003, SCALANCE firewall records to 4001 (Accept 7, Deny 6). Unmodelled lines
return None. New rules `ot_netdevice_failed_logon_burst` (5 per device in 300 s, T1110) and
`ot_netdevice_default_credential_logon` (default account logged in, medium, ATT&CK-ICS T0812 marked possible), both
experimental (60 rules, 57 MITRE-tagged).

Ingest (2026-12-09, after the PR review): lines arrive through the ws1 syslog listener, which labels them
`generic_syslog`. WS-2 hands a plain SCALANCE sentence to the parser only when it fully parses, its facility is
local0 and its interface word is a documented one; the firewall and RUGGEDCOM records route by their own shapes.
HTTP ingest refuses `siemens_netsyslog` (JSON objects only). The doc describes the default-account message as a hint
that the default setup may be unchanged, so that rule was lowered from high to medium and reworded.

Proven (zero infra): `parsers/test_siemens_netsyslog.py`, the WS-2 contract test, `test_siemens_netdevice_rules.py`,
`check_rule_producers.py`, `check_lane_coverage.py`, `fire_check.py` (both fire; the burst rule holds its boundary
probe, the default-account rule its near-miss probe) and `test_siemens_syslog_e2e.py` (ws1 syslog dispatcher ->
WS-2 -> WS-4). Not proven: any real device output. Every line is synthetic (documentation and reserved addresses,
made-up users); the regexes are
this project's own and no text of the Siemens document is copied. No storyline exercises the two rules yet.
