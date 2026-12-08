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
`ot_netdevice_default_credential_logon` (ATT&CK-ICS T0812), both experimental (60 rules, 57 MITRE-tagged).

Proven (zero infra): `parsers/test_siemens_netsyslog.py`, the WS-2 contract test, `test_siemens_netdevice_rules.py`,
`check_rule_producers.py`, `check_lane_coverage.py` and `fire_check.py` (both rules fire and hold their probes).
Not proven: any real device output. Every line is synthetic (RFC 5737 addresses, made-up users); the regexes are
this project's own and no text of the Siemens document is copied. No storyline exercises the two rules yet.
