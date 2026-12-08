- `services/ws2-normalization/parsers/siemens_netsyslog.py`: a WS-2 parser for Siemens SCALANCE and RUGGEDCOM
  RX1400 security syslog, written from the message templates in Siemens Industry Online Support doc 109805218
  (V1.0, 12/2021). Logon, logoff, failed and default-account logons map to Authentication (3002), account
  create/delete and password changes to Account Change (3003), SCALANCE firewall ACCEPT/REJECT/DROP records to
  Network Activity (4001, activity 7/6). Lines it does not model return None and are dead-lettered. Declare
  `source_type=siemens_netsyslog`; from `generic_syslog` only three Siemens-specific shapes are sniffed. Proven by
  `parsers/test_siemens_netsyslog.py` (32 cases, every mapped category plus negatives, routing and a forged-field
  case) and the WS-2 contract test. Not covered: every line is synthetic (RFC 5737 addresses, made-up users); no
  device capture was available, and the document's text is not copied.
- `contracts/rules/ot_netdevice_failed_logon_burst.yml` (5 failed logins on one device in 5 minutes, T1110) and
  `contracts/rules/ot_netdevice_default_credential_logon.yml` (factory account logged in, ATT&CK-ICS T0812), both
  experimental. Proven by `services/ws4-detection/test_siemens_netdevice_rules.py` and `eval/attack/fire_check.py`
  (both fire on their producer fixture and hold their boundary and near-miss probes). No storyline exercises them
  yet (dated waivers in `eval/adversarial/technique_waivers.yaml`). Counts: 22 parsers, 60 rules (53 stable,
  7 experimental), 57 MITRE-tagged.
- `docs/claims.yml` row `notdone-s7`: note added. S7-1200/1500 CPU messages are user-defined in the PLC program
  (LSyslog library, Siemens doc 51929235), so there is no fixed vendor list to parse; the row stays NOT TESTED.
