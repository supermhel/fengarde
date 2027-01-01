- `contracts/ocsf-classes.md` said that no parser emits `3003/3` (Password Change); `siemens_netsyslog` and
  `ruggedcom_ros` do. Corrected there, declared in `contracts/ocsf-profile.json`, and `1001/1` (File System Activity:
  Create), which was missing from the list, is added. No event changes. `tools/test_ocsf_profile.py` now compares the
  list with what the parsers give, in both directions.
- `services/ws2-normalization/test_contract.py` checks category, class and activity of 187 samples of all 23 sources,
  one per kind of record a parser knows, against values written by hand (`mocks/class_samples.json`). Before, a wrong
  activity passed for 21 sources and a wrong class for 13. For seven parsers it also proves that every entry of their
  tables (event numbers, words, SCALANCE sentences) has a sample, and the
  records captured on a real Windows are held against the same values. Not seen: a new kind of record that no test contains,
  in a parser without such a table. 16 samples are marked as known faults: the parser records something the line does
  not say, for example a closed Cisco ASA connection as Accept, an unknown cloud call as Read, a plain syslog line as a
  process launch. The parsers are unchanged; the accepted OCSF mapping plan covers these cases.
- `tools/check_rule_producers.py` checks every `or` branch of a rule. Before, a branch that no parser feeds passed
  beside a live one. Two such branches exist and are named with the reason (`common_bruteforce_sourceless`,
  `ot_netdevice_failed_logon_burst`); both rules fire through their other branch.
- Two evaluation answer keys (cloud IAM abuse, ransomware) carried an outdated checksum of
  `common_impossible_travel`, and one (network credential abuse) relied on two rules without a checksum. Corrected
  after reading the rules; no expectation changes. `eval/twin/test_storylines_wide.py` now checks every answer key.
