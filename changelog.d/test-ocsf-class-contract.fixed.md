- `contracts/ocsf-classes.md` said that no parser emits `3003/3` (Password Change); `siemens_netsyslog` and
  `ruggedcom_ros` do. Corrected, and `1001/1` (File System Activity: Create), which was missing from the same list, is
  added. No event changes. `tools/test_ocsf_profile.py` now compares the list with what the parsers give, in both
  directions. `contracts/ocsf-profile.json` still lacks `3003/3`; the test names that gap.
- `services/ws2-normalization/test_contract.py` checks category, class and activity of 165 samples, one per kind of
  record of all 23 sources, against values written by hand (`mocks/class_samples.json`). Before, a wrong activity
  passed for 21 sources and a wrong class for 13. 16 samples are marked as known faults: the parser records something
  the line does not say, for example a closed Cisco ASA connection as Accept, an unknown cloud call as Read, a plain
  syslog line as a process launch. The parsers are unchanged; the accepted OCSF mapping plan covers these cases.
- Two evaluation answer keys (cloud IAM abuse, ransomware) carried an outdated checksum of
  `common_impossible_travel`, and one (network credential abuse) relied on two rules without a checksum. Corrected
  after reading the rules; no expectation changes. `eval/twin/test_storylines_wide.py` now checks every answer key.
