- **`ot_netdevice_failed_logon_burst` now also counts RUGGEDCOM ROS failed logons.** The rule selected only
  `siemens_netsyslog` events, so a failed-logon burst against a ROS switch never fired it. It now selects
  `siem.source_type` in `[siemens_netsyslog, ruggedcom_ros]`; threshold, window and grouping are unchanged.
  Proven on synthetic ROS lines only (no device capture): `services/ws4-detection/test_siemens_netdevice_rules.py`
  (SSH and console bursts fire on the 5th failure; one failure, four failures, eight devices and ten successes do
  not) and `services/ws2-normalization/test_siemens_syslog_e2e.py` (raw ROS syslog to one alert). The evasion-floor
  fingerprint for the rule is refreshed; its measured cost values are unchanged.
