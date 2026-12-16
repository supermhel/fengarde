- `services/ws2-normalization/parsers/ruggedcom_ros.py`: a WS-2 parser for Siemens RUGGEDCOM ROS switch security
  syslog (source type `ruggedcom_ros`), written from the message templates in the public RUGGEDCOM ROS v5.5
  Configuration Manual (C79000-G8976-1472-01, 10/2020, section 1.3 "Logged Security Events"). Console and network
  logons (password or SSH public key), failed logons and logouts map to Authentication (3002); password changes per
  access level and an account deleted by emptying its user name map to Account Change (3003). Lockout,
  `closing connection`, 802.1X, RADIUS, configuration, firmware and backup messages return None. WS-2 claims a `generic_syslog` line
  for it only when the parser fully parses it; a ws1 port can be declared `ruggedcom_ros`; HTTP ingest refuses the
  type (400). Proven by `parsers/test_ruggedcom_ros.py`, `test_contract.py` and `test_ruggedcom_ros_e2e.py` (ws1
  syslog dispatcher -> WS-2 -> WS-4) on synthetic lines only (no device capture), plus the fuzz harness
  `tools/fuzz/fuzz_ruggedcom_ros.py`. 23 parsers.
- WS-2 content routing (`parsers/__init__.py`): when several product sniffs match a `generic_syslog` line, the
  claim now tries each sniffed parser in turn instead of only the first, and an unknown `source_type` line is
  claim-checked first. Before, an account name carrying another product's marker (`sshd[`, `%ASA-`) could
  dead-letter a line or route it to the wrong parser.
- README: the S7/PROFINET row now names exactly what each Siemens parser reads (SCALANCE and RUGGEDCOM RX1400 by
  `siemens_netsyslog`, RUGGEDCOM ROS by `ruggedcom_ros`, synthetic lines only); before, "SCALANCE, RUGGEDCOM" read
  wider than the parser. Rows `cap-parsers` and `notdone-s7` follow.
