- **Tighter input validation anchors.** Several input checks now match the whole value (`re.fullmatch`) instead of
  a prefix anchored with `^...$`: the per-sender id and token checks in ws1 `http_json_collector.py`, the ws2
  `fluentbit_journald` and `docker_json` header-field checks and their ws1 copy in `adapter_mirror.py`, the ws3
  admin API username check, `shared/ip_utils.valid_mac`, and the rule `id` and `mitre` fields in
  `tools/validate_rules.py`. Valid values are accepted as before. Proven by new negative and positive tests in
  `test_http_json_sender_tokens.py`, `test_port_source_type.py`, `test_adapters.py`, `test_admin_api.py`,
  `shared/test_ocsf.py` and `tools/test_validate_rules.py`; each fixed check has a test that fails on the previous
  code.
