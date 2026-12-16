- **Tighter input validation anchors.** Several input checks now match the whole value (`re.fullmatch`) instead of
  a prefix anchored with `^...$`: the per-sender id and token checks in ws1 `http_json_collector.py`, the ws2
  `fluentbit_journald` and `docker_json` header-field checks and their ws1 copy in `adapter_mirror.py`, the ws3
  admin API username check on account creation, `shared/ip_utils.valid_mac`, and the rule `id` and `mitre` fields in
  `tools/validate_rules.py`. `tools/validate_contract.py` (the OCSF contract check WS-2 runs on every event) now
  reads a schema `pattern`'s `$` as JSON Schema does: end of value only. Valid values are accepted as before.
  Proven by new negative and positive tests in `test_http_json_sender_tokens.py`, `test_port_source_type.py`,
  `test_adapters.py`, `test_admin_api.py`, `shared/test_ocsf.py`, `tools/test_validate_rules.py` and
  `tools/test_validate_contract.py`; each fixed check has a test that fails on the previous code.
- **Admin user updates reach every stored account.** The ws3 admin API update route (`PATCH /users/<name>`) no
  longer checks the name format before the exact store lookup, so an account created under an earlier check can
  still be changed or disabled; an unknown name still gets 404. Proven in `services/ws3-indexer/test_admin_api.py`.
