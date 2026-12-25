# Detection coverage matrix (A1, v0.3 plan)

Ground truth: OCSF classes actually emitted by shipped parsers, cross-referenced against
detection rules. Update this file in the same PR as any parser or rule change.

> **Enforcement note (R3-#48, 2026-08-27):** this matrix is a maintained *document*,
> not a machine-checked gate. The operative automated enforcement is
> `tools/check_rule_producers.py` (in the CI gate), which proves every rule's
> selections are satisfiable by values a real parser emits, and
> `eval/attack/fire_check.py`, which proves a tagged rule fires on its own real
> fixture. This file is the human-readable map of which class has which real
> producer/rule -- it can drift on its own without breaking the gate, so treat the
> two tools as the source of truth for "is a rule dormant", not this doc.
>
> **Rule filename convention (R3-#47, 2026-08-27):** the `<sector>_<name>.yml`
> naming is a strong convention, not a validator-enforced invariant. 23 of the 46
> shipped files (counted 2026-10-22) use a rule-family prefix instead (`agent_*`,
> `cloud_*`, `n8n_*`, `ot_*`, and since 2026-10-20 `win_*`, `email_*`, `m365_*`) -- that's deliberate: the sector is DECLARED inside each file
> (`siem.sector`), never inferred from the filename, so the prefix is a grouping
> convenience, not the source of truth. Do not "fix" these names to match a
> `<sector>_` regex; the validator correctly does not enforce it.

## Classes emitted by parsers today

| class_uid | Class | Emitted by | Rules covering it |
|---|---|---|---|
| 1001 | File System Activity | sysmon (P0-3, 2026-07-21 audit fix plan — first producer, closes the long-standing gap below; EventID 11 FileCreate) | none yet — see "under-covered" below |
| 1002 | Kernel/Process | generic_syslog, windows_eventlog (4688/4672; 7045/4697 service install, 1102/104 log cleared, 4104/4103/800 PowerShell added 2026-10-20), sysmon (P0-3, EventID 1 ProcessCreate; EventID 5 ProcessTerminate added 2026-09-10; EventID 10 ProcessAccess added 2026-10-20) | win_audit_log_cleared, win_service_installed_suspicious_path, win_lsass_access_suspicious, win_powershell_suspicious_script (2026-10-20), win_office_spawns_shell (2026-10-20, T1204.002), the eight EID 1 command-line rules (2026-11-21: win_powershell_encoded_command, win_lsass_dump_cmdline, win_event_log_cleared_cmdline, win_service_created_cmdline, win_shadow_copy_deleted, win_scheduled_task_created, win_certutil_download, win_local_account_created), common_after_hours_admin (4672 activity 2) |
| 3002 | Authentication | linux_ssh, active_directory, windows_eventlog (4624/4634/4647), opcua_audit (v0.4 P2, session events), n8n_audit (v0.4 P3, login/logout — no dedicated rule yet), cef (v0.5, auth-shaped extension keys), cloudtrail (v0.5, ConsoleLogin), m365_audit (2026-10-14, `UserLoggedIn` activity 1 and `UserLoginFailed` activity 4; `parsers/m365_audit.py`), siemens_netsyslog (2026-12-08, SCALANCE/RUGGEDCOM logon, logoff, failed and default-account logons; synthetic lines from Siemens doc 109805218 V1.0), ruggedcom_ros (2026-12-15, RUGGEDCOM ROS logon, logoff and failed logons; since 2026-12-24 also 802.1X port authorized and authentication failed, which carry a client MAC but no account or source IP, so no rule counts them; synthetic lines from the ROS v5.5 Configuration Manual C79000-G8976-1472-01) | common_bruteforce, common_bruteforce_by_account (2026-10-01), common_bruteforce_sourceless (P0-2, 2026-07-21 audit fix plan), common_lateral_movement, common_lateral_movement_by_source (2026-10-01), common_password_spray, common_password_spray_by_source (2026-10-20), common_credential_stuffing_sustained (Q16), common_impossible_travel (v0.4 P4), ot_new_engineering_connection, cloud_root_console_login (v0.5), ot_netdevice_failed_logon_burst (2026-12-08, siemens_netsyslog; ruggedcom_ros since 2026-12-16) and ot_netdevice_default_credential_logon (2026-12-08, siemens_netsyslog only) |
| 3003 | Account Change | windows_eventlog (4720/4722/4726/4728/4732, added v0.3; 5136 directory change added 2026-10-20), siemens_netsyslog (2026-12-08, SCALANCE account create/delete and password changes, RUGGEDCOM WebUI set-password; target account under unmapped.target_user, so common_rapid_account_lifecycle reads it), ruggedcom_ros (2026-12-15, ROS password change per access level and account delete; the deleted name under unmapped.target_user) | common_priv_grant, common_rapid_account_lifecycle (v0.5), win_ad_sensitive_attribute_modified (2026-10-20) |
| 4001 | Network Activity | cisco_asa, cef (v0.5, non-auth-shaped extension keys), sysmon (P0-3, EventID 3 NetworkConnect, always activity 7/Accept), modbus_anomaly (M7, 2026-07-22 — protocol-anomaly detector, NOT a vendor-log parser, see its module docstring), inventory_diff (M7 Track Y, 2026-08-05 — inventory worker's new-device notifications, OT-aware), suricata_eve + zeek_json (WP-1.5, 2026-11-05 — activity 2 Close for flow/conn records, activity 99 Other for IDS alerts, Zeek notices and Modbus/DNP3 application events; see "Network-sensor producers" below), siemens_netsyslog (2026-12-08, SCALANCE M-800/S615/SC-600 firewall records: ACCEPT -> 7, REJECT/DROP -> 6) | common_port_scan, common_port_scan_by_target (2026-10-01), common_port_sweep (2026-10-20), common_refused_connection_scan (2026-11-13, Zeek S0/REJ), common_ids_high_severity_alert (2026-11-20, Suricata severity 1), common_large_outbound_flow (2026-11-20, 1 GiB+ per flow), ot_write_unlisted_source (2026-11-20, default-off), common_beaconing (v0.5, periodicity primitive), ot_modbus_unauthorized_write (M7), ot_modbus_unauthorized_write_ticketed (2026-08-28, LOW downgrade companion), ot_new_device_on_segment (M7 Track Y) |
| 4002 | DNS/HTTP Activity | dns_query (v0.5, first producer — closes the long-standing gap below), suricata_eve + zeek_json (WP-1.5, 2026-11-05 — activity 1 for queries, activity 2 for Suricata responses) | common_dns_exfil (v0.5), common_dns_tunnel_by_domain (2026-10-01) |
| 4009 | Email Activity | mail_gateway (2026-10-14, secure-email-gateway message log; attachment summary incl. macro-capable flag) | email_macro_attachment_delivered (2026-10-20); no other mail-shape rule yet (phishing_bec phish_delivery stays a declared gap, T1566.001) |
| 5019 | Device Config State Change | siemens_netsyslog and ruggedcom_ros (2026-12-24, a changed device configuration; synthetic lines only) | none |
| 6003 | API Activity | vmware_vsphere, m365_audit (2026-10-14, mailbox-rule facts under unmapped.m365.inbox_rule -- m365_inbox_rule_external_forward reads them since 2026-10-20 (T1114.003)), mcp_agent (v0.4 P1), opcua_audit (v0.4 P2, write/method events), n8n_audit (v0.4 P3), k8s_audit (v0.5, first k8s producer), cloudtrail (v0.5, non-ConsoleLogin management events) | dc_mass_vm_delete, dc_mass_vm_delete_by_source (2026-10-01), agent_credential_file_access, agent_tool_call_burst, agent_prompt_injection_indicator, agent_destructive_command, agent_egress_non_allowlisted_domain, ot_write_outside_maintenance, ot_config_change, ot_opcua_write_unauthorized_node (experimental, `siem.default_enabled: false`: off until a tenant opts in), n8n_new_webhook_exposed, n8n_workflow_modified_after_hours, dc_privileged_container (v0.5), cloud_logging_turned_off, cloud_logging_turn_off_refused, cloud_key_turned_off, cloud_key_turn_off_refused (2026-12-25) |
| 6005 | Datastore Activity | db_audit (v0.3 — fixed the dormancy below) | bank_db_priv_esc, bank_mass_card_read (v0.5) |

## Network-sensor producers (WP-1.5, 2026-11-05)

`suricata_eve` and `zeek_json` normalise the JSON logs of tools that capture packets (FENGARDE itself captures none).
They add new PRODUCERS for classes 4001 and 4002 (rules reading them were added later, see the rule table: common_refused_connection_scan, common_ids_high_severity_alert, ot_write_unlisted_source, common_large_outbound_flow), and are mapped so that no existing rule consumes them
by accident:

- **4001 activity 99 (Other)** — Suricata `alert`, Zeek `notice`, and Modbus/DNP3 application events. Deliberately NOT
  6 (Deny) or 7 (Accept): `common_port_scan*`/`common_port_sweep` key on 6 and `common_beaconing` on 7, and an IDS
  signature hit or a perfectly periodic Modbus poll is neither a connection verdict nor a beacon. Detail lives under
  `unmapped.ids.*` (signature, sid, severity, action), `unmapped.zeek.notice.*`, and `unmapped.ot.*` (protocol,
  function_code, unit_id, address, ...; sector `datacenter`). These parsers never set `unmapped.ot.anomaly_type`, so
  `ot_modbus_unauthorized_write*` stay exclusive to `modbus_anomaly`.
- **4001 activity 2 (Close)** — Suricata `flow` and Zeek `conn` records (written at flow end), stamped with the END of
  the flow: Suricata `flow.end` (the record `timestamp` is the engine clock at logging, not the flow), Zeek `ts` +
  `duration` (`ts` is the first packet); detail under
  `unmapped.suricata.flow.*` / `unmapped.zeek.conn.*`. Only `common_refused_connection_scan` reads activity 2 (Zeek `conn_state` S0/REJ, 15+ distinct ports from one source / 60 s). Zeek `S0`/`REJ` are NOT mapped to activity 6 (owner decision 2026-11-13: they do not reliably mean
  denied); the raw state is read by that rule instead. Suricata flow state is not mapped to Deny either.
- **4002 activity 1 (query)** — Suricata `dns` requests and Zeek `dns.log` rows. These DO feed `common_dns_exfil` and
  `common_dns_tunnel_by_domain` (via `dst_endpoint.hostname` and `unmapped.dns.parent_domain`, computed with
  `dns_query.parent_domain`). Suricata `dns` responses are activity 2 so one lookup is not counted twice.
- Not mapped (parser returns None): Suricata `stats`/`anomaly`/`http`/`tls`/`files`/... and any other Zeek stream
  (`http.log`, `ssl.log`, `weird.log`, ...). Field-level coverage is reported by `parsers/test_suricata_zeek.py`.

## Gaps — classes with NO parser producer at all

**~~4002 DNS/HTTP Activity~~ FIXED (v0.5):** `services/ws2-normalization/parsers/
dns_query.py` (dnsmasq/BIND query-log lines) is the first class-4002 producer,
un-dormanting `common_dns_exfil.yml`.

**~~1001 File System Activity~~ FIXED (P0-3, 2026-07-21 audit fix plan):**
`services/ws2-normalization/parsers/sysmon.py` (EventID 11 FileCreate) is the
first class-1001 producer. No rule consumes it yet — see "under-covered" below,
this is now a rule gap, not a parser gap.

(No remaining classes in Contract A's restricted profile have zero producers.)

## Gaps — classes WITH a producer but under-covered by rules

- **1001 (File System Activity, NEW, P0-3):** zero rules yet — the parser just
  landed. Natural next rule: suspicious file-drop path (e.g. a process writing an
  executable to a temp/startup directory) or distinct-file-write burst per host.
- **1002 (Kernel/Process):** process-launch (4688/sysmon EventID 1, activity 1)
  coverage is narrow, not absent: `win_office_spawns_shell` (document host spawning
  a shell/script host, name heuristic, 2026-10-20), `win_audit_log_cleared`,
  `win_service_installed_suspicious_path`, `win_lsass_access_suspicious` and
  `win_powershell_suspicious_script` all read this class. Eight command-line rules
  on process creation were added 2026-11-21 (see the rule table: encoded PowerShell,
  LSASS dump by procdump / comsvcs, event-log clear, `sc create`, shadow-copy
  delete, `schtasks /create`, certutil download, `net user /add`); they are
  plain case-folded substring tests on `unmapped.process_launch.command_line_lc`
  and `image_base`, so a renamed binary, an over-1000-character line, or a
  different tool for the same act is not covered (each rule file lists what it
  misses). Still unbuilt: general suspicious-binary-path and unexpected-parent
  anomaly detection across arbitrary launches.
- **4001 (Network Activity, sysmon slice):** sysmon's EventID 3 producer feeds
  `common_port_scan`/`common_beaconing` structurally (same class/activity shape
  as cisco_asa), but neither rule has a dedicated fixture proving it fires on
  sysmon-shaped events specifically — same class, unverified producer pairing,
  tracked here rather than assumed.
- **6005 (Datastore Activity):** ~~`bank_db_priv_esc.yml` referenced class 6005 with
  no producer — dormant on real data~~ **FIXED (v0.3):** `services/ws2-normalization/
  parsers/db_audit.py` added, a vendor-agnostic DB-audit parser emitting
  activity_id 5 for GRANT/REVOKE/ALTER. `tools/check_rule_producers.py` now passes.

## Rule-by-rule producer status

| Rule | Fields required | Producer exists? | MITRE |
|---|---|---|---|
| common_bruteforce | class 3002, a failed logon (activity 4, or activity 1 with status Failure) | yes (linux_ssh, active_directory, cef, cloudtrail, m365_audit, n8n_audit, opcua_audit, ruggedcom_ros, siemens_netsyslog) | ATT&CK T1110 / TA0006 |
| common_bruteforce_by_account | class 3002, a failed logon (activity 4, or activity 1 with status Failure), group_by actor.user.name (immune to source-address rotation; added 2026-10-01; level medium since 2026-10-02 -- it pools every source, so ambient spraying must not queue LLM triage on its own) | yes (linux_ssh, active_directory, cef, cloudtrail, m365_audit, n8n_audit, opcua_audit, ruggedcom_ros, siemens_netsyslog) | ATT&CK T1110 / TA0006 |
| common_password_spray | class 3002, a failed logon (activity 4, or activity 1 with status Failure), distinct src_endpoint.ip | yes (linux_ssh, active_directory, cef, cloudtrail, m365_audit, n8n_audit, opcua_audit, ruggedcom_ros, siemens_netsyslog) | ATT&CK T1110.004 / TA0006 |
| common_credential_stuffing_sustained | class 3002, a failed logon (activity 4, or activity 1 with status Failure), distinct src_endpoint.ip over 24 h (Q16, 2026-10-14; companion of common_password_spray) | yes (linux_ssh, active_directory, cef, cloudtrail, m365_audit, n8n_audit, opcua_audit, ruggedcom_ros, siemens_netsyslog) | ATT&CK T1110.004 / TA0006 |
| common_bruteforce_sourceless | class 3002, a failed logon (activity 4, or activity 1 with status Failure), distinct actor.user.name per src_endpoint.hostname | yes (active_directory, added P0-2, 2026-07-21 audit fix plan) | ATT&CK T1110 / TA0006 |
| common_lateral_movement | class 3002, activity 1, status Success, dst_endpoint.hostname | yes (windows_eventlog 4624) | ATT&CK T1021 / TA0008 |
| common_lateral_movement_by_source | class 3002, activity 1, status Success, group_by src_endpoint.ip, distinct dst_endpoint.hostname (immune to credential rotation; added 2026-10-01) | yes (windows_eventlog 4624) | ATT&CK T1021 / TA0008 |
| common_port_scan | class 4001, activity 6 (Deny), dst_endpoint.port | yes (cisco_asa) | ATT&CK T1046 / TA0007 |
| common_port_scan_by_target | class 4001, activity 6 (Deny), group_by dst_endpoint.ip, distinct dst_endpoint.port, threshold 15, level low (distributed scan; noisy on internet-edge deny logs -- see rule; added 2026-10-01) | yes (cisco_asa) | ATT&CK T1046 / TA0007 |
| common_priv_grant | class 3003, activity 5 | yes (windows_eventlog 4728/4732) | ATT&CK T1098 / TA0003 |
| win_audit_log_cleared | class 1002, activity 4 | yes (windows_eventlog 1102 / 104, added 2026-10-20) | ATT&CK T1070.001 / TA0005 |
| win_service_installed_suspicious_path | class 1002, activity 3, unmapped.service.suspicious_path | yes (windows_eventlog 7045 / 4697, added 2026-10-20) | ATT&CK T1543.003 / TA0003 |
| win_lsass_access_suspicious | class 1002, activity 5, unmapped.lsass_access_suspicious | yes (sysmon EventID 10, added 2026-10-20) | ATT&CK T1003.001 / TA0006 |
| win_office_spawns_shell | class 1002, activity 1, unmapped.process_launch.suspicious (document host parent -> shell/script host child; name heuristic) | yes (sysmon EventID 1, windows_eventlog 4688 with ParentProcessName; added 2026-10-20) | ATT&CK T1204.002 / TA0002 |
| win_powershell_encoded_command | class 1002, activity 1, unmapped.process_launch.image_base in [powershell.exe, pwsh.exe] and command_line_lc contains an encoded-command switch (" -e ", " -ec ", " -en ", " -enc ", " -enco ", " -encod ", " -encode ", " -encoded...") -- parent any; single-event, level medium (management tooling uses it; tune per site; added 2026-11-21) | yes (sysmon EventID 1; windows_eventlog 4688 when command-line auditing is on; hand-written fixture, not a capture) | ATT&CK T1059.001 / TA0002 |
| win_lsass_dump_cmdline | class 1002, activity 1, command_line_lc contains (" -ma " or " /ma ") and "lsass" (any image, so a renamed procdump matches), OR image_base rundll32.exe with "comsvcs" and ("minidump" or "#24"); single-event, level critical (added 2026-11-21) | yes (sysmon EventID 1; 4688 with command line; hand-written fixture) | ATT&CK T1003.001 / TA0006 |
| win_event_log_cleared_cmdline | class 1002, activity 1, image_base wevtutil.exe with " cl " or " clear-log ", OR image_base powershell.exe / pwsh.exe with "clear-eventlog"; single-event, level high (command-line precursor of win_audit_log_cleared; added 2026-11-21) | yes (sysmon EventID 1; 4688 with command line; hand-written fixture) | ATT&CK T1070.001 / TA0005 |
| win_service_created_cmdline | class 1002, activity 1, image_base sc.exe with " create " and "binpath" in command_line_lc; single-event, level medium (every sc create, unlike win_service_installed_suspicious_path which judges the path; added 2026-11-21) | yes (sysmon EventID 1; 4688 with command line; hand-written fixture) | ATT&CK T1543.003 / TA0003 |
| win_shadow_copy_deleted | class 1002, activity 1, image_base vssadmin.exe with "delete" and "shadows", OR wmic.exe with "shadowcopy" and "delete", OR bcdedit.exe with "recoveryenabled no"; single-event, level high (added 2026-11-21) | yes (sysmon EventID 1; 4688 with command line; hand-written fixture) | ATT&CK T1490 / TA0040 |
| win_scheduled_task_created | class 1002, activity 1, image_base schtasks.exe with " /create" or " -create"; single-event, level low (the broadest of the eight; a chain stage, not a verdict; added 2026-11-21) | yes (sysmon EventID 1; 4688 with command line; hand-written fixture) | ATT&CK T1053.005 / TA0003 |
| win_certutil_download | class 1002, activity 1, image_base certutil.exe with (-urlcache or -verifyctl, dash or slash) and an http://, https:// or ftp:// URL; single-event, level high (added 2026-11-21) | yes (sysmon EventID 1; 4688 with command line; hand-written fixture) | ATT&CK T1105 / TA0011 |
| win_local_account_created | class 1002, activity 1, image_base net.exe / net1.exe with " /add" and (" user " or (" localgroup " and "administrators")); single-event, level high; English group name only (added 2026-11-21) | yes (sysmon EventID 1; 4688 with command line; hand-written fixture) | ATT&CK T1136.001 / TA0003 |
| common_password_spray_by_source | class 3002, a failed logon (activity 4, or activity 1 with status Failure), group_by src_endpoint.ip, distinct actor.user.name, threshold 8 / 300 s (true password spray; inverse of common_password_spray; added 2026-10-20) | yes (linux_ssh, active_directory, cef, cloudtrail, m365_audit, n8n_audit, opcua_audit, ruggedcom_ros, siemens_netsyslog) | ATT&CK T1110.003 / TA0006 |
| common_port_sweep | class 4001, activity 6 (Deny), group_by src_endpoint.ip, distinct dst_endpoint.ip, threshold 15 / 60 s (horizontal sweep; sibling of common_port_scan; added 2026-10-20) | yes (cisco_asa) | ATT&CK T1046 / TA0007 |
| common_refused_connection_scan | class 4001, unmapped.zeek.conn.conn_state in [S0, REJ] (Zeek conn rows, activity 2 -- NOT Deny by owner decision 2026-11-13), group_by src_endpoint.ip, distinct dst_endpoint.port, threshold 15 / 60 s, level medium (vertical refused-connection burst; horizontal not covered; added 2026-11-13) | yes (zeek_json; S0/REJ rows are the real SF conn row with conn_state/history changed -- the real capture holds SF only) | ATT&CK T1046 / TA0007 |
| common_ids_high_severity_alert | class 4001, siem.source_type suricata_eve, unmapped.ids.severity 1 (Suricata's most severe tier; passthrough of the sensor rule set's own rating), stateful threshold 1 / 3600 s grouped by unmapped.ids.flow_id so a re-matching signature on one flow dedupes to one alert_id; level high; no mitre (technique varies per signature; dated no_technique waiver; added 2026-11-20) | yes (suricata_eve; the severity-1 fixture is the real alert record with alert.severity changed -- the real capture holds severity 3 only) | none (waived) |
| ot_write_unlisted_source | class 4001, unmapped.ot.protocol modbus_tcp function_code in 5/6/15/16/21/22/23 (suricata_eve, zeek_json REQ rows) or dnp3 function_code in 2/4/5/6 (suricata_eve), src_endpoint.ip not_in contracts/allowlists/ot_authorized_writers.yml (ships EMPTY); `siem.default_enabled: false` -- OFF until a tenant opts in, same as the OPC UA allowlist rule; source address only, no per-point semantics; level high (added 2026-11-20) | yes (suricata_eve modbus WrSingleCoil and zeek_json modbus.log WRITE_SINGLE_COIL are real capture records; the DNP3 write is the real DNP3 request with function_code changed to 2) | ATT&CK-ICS T0855 / TA0106 |
| common_large_outbound_flow | class 4001 activity 2, Suricata flow bytes_toserver or Zeek conn orig_bytes >= 1 GiB, dst_endpoint.ip not in corp_ranges and not in contracts/allowlists/large_transfer_destinations.yml (ships empty); per-flow only (no cross-flow sum), flow is logged at its end; level medium; no mitre (byte-count heuristic, dated no_technique waiver; added 2026-11-20) | yes (suricata_eve flow and zeek_json conn; both fixtures are the real modbus flow/conn row with a documentation-range destination and 1.2 GB -- the real captures hold tiny flows only) | none (waived; tactic TA0010 in prose only) |
| win_powershell_suspicious_script | class 1002, activity 6, unmapped.powershell.suspicious | yes (windows_eventlog 4104 / 4103 / 800, added 2026-10-20) | ATT&CK T1059.001 / TA0002 |
| win_ad_sensitive_attribute_modified | class 3003, activity 6, unmapped.directory.sensitive_attribute | yes (windows_eventlog 5136, added 2026-10-20) | ATT&CK T1098 / TA0003 |
| m365_inbox_rule_external_forward | class 6003, unmapped.m365.inbox_rule.forwards_external | yes (m365_audit, 2026-10-14 parser; rule 2026-10-20) | ATT&CK T1114.003 / TA0009 |
| email_macro_attachment_delivered | class 4009, activity 2, unmapped.email.has_macro_attachment + delivered | yes (mail_gateway, 2026-10-14 parser; rule 2026-10-20) | ATT&CK T1566.001 / TA0001 |
| common_after_hours_admin | class 1002, activity 2, outside_hours | yes (windows_eventlog 4672) | ATT&CK T1078 / TA0004 |
| common_impossible_travel | class 3002, activity 1, distinct src_endpoint.location.country | yes (linux_ssh + A5 geo enrichment, added v0.4 -- see A5's note below: `check_rule_producers.py` now runs the real enrich() step too, not just parsers) | ATT&CK T1078 / TA0001 |
| dc_mass_vm_delete | class 6003, activity 4, siem.sector=datacenter | yes (vmware_vsphere) | ATT&CK T1485 / TA0040 |
| dc_mass_vm_delete_by_source | class 6003, activity 4, siem.sector=datacenter, group_by src_endpoint.ip (immune to account rotation; added 2026-10-01) | yes (vmware_vsphere) | ATT&CK T1485 / TA0040 |
| bank_db_priv_esc | class 6005, activity 5, siem.sector=bank | yes (db_audit, added v0.3) | ATT&CK T1548 / TA0004 |
| agent_credential_file_access | class 6003, unmapped.mcp.credential_path_access=true | yes (mcp_agent, added v0.4) | ATT&CK T1552 / TA0006 |
| agent_destructive_command | class 6003, unmapped.mcp.destructive_command_indicator=true | yes (mcp_agent, added v0.4) | ATT&CK T1485 / TA0040 |
| agent_egress_non_allowlisted_domain | class 6003, unmapped.mcp.is_egress_call=true | yes (mcp_agent, added v0.4) | ATT&CK T1071 / TA0011 |
| agent_tool_call_burst | class 6003, unmapped.mcp.session_id | yes (mcp_agent, added v0.4) | *(none -- no solid single ATT&CK mapping for a generic tool-call-volume burst; omitted rather than forced, see the C3 rule below)* |
| agent_prompt_injection_indicator | class 6003, unmapped.mcp.injection_indicator=true | yes (mcp_agent, added v0.4) | ATLAS AML.T0051 / AML.TA0004 |
| ot_write_outside_maintenance | class 6003, activity 3, time outside_hours | yes (opcua_audit, added v0.4) | ATT&CK-ICS T0836 / TA0106 |
| ot_new_engineering_connection | class 3002, activity 1, distinct src_endpoint.ip per unmapped.ot.server_id | yes (opcua_audit, added v0.4) | ATT&CK-ICS T0864 / TA0108 |
| ot_config_change | class 6003, unmapped.ot.is_config_node=true | yes (opcua_audit, added v0.4) | ATT&CK-ICS T0836 / TA0106 |
| ot_opcua_write_unauthorized_node | class 6003, activity 3, siem.source_type=opcua_audit, unmapped.ot.node_id not_in opcua_authorized_nodes (allowlist-first; ships empty = alerts on every write until populated; added 2026-10-01; status experimental and score_weight 0 since 2026-10-02 so it does not inflate the two older OT-write rules it overlaps; **OFF by default since 2026-10-02** (`siem.default_enabled: false`) -- opt in per tenant with `enabled_rules` in contracts/tenants/<tenant>.yml or FENGARDE_OPT_IN_RULES, after populating the allowlist) | yes (opcua_audit) | ATT&CK-ICS T0855 / TA0106 |
| ot_new_device_on_segment | class 4001, activity 1, siem.source_type=inventory_diff, siem.sector=datacenter, unmapped.ot.sector=ot | yes, zero-infra proven end to end (inventory_diff, WS-6 bus_consumer.py added M7 Track Y follow-up 2026-08-05 -- not yet live-verified against a real Docker/Redis stack, see SSOT.md) | ATT&CK-ICS T0864 / TA0108 |
| n8n_new_webhook_exposed | class 6003, activity 1, api.operation=webhook.created | yes (n8n_audit, added v0.4) | ATT&CK T1133 / TA0003 |
| n8n_workflow_modified_after_hours | class 6003, siem.source_type=n8n_audit, time outside_hours | yes (n8n_audit, added v0.4) | ATT&CK T1078 / TA0004 |
| common_dns_exfil | class 4002, activity 1, distinct dst_endpoint.hostname | yes (dns_query, added v0.5) | ATT&CK T1071.004 / TA0011 |
| common_dns_tunnel_by_domain | class 4002, activity 1, group_by unmapped.dns.parent_domain, distinct dst_endpoint.hostname (parser-derived parent domain; immune to spreading across clients; added 2026-10-01; suppresses vendor-operated CDN/update/lookup parents listed in allowlists/dns_high_cardinality_parents.yml since 2026-10-02) | yes (dns_query) | ATT&CK T1071.004 / TA0011 |
| dc_privileged_container | class 6003, activity 1, siem.source_type=k8s_audit, unmapped.k8s.is_privileged=true | yes (k8s_audit, added v0.5) | ATT&CK T1610 / TA0002 |
| cloud_root_console_login | class 3002, activity 1, siem.source_type=cloudtrail, unmapped.cloud.identity_type=Root, unmapped.cloud.mfa_used=No | yes (cloudtrail, added v0.5) | ATT&CK T1078.004 / TA0001 |
| cloud_logging_turned_off | class 6003, siem.source_type=cloudtrail, unmapped.cloud.turned_off=logging, status Success, unmapped.cloud.principal not_in contracts/allowlists/cloud_automation_principals.yml (ships empty); experimental, added 2026-12-25 | yes (cloudtrail; synthetic records built from AWS's API definitions, no captured one) | ATT&CK T1562.008 / TA0005 |
| cloud_logging_turn_off_refused | as cloud_logging_turned_off with status Failure (AWS refused the call; throttled calls carry no turned_off) | yes (cloudtrail, as above) | ATT&CK T1562.008 / TA0005 |
| cloud_key_turned_off | class 6003, siem.source_type=cloudtrail, unmapped.cloud.turned_off=key, status Success, same allowlist; experimental, added 2026-12-25 | yes (cloudtrail, as above) | ATT&CK T1485 / TA0040 |
| cloud_key_turn_off_refused | as cloud_key_turned_off with status Failure | yes (cloudtrail, as above) | ATT&CK T1485 / TA0040 |
| bank_mass_card_read | class 6005, activity 1, siem.sector=bank, group_by unmapped.db.object, threshold 20 / 300 s (counts query EVENTS per object, no `distinct_field`; reshaped 2026-08-26, see the rule header) | yes (db_audit, object field added v0.5) | ATT&CK T1005 / TA0009 |
| common_rapid_account_lifecycle | class 3003, activity in [1,4], group unmapped.target_user.name | yes (windows_eventlog 4720/4726) | ATT&CK T1136 / TA0003 |
| ot_netdevice_failed_logon_burst | class 3002, a failed logon (activity 4, or activity 1 with status Failure; neither Siemens parser writes the second form today), siem.source_type in [siemens_netsyslog, ruggedcom_ros], not unmapped.siemens.event=port_auth_failed, group_by unmapped.siemens.device, threshold 5 / 300 s (experimental, added 2026-12-08; ROS since 2026-12-16; 802.1X failures left out since 2026-12-24) | yes (siemens_netsyslog, ruggedcom_ros; synthetic lines written from Siemens doc 109805218 V1.0 and the ROS v5.5 manual, no device capture) | ATT&CK T1110 / TA0006 |
| ot_netdevice_default_credential_logon | class 3002, activity 1, siem.source_type=siemens_netsyslog, unmapped.siemens.default_account=true (single-shot, medium, experimental, added 2026-12-08; reworded 2026-12-09: the default account logged in, a hint, not proof the factory password works) | yes (siemens_netsyslog; synthetic lines, as above) | ATT&CK-ICS T0812 (possible) / TA0109 |
| common_beaconing | class 4001, activity 7, 20+ events (Q15, was 6), periodicity max_cv<=0.25 | yes (cisco_asa, existing producer; A3 periodicity primitive added v0.5) | ATT&CK T1071 / TA0011 |
| ot_modbus_unauthorized_write | class 4001, unmapped.ot.anomaly_type=unauthorized_write | yes (modbus_anomaly, M7 OT expansion, 2026-07-22) | ATT&CK-ICS T0855 / TA0106 |
| ot_modbus_unauthorized_write_ticketed | class 4001, unmapped.ot.anomaly_type=unauthorized_write, unmapped.ot.change_ticket_id exists (envelope meta only — see modbus_anomaly.py trust boundary) | yes (modbus_anomaly, 2026-08-28; LOW downgrade companion) | ATT&CK-ICS T0855 / TA0106 |

**C3 rule (v0.5):** MITRE tagging is a SHAPE-checked, honest-effort mapping
(`tools/validate_rules.py`'s `mitre` block), not a claim of MITRE endorsement --
each id above was individually verified against MITRE's published corpus at the
time it was added. A rule with no defensible single-technique mapping (only
`agent_tool_call_burst` today) omits the field entirely rather than forcing one;
`tools/validate_rules.py` treats `mitre` as fully optional for exactly this
reason. The dashboard's coverage heatmap (`services/ws7-dashboard/`) renders
straight from this passthrough field on real alerts (`GET /api/v1/rules` +
alert data), so an omitted mapping shows as a real gap, not a hidden one.

## A6 guardrail (implemented)

`tools/check_rule_producers.py`, wired into `run_all_tests.sh`, runs every registered
parser against a real fixture and checks every rule's equality selections / group_by /
distinct_field are satisfiable by at least one parser's actual output — not just field
*paths* (every event has a `class_uid` key) but the specific *values* rules match on
(`class_uid: 6005` needs some parser to actually emit 6005). This is what caught the
bank_db_priv_esc dormancy above; it will catch the next one before it ships.

**v0.4 update:** the tool now runs each fixture's parsed event through the real A5
`enrich()` step too (`services/ws2-normalization/enrichment/`), mirroring
`normalize_one`'s actual parse → enrich pipeline. Without this, `common_impossible_travel`
(keyed on `src_endpoint.location.country`, an enrichment-added field no parser emits
directly) would have looked dormant by this tool's own standard — a false alarm, not a
real gap. Fields enrichment adds are just as "real" as parser fields once wired into
the pipeline.

## Cross-source rule scoping (v0.4 lesson)

v0.4 added three new `class_uid: 6003` producers (mcp_agent, opcua_audit, n8n_audit)
sharing the class with the existing vmware_vsphere. A rule keying only on
`class_uid`/`activity_id` (or grouping/distinct-counting on a field only ONE source
sets, e.g. `unmapped.mcp.session_id`) can silently mis-fire or pool unrelated sources
into one counter once a second producer of that class exists — `agent_tool_call_burst`,
`ot_write_outside_maintenance`, and `ot_new_engineering_connection` all needed an
explicit `siem.source_type: <parser>` selection added to stay scoped once n8n_audit
landed alongside them. `check_rule_producers.py`'s satisfiability check does NOT catch
this class of bug (it only proves a rule CAN fire, not that it fires on the RIGHT
source) — a new rule sharing a class_uid with an existing producer should always ask
"could another source's event also match this selection?" and add `siem.source_type`
or a source-distinctive field if so.

## Next-highest-value additions (from the v0.3 plan, Track A)

1. ~~Extend `windows_eventlog.py` to 4720/4722/4726/4728/4732~~ **DONE (v0.3)** — unlocked
   class 3003, and v0.5's `common_rapid_account_lifecycle.yml` now uses it.
2. ~~A DB-audit parser to un-dormant `bank_db_priv_esc.yml`~~ **DONE (v0.3)**; v0.5 also
   added `unmapped.db.object` to the same parser to un-dormant `bank_mass_card_read.yml`.
3. ~~A DNS/proxy parser for class 4002~~ **DONE (v0.5)** — `dns_query.py`, see above.

**v0.5 (Track A4) additions**: `k8s_audit.py` (first k8s producer, class 6003) and
`cloudtrail.py` (first cloud-control-plane producer, classes 3002/6003) — both new
producers, both follow the same `siem.source_type` scoping discipline the previous
paragraph describes (`dc_privileged_container.yml` scopes to `k8s_audit`,
`cloud_root_console_login.yml` scopes to `cloudtrail`) since both share a class_uid
with existing producers. `cef.py` deliberately ships with NO new rule of its own —
its value is feeding the existing `common_bruteforce`/`common_port_scan` rules from
any CEF-emitting appliance, a real but rule-count-invisible contribution.

Remaining open items, not v0.5 scope: SNMP, NetFlow (binary format), and a
class-1001 (File System Activity) auditd/FIM producer.

## Missing-rule register (storyline-demonstrated, 2026-10-03)

<!-- gap-register:begin (generated by eval/adversarial/technique_matrix.py --write-doc; do not edit) -->
Techniques a storyline demonstrates for which its oracle declares `no_rule_exists` (the honest missing-rule register). Harness-observed: the step's raw record is emitted, parsed where a parser exists, and NO shipped rule fires. No rule was invented to close any of these; they are product backlog, not harness defects. A row disappears when a rule starts firing there (the reconciler reports the stale gap).

| Missing rule (ATT&CK technique) | Demonstrated by | Why nothing fires today |
|---|---|---|
| T0836 | `flow_suricata_modbus_sabotage`: `plc2_close` | No shipped rule reads this flow record: common_large_outbound_flow needs 1 GiB+ to a non-private destination and this session stays inside the private ranges. The record is context, not a link endpoint. |
| T0836 | `flow_suricata_modbus_sabotage`: `plc2_write` | No shipped rule reads a Suricata modbus record: suricata_eve.py maps it to class 4001 / activity 99 with unmapped.ot.* and never sets unmapped.ot.anomaly_type; ot_write_unlisted_source, the rule that would read the write, is default-off (its authorised-writer allowlist ships empty) and the twin runs the default rule set. The record is context, not a link endpoint. |
| T0836 | `flow_zeek_ot_pivot`: `modbus_restore` | No shipped rule reads a Zeek Modbus row: zeek_json.py maps it to class 4001 / activity 99 with unmapped.ot.* and never sets unmapped.ot.anomaly_type; ot_write_unlisted_source is default-off. The record is context, not a link endpoint. |
| T0846 | `flow_suricata_modbus_sabotage`: `modbus_poll_recon` | No shipped rule reads a Suricata modbus record: suricata_eve.py maps it to class 4001 / activity 99 with unmapped.ot.* and never sets unmapped.ot.anomaly_type; ot_write_unlisted_source, the rule that would read the write, is default-off (its authorised-writer allowlist ships empty) and the twin runs the default rule set. The record is context, not a link endpoint. |
| T0846 | `flow_zeek_ot_pivot`: `modbus_close` | No shipped rule reads the conn.log row of a COMPLETED session: common_refused_connection_scan selects only conn_state S0/REJ, common_large_outbound_flow needs 1 GiB orig_bytes, and this session ended SF with a few KB. The record is context, not a link endpoint. |
| T0846 | `flow_zeek_ot_pivot`: `modbus_recon` | No shipped rule reads a Zeek Modbus row: zeek_json.py maps it to class 4001 / activity 99 with unmapped.ot.* and never sets unmapped.ot.anomaly_type; ot_write_unlisted_source is default-off. The record is context, not a link endpoint. |
| T0855 | `flow_suricata_modbus_sabotage`: `modbus_session_close` | No shipped rule reads this flow record: common_large_outbound_flow needs 1 GiB+ to a non-private destination and this session stays inside the private ranges. The record is context, not a link endpoint. |
| T0855 | `flow_suricata_modbus_sabotage`: `modbus_write_coil` | No shipped rule reads a Suricata modbus record: suricata_eve.py maps it to class 4001 / activity 99 with unmapped.ot.* and never sets unmapped.ot.anomaly_type; ot_write_unlisted_source, the rule that would read the write, is default-off (its authorised-writer allowlist ships empty) and the twin runs the default rule set. The record is context, not a link endpoint. |
| T0855 | `flow_zeek_ot_pivot`: `modbus_write` | No shipped rule reads a Zeek Modbus row: zeek_json.py maps it to class 4001 / activity 99 with unmapped.ot.* and never sets unmapped.ot.anomaly_type; ot_write_unlisted_source is default-off. The record is context, not a link endpoint. |
| T1070 Indicator Removal | `insider_exfil`: `cover_tracks` | The bank DB rules cover activity 5 (privileged op) and 1 (reads); a DELETE (activity 4) has no rule. |
| T1071.004 | `flow_zeek_ot_pivot`: `dns_tunnel_close` | No shipped rule reads the conn.log row of a COMPLETED session: common_refused_connection_scan selects only conn_state S0/REJ, common_large_outbound_flow needs 1 GiB orig_bytes, and this session ended SF with a few KB. The record is context, not a link endpoint. |
| T1074.001 Data Staged: Local Data Staging | `insider_exfil`: `stage_files` | Class 1001 (File System Activity) has no shipped rule. |
| T1078 Valid Accounts | `ransomware`: `foothold_logon` | A successful logon with valid credentials is ordinary telemetry; no shipped rule correlates "succeeded after a spray from the same workstation". |
| T1087.004 Account Discovery: Cloud Account | `cloud_iam_abuse`: `account_discovery` | No shipped rule counts cloud API reads per identity. |
| T1098.001 Account Manipulation: Additional Cloud Credentials | `cloud_iam_abuse`: `create_access_key` | No shipped rule reads cloud credential creation. |
| T1098.003 Account Manipulation: Additional Cloud Roles | `cloud_iam_abuse`: `attach_admin_policy` | No shipped rule reads cloud IAM policy attachment. |
| T1136.003 Create Account: Cloud Account | `cloud_iam_abuse`: `create_backdoor_user` | No shipped rule reads cloud IAM changes (the account-lifecycle rule reads Windows 3003 events). |
| T1195.001 Supply Chain Compromise: Compromise Software Dependencies and Development Tools | `supply_chain_ci`: `malicious_dependency` | Process-launch content has no rule; no rule knows a package manager's lifecycle scripts. |
| T1486 Data Encrypted for Impact | `ransomware`: `encrypt_files` | Class 1001 (File System Activity) has no shipped rule at all. |
| T1490 Inhibit System Recovery | `ransomware`: `backup_wipe_cloud` | dc_mass_vm_delete is scoped to siem.source_type vmware_vsphere (its detection block), so cloud snapshot deletion is not covered by any shipped rule. |
| T1560.001 Archive Collected Data: Archive via Utility | `insider_exfil`: `stage_archive` | Process-launch content (command line) has no rule (class 1002 activity 1 under-covered). |
| T1562.008 Impair Defenses: Disable or Modify Cloud Logs | `cloud_iam_abuse`: `log_tampering` | No shipped rule reads audit-trail configuration changes. |
| T1565.001 Data Manipulation: Stored Data Manipulation | `phishing_bec`: `payment_redirect` | The banking-DB rules cover activity 5 (privileged operation: bank_db_priv_esc) and activity 1 (distinct-object reads: bank_mass_card_read). A plain UPDATE (activity 3) on a payment-details table has no rule. |
| T1567 Exfiltration Over Web Service | `insider_exfil`: `exfil_upload` | No shipped rule measures outbound volume or a new external destination per host. The beacon rule is the only network rule that could match and it requires regularity; the step is its periodicity negative on real traffic. |
<!-- gap-register:end -->

How to read it: a row means a storyline performs that technique end to end on the real parsers and the
shipped rules stay silent. It is a product backlog, not a claim that FENGARDE detects the technique. Each
row is also a self-updating tripwire: when a rule starts firing there, `oracle_consistency` reports a stale
gap and the row has to go. Storylines still being added (ransomware, insider exfiltration, cloud IAM abuse,
supply-chain CI, OPC UA sabotage) contribute their rows when they land; `technique_matrix.py` fails the gate
while this block is out of date.

Weaknesses of the detection or of the harness that the same instruments measured on `phishing_bec`, kept here
because they are NOT missing rules (nothing was invented or changed to address any of them):

- **A client-controlled value is a grouping key.** `common_bruteforce_sourceless` pools failed logons by
  `src_endpoint.hostname`, which for Windows logons is the workstation name the CLIENT reports. Giving every
  attempt its own name bypasses it (`distribution/hostname_rotate_all`, measured in
  `eval/adversarial/test_mutation_adapters.py`). The rule's own `group_by` predicts this; it is listed so the
  trade-off is visible, not because the rule is wrong.
- **Impossible travel is raised by whichever login sorts last.** The alert carries only that event's address,
  so delivering the stream backwards moves the alert onto the account's own earlier login and changes the
  incident graph (`delivery/reverse_arrival` fails `chain_fidelity` on `phishing_bec`). Detection is retained;
  the attribution and the graph are not.
- **Replayed duplicates evade the beacon rule in the harness.** `delivery/duplicate_all` makes
  `common_beaconing` go dark because each replayed copy is stamped with a fresh ingest id; a true redelivery
  keeps its id and the window counter dedups on it. Whether production redelivery keeps the id is NOT measured.
- **The static oracle reader cannot decide a periodic rule.** `oracle_derive.py` reports `common_beaconing`
  UNDECIDED (capped at 1 for `phishing_bec`); the engine and the beacon negative twins cover it instead.

## Evasion cost (generated)

<!-- evasion-cost:begin (generated by eval/adversarial/evasion_cost.py --write-doc; do not edit) -->
Harness-measured on the bundled reference bursts (seed 7, deque counter backend). A vector, never a scalar: "min keys" is the fewest distinct keys of that kind that evade (`immune` = a companion rule on another kind still detects); the frontier is the Pareto-minimal joint key counts over a grid. `Respelling` / `Forgery` / `Clock` are open findings (see `eval/adversarial/evasion_findings.yaml`); they rest on security-judgement tables that are not yet ratified.

| Rule-set (key) | Rules | Forgone events | Extra seconds | Stealth ev/s | Min keys | Joint frontier | Respelling | Respelling (alias map) | Forgery | Clock | Production reachable |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `agent_tool_call_burst` | `agent_tool_call_burst` | 51 | 70.503 | 0.824979 | session=3 | n/a | no | no | no | no | yes |
| `bank_mass_card_read` | `bank_mass_card_read` | 21 | 522.003 | 0.065 | db_object=3 | n/a | no | no | no | no | yes |
| `common_beaconing` | `common_beaconing` | 2 | 907.902 | 0.005278 | ip=2 | n/a | no | no | no | no | yes |
| `common_bruteforce` | `common_bruteforce`, `common_bruteforce_by_account` | 3 | 27.003 | 0.183324 | account=immune, ip=immune | (2,2) | no | no | no | no | yes |
| `common_bruteforce_sourceless` | `common_bruteforce_sourceless` | 6 | 222.003 | 0.0375 | host=3 | n/a | no | no | no | no | yes |
| `common_dns_exfil` | `common_dns_exfil`, `common_dns_tunnel_by_domain` | 13 | 9.013 | 0.849816 | ip=immune, parent_domain=immune | (2,2) | no | no | no | no | yes |
| `common_ids_high_severity_alert` | `common_ids_high_severity_alert` | 3 | n/a | n/a | ids_flow=immune | n/a | no | no | no | no | yes |
| `common_impossible_travel` | `common_impossible_travel` | 2 | 9000.003 | 0.000278 | account=4 | n/a | no | no | no | no | NO (sample map) |
| `common_lateral_movement` | `common_lateral_movement`, `common_lateral_movement_by_source` | 3 | 150.003 | 0.02 | account=immune, ip=immune | (2,2) | evades | no | no | no | yes |
| `common_password_spray` | `common_password_spray`, `common_credential_stuffing_sustained` | 17 | 86285.005 | 0.000266 | account=4 | n/a | no | no | no | no | yes |
| `common_password_spray_by_source` | `common_password_spray_by_source` | 1 | 265.001 | 0.023333 | ip=2 | n/a | no | no | no | no | yes |
| `common_port_scan` | `common_port_scan`, `common_port_scan_by_target` | 8 | 18.008 | 0.349953 | dst_ip=immune, ip=immune | (2,2) | no | no | no | no | yes |
| `common_port_sweep` | `common_port_sweep` | 1 | 32.001 | 0.233329 | ip=2 | n/a | no | no | no | no | yes |
| `common_rapid_account_lifecycle` | `common_rapid_account_lifecycle` | 3 | 10620.003 | 0.000278 | target_account=4 | n/a | no | no | no | no | yes |
| `common_refused_connection_scan` | `common_refused_connection_scan` | 1 | 32.001 | 0.233329 | ip=2 | n/a | no | no | no | no | yes |
| `dc_mass_vm_delete` | `dc_mass_vm_delete`, `dc_mass_vm_delete_by_source` | 3 | 72.003 | 0.049999 | account=immune, ip=immune | (2,2) | evades | no | no | no | yes |
| `ot_netdevice_failed_logon_burst` | `ot_netdevice_failed_logon_burst` | 1 | 284.001 | 0.013333 | net_device=2 | n/a | no | no | no | no | yes |
| `ot_new_engineering_connection` | `ot_new_engineering_connection` | 3 | 1770.003 | 0.001667 | ot_server=4 | n/a | no | no | no | no | yes |
<!-- evasion-cost:end -->
