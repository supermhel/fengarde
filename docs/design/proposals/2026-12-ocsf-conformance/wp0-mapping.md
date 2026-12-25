# WP0: class and activity per log source and event kind (S6b)

**Status: accepted by the owner on 2026-12-23 and frozen.** The rebuild (WP1 onwards) starts after the next release;
until then no parser, rule, mapping or claim status changes with this file. Code lines cite `origin/main` `891030c6` (2026-12-23). Upstream facts (class
names, activity captions, required attributes, constraints) come from the OCSF 1.10.0 export pinned in
[`measure_gaps.py`](measure_gaps.py) (sha256 `66bfcbc7...`). That export is **not in the repository**; a local copy
with that hash was used, nothing was downloaded.

**Not checked against the export, [UNVERIFIED]:** how an OCSF extension gets a uid (D1); whether the official server
accepts `activity_id` 99 without `activity_name`; which attributes a parser can actually fill for the new classes;
the vendor meaning of each log line (read from parser code and comments, not from vendor manuals). The review of
this table reports that the official validator accepts 99 without a name; no validator was run here.

**Outside the export, for firewalls:** two examples in `github.com/ocsf/examples`, read 2026-12-23. The Cisco ASA
106023 mapping (1.3.0) uses `activity_id` 5 and sets no `action_id`. The AWS VPC Flow pipeline (1.1.0) sets 5 and
`action_id` 2 for REJECT, 6 and `action_id` 1 for ACCEPT, and no `disposition_id`. `disposition_id` here is our
addition.

## Owner decisions (2026-12-23)

The owner had the first recommendations challenged by an independent reviewer. Two held (2 and 6), four changed (1, 3,
4 and 5). The owner then accepted all six as recommended here, option A each time. In every other row with an **Alt.**
the Proposed value stands with the frozen table; a change needs a new owner decision. The console shows a class label or number and
`type_uid`, never `action_id` or `activity_name`.

| # | Question | Options | What a user of the product notices | Recommendation |
|--:|---|---|---|---|
| 1 | Where does a plain syslog line go (`generic_syslog`, D5)? | A: Base Event 0/0. B: Process Activity 1007/1. | With A, an ordinary log line has type 0 and no longer looks like a program start (100201). | A: B needs a process the line may not have. A needs category 0 in our schema. |
| 2 | Where does "directory object changed" go (Windows 5136, D5)? | A: Entity Management 3004/3. B: User Management 3007/2. | With A, a directory change shows type 300403 instead of 300306, whatever kind of object changed. | A, with `entity.type_id`. |
| 3 | How is a firewall allow or deny written? | A: deny 5 Refuse, accept 6 Traffic, each with `action_id`. B: keep 6 for deny and write accept as 1 Open. | With A, a blocked connection shows type 400105, and 400106, which means blocked today, shows an allowed one. The beaconing alert keeps counting lines without a verdict; the port-scan alerts stop counting Modbus frames. | A: it follows OCSF's own examples. |
| 4 | Where do database grants and user changes go? | A: stay in Datastore Activity as 6005/99. B: move to user and permission classes. | With A, the database alerts fire as before, and a grant and an unrecognised statement both show type 600599. | A now, B as its own task (notes). |
| 5 | What is an action the parser does not recognise (cloudtrail, m365, n8n, vmware, mcp, db)? | A: 99 with the source's name, 0 without one. B: keep Read / Query. | With A, an unknown action no longer shows as a read (600302 becomes 600399, or 600300 without a name). | A, with the database rule changes in the notes. |
| 6 | How is "a Windows service was installed" written (4697 / 7045)? | A: Windows extension class 201004/1. B: Process Activity 1007/99. | With A, a service install shows type 20100401 instead of 100203, the number it shares today with "process ended". | A: B needs a process the record does not describe. |

## How to read the table

- **Today** is `class/activity = type_uid`. **1.10.0 reads it as** is what upstream means by that pair.
- **Proposed** is `category · class · activity · type_uid`.
- **Alt.** is a second defensible choice that was not taken.
- **Deps** names rules and tools that select today's value (list after the table). `-` means none found by grep.
- Line numbers are in `services/ws2-normalization/parsers/<source>.py`.

| # | Source : line | Event kind | Today | 1.10.0 reads it as | Proposed | Alt. | Reason | Deps |
|--:|---|---|---|---|---|---|---|---|
| 1 | active_directory:31 | 4624 logon | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 2 | active_directory:32 | 4634 / 4647 logoff | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 3 | active_directory:35 | 4768 Kerberos TGT request | 3002/3 = 300203 | Authentication: Authentication Ticket | 3 · 3002 Authentication · 3 Authentication Ticket · 300203 | - | Same meaning. | - |
| 4 | active_directory:34 | 4625 failed logon | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 1 Logon · 300201 | - | Upstream a failed logon is Logon with `status_id` 2; 4 is Service Ticket Request. | A4 |
| 5 | active_directory:36 | 4771 Kerberos pre-auth failed | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 6 Preauth · 300206 | 3002 Authentication: Logon | Upstream has Preauth; 1 keeps one selector for every failure. | A4 |
| 6 | cef:82 | user event, success | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 7 | cef:82 | user event, failure | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 1 Logon · 300201 | - | Upstream a failed logon is Logon with `status_id` 2; 4 is Service Ticket Request. | A4 |
| 8 | cef:88 | deny (`act` in the deny list) | 4001/6 = 400106 | Network Activity: Traffic | 4 · 4001 Network Activity · 5 Refuse · 400105 | 4001 Network Activity: Traffic | Refuse, `action_id` 2 (Denied), `disposition_id` 2 (Blocked), as OCSF's ASA 106023 and AWS VPC Flow examples use 5. | N6 |
| 9 | cef:88 | stated accept (`act` says allowed) | 4001/7 = 400107 | Network Activity: Listen | 4 · 4001 Network Activity · 6 Traffic · 400106 | 4001 Network Activity: Open | 7 is Listen. `action_id` 1, `disposition_id` 1. | N7 |
| 10 | cef:88 | any other `act`, e.g. quarantine | 4001/7 = 400107 | Network Activity: Listen | 4 · 4001 Network Activity · 99 Other · 400199 | 4001 Network Activity: Traffic | No stated verdict: no `action_id`. `act` is the `activity_name`. | N7 |
| 11 | cef:88 | no `act` | 4001/7 = 400107 | Network Activity: Listen | 4 · 4001 Network Activity · 0 Unknown · 400100 | 4001 Network Activity: Traffic | No stated verdict: no `action_id`. | N7 |
| 12 | cisco_asa:83 | deny | 4001/6 = 400106 | Network Activity: Traffic | 4 · 4001 Network Activity · 5 Refuse · 400105 | 4001 Network Activity: Traffic | As CEF deny; OCSF's 106023 example is this line. | N6 |
| 13 | cisco_asa:85 | Built (302013 and alike) | 4001/7 = 400107 | Network Activity: Listen | 4 · 4001 Network Activity · 1 Open · 400101 | 4001 Network Activity: Traffic | A connection the firewall opened: `action_id` 1. | N7 |
| 14 | cisco_asa:85 | Teardown | 4001/7 = 400107 | Network Activity: Listen | 4 · 4001 Network Activity · 2 Close · 400102 | 4001 Network Activity: Reset | Close; 3 Reset when the line gives a reset as the reason. No `action_id`. | N7 |
| 15 | cisco_asa:85 | any other line, e.g. an admin command | 4001/7 = 400107 | Network Activity: Listen | 0 · 0 Base Event · 0 Unknown · 0 | 4001 Network Activity: Other | Not a verdict and often not traffic: no `action_id`. | N7 |
| 16 | cloudtrail:70 | ConsoleLogin, success or failure | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Already right; add `status_id`. See the failed-logon gap below. | A1 |
| 17 | cloudtrail:34 | Create/Put/Run/Add/Register* | 6003/1 = 600301 | API Activity: Create | 6 · 6003 API Activity · 1 Create · 600301 | - | Same meaning. | I1 |
| 18 | cloudtrail:35 | Describe/Get/List/Head* | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 2 Read · 600302 | - | Same meaning. | - |
| 19 | cloudtrail:36 | Update/Modify/Attach/Set* | 6003/3 = 600303 | API Activity: Update | 6 · 6003 API Activity · 3 Update · 600303 | - | Same meaning. | - |
| 20 | cloudtrail:37 | Delete/Terminate/Remove/Detach* | 6003/4 = 600304 | API Activity: Delete | 6 · 6003 API Activity · 4 Delete · 600304 | - | Same meaning. | - |
| 21 | cloudtrail:45 | any other eventName (default) | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 99 Other · 600399 | 6003 API Activity: Read | The parser does not know it is a read. 99 with `eventName` as `activity_name`; 0 when there is none. | - |
| 22 | db_audit:60 | select / query | 6005/1 = 600501 | Datastore Activity: Read | 6 · 6005 Datastore Activity · 4 Query · 600504 | 6005 Datastore Activity: Read | Query = filtered retrieval; Read = one record. Audit lines are statements. | D1 |
| 23 | db_audit:57 | insert / write | 6005/2 = 600502 | Datastore Activity: Update | 6 · 6005 Datastore Activity · 5 Write · 600505 | - | Write. 5 is what bank_db_priv_esc selects today (see D5). | D5 |
| 24 | db_audit:55 | update | 6005/3 = 600503 | Datastore Activity: Connect | 6 · 6005 Datastore Activity · 2 Update · 600502 | - | Update. | - |
| 25 | db_audit:52 | drop / delete | 6005/4 = 600504 | Datastore Activity: Query | 6 · 6005 Datastore Activity · 7 Delete · 600507 | - | Delete. | - |
| 26 | db_audit:47 | create user / grant / revoke / alter | 6005/5 = 600505 | Datastore Activity: Write | 6 · 6005 Datastore Activity · 99 Other · 600599 | 3007 User Management: Assign Privileges | No privilege activity in 6005. `activity_name` is the source's word (GRANT, REVOKE, ...); the rule selects `siem.operation_class: privilege`. | D5 |
| 27 | db_audit:85 | no keyword matched (default) | 6005/1 = 600501 | Datastore Activity: Read | 6 · 6005 Datastore Activity · 99 Other · 600599 | 6005 Datastore Activity: Query | 99 with the source's word; 0 when there is no operation. `siem.operation_class: unrecognised`. | D1 |
| 28 | dns_query:133 | query line | 4002/1 = 400201 | HTTP Activity: Connect | 4 · 4003 DNS Activity · 1 Query · 400301 | - | 4002 is HTTP Activity upstream. | N1 |
| 29 | generic_syslog:160 | any RFC 3164 line | 1002/1 = 100201 | Kernel Extension Activity: Load | 0 · 0 Base Event · 0 Unknown · 0 | 1007 Process Activity: Launch | The activity is unknown (0); 99 would need the source's own label, which a line lacks. Host name into `device` (`host` profile). | - |
| 30 | inventory_diff:67 | new device seen | 4001/1 = 400101 | Network Activity: Open | 5 · 5001 Device Inventory Info · 2 Collect · 500102 | 5019 Device Config State Change: Log | No connection was opened; this is a device collected by a sweep (source mismatch). | N0 |
| 31 | k8s_audit:38 | verb create | 6003/1 = 600301 | API Activity: Create | 6 · 6003 API Activity · 1 Create · 600301 | - | Same meaning. | I1 |
| 32 | k8s_audit:38 | get / list / watch | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 2 Read · 600302 | - | Same meaning. | - |
| 33 | k8s_audit:39 | update / patch | 6003/3 = 600303 | API Activity: Update | 6 · 6003 API Activity · 3 Update · 600303 | - | Same meaning. | - |
| 34 | k8s_audit:39 | delete / deletecollection | 6003/4 = 600304 | API Activity: Delete | 6 · 6003 API Activity · 4 Delete · 600304 | - | Same meaning. | - |
| 35 | linux_ssh:168 | Accepted password / publickey | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 36 | linux_ssh:190 | session closed | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 37 | linux_ssh:169 | Failed / Invalid user / PAM failure | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 1 Logon · 300201 | - | Upstream a failed logon is Logon with `status_id` 2; 4 is Service Ticket Request. | A4 |
| 38 | m365_audit:42 | New-/Add-/Enable- | 6003/1 = 600301 | API Activity: Create | 6 · 6003 API Activity · 1 Create · 600301 | - | Same meaning. | - |
| 39 | m365_audit:43 | Get-/Search- | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 2 Read · 600302 | - | Same meaning. | - |
| 40 | m365_audit:44 | Set-/Update-/Disable-, UpdateInboxRules | 6003/3 = 600303 | API Activity: Update | 6 · 6003 API Activity · 3 Update · 600303 | - | Same meaning. | - |
| 41 | m365_audit:45 | Remove- | 6003/4 = 600304 | API Activity: Delete | 6 · 6003 API Activity · 4 Delete · 600304 | - | Same meaning. | - |
| 42 | m365_audit:156 | any other Operation (default) | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 99 Other · 600399 | 6003 API Activity: Read | As cloudtrail default. | - |
| 43 | m365_audit:151 | UserLoggedIn | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 44 | m365_audit:151 | UserLoginFailed | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 1 Logon · 300201 | - | Upstream a failed logon is Logon with `status_id` 2; 4 is Service Ticket Request. | A4 |
| 45 | mail_gateway:106 | outbound | 4009/1 = 400901 | Email Activity: Send | 4 · 4009 Email Activity · 1 Send · 400901 | - | Same meaning. | - |
| 46 | mail_gateway:106 | inbound | 4009/2 = 400902 | Email Activity: Receive | 4 · 4009 Email Activity · 2 Receive · 400902 | - | Same meaning. | E2 |
| 47 | mcp_agent:447 | delete keywords, `rm` token | 6003/4 = 600304 | API Activity: Delete | 6 · 6003 API Activity · 4 Delete · 600304 | - | Same meaning. | I0 |
| 48 | mcp_agent:452 | update keywords | 6003/3 = 600303 | API Activity: Update | 6 · 6003 API Activity · 3 Update · 600303 | - | Same meaning. | I0 |
| 49 | mcp_agent:455 | write keywords and tokens | 6003/1 = 600301 | API Activity: Create | 6 · 6003 API Activity · 1 Create · 600301 | - | Same meaning. | I0 |
| 50 | mcp_agent:459 | any other tool (default) | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 99 Other · 600399 | 6003 API Activity: Read | A tool call with an unknown effect is not a proven read. | I0 |
| 51 | modbus_anomaly:191 | every frame | 4001/6 = 400106 | Network Activity: Traffic | 4 · 4001 Network Activity · 6 Traffic · 400106 | - | Traffic. | N6, N9 |
| 52 | n8n_audit:88 | user.login | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Already right; add `status_id`. | A1 |
| 53 | n8n_audit:88 | user.logout | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 54 | n8n_audit:41 | *.created / *.activated | 6003/1 = 600301 | API Activity: Create | 6 · 6003 API Activity · 1 Create · 600301 | - | Same meaning. | I1 |
| 55 | n8n_audit:43 | *.read / *.viewed | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 2 Read · 600302 | - | Same meaning. | - |
| 56 | n8n_audit:45 | *.updated / *.accessed | 6003/3 = 600303 | API Activity: Update | 6 · 6003 API Activity · 3 Update · 600303 | - | Same meaning. | - |
| 57 | n8n_audit:47 | *.deleted | 6003/4 = 600304 | API Activity: Delete | 6 · 6003 API Activity · 4 Delete · 600304 | - | Same meaning. | - |
| 58 | n8n_audit:113 | any other verb (default) | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 99 Other · 600399 | 6003 API Activity: Read | As cloudtrail default. | - |
| 59 | opcua_audit:108 | session create / activate | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Already right; add `status_id`. | A1 |
| 60 | opcua_audit:106 | session close | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 61 | opcua_audit:108 | certificate audit events (4 types) | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 99 Other · 300299 | 3002 Authentication: Logon | A certificate check is not a logon request. | A1 |
| 62 | opcua_audit:141 | write / update-state | 6003/3 = 600303 | API Activity: Update | 6 · 6003 API Activity · 3 Update · 600303 | - | Same meaning. | I3 |
| 63 | opcua_audit:141 | method call | 6003/1 = 600301 | API Activity: Create | 6 · 6003 API Activity · 99 Other · 600399 | 6003 API Activity: Update | Create means a resource was created (source mismatch). | - |
| 64 | ruggedcom_ros:287 | logon (password, public key) | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 65 | ruggedcom_ros:281 | failed logon | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 1 Logon · 300201 | - | Upstream a failed logon is Logon with `status_id` 2; 4 is Service Ticket Request. | A4 |
| 66 | ruggedcom_ros:299 | logoff, timeout | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 67 | ruggedcom_ros:309 | level password modified | 3003/3 = 300303 | Authorize Session: Assign Roles | 3 · 3007 User Management · 8 Password Change · 300708 | 3007 User Management: Password Reset | The line names who changed it, not whether it was their own. | - |
| 68 | ruggedcom_ros:316 | account removed | 3003/4 = 300304 | Authorize Session: no such activity | 3 · 3007 User Management · 3 Delete · 300703 | - | Delete. | C14 |
| 69 | siemens_netsyslog:114 | logon, incl. default user (network, local) | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 70 | siemens_netsyslog:123 | failed logon | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 1 Logon · 300201 | - | Upstream a failed logon is Logon with `status_id` 2; 4 is Service Ticket Request. | A4 |
| 71 | siemens_netsyslog:126 | logoff | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 72 | siemens_netsyslog:342 | firewall ACCEPT | 4001/7 = 400107 | Network Activity: Listen | 4 · 4001 Network Activity · 6 Traffic · 400106 | 4001 Network Activity: Open | Stated accept: `action_id` 1, `disposition_id` 1. | N7 |
| 73 | siemens_netsyslog:342 | firewall drop / reject | 4001/6 = 400106 | Network Activity: Traffic | 4 · 4001 Network Activity · 5 Refuse · 400105 | 4001 Network Activity: Traffic | As CEF deny. | N6 |
| 74 | siemens_netsyslog:139 | changed own password | 3003/3 = 300303 | Authorize Session: Assign Roles | 3 · 3007 User Management · 8 Password Change · 300708 | - | Password Change. | - |
| 75 | siemens_netsyslog:142 | changed another user's password | 3003/3 = 300303 | Authorize Session: Assign Roles | 3 · 3007 User Management · 9 Password Reset · 300709 | 3007 User Management: Password Change | Set by someone else: Password Reset. | - |
| 76 | siemens_netsyslog:145 | account created | 3003/1 = 300301 | Authorize Session: Assign Privileges | 3 · 3007 User Management · 1 Create · 300701 | - | As 4720. | C14 |
| 77 | siemens_netsyslog:148 | account deleted | 3003/4 = 300304 | Authorize Session: no such activity | 3 · 3007 User Management · 3 Delete · 300703 | - | As 4726. | C14 |
| 78 | siemens_netsyslog:352 | RUGGEDCOM OS failed logon | 3002/4 = 300204 | Authentication: Service Ticket Request | 3 · 3002 Authentication · 1 Logon · 300201 | - | Upstream a failed logon is Logon with `status_id` 2; 4 is Service Ticket Request. | A4 |
| 79 | siemens_netsyslog:360 | RUGGEDCOM OS session started | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 80 | siemens_netsyslog:360 | RUGGEDCOM OS session stopped | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 81 | siemens_netsyslog:367 | RUGGEDCOM OS: another user's password set | 3003/3 = 300303 | Authorize Session: Assign Roles | 3 · 3007 User Management · 9 Password Reset · 300709 | 3007 User Management: Password Change | Password Reset. | - |
| 82 | suricata_eve:167 | dns request | 4002/1 = 400201 | HTTP Activity: Connect | 4 · 4003 DNS Activity · 1 Query · 400301 | - | As above. | N1 |
| 83 | suricata_eve:167 | dns response | 4002/2 = 400202 | HTTP Activity: Delete | 4 · 4003 DNS Activity · 2 Response · 400302 | - | As above. | - |
| 84 | suricata_eve:133 | alert | 4001/99 = 400199 | Network Activity: Other | 4 · 4001 Network Activity · 99 Other · 400199 | 2004 Detection Finding: Create | Valid today. A finding is the truer class but D6 kept findings out of S6b. | N9 |
| 85 | suricata_eve:146 | flow | 4001/2 = 400102 | Network Activity: Close | 4 · 4001 Network Activity · 2 Close · 400102 | - | Same meaning. | N2 |
| 86 | suricata_eve:190 | modbus | 4001/99 = 400199 | Network Activity: Other | 4 · 4001 Network Activity · 99 Other · 400199 | 4001 Network Activity: Traffic | Valid today. | N9 |
| 87 | suricata_eve:208 | dnp3 | 4001/99 = 400199 | Network Activity: Other | 4 · 4001 Network Activity · 99 Other · 400199 | 4001 Network Activity: Traffic | Valid today. | N9 |
| 88 | sysmon:160 | EID 1 process created | 1002/1 = 100201 | Kernel Extension Activity: Load | 1 · 1007 Process Activity · 1 Launch · 100701 | - | As 4688. | P1 |
| 89 | sysmon:161 | EID 3 network connection | 4001/7 = 400107 | Network Activity: Listen | 4 · 4001 Network Activity · 1 Open · 400101 | 4001 Network Activity: Traffic | 7 is Listen upstream. An established connection: Open. Sysmon states no verdict, so no `action_id`; common_beaconing must select it by source (notes). | N7 |
| 90 | sysmon:162 | EID 5 process terminated | 1002/3 = 100203 | Kernel Extension Activity: no such activity | 1 · 1007 Process Activity · 2 Terminate · 100702 | - | Terminate. | - |
| 91 | sysmon:163 | EID 10 process access | 1002/5 = 100205 | Kernel Extension Activity: no such activity | 1 · 1007 Process Activity · 3 Open · 100703 | - | Open = obtain a handle to a process. | P5 |
| 92 | sysmon:164 | EID 11 file created | 1001/1 = 100101 | File System Activity: Create | 1 · 1001 File System Activity · 1 Create · 100101 | - | Same meaning. | - |
| 93 | vmware_vsphere:52 | delete / destroy / remove / undeploy | 6003/4 = 600304 | API Activity: Delete | 6 · 6003 API Activity · 4 Delete · 600304 | - | Same meaning. | I4 |
| 94 | vmware_vsphere:57 | create / deploy | 6003/1 = 600301 | API Activity: Create | 6 · 6003 API Activity · 1 Create · 600301 | - | Same meaning. | - |
| 95 | vmware_vsphere:60 | update / reconfig | 6003/3 = 600303 | API Activity: Update | 6 · 6003 API Activity · 3 Update · 600303 | - | Same meaning. | - |
| 96 | vmware_vsphere:63 | read / get | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 2 Read · 600302 | - | Same meaning. | - |
| 97 | vmware_vsphere:87 | any other operation (default) | 6003/2 = 600302 | API Activity: Read | 6 · 6003 API Activity · 99 Other · 600399 | 6003 API Activity: Read | As cloudtrail default. | - |
| 98 | windows_eventlog:84 | 4624 logon | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | - | Same meaning. | A1 |
| 99 | windows_eventlog:85 | 4634 / 4647 logoff | 3002/2 = 300202 | Authentication: Logoff | 3 · 3002 Authentication · 2 Logoff · 300202 | - | Same meaning. | - |
| 100 | windows_eventlog:90 | 4648 explicit-credential logon | 3002/1 = 300201 | Authentication: Logon | 3 · 3002 Authentication · 1 Logon · 300201 | 3002 Authentication: Account Switch | A logon request; Account Switch fits runas but not scheduled tasks or `net use`. | A1 |
| 101 | windows_eventlog:91 | 4688 process created | 1002/1 = 100201 | Kernel Extension Activity: Load | 1 · 1007 Process Activity · 1 Launch · 100701 | - | 1002 is Kernel Extension upstream. | P1 |
| 102 | windows_eventlog:94 | 4689 process exited | 1002/3 = 100203 | Kernel Extension Activity: no such activity | 1 · 1007 Process Activity · 2 Terminate · 100702 | - | Terminate. Ends the id shared with service install. | - |
| 103 | windows_eventlog:95 | 4672 special privileges at logon | 1002/2 = 100202 | Kernel Extension Activity: Unload | 3 · 3003 Authorize Session · 1 Assign Privileges · 300301 | - | Authorize Session is exactly this. Needs `privileges`, `groups` or `iam_roles`; the parser stores none. | P2 |
| 104 | windows_eventlog:98 | 4697 / 7045 service installed | 1002/3 = 100203 | Kernel Extension Activity: no such activity | 1 · 201004 Windows Service Activity · 1 Create · 20100401 | 1007 Process Activity: Other | The only class for services; needs the `win` extension; path into `win_service.cmd_line`; category and `actor` in the notes. | P3 |
| 105 | windows_eventlog:100 | 1102 / 104 audit log cleared | 1002/4 = 100204 | Kernel Extension Activity: no such activity | 1 · 1008 Event Log Activity · 1 Clear · 100801 | - | Event Log Activity: Clear. Needs one of `log_name`, `log_provider`, `log_type`, `file`. | P4 |
| 106 | windows_eventlog:106 | 4104 / 4103 / 800 PowerShell | 1002/6 = 100206 | Kernel Extension Activity: no such activity | 1 · 1009 Script Activity · 1 Execute · 100901 | - | Script Activity; needs `script`, `device`, `actor`. | P6 |
| 107 | windows_eventlog:105 | 5136 directory object modified | 3003/6 = 300306 | Authorize Session: no such activity | 3 · 3004 Entity Management · 3 Update · 300403 | 3007 User Management: Update | The object need not be a user (GPO, computer). `entity.type_id` from `unmapped.ds.object_class` (notes). | C6 |
| 108 | windows_eventlog:111 | 4720 account created | 3003/1 = 300301 | Authorize Session: Assign Privileges | 3 · 3007 User Management · 1 Create · 300701 | - | 3001 is deprecated; 3007 is its home for users. | C14 |
| 109 | windows_eventlog:112 | 4722 account enabled | 3003/2 = 300302 | Authorize Session: Assign Groups | 3 · 3007 User Management · 4 Enable · 300704 | - | Enable is 4 in 3007. | - |
| 110 | windows_eventlog:113 | 4726 account deleted | 3003/4 = 300304 | Authorize Session: no such activity | 3 · 3007 User Management · 3 Delete · 300703 | - | Delete is 3 in 3007. | C14 |
| 111 | windows_eventlog:114 | 4728 / 4732 member added to group | 3003/5 = 300305 | Authorize Session: no such activity | 3 · 3006 Group Management · 3 Add User · 300603 | 3007 User Management: Assign Privileges | Group Management: Add User states what happened; needs `group`. 3007 Assign Privileges states the effect. | C5 |
| 112 | zeek_json:146 | conn.log | 4001/2 = 400102 | Network Activity: Close | 4 · 4001 Network Activity · 2 Close · 400102 | - | Same meaning. | N2 |
| 113 | zeek_json:158 | dns.log | 4002/1 = 400201 | HTTP Activity: Connect | 4 · 4003 DNS Activity · 1 Query · 400301 | 4003 DNS Activity: Traffic | One row holds query and answers; Query keeps the DNS rules simple. | N1 |
| 114 | zeek_json:173 | notice.log | 4001/99 = 400199 | Network Activity: Other | 4 · 4001 Network Activity · 99 Other · 400199 | 2004 Detection Finding: Create | As Suricata alert. | N9 |
| 115 | zeek_json:189 | modbus.log | 4001/99 = 400199 | Network Activity: Other | 4 · 4001 Network Activity · 99 Other · 400199 | 4001 Network Activity: Traffic | Valid today. | N9 |

## What depends on the current values

### Rules and tools (the Deps column; rule files are in `contracts/rules/`)

| Key | Selected by |
|---|---|
| A1 | `activity_id: 1` on 3002: cloud_root_console_login.yml:17-18, common_impossible_travel.yml:42-43, common_lateral_movement.yml:19-20, common_lateral_movement_by_source.yml:36-37, ot_netdevice_default_credential_logon.yml:20-21, ot_new_engineering_connection.yml:25-26 |
| A4 | `3002/4`: common_bruteforce.yml:27-28, common_bruteforce_by_account.yml:49-50, common_bruteforce_sourceless.yml:32-33, common_credential_stuffing_sustained.yml:34-35, common_password_spray.yml:25-26, common_password_spray_by_source.yml:17-18, ot_netdevice_failed_logon_burst.yml:22-23 |
| P1 | `1002/1`: win_certutil_download.yml:21, win_event_log_cleared_cmdline.yml:21, win_local_account_created.yml:23, win_lsass_dump_cmdline.yml:23, win_office_spawns_shell.yml:18, win_powershell_encoded_command.yml:25, win_scheduled_task_created.yml:20, win_service_created_cmdline.yml:21, win_shadow_copy_deleted.yml:22 |
| P2 | common_after_hours_admin.yml:17-18; tools/detection_quality_eval.py:72-103 |
| P3 | win_service_installed_suspicious_path.yml:17-18 |
| P4 | win_audit_log_cleared.yml:15-16; eval/twin/storyline_win_credential_theft.py:215 |
| P5 | win_lsass_access_suspicious.yml:16-17 |
| P6 | win_powershell_suspicious_script.yml:17-18 |
| C5 | common_priv_grant.yml:15-16; tools/detection_quality_eval.py:112 |
| C6 | win_ad_sensitive_attribute_modified.yml:17-18; tools/detection_quality_eval.py:120 |
| C14 | common_rapid_account_lifecycle.yml:19-20 (`activity_id in [1,4]`; becomes [1,3]) |
| N0 | ot_new_device_on_segment.yml:29-30 |
| N1 | common_dns_exfil.yml:20-21, common_dns_tunnel_by_domain.yml:47-48 |
| N2 | common_large_outbound_flow.yml:30-36 |
| N6 | common_port_scan.yml:27-28, common_port_scan_by_target.yml:32-33, common_port_sweep.yml:17-18 (threshold 15 each) |
| N7 | common_beaconing.yml:28-29 |
| N9 | class 4001 only, no activity: common_ids_high_severity_alert.yml:30, common_refused_connection_scan.yml:23, ot_modbus_unauthorized_write.yml:43, ot_modbus_unauthorized_write_ticketed.yml:29, ot_write_unlisted_source.yml:41,46 |
| D1 | bank_mass_card_read.yml:29-30 |
| D5 | bank_db_priv_esc.yml:16-17 |
| I0 | class 6003 only: agent_*.yml (5 rules) |
| I1 | `6003/1`: n8n_new_webhook_exposed.yml:15-16, dc_privileged_container.yml:18-19 |
| I3 | ot_opcua_write_unauthorized_node.yml:61-62, ot_write_outside_maintenance.yml:20-21 |
| I4 | dc_mass_vm_delete.yml:19-20, dc_mass_vm_delete_by_source.yml:26-27 |
| E2 | email_macro_attachment_delivered.yml:16-17 |

### Everything else that reads a class or activity

| Where | Dependence |
|---|---|
| `contracts/ocsf-event.schema.json:41`, `:46` | `class_uid` and `category_uid` are closed enums. New classes and categories 0 and 5 must be added. |
| `contracts/ocsf-profile.json`, `contracts/ocsf-classes.md` | Declare every emitted pair; `tools/test_ocsf_profile.py` checks them. |
| `services/ws5-ai/classifier.py:13-21` | Maps class to a triage category. |
| `services/ws7-dashboard/app/src/views/Events.tsx:9-11` | Class labels. Has 1007, 3001 and 4003 but not 1001, 1002, 3003, 4002, 4009 or 6005, which events carry today: those show as numbers. |
| `eval/twin/oracle_derive.py:105-115` | Category to allowed class ids. |
| `tools/detection_quality_eval.py:72-150` | Hand-written events with the old ids. |
| `eval/llm_triage/labelled_cases.json` | Committed events with the old ids. `eval/llm_triage/build_labelled_set.py --check` rebuilds it in the gate (`run_all_tests.sh:922`), so a parser change fails until the file is rebuilt in the same PR. |
| `eval/llm_triage/context/context_cases.json` | The same, built by `build_context_cases.py`; its tests run at `run_all_tests.sh:658`. |
| `tools/validate_contract.py:158`, `services/ws2-normalization/parsers/base.py:194` | Both take `category_uid` as `class_uid // 1000`. Extension class 201004 is category 1. |
| `contracts/opensearch-mappings/events-*.json:13-16` | Integer fields only; no value is mapped. New ids need no mapping change. |
| `services/ws3-indexer/evidence_package.py:187` | Copies `class_uid` into evidence packages: stored packages keep old ids. |
| `services/ws4-detection/behavioral_baseline.py:124-127`, `:406` | Would persist learned `type_uid` sets. No rule in `contracts/rules/` uses a baseline (grep). |
| Stored events in OpenSearch | Keep old ids. D3 (decided): one release of dual-read, then reindex. |

## Required attributes of the proposed classes

Read from the export (profile attributes excluded). "One of" is a schema constraint. `measure_gaps.py` checks
required attributes but **not** these constraints, so its counts do not include them.

| Class | Required beyond time, metadata, severity and the ids | One of |
|---|---|---|
| 0 Base Event | - | - |
| 1001 File System Activity | device, actor, file | - |
| 1007 Process Activity | device, actor, process | - |
| 1008 Event Log Activity | - | file, log_name, log_provider, log_type, log_type_id |
| 1009 Script Activity | script, device, actor | - |
| 3002 Authentication | user | service, dst_endpoint |
| 3003 Authorize Session | user | privileges, groups, iam_roles |
| 3004 Entity Management | entity | - |
| 3006 Group Management | group | - |
| 3007 User Management | user | - |
| 4001 Network Activity | - | dst_endpoint, src_endpoint |
| 4003 DNS Activity | - | dst_endpoint, src_endpoint |
| 4009 Email Activity | direction_id, email | - |
| 5001 Device Inventory Info | device | - |
| 6003 API Activity | src_endpoint, actor, api | - |
| 6005 Datastore Activity | src_endpoint, actor | database, databucket, table |
| 201004 Windows Service Activity | device, actor, win_service | - |

## Notes on the choices

- **Failed logons (3002/4 to 1).** The six `A1` rules select activity 1, so they can then match failures.
  common_impossible_travel, both lateral-movement rules and ot_new_engineering_connection already require
  `status: Success`; cloud_root_console_login and ot_netdevice_default_credential_logon do not. The same PR must
  decide for each 3002 rule whether it wants a status selector.
- **A gap that exists today, being fixed separately.** `cloudtrail`, `n8n_audit` and `opcua_audit` already emit a
  failed logon as 3002/1 with `status: Failure` (checked on `891030c6`), so the seven `A4` rules do not count it.
  Branch `fix/failed-logon-sources` handles it; these rows are to be re-read after it merges.
- **Plain syslog, type 0.** Base Event defines no `src_endpoint`, so the host name moves to `device.hostname` (`host`
  profile, `device.type_id` 0). `services/ws9-resolver/resolver.py:173` reads `src_endpoint.hostname` and must read
  `device` in the same PR. `type_uid` 0 is falsy: `eval/twin/keyed_storyline_checks.py:101` treats it as missing, and
  `eval/twin/scenario.py:768`, `:799` print it as `-`. A console label for class 0 must not be added as it stands:
  `Events.tsx:20` looks up `e.class_uid ?? 0`, so events without a class would get it too.
- **5136 `entity.type_id`.** From `object_class` (`windows_eventlog.py:278`): user 2, group 3, computer 1,
  groupPolicyContainer 5, another class 99, none 0. `entity.name` is the object's distinguished name.
- **Firewall verdicts.** `action_id` and `disposition_id` belong to the `security_control` profile, which the event
  must then list. A line that states no verdict gets neither. Today every CEF `act` outside the deny list and every
  Cisco line that is not a deny falls into the accept branch (`cef.py:88`, `cisco_asa.py:81-85`), so
  `act=quarantine` or an admin command must not become "Allowed".
- **`common_beaconing` must not count less than today.** It selects 4001/7, so it counts every firewall line that is
  not a deny, also those without a stated verdict (rows 10, 11 and 14). `action_id` 1 alone would lose them without a
  sign. The rule therefore gets a second selection, which the rule language can express today
  (`contracts/sigma-convention.md`). The second selection is class 4001, `action_id: {exists: false}` and
  `siem.source_type: {in: [cef, cisco_asa, siemens_netsyslog]}`. Without the source, Modbus, Zeek, Suricata and Sysmon
  events could slip in. Only row 15 leaves the rule, on purpose, including any traffic report among those lines. The PR
  proves all of this with tests.
- **Rules that move with the firewall change, same PR.** The three port-scan rules (threshold 15) select 4001/6, the
  number accepts move to, so 16 allowed connections could raise them. They move to 4001/5; Modbus frames, 4001/6
  today and after, then stop counting. `common_beaconing` selects 4001/7: it moves to `action_id` 1, plus Sysmon's
  4001/1, which has no `action_id`.
- **`db_audit`: one PR for parser and rules.** Writes move to 6005/5, which `bank_db_priv_esc` selects today, and
  privileged and unrecognised statements both end up at 99. So `activity_name` carries the source's own word, as 99
  requires, and the parser sets `siem.operation_class` (`privilege` or `unrecognised`) in our own namespace, declared
  in the `fengarde` extension and `contracts/ocsf-event.schema.json`. `bank_db_priv_esc` selects class 6005 and
  `siem.operation_class: privilege`.
- **A separate finding, fixed since (roadmap D16).** The keyword `alter` included `ALTER TABLE`, which raised the
  critical privilege rule. A plain change of structure that the parser reads in full is now 6005/3, or 6005/4 for a
  dropped column; row 26's `alter` covers the rest. The rebuild must keep that reading.
- **Choice 4, A against B.** B is truer: `create user` to 3007/1, `grant` / `revoke` to 3007/14 and /15, `alter table`
  to 6005/2. But 3007 requires the affected `user`, the parser reads one `operation` keyword and no target account, a
  grant to a role is not a user event, and the critical rule would have to span several classes. A now.
- **Choice 5 and `bank_mass_card_read`.** Unrecognised statements are 6005/1 today, so they count towards its 20 reads
  in 5 minutes. Keep them: the rule selects 6005/4 (Query), 6005/1 (Read) or
  `siem.operation_class: unrecognised`, which covers both 99 and 0.
- **99 needs a name, and our gate must check it.** Every 99 row sets `activity_name` to the source's label.
- **Service install.** `actor` is required and needs one of its parts. A 4697 record has the Subject user. A positional
  7045 record names no one (its fifth insert is the service's own account, not the installer), and the parser reads
  no header SID: fill `actor.user.uid` from the event's UserID when the shipper forwards it, else `actor.app_name`
  "Service Control Manager", which says who reported it, not who asked. The service path goes into
  `win_service.cmd_line`. `parsers/base.py:194` computes `category_uid` as `class_uid // 1000` and
  `tools/validate_contract.py:158` enforces it; 201004 gives 201, upstream says 1. Choice 6A changes both, and the two
  enums in `contracts/ocsf-event.schema.json`.
- **Reused numbers (D3).** Dual-read by number alone cannot work where a number changes meaning: 300301, 400101, 400106, 600502, 600504, 600505. Those
  rules must tell old from new events by the mapping version (proposal, WP2). 3002/1 (300201) also widens to take in
  failures.
- **Order: 4672 and the account classes.** 4672 moves to 3003/1, the number `common_rapid_account_lifecycle` reads as
  "account created". Move the account events to 3007 (with that rule) first, or in the same PR. A normal 4672 record
  has no target account, so the rule would not count it (`services/ws4-detection/engine.py:1073-1083`), but that
  rests on the record's content, not on the rule.
- **Console labels.** The console's event view shows a class by its label, or by its number if it has none, and does not
  show `action_id`. Every parser PR that brings in a new class adds its label there in the same PR.
- **Two stale statements found while reading the parsers, not fixed here.** `contracts/ocsf-classes.md` says 3003/3 is
  "reserved: no parser emits it" and `ocsf-profile.json` has no such activity, but `siemens_netsyslog` and
  `ruggedcom_ros` emit it. `ocsf-profile.json` `emitted_by` for 3002 and 3003 also omits these two parsers.
  `tools/test_ocsf_profile.py` cannot see it: its corpus holds one sample of each.

## What the measured corpus does not exercise

These pairs are in the table because the code emits them, but the corpus behind the gap measurement has no event
with them, so the measurement says nothing about them: `active_directory` 3002/2, `active_directory` 3002/3, `cef` 4001/6, `cef` 4001/7, `cisco_asa` 4001/7, `db_audit` 6005/2, `k8s_audit` 6003/2, `k8s_audit` 6003/3, `k8s_audit` 6003/4, `linux_ssh` 3002/2, `m365_audit` 3002/1, `m365_audit` 3002/4, `m365_audit` 6003/2, `m365_audit` 6003/3, `m365_audit` 6003/4, `mail_gateway` 4009/1, `mcp_agent` 6003/1, `mcp_agent` 6003/3, `mcp_agent` 6003/4, `n8n_audit` 3002/1, `n8n_audit` 3002/2, `n8n_audit` 6003/2, `n8n_audit` 6003/3, `n8n_audit` 6003/4, `opcua_audit` 3002/2, `opcua_audit` 6003/1, `ruggedcom_ros` 3002/1, `ruggedcom_ros` 3002/2, `ruggedcom_ros` 3003/3, `ruggedcom_ros` 3003/4, `siemens_netsyslog` 3002/1, `siemens_netsyslog` 3002/2, `siemens_netsyslog` 3003/1, `siemens_netsyslog` 3003/3, `siemens_netsyslog` 3003/4, `siemens_netsyslog` 4001/6, `siemens_netsyslog` 4001/7, `suricata_eve` 4002/2, `sysmon` 1002/3, `vmware_vsphere` 6003/1, `vmware_vsphere` 6003/2, `vmware_vsphere` 6003/3, `windows_eventlog` 1002/1, `windows_eventlog` 3002/2, `windows_eventlog` 3003/2.
Rows that share a pair with a covered row (another event kind of the same source) are not listed.
