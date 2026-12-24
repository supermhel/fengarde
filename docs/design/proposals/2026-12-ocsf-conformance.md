# Proposal: S6b, from the FENGARDE mapping to strict OCSF 1.10.0

**Status: Accepted plan. WP1 and WP4 are built (section 2.7); the rebuild of the events, WP2 to WP5, has not started
(after the next release, owner 2026-12-23).** The owner decided D1-D6 on 2026-12-04, taking every
recommendation (section 8). This is a design record. Nothing in `services/`, `contracts/`,
`eval/` or the console changes because of it. The build starts from S6 (#270).
Each work package in section 5 becomes its own PR.

**How to read the claims.** Code facts cite `origin/main` `c77b5fb2`. Gap numbers come from
`docs/design/proposals/2026-12-ocsf-conformance/measure_gaps.py`, run on 2026-12-04. Its output is committed next to this file
as `gap-measurement.json`. Facts about OCSF come from the official schema server for 1.10.0. The export I measured
against is pinned by sha256 (section 4.3). Anything I did not run or open is marked **[UNVERIFIED]**.

**Owner rule this follows (2026-12-02):** "claim exactly, build boldly". S6 labels the level FENGARDE is at today
(the events name OCSF 1.10.0, with the class and activity deviations listed, but do not validate against it). This plan is the path to the stronger label, and it says what has to be true
before that label may be used.

## 1. What "full conformance" means for OCSF 1.10.0

OCSF does not define a single certification. Its schema defines classes, objects, attribute requirement levels
(`required`, `recommended`, `optional`), enums, profiles and extensions. The official server validates an event
against them (section 4.1). This plan uses four levels, so each one can be claimed separately:

| Level | Meaning | Where FENGARDE is |
|---|---|---|
| L0 | `metadata.version` names an old release, deviations not written down | `main` before S6 (`1.1.0`) |
| L1 | Version bumped; the caption deviations from upstream meaning are listed and machine-checked, and the per-source mismatches (`source_mismatches`) are listed by hand | S6, #270 |
| L2 | **Structurally valid**: every emitted event passes strict validation against the pinned official 1.10.0 schema | not started, this plan |
| L3 | **Semantically conformant**: L2, plus every class and activity id is used with its upstream meaning (S6's deviation set and its per-source mismatch list, `source_mismatches`, are both empty) | not started, this plan |

**"Full conformance" in this plan means L3.** L2 alone is not enough. A structural validator accepts
`3002 / activity 4` ("Service Ticket Request" upstream) on an event that FENGARDE means as "logon failure", because the
id is in the enum. Only S6's caption check sees that kind of deviation (section 3.4).

### 1.1 What L2 checks, concretely

For each emitted event, against the class it should be in:

- **Required attributes present**: at the top level, and inside every object that is present (for example
  `connection_info.direction_id` once `connection_info` is emitted).
- **No undefined attributes.** A key the class or object does not define is an error. FENGARDE-specific data has to
  live either in `unmapped` (an optional `object` attribute every class has) or in a declared extension (1.3).
- **Enums.** Every integer `*_id` value is in the attribute's enum.
- **Classification consistency**: `type_uid = class_uid * 100 + activity_id`, and `category_uid` matches the class.
- **Types.** Each value fits its base type: string, integer, float, boolean or object.
- **Profiles.** A profile attribute may appear only if the event lists that profile in `metadata.profiles`. A listed
  profile's required attributes must be present.

**Recommended attributes are not part of conformance.** OCSF marks them recommended, not required. This plan reports
their coverage and ratchets it upward (WP6). They do not decide L2 or L3.

### 1.2 OCSF profiles

An OCSF profile is a schema-defined set of attributes that a class can opt into. The 1.10.0 export lists 16:
`trace, host, datetime, cloud, container, data_classification, load_balancer, osint, physical_site, network_proxy,
record_integrity, security_control, incident, ai_operation, linux/linux_users, macos/macos_users`.
No FENGARDE parser lists a profile today. One measured consequence: Sysmon network events (4001) carry `actor`, which
in Network Activity belongs only to the `host` profile. That affects 113 events.

### 1.3 "FENGARDE mapping" (S6) versus an OCSF extension

These are different things. S6 first called its list a "FENGARDE profile", a name that collides with OCSF
profiles; #270 renamed it the FENGARDE mapping (the file keeps its historical name):

- **S6's FENGARDE mapping** is a FENGARDE document (`contracts/ocsf-profile.json` and sections of
  `contracts/ocsf-classes.md`). It lists where FENGARDE's meaning differs from upstream, per id and per source
  (`source_mismatches`). It is **not** an OCSF profile in the schema sense. At L3 both lists are empty.
- **An OCSF extension** is the schema's own mechanism for vendor attributes and classes. The 1.10.0 export ships three
  (`linux` uid 1, `win` uid 2, `macos` uid 3). Their attributes are patched onto existing objects and classes. For
  example, the `win` extension adds attributes to `process` and adds classes such as `win/windows_service_activity`
  (201004). An event declares the extensions it uses in `metadata.extensions`, which is an attribute of `metadata` in
  1.10.0.

FENGARDE's own data lives in the top-level `siem` object on every event (1243 of 1243). That object holds tenant,
sector, `ingest_id`, `trace_id`, `key_scope` and the ADR-012 sender binding. Fifteen rules reference `siem.*` (mostly
`siem.source_type` and `siem.sector`), and ws4 reads `siem.key_scope` for ADR-012 keys. Under
strict validation, `siem` is an undefined attribute. There were two options; the owner picked (A) (D1, decided by the owner 2026-12-04):

- **(A) A `fengarde` OCSF extension.** It defines `siem` and its sub-attributes. Events list it in
  `metadata.extensions`, and the validator compiles the schema with the extension. Rules and consumers keep reading
  `siem.*`. **Decided (owner, 2026-12-04).**
- **(B) Move `siem` into `unmapped`.** This is valid without an extension, but every rule, ws4 key-scope read and
  consumer that reads `siem.*` changes path. Also, the 1.10.0 schema describes `unmapped` as a container for
  source-specific attributes that do not map to any defined OCSF attribute, and warns that consumers should not rely
  on a stable structure there. That is the wrong signal for fields FENGARDE defines on purpose and consumers depend on.

How an extension gets a uid that won't clash with others is **[UNVERIFIED]**. WP0 checks it in the ocsf-schema
contribution docs before any code.

## 2. Measured gap (2026-12-04)

### 2.1 Method

- **Corpus.** The one S6's contract test used on 2026-12-04, at `c77b5fb2`: the ws2 mock samples, every twin
  storyline's raw records at seed 7, and one `generic_syslog` line. That is **1243 events from 21 parsers in 9
  classes**. S6's test now runs 23 sources and 1245 events.
- **Not in this measurement:** `siemens_netsyslog` (added 2026-12-08) and `ruggedcom_ros` (added 2026-12-15)
  came after it, so none of the numbers in sections 2.1-2.4 covers them, nor windows 4689 (added 2026-12-09, see
  section 2.5). These numbers are dated 2026-12-04 and cover 21 sources; section 2.6 has the 2026-12-23 re-measure.
- **Parsing.** Each event is parsed directly by its registered parser (no bus, no ws2 enrichment).
- **Target class.** Each event is checked against its target class. That is the upstream class with the same uid,
  except for FENGARDE's three deviating classes, which are checked against the upstream home S6 names: 1002 → 1007
  Process Activity, 3003 → 3007 User Management (3001 Account Change is deprecated since 1.9.0 in favour of 3007), and
  4002 → 4003 DNS Activity.
- **Approximation.** For 1002, checking against 1007 alone is an approximation. Section 5 shows that 1002 really
  splits into five upstream classes.
- **Checks.** Section 1.1, implemented in `measure_gaps.py` (standard library only, about 250 lines).
- **Not measured:**
  - nested recommended attributes;
  - caption meaning (that is S6's test);
  - fields ws2 enrichment adds later in the pipeline;
  - ws4 alert and incident documents, which are not OCSF events today (D6: out of S6b).

### 2.2 Headline

**0 of 1243 events pass strict validation at L2.** Recommended attributes are ignored for this number. Events
affected, by kind of problem:

| Problem kind | Events affected (of 1243) | What causes it |
|---|---:|---|
| `unknown_attribute` | 1243 | `siem` (all), `metadata.original_format` (all), `metadata.schema_version` (all), `src_endpoint` on 1001 / 1007 |
| `required_missing` | 969 | per class, table 2.4 |
| `class_mismatch` | 528 | 1002 (111), 3003 (15), 4002 (402) |
| `enum_violation` | 528 | the same 528: `class_uid` itself is outside the target class; plus `activity_id=6` on 10 Windows script events |
| `type_uid_mismatch` | 528 | follows from the class move |
| `profile_undeclared` | 113 | Sysmon 4001 `actor` (`host` profile) |
| `recommended_missing` | 1243 | `status_id`, `timezone_offset` and `observables` on every event; class-specific ones in table 2.4 |

No `type_mismatch` was found. Every value FENGARDE emits fits its base type.

The three base-event problems (`siem`, `metadata.original_format`, `metadata.schema_version`) affect every event. One
work package (WP2) fixes them for every parser at once.

### 2.3 Per parser

| Parser | Events | Classes emitted | Strict-clean | Required attribute missing (events) | Class move (events) | Other |
|---|---:|---|---:|---|---:|---|
| `active_directory` | 100 | 3002 (100) | 0 | `user` 100 | - | - |
| `cef` | 12 | 3002 (12) | 0 | `user` 12 | - | - |
| `cisco_asa` | 71 | 4001 (71) | 0 | none | - | - |
| `cloudtrail` | 55 | 6003 (43), 3002 (12) | 0 | `api` 43; `user` 12 | - | - |
| `db_audit` | 29 | 6005 (29) | 0 | none | - | - |
| `dns_query` | 52 | 4002 (52) | 0 | none | 52 | - |
| `generic_syslog` | 1 | 1002 (1) | 0 | `device` 1; `process` 1 | 1 | - |
| `inventory_diff` | 1 | 4001 (1) | 0 | none | - | - |
| `k8s_audit` | 2 | 6003 (2) | 0 | `api` 2 | - | - |
| `linux_ssh` | 26 | 3002 (26) | 0 | `user` 26 | - | - |
| `m365_audit` | 1 | 6003 (1) | 0 | none | - | - |
| `mail_gateway` | 1 | 4009 (1) | 0 | `direction_id` 1 | - | - |
| `mcp_agent` | 65 | 6003 (65) | 0 | `api.request.uid` 65 | - | - |
| `modbus_anomaly` | 4 | 4001 (4) | 0 | none | - | - |
| `n8n_audit` | 1 | 6003 (1) | 0 | none | - | - |
| `opcua_audit` | 7 | 3002 (5), 6003 (2) | 0 | `user` 5 | - | - |
| `suricata_eve` | 136 | 4002 (87), 4001 (49) | 0 | `connection_info.direction_id` 136 | 87 | - |
| `sysmon` | 256 | 4001 (113), 1002 (87), 1001 (56) | 0 | `device` 143; `process` 87; `file` 56 | 87 | `actor` without `host` profile 113 |
| `vmware_vsphere` | 18 | 6003 (18) | 0 | `api` 18 | - | - |
| `windows_eventlog` | 83 | 3002 (45), 1002 (23), 3003 (15) | 0 | `user` 60; `device` 23; `process` 23 | 38 | `activity_id=6` not in 1007, 10 |
| `zeek_json` | 322 | 4002 (263), 4001 (59) | 0 | `connection_info.direction_id` 322 | 263 | - |

"none" in the required column does not make a parser clean. It still fails the three base-event problems, which every
row has.

### 2.4 Per class

| Emitted class | Checked against | Events | Parsers | Required attribute missing (events) | Class move | Recommended missing on every event (beyond `status_id`, `timezone_offset`, `observables`) |
|---|---|---:|---|---|---:|---|
| 1001 | 1001 File System Activity | 56 | sysmon | `device` 56; `file` 56 | - | `component`, `create_mask`, `file_diff`, `file_result`, `status_code`, `status_detail` |
| 1002 | 1007 Process Activity | 111 | sysmon, windows_eventlog, generic_syslog | `device` 111; `process` 111 | 111 | `exit_code`, `injection_type(_id)`, `launch_type(_id)`, `module`, `actual_permissions`, `requested_permissions`, `terminating_signal(_id)`, `status_code`, `status_detail` |
| 3002 | 3002 Authentication | 200 | active_directory, windows_eventlog, linux_ssh, cef, cloudtrail, opcua_audit | `user` 200 | - | `auth_protocol(_id)`, `logon_type(_id)`, `is_mfa`, `is_remote`, `service`, `session`, `certificate`, `account_switch_type(_id)`, `status_code`, `status_detail` |
| 3003 | 3007 User Management | 15 | windows_eventlog | `user` 15 | 15 | `updated_user`, `privileges`, `iam_roles`, `policies`, `resources`, `auth_factors`, `status_code`, `status_detail` |
| 4001 | 4001 Network Activity | 297 | sysmon, cisco_asa, zeek_json, suricata_eve, modbus_anomaly, inventory_diff | `connection_info.direction_id` 108 | - | `traffic`, `initiator_id`, `is_src_dst_assignment_known`, `proxy`, `url`, `status_code`, `status_detail` |
| 4002 | 4003 DNS Activity | 402 | zeek_json, suricata_eve, dns_query | `connection_info.direction_id` 350 | 402 | `query`, `answers`, `rcode(_id)`, `opcode_id`, `flag_ids`, `query_time`, `response_time`, `transaction_id`, `status`, `proxy`, `status_code`, `status_detail` |
| 4009 | 4009 Email Activity | 1 | mail_gateway | `direction_id` 1 | - | `from`, `to`, `smtp_hello`, `email_auth`, `message_trace_uid`, `protocol_name`, `command`, `dst_endpoint`, `status_code`, `status_detail` |
| 6003 | 6003 API Activity | 132 | mcp_agent, cloudtrail, vmware_vsphere, k8s_audit, opcua_audit, m365_audit, n8n_audit | `api.request.uid` 65; `api` 63 | - | `http_request`, `http_response`, `resources`, `status_code`, `status_detail` |
| 6005 | 6005 Datastore Activity | 29 | db_audit | none | - | `database`, `databucket`, `table`, `query_info`, `type_id`, `http_request`, `http_response`, `status_code`, `status_detail` |

Notable findings the table surfaces:

- **3002 `user` is missing on every authentication event** (200). FENGARDE puts the account in `actor.user`. Upstream,
  `user` is "the subject (user/role or account) to authenticate", and it is required. 41 rules read `actor.user`.
  D2, decided by the owner 2026-12-04: copy the account into `user` and keep `actor.user` while rules read it.
- **Sysmon 1001 events carry neither `file` nor `device`** (56). The file path sits in `unmapped.target_filename`,
  the host in `src_endpoint`, and `src_endpoint` is not an attribute of 1001 or 1007.
- **DNS events populate no `query`** (recommended). The queried name sits in `dst_endpoint.hostname`, and answers,
  rcode and qtype sit in `unmapped.dns`. A strict consumer sees DNS events with no query and no answers.
- **Network and DNS: `connection_info.direction_id`** is required once `connection_info` is present (458 events, Zeek
  and Suricata). This is a one-line mapping per parser.

The full counts, including every nested path, are in `gap-measurement.json`.

### 2.5 Where the 1002 / 3003 activities belong upstream

S6's mapping lists each FENGARDE activity and who emits it. The 1.10.0 export gives an upstream home for most of
them. 1002 is not one class upstream: it splits across five classes.

**Decided on 2026-12-23:** every home marked open or undecided here is settled in the
[WP0 table](2026-12-ocsf-conformance/wp0-mapping.md), which applies.

| FENGARDE pair | Meaning | Emitted by | Upstream home in 1.10.0 |
|---|---|---|---|
| 1002/1 | Launch | sysmon 1, windows 4688, generic_syslog (every line) | 1007/1 Launch; `generic_syslog` needs its own class decision (D5: settled in WP0 with a mapping table the owner reviews) |
| 1002/2 | Privilege Use | windows 4672 | 3003/1 Authorize Session: Assign Privileges |
| 1002/3 | Service Install / Terminate | windows 4697 / 7045; sysmon 5; windows 4689 (process terminated, added 2026-12-09 by S13, after the measurement) | `win/windows_service_activity` 201004/1 Create (needs the `win` extension); sysmon 5 and windows 4689 → 1007/2 Terminate |
| 1002/4 | Log Cleared | windows 1102 / 104 | 1008/1 Event Log Activity: Clear |
| 1002/5 | Process Access | sysmon 10 | 1007/3 Open |
| 1002/6 | Script | windows 4104 / 4103 / 800 | 1009/1 Script Activity: Execute |
| 3003/1, /2, /4 | Create, Enable, Delete | windows 4720 / 4722 / 4726 | 3007/1 Create, /4 Enable, /3 Delete |
| 3003/5 | Privilege Grant (group member added) | windows 4728 / 4732 | 3006/3 Group Management: Add User |
| 3003/6 | Directory Object Modified | windows 5136 | **open**: no exact upstream activity found; candidates 3004 Entity Management or 3007/2 Update (D5: settled in WP0 with a mapping table the owner reviews) |
| 4002/1, /2 | Query, Response | dns_query, suricata, zeek | 4003/1, /2 |
| 3002/4 | Failure | active_directory 4625 / 4771, cef, linux_ssh, m365_audit | 3002/1 Logon with `status_id` 2 Failure (S6 mapping note) |
| 4001/6, /7, 6005/1-5 | Caption deviations | (S6 mapping) | remap ids to the upstream captions; no class change |
| 6003/1 (per source) | OPC UA method call, captioned Create | opcua_audit | **open**: upstream Create means a resource was created; candidates 6003/99 Other or an OT-specific home (settled in WP0) |
| 4001/1 (per source) | New device seen on the network, captioned Open | inventory_diff | **open**: upstream Open means a connection was opened; candidates 5001 Device Inventory Info or 5019 Device Config State Change (settled in WP0) |

The last two rows are S6's `source_mismatches` (#270): the caption matches upstream, so the caption check cannot
see them, but the source means something else. They are added here after the review of #270 and were not part of
the 2026-12-04 measurement, which checks structure, not meaning. The candidate homes are **[UNVERIFIED]** against
the export.

An upstream quirk: the 1008 class's key is spelled `event_log_actvity` in the 1.10.0 export. A mapping table must use
the uid, not the name.

### 2.6 Re-measure, 2026-12-23

- **Commit:** `891030c6`. **Method:** the unchanged `measure_gaps.py`, same corpus rule as 2.1, against the same two
  pinned files (both sha256 matched; a local copy, nothing downloaded). Output:
  `2026-12-ocsf-conformance/gap-measurement-2026-12-23.json`. The 2026-12-04 file is unchanged.

| | 2026-12-04 (`c77b5fb2`) | 2026-12-23 (`891030c6`) |
|---|---:|---:|
| Events / sources | 1243 / 21 | 1245 / 23 |
| Strict-clean | 0 | 0 |
| `unknown_attribute` | 1243 | 1245 |
| `recommended_missing` | 1243 | 1245 |
| `required_missing` | 969 | 971 |
| `class_mismatch`, `enum_violation`, `type_uid_mismatch` (each) | 528 | 528 |
| `profile_undeclared` | 113 | 113 |

**What changed:** only the two new sources. `siemens_netsyslog` and `ruggedcom_ros` add one event each (3002); both
miss the required `user` and carry `siem`, `metadata.original_format` and `metadata.schema_version`. The 21 older
sources have identical per-source results, so table 2.3 still holds; in table 2.4 only 3002 grows (200 to 202).

Numbers per source (events affected; "move" counts `class_mismatch`, `enum_violation` and `type_uid_mismatch`):

| Source | Events | Strict-clean | `required_missing` | Move | `profile_undeclared` |
|---|---:|---:|---:|---:|---:|
| `active_directory` | 100 | 0 | 100 | 0 | 0 |
| `cef` | 12 | 0 | 12 | 0 | 0 |
| `cisco_asa` | 71 | 0 | 0 | 0 | 0 |
| `cloudtrail` | 55 | 0 | 55 | 0 | 0 |
| `db_audit` | 29 | 0 | 0 | 0 | 0 |
| `dns_query` | 52 | 0 | 0 | 52 | 0 |
| `generic_syslog` | 1 | 0 | 1 | 1 | 0 |
| `inventory_diff` | 1 | 0 | 0 | 0 | 0 |
| `k8s_audit` | 2 | 0 | 2 | 0 | 0 |
| `linux_ssh` | 26 | 0 | 26 | 0 | 0 |
| `m365_audit` | 1 | 0 | 0 | 0 | 0 |
| `mail_gateway` | 1 | 0 | 1 | 0 | 0 |
| `mcp_agent` | 65 | 0 | 65 | 0 | 0 |
| `modbus_anomaly` | 4 | 0 | 0 | 0 | 0 |
| `n8n_audit` | 1 | 0 | 0 | 0 | 0 |
| `opcua_audit` | 7 | 0 | 5 | 0 | 0 |
| `ruggedcom_ros` | 1 | 0 | 1 | 0 | 0 |
| `siemens_netsyslog` | 1 | 0 | 1 | 0 | 0 |
| `suricata_eve` | 136 | 0 | 136 | 87 | 0 |
| `sysmon` | 256 | 0 | 143 | 87 | 113 |
| `vmware_vsphere` | 18 | 0 | 18 | 0 | 0 |
| `windows_eventlog` | 83 | 0 | 83 | 38 | 0 |
| `zeek_json` | 322 | 0 | 322 | 263 | 0 |

**Limits.** The corpus has one event each for seven sources, and it has no event for many (source, class, activity)
pairs the parsers can emit (listed at the end of the WP0 table), among them windows 4689 and every Account Change
from `siemens_netsyslog` and `ruggedcom_ros`. The checker does not test the schema's "at least one of" constraints.

### 2.7 The strict test in count mode, 2026-12-24 (WP1, WP4)

- **Commit:** `d391b03b` plus the test, after an outside review of the first version.
  **Method:** `tools/test_ocsf_strict.py` over the same corpus, against the vendored subset. Errors are counted, not only affected
  events. The numbers per attribute are in `tools/ocsf_strict_counts.json`, and the gate fails when one rises.
- **Result: 0 of 1245 events pass; 8073 errors.** The first version counted 7579; the other 494 are the two activity
  columns, which it did not have. Nothing about the events changed: the unchanged `measure_gaps.py` still
  gives the 2026-12-23 results on this commit, attribute by attribute.

| Source | Events | Errors | `unknown_attribute` | `required_missing` | `enum_violation` | `class_mismatch` | `type_uid_mismatch` | `activity_mismatch` | `activity_ambiguous` | `constraint_failed` | `profile_undeclared` | `activity_name_missing` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `active_directory` | 100 | 599 | 300 | 100 | 0 | 0 | 0 | 99 | 0 | 100 | 0 | 0 |
| `cef` | 12 | 58 | 36 | 12 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| `cisco_asa` | 71 | 284 | 213 | 0 | 0 | 0 | 0 | 71 | 0 | 0 | 0 | 0 |
| `cloudtrail` | 55 | 263 | 165 | 55 | 0 | 0 | 0 | 0 | 31 | 12 | 0 | 0 |
| `db_audit` | 29 | 145 | 87 | 0 | 0 | 0 | 0 | 29 | 0 | 29 | 0 | 0 |
| `dns_query` | 52 | 364 | 156 | 0 | 104 | 52 | 52 | 0 | 0 | 0 | 0 | 0 |
| `generic_syslog` | 1 | 12 | 4 | 0 | 4 | 1 | 1 | 1 | 0 | 0 | 1 | 0 |
| `inventory_diff` | 1 | 11 | 4 | 1 | 3 | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `k8s_audit` | 2 | 8 | 6 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `linux_ssh` | 26 | 155 | 78 | 26 | 0 | 0 | 0 | 25 | 0 | 26 | 0 | 0 |
| `m365_audit` | 1 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mail_gateway` | 1 | 4 | 3 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mcp_agent` | 65 | 325 | 195 | 65 | 0 | 0 | 0 | 65 | 0 | 0 | 0 | 0 |
| `modbus_anomaly` | 4 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `n8n_audit` | 1 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `opcua_audit` | 7 | 36 | 21 | 5 | 0 | 0 | 0 | 0 | 5 | 5 | 0 | 0 |
| `ruggedcom_ros` | 1 | 5 | 3 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `siemens_netsyslog` | 1 | 5 | 3 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `suricata_eve` | 136 | 934 | 408 | 136 | 174 | 87 | 87 | 0 | 0 | 0 | 0 | 42 |
| `sysmon` | 256 | 1833 | 911 | 286 | 174 | 87 | 87 | 119 | 0 | 56 | 113 | 0 |
| `vmware_vsphere` | 18 | 72 | 54 | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `windows_eventlog` | 83 | 562 | 263 | 90 | 88 | 38 | 38 | 36 | 0 | 9 | 0 | 0 |
| `zeek_json` | 322 | 2380 | 966 | 322 | 526 | 263 | 263 | 0 | 0 | 0 | 0 | 40 |
| **all** | **1245** | **8073** | **3894** | **1121** | **1073** | **529** | **529** | **458** | **36** | **237** | **114** | **82** |

**Events affected, compared with 2026-12-23.** Every difference comes from the checker, none from the events:

| | 2026-12-23 | 2026-12-24 | Why |
|---|---:|---:|---|
| `unknown_attribute` | 1245 | 1245 | |
| `class_mismatch`, `enum_violation`, `type_uid_mismatch` (each) | 528 | 529 | the one `inventory_diff` event: the WP0 table puts it in 5001, `measure_gaps.py` left it in 4001 |
| `required_missing` | 971 | 964 | the WP0 classes require other attributes: 7 windows 1102 events (now 1008) miss none, `generic_syslog` (now Base Event) misses none, `inventory_diff` (now 5001) misses `device` |
| `profile_undeclared` | 113 | 114 | `generic_syslog`: in the Base Event `actor` belongs to the `host` profile |
| `constraint_failed` | not checked | 237 | new check, "at least one of": 3002 without `service` or `dst_endpoint` (143), Sysmon processes without an id (56), 6005 without a database (29), windows 1008 and 3003 (9) |
| `activity_name_missing` | not checked | 82 | new check (WP0 table): 4001/99 from `suricata_eve` (42) and `zeek_json` (40) without the source's own name |
| `activity_mismatch` | not checked | 458 | new check: the WP0 table gives the event another activity, for example 3002/4 that becomes 3002/1 |
| `activity_ambiguous` | not checked | 36 | new check: the table splits the pair and the event does not say which part it is: `cloudtrail` 6003/2 (31), `opcua_audit` 3002/1 (5) |

For the 38 `windows_eventlog` events in moving classes the class also differs from 2.3: 1002 goes to 1008, 1009, 3003 or
201004 and 3003 to 3004, 3006 or 3007, where `measure_gaps.py` used 1007 and 3007 for all. New checks without a hit
today: number ranges, text lengths, null in a required attribute, unknown profiles, `metadata.version`.

**`activity_id` 99.** The 82 events are recorded, not accepted. They need a name before zero-error mode (WP7); WP1
changes no parser. The gate fails when one more *corpus* event has 99 without a name, in any parser. It does not see an
event kind that has no event in the corpus: a parser can gain a new nameless 99 and stay green.

**What the gate sees, and what it does not.** It sees the 1245 corpus events. They cover 49 of the 94 (source, class,
activity) pairs of the WP0 table; for the other 45 nothing is checked, and each run lists them. The way to
close this is a corpus event for each pair, at the latest when WP5 moves its row; nothing enforces that yet. For the
pairs it sees:

- An event must have a pair that the table gives its source: today's, or the proposed one once its row is named in
  `MOVED_ROWS`. Any other pair is an error (`pair_not_in_table`), so DNS sent to 4001, or to 4003/6, turns the gate red.
- The record holds the number of events per pair. Events that leave a pair for one that their row does not give them turn
  the gate red, even when their errors fall: failed logons (3002/4) cannot become logoffs (3002/2).
- `--record` and `--guard` compare with the record on `main`, not with the file in the working tree. Every number above
  `main`'s needs an entry with a reason in `raised`, and that log only grows. The guard runs in the gate tier
  `eval-gates`, which has the history; until this is on `main` it has nothing to compare with. Whether a reason is a good
  one, the reviewer decides.
- Not seen: which events of a split pair move (`cloudtrail` 6003/2: reads stay, unknown actions become 99); two groups of
  the same size that swap places; an error traded for the same one in another event of the same parser.

**Cross-check with `ocsf-server`** (one run by hand in Docker, 2026-12-24, server commit `b573f347`): both validators
report the same errors, kind and path, on all 1793 cases: the 1245 events as emitted, the 529 moving events in their WP0
class, 18 planted faults, and one malformed address that both accept. The same holds with the full official export in
place of the subset. Three differences are intended: the server accepts 99 without a name, it accepts a null where one of
several attributes is needed (`constraint_null` here, for example `service: null` on a logon), and it only warns about an
older `metadata.version`. The server does not know the WP0 table, so it says nothing about the class, activity and pair
checks.

A one-off probe (its script is not in the repository) sent 18,000 randomly damaged events the same way: 17,906 identical
verdicts. On 88 the server gave none, it answers 500 when an enum attribute holds an object or a very long text
(`validator2.ex` lines 909 and 910); our validator reports those as errors. The other 6 are the two checks named under
Limits.

**Limits.**
- The limits of 2.6 hold for the corpus. The WP0 table gives two classes for `cisco_asa` 4001/7; no corpus event has that
  pair, and the test reports one instead of guessing.
- The form of a value is not checked, here or in the server, although the schema has patterns: `999.1.2.3` passes as an
  address. All 1747 corpus values whose type has a pattern match it today (checked once, not in the gate).
- Not checked by our validator, but by the server: names inside `observables`, and the sibling names of enum arrays. No
  corpus event has either.
- In that run the server was built without its Dockerfile's `apk` steps (the host was blocked). The nightly job
  `ocsf-server-crosscheck` builds the unchanged Dockerfile; it has not run yet.

## 3. What S6 (#270) already covers, and what it doesn't

| Item | S6 (#270) | S6b (this plan) |
|---|---|---|
| `metadata.version` `1.10.0` from one constant | yes | - |
| Every deviation listed (class, activity, base attribute) | yes: `contracts/ocsf-profile.json`, recomputed from captions; per-source mismatches listed by hand (`source_mismatches`) | the list goes to **empty** (L3) |
| Caption-level meaning check | yes: `tools/test_ocsf_profile.py` (c) | kept as the L3 half of the gate |
| Wording ban ("conformant" / "compliant") | yes (d) | lifted only when L2 + L3 pass |
| Structural validation against the official schema | **no** | WP1 |
| Required attributes, undefined keys, profiles, `siem` | **no** | WP2-WP4 |
| Class and activity moves, rules, consumers | **no** (named as follow-up "option B") | WP5 |
| Recommended-attribute coverage | no | WP6 (reported, ratcheted, not gating) |

S6 is the base S6b builds on. S6b changes nothing in #270, and every WP below starts after #270 merges.

### 3.4 Why both halves are needed

A structural validator checks ids against enums, and a caption check compares meanings. Each misses what the other
catches. In the measured corpus, 3002/4 and 4001/6-7 pass enum checks: the ids exist upstream, but with a different
meaning. Conversely, the caption check does not see a missing `user`. The gate therefore runs both (4.2).

## 4. How CI would prove it

### 4.1 Validator choice (what exists, checked 2026-12-04)

| Candidate | What it validates | Verdict |
|---|---|---|
| `ocsf-validator` (PyPI, github.com/ocsf/ocsf-validator) | **contributions to the schema repo** (its README: "validate contributions to the OCSF schema"), not events | not usable for events |
| Official schema server, `POST /api/v2/validate` (github.com/ocsf/ocsf-server, Apache-2.0) | **events**. Probed on schema.ocsf.io with `{"class_uid":3002}`: it answers with `attribute_required_missing` errors per attribute | authoritative; needs the server running (Elixir; the README builds a Docker image with `docker build` and runs it on a compiled schema file) |
| JSON Schema export from the server | events, with any JSON Schema library | **[UNVERIFIED]**: for 1.10.0 I found no JSON Schema endpoint (`/1.10.0/schema/classes/<name>` answers 406, `/export/json_schema` 404). The full export `/1.10.0/export/v2/schema` exists |
| An in-repo stdlib validator over the pinned v2 export | events, exactly the checks in 1.1 | what `measure_gaps.py` already does, in about 250 lines |

### 4.2 Recommended CI design: two layers

1. **Gate layer**: zero infrastructure, runs in `run_all_tests.sh` tier fast.
   - `tools/test_ocsf_strict.py` promotes `measure_gaps.py`'s checker. It validates every event of the corpus
     (2.1) against a **vendored, pinned** compiled schema, with zero errors allowed at L2.
   - Negative controls must each be caught: a required attribute dropped, an unknown key added, an id outside its
     enum, a wrong `type_uid`, a profile attribute without its profile.
   - S6's caption test runs next to it, and its deviation set and `source_mismatches` must both be empty (L3).
   - While WP2-WP5 are in flight, the gate runs in **count mode**: per-kind error counts are pinned and may only fall.
     This is the ratchet pattern the twin uses, so every WP lands without waiting for the rest.
2. **Cross-check layer**: CI job `ocsf-server-crosscheck`, Docker, nightly and on any PR that touches `parsers/`, the
   vendored schema (`contracts/ocsf/`) or the tools of this section. (First planned for all of `contracts/`; narrowed on
   2026-12-24, because a detection rule cannot change the result.)
   - It builds `ocsf/ocsf-server` from a **pinned commit**, loads the same vendored compiled schema, and POSTs every
     corpus event to `/api/v2/validate`.
   - The job fails if the server reports any error, or if the server and the gate layer disagree about any event.
   - This catches bugs in FENGARDE's own validator, the main risk of layer 1.

### 4.3 Pinning, offline

- **Vendored schema.** `contracts/ocsf/1.10.0/schema-export-v2.json` (4.7 MB, sha256
  `66bfcbc7d92861b2c5614526317d73f389928747edbe420f4ff24bc43dc042ec`) and `data-types.json` (sha256
  `3cf2f5f4823cfcc4be50f09cd3c2a805212f84c941bf41ed4d2bbd82032f31cb`). Both were downloaded on 2026-12-04 from
  `https://schema.ocsf.io/1.10.0/export/v2/schema` and `/api/data_types`. Two downloads of the export were
  byte-identical. On 2026-12-24 the server sent other bytes with the keys in another order, so the updater pins the
  content instead; `contracts/ocsf/1.10.0/README.md` says what was compared.
- **The test checks the hashes and never fetches.** An updater script (`tools/ocsf_schema_pin.py --update`) is the
  only thing that downloads, and it writes the new hashes into the test in the same change.
- **Size (D4, decided by the owner 2026-12-04: subset).** Vendor a subset generated from the export: the emitted
  classes plus the objects they reach, with the full file's sha256 recorded so the subset is reproducible.
- **With the `fengarde` extension (D1 = A),** the vendored file is the schema compiled with the extension. The
  extension's source is the reviewed artefact, and the compiled file is generated.

### 4.4 Convert inside or at the edge?

Added 2026-12-23; this plan had not weighed it.

- **Native** (this plan): parsers emit OCSF ids. 33 of the 60 shipped rules change, two more 3002 rules may (WP0
  notes), and a missed or half-moved rule loses alerts without an error.
- **At the edge:** keep our ids inside and translate when events are exported. No rule changes. The parser work stays:
  971 of 1245 corpus events lack required attributes, and 11 (source, id) pairs hold two meanings that a translator
  could not tell apart from the id alone. The three OCSF rows in `docs/claims.yml` (guard rows, not claimed publicly)
  would need the word "exported".

**Recommendation: native, on three conditions**, each in a work package below: every event carries a mapping version
(WP2 drops `metadata.schema_version` while type numbers are reused); a third-party rule pack (`fengarde.rule_packs`)
that selects old numbers is warned about at load; and the pairs the corpus never exercises get tests, CEF firewall
lines among them. The numbers come from the accepted WP0 table.

## 5. Work packages, in order

| WP | Content | Depends on | Size / who reviews |
|---|---|---|---|
| WP0 | D1-D6 are decided (section 8). Check how an OCSF extension gets a uid. Freeze the activity map in 2.5, including D5's open homes, as a mapping table the owner reviews: [`wp0-mapping.md`](2026-12-ocsf-conformance/wp0-mapping.md), accepted by the owner on 2026-12-23 | #270 merged | small, docs |
| WP1 | Vendored, pinned schema; `tools/test_ocsf_strict.py` in count mode with negative controls; claim rows reworded. The gate fails an `activity_id` 99 without `activity_name` | WP0 | medium |
| WP2 | Base event for every parser: `siem` via the `fengarde` extension (or `unmapped`); `metadata.original_format` → `metadata.log_format`; drop `metadata.schema_version` (`metadata.version` already carries the schema version); declare `metadata.profiles` (`host` on Sysmon); emit `status_id` from the existing `status` string; add `siem.mapping_version` to every event before any number changes meaning | WP1 | medium; touches `parsers/base.py`, `shared/envelope.py` |
| WP3 | Required attributes in the classes that stay: 3002 `user` (D2); 6003 `api` / `api.request.uid`; `connection_info.direction_id` (Zeek, Suricata); 4009 `direction_id`; 1001 `file` + `device`; 1007 `device` + `process` | WP2 | medium; one PR per parser family |
| WP4 | Cross-check job against `ocsf-server` (Docker, nightly) | WP1 | small |
| WP5 | Class and activity moves (2.5), one PR per FENGARDE class: 4002 → 4003 (402 events, 2 rules), 3003 → 3007 / 3006 (15 events, 3 rules), 1002 → 1007 / 1008 / 1009 / 3003 / `win` 201004 (111 events, 14 rules), then the 3002/4, 4001/6-7 and 6005 remaps and the two per-source mismatches (`opcua_audit` 6003/1, `inventory_diff` 4001/1). Before the first move: warn at load for rule packs that select old numbers. With each move: tests for its pairs the corpus never exercises (CEF firewall lines among them). Where the WP0 table differs from section 2.5, the table applies | WP3 | **large**; each PR carries rule, consumer and fixture changes together |
| WP6 | Recommended-attribute coverage: per-class report, ratcheted upward (`status_id`, `timezone_offset`, `observables` first; DNS `query` / `answers` / `rcode`) | WP2 | ongoing |
| WP7 | Flip: gate in zero-error mode, S6 deviation set and `source_mismatches` empty, claim rows to PASS, README wording | WP2-WP5 | small |

**What every WP5 PR must change together** (measured on `c77b5fb2`):
- the rules selecting the old id (19 in total: `class_uid: 1002` 14, `3003` 3, `4002` 2; 46 rules read
  `activity_id`);
- `services/ws5-ai/classifier.py` and `services/shared/envelope.py`;
- `eval/twin/oracle_derive.py`, `eval/twin/storyline_win_credential_theft.py` and `eval/twin/test_oracle_crosscheck.py`;
- `tools/detection_quality_eval.py`;
- the fixtures and `contracts/ocsf-event.schema.json`'s `class_uid` enum.

**Proof for each WP5 PR:**
- **Alert equivalence on the twin.** The same alerts, by rule and entity, before and after at seed 7; only class and
  activity ids may differ.
- **The ratchet.** The twin and scorecard ratchet stays clean.

## 6. Risks

| Risk | Mitigation |
|---|---|
| **Rule regressions** from class moves (19 rules select a moving class) | One class per PR; twin alert equivalence (5); the ratchet catches lost detections |
| **Stored data.** Indexed events keep the old ids, so a rule or dashboard query that reads history mixes old and new | D3 (decided, owner 2026-12-04): one release of dual-read, where rules accept both ids, then reindex; documented in the upgrade notes |
| **FENGARDE's validator has its own bugs** | The cross-check against the official server (WP4); negative controls |
| **Schema drift.** The server recompiles exports, and 1.11.0-dev already exists (`/api/versions`) | Vendored and sha-pinned; the updater is the only fetch; moving to 1.11 is its own plan |
| **Extension uid clash** or an unclear registration process | WP0 checks it before code; option B (`unmapped`) is the fallback |
| **The corpus is synthetic.** Mock samples plus twin storylines; the real lab captures (B7) stay outside the repo | The claim names the corpus; a local B7 run of the same checker is a separate step, numbers only |
| **Structural pass mistaken for meaning pass** | L2 and L3 are separate claim rows; the wording ban lifts only on both |
| **Scope creep into alerts**: ws4 alerts are not OCSF events | D6 (decided, owner 2026-12-04): alerts as Detection Finding (2004) stay out of S6b |
| **`generic_syslog` has no honest upstream class** for "any line" | D5 (decided, owner 2026-12-04): settled in WP0 with a mapping table the owner reviews; candidates Base Event (class 0), or 1007 only when a process is named |

## 7. Claims register rows (added in this PR, status NOT TESTED)

| id | claim | exit condition |
|---|---|---|
| `ocsf-strict-structural` | Every event the parsers emit passes strict validation against the pinned official OCSF 1.10.0 schema: no required attribute missing, no undefined attribute, no enum or classification violation, profile attributes only with their profile | `tools/test_ocsf_strict.py` runs in the gate in zero-error mode over the S6 corpus with every negative control caught, and the `ocsf-server` cross-check job agrees with zero errors |
| `ocsf-upstream-semantics` | Every class and activity id FENGARDE emits carries its upstream OCSF 1.10.0 meaning; the FENGARDE mapping lists no deviations and no per-source mismatches | S6's mapping test reports an empty deviation set and an empty `source_mismatches`, and every WP5 PR showed twin alert equivalence |
| `ocsf-fengarde-extension` | FENGARDE-specific fields (`siem.*`) are defined by a declared OCSF extension that events list in `metadata.extensions` | the extension source is in `contracts/`, the vendored schema is compiled with it, and the strict test passes with `siem` present |

All three are guard rows (not claimed publicly). The README keeps S6's wording until WP7.

## 8. Owner decisions (decided 2026-12-04)

The owner took every recommendation on 2026-12-04 (relayed by the planning session).

| # | Decision | Recommendation | Status |
|---|---|---|---|
| D1 | `siem.*`: OCSF extension (A) or `unmapped` (B) | A | **Decided (owner, 2026-12-04):** a `fengarde` OCSF extension for `siem.*` |
| D2 | Authentication: put the authenticated account in `user` (required) and keep `actor.user` for the initiator, or move the account | copy into `user`, keep `actor.user` while 41 rules read it; drop the copy later only if no rule needs it | **Decided (owner, 2026-12-04):** copy into `user`, keep `actor.user` while rules read it |
| D3 | Stored events after class moves: reindex or a one-release dual-read window | dual-read for one release, then reindex | **Decided (owner, 2026-12-04):** one release of dual-read, then reindex |
| D4 | Vendor the full 4.7 MB export or a generated subset | generated subset with the full file's sha | **Decided (owner, 2026-12-04):** generated, pinned subset with the full file's sha256 |
| D5 | Open activity homes: 3003/6 (5136) and `generic_syslog` | decide in WP0 with the mapping table | **Decided (owner, 2026-12-23):** 5136 is 3004/3, `generic_syslog` is Base Event 0/0; table accepted and frozen ([`wp0-mapping.md`](2026-12-ocsf-conformance/wp0-mapping.md)), rebuild after the next release |
| D6 | ws4 alerts as OCSF Detection Finding (2004): in or out of S6b | out; a separate plan if wanted | **Decided (owner, 2026-12-04):** out of S6b |

## 9. Reproduce

The committed numbers were measured at `c77b5fb2`. On a later `main` the corpus is larger (1245 events from 23
sources on 2026-12-16), so the counts differ. To reproduce the committed JSON, measure that commit. The script is
not in it, so copy it in, and write `--out` outside the repo so the dated JSON is not overwritten:

```sh
git worktree add ../fengarde-c77b5fb2 c77b5fb2
D=docs/design/proposals/2026-12-ocsf-conformance
mkdir -p ../fengarde-c77b5fb2/$D && cp $D/measure_gaps.py ../fengarde-c77b5fb2/$D/
curl -sL -o ocsf-1.10.0-export-v2.json https://schema.ocsf.io/1.10.0/export/v2/schema
curl -sL -o ocsf-1.10.0-data-types.json https://schema.ocsf.io/1.10.0/api/data_types
python ../fengarde-c77b5fb2/$D/measure_gaps.py \
    --schema ocsf-1.10.0-export-v2.json --types ocsf-1.10.0-data-types.json \
    --out /tmp/gap-measurement-c77b5fb2.json
cmp /tmp/gap-measurement-c77b5fb2.json $D/gap-measurement.json
```

The script finds the repository root from its own path, so it measures the `c77b5fb2` checkout it sits in.

The script refuses downloads whose sha256 differs from the pinned values. It runs with or without S6: S6 (#270)
changes only `metadata.version` per event, which the strict checker does not count as a problem (the schema's
`metadata.version` is a free string).
