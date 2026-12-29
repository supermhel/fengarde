# Contract A — OCSF Class Reference

Restricted OCSF class set for the SIEM (Banking + Data Center). FENGARDE events **name OCSF 1.10.0**
(`metadata.version` = `1.10.0`) **but do not yet validate against it**. The FENGARDE mapping lists where its
class and activity ids mean something else than upstream ([FENGARDE mapping deviations](#fengarde-mapping-deviations)),
where one source's use of an id does not match ([per-source mismatches](#per-source-mismatches)), and what
else stops strict validation ([attribute-level gaps](#attribute-level-gaps)). The machine-readable mapping is
[`ocsf-profile.json`](ocsf-profile.json); the file name is historical, it is not an OCSF profile in the
`metadata.profiles` sense. `tools/test_ocsf_profile.py` keeps it, this file and every parser's output in step. Every parser maps its
source events to one of these classes. The `type_uid` is **derived, not free**:

```
type_uid = class_uid * 100 + activity_id
```

The contract validator rejects any event where this does not hold.

| category_uid | class_uid | Class name              | Used for                                   |
|--------------|-----------|-------------------------|--------------------------------------------|
| 0 (Uncategorized) | 0    | Base Event              | a plain syslog line: it does not say what kind of thing happened (2026-12-25) |
| 1 (System)   | 1001      | File System Activity    | auditd file access, config changes         |
| 1 (System)   | 1002      | Kernel / Process        | process exec, privilege use                |
| 3 (IAM)      | 3002      | Authentication          | login success/failure, AD/LDAP/RADIUS      |
| 3 (IAM)      | 3003      | Account Change          | role/permission change, user create/delete |
| 4 (Network)  | 4001      | Network Activity        | NetFlow/IPFIX flows, firewall accept/deny  |
| 4 (Network)  | 4002      | DNS Activity            | DNS query logs, Suricata / Zeek DNS records |
| 4 (Network)  | 4009      | Email Activity          | secure-email-gateway message log (2026-10-14) |
| 5 (Discovery) | 5001     | Device Inventory Info   | a device found by an inventory sweep (2026-12-25) |
| 5 (Discovery) | 5019     | Device Config State Change | a device setting changed (Siemens network devices, 2026-12-24) |
| 6 (App)      | 6003      | API Activity            | hypervisor API, k8s API, REST              |
| 6 (App)      | 6005      | Datastore Activity      | DB query/audit (Oracle, DB2, Postgres)     |

## Common activity_id values

With `99` Other, `activity_name` holds the source's own word, cut to 64 characters. `0` Unknown means that the record
states no action at all.

Base Event (0): `0` Unknown. `class_uid`, `category_uid` and `type_uid` are then 0: a real value, not a missing one
File System Activity (1001): `1` Create (sysmon EID 11)
Kernel / Process (1002): `1` Launch, `2` Privilege Use, `3` Service Install (windows_eventlog) / Terminate (sysmon EID 5, windows_eventlog 4689),
`4` Log Cleared, `5` Process Access, `6` Script (PowerShell 4104/4103/800). Project-local ids, not OCSF's Process Activity ids;
`3` is shared by two meanings, so a rule on activity 3 must also select a field only one of them sets (as
win_service_installed_suspicious_path does with `unmapped.service.suspicious_path`).
Authentication (3002): `1` Logon, `2` Logoff, `3` Auth Ticket, `4` Failure, `99` Other (not a logon: an OPC UA certificate
check, passed or not, or a refused OPC UA CreateSession, or with `activity_name` Lockout an account or login service locked after too many failures)
Account Change (3003): `1` Create, `2` Enable, `3` Password Change (siemens_netsyslog, ruggedcom_ros), `4` Delete, `5` Privilege Grant, `6` Directory Object Modified (5136, 2026-10-20)
Network Activity (4001): `0` Unknown (an ASA message without a known outcome, a CEF record without an action), `1` Open (Sysmon EID 3), `2` Close (a finished flow), `6` Deny (firewall) / Traffic (Modbus frames), `7` Accept, `99` Other (sensor alerts, and a CEF action that is neither an accept nor a deny)
DNS Activity (4002): `1` Query, `2` Response
Email Activity (4009): `1` Send, `2` Receive, `3` Scan (reserved: no parser emits it)
Device Inventory Info (5001): `2` Collect
Device Config State Change (5019): `1` Log
API Activity (6003): `0` Unknown, `1` Create, `2` Read, `3` Update, `4` Delete, `99` Other (an operation the parser does not know, an OPC UA method call)
Datastore (6005): `0` Unknown, `1` Query, `2` Write, `3` Update, `4` Delete, `5` Privileged Op, `99` Other (an operation the parser does not know)

## FENGARDE mapping deviations

Measured against **OCSF 1.10.0** (release tag `1.10`, event and dictionary files read 2026-12-03). A row is a place
where FENGARDE's meaning at a class or activity id differs from what OCSF 1.10.0 defines at the same id.
`tools/test_ocsf_profile.py` recomputes the list from the captions recorded in `ocsf-profile.json` and fails when a
row here is missing or extra. The captions themselves are written by hand, so a caption that matches upstream can
still hide a different meaning; the known cases are under [per-source mismatches](#per-source-mismatches).
Consumers that read FENGARDE events as upstream OCSF must apply these rows, and even then the events do not pass
strict 1.10.0 validation (see [attribute-level gaps](#attribute-level-gaps)).

Whole classes (every activity in the class carries the FENGARDE meaning, not the upstream one):

| Pair | FENGARDE meaning | OCSF 1.10.0 at this id | Where upstream files the FENGARDE meaning |
|------|------------------|------------------------|-------------------------------------------|
| `1002/*` | Kernel / Process: Launch, Privilege Use, Service Install / Terminate, Log Cleared, Process Access, Script | Kernel Extension Activity (Load, Unload) | Process Activity, class 1007 |
| `3003/*` | Account Change: Create, Enable, Password Change, Delete, Privilege Grant, Directory Object Modified | Authorize Session | Account Change, class 3001 (deprecated since 1.9.0 in favour of User Management, 3007) |
| `4002/*` | DNS Activity: Query, Response | HTTP Activity | DNS Activity, class 4003 |

Single activities in classes that otherwise match upstream:

| Pair | FENGARDE meaning | OCSF 1.10.0 at this id |
|------|------------------|------------------------|
| `3002/4` | Failure (a failed logon) | Service Ticket Request; upstream a failed logon is Logon (1) with a failure status |
| `4001/6` | Deny (firewall) / Traffic (Modbus frames) | Traffic |
| `4001/7` | Accept | Listen |
| `6005/1` | Query | Read |
| `6005/2` | Write | Update |
| `6005/3` | Update | Connect |
| `6005/4` | Delete | Query |
| `6005/5` | Privileged Op (create user / grant / revoke / set role / alter, except a plain change of structure) | Write |

Base event: OCSF 1.10.0 recommends `status_id`. FENGARDE does not emit it; the outcome is the `status` string
(Success / Failure / Unknown) only.

## Per-source mismatches

The caption check above compares one caption per id. Where one source uses an id for something other than its
upstream meaning while other sources use it as upstream does, the captions match and the check cannot see it.
None is known since 2026-12-25: an OPC UA method call was `6003/1` and is `6003/99`, a new device was `4001/1` and is
`5001/2`. A new one is recorded as `source_mismatches` in `ocsf-profile.json`; `tools/test_ocsf_profile.py` fails when this
table and that list differ.

| Pair | Source | What the source means | OCSF 1.10.0 at this id |
|------|--------|-----------------------|------------------------|

## Attribute-level gaps

The two lists above cover class and activity meanings only. They do not make an event valid against strict OCSF
1.10.0. The S6b plan (PR #282, `docs/design/proposals/2026-12-ocsf-conformance.md`) measured the 2026-12-04
corpus (1243 events from 21 sources) against the sha256-pinned official 1.10.0 export: **0 of 1243 pass**.

- Undefined in 1.10.0, on every event: the top-level `siem` object, `metadata.schema_version` and
  `metadata.original_format`.
- Required by 1.10.0 and missing on 969 events, among them 3002 `user` (200), `connection_info.direction_id`
  (458), 6003 `api` / `api.request.uid` (128) and Sysmon 1001 `file` + `device` (56).
- 113 Sysmon network events use the `host` profile attribute without declaring the profile.

That measurement predates `siemens_netsyslog` and `ruggedcom_ros`. Re-measured on 2026-12-23 (`891030c6`, all 23
sources, same schema): **0 of 1245 pass**, 971 events miss a required attribute (the two new sources add one 3002
event each without `user`). The proposed class and activity per event kind is in
[the WP0 table](../docs/design/proposals/2026-12-ocsf-conformance/wp0-mapping.md),
accepted by the owner on 2026-12-23; the rebuild follows after the next release. Its rows 10, 11, 21, 27, 29, 30, 42, 50,
58, 61, 63, 89 and 97 (records that stated something the line does not say) are done; `status_id` and the `action_id`
of a firewall verdict are not.

## Path to conformance

Not started, apart from the rows named above; the plan is S6b (PR #282). Move process events to class 1007 with the upstream activity ids, move the
other deviating classes and activities and the per-source mismatches to their upstream ids, emit `status_id`,
define or move the undefined attributes (`siem` as a declared extension, owner decision D1; `metadata.schema_version`,
`metadata.original_format`), fill the missing required attributes, declare the profiles in use, and change the rules,
the WS-8 / WS-9 consumers and the fixtures that select on the current ids in the same change.

## Worked examples

- Failed login → class 3002, activity 4 → `type_uid = 300204` (CloudTrail, n8n and OPC UA write activity 1 with `status: Failure`; rules select both)
- Firewall deny → class 4001, activity 6 → `type_uid = 400106`
- DB privileged op → class 6005, activity 5 → `type_uid = 600505`
- VM delete via API → class 6003, activity 4 → `type_uid = 600304`

## siem.* routing namespace

OCSF describes *what* happened; the `siem.*` block describes *how we route it*.
It never overlaps OCSF field names. `sector` and `source_type` drive index selection
(Contract E) and rule scoping (Contract D). `score` is added later by WS-4.
