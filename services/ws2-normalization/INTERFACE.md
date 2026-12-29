# WS-2 Normalization — Interface Declaration

## Consumes
- Topic `raw.events` (group `cg-normalize`) — `{source_type, raw, meta}`.
- Contracts: A (OCSF schema), B (bus).

## Pipeline
- **Adapt** (WP-1.3: shipper shapes -> parser input — see "Adapters" below) →
  Parse (`source_type` → registered parser) → **sanitize** (M1: strip ANSI
  escapes/C0 control chars from every free-text field a parser may have populated
  from raw content — `message`, `actor.user/process.name`,
  `src_endpoint`/`dst_endpoint.hostname`, all of `unmapped.*` recursively at any
  depth, `api.request.data` — defends the log-injection surface, not browser XSS)
  then **enrich** (A5: additive-only `src_endpoint.reputation` from a local IOC
  list, `src_endpoint.location` from a local CIDR→country map;
  offline/air-gap-safe, fail-open; may ADD optional fields to the already-clean
  event) → validate against Contract A → produce.

  The CIDR→country map defaults to the shipped **sample** `contracts/enrichment/geoip.yml` (RFC1918 plus documentation
  ranges). Under it no public address gets a country, so `common_impossible_travel` cannot fire on real traffic, and WS-2
  logs a warning at start while it is in use. Point `FENGARDE_GEOIP_PATH` at a YAML file of the same
  `entries: [{cidr, country}]` shape holding your own egress prefixes to change that (gap-hunt R4-129). Lookups scan the
  list (behind a bounded LRU), so it suits tens to thousands of prefixes, not a full GeoIP database.

Optional: `FENGARDE_WINEVTLOG_TZ` (IANA zone, e.g. `Europe/Berlin`; unset by default) makes the `fluentbit-winevtlog` adapter read Fluent Bit's printed `TimeCreated` wall clock in that zone with correct DST instead of trusting the printed UTC offset, which Fluent Bit takes from the current date, not the event's (see `docs/guides/shipping/windows.md`). Read per record; an invalid zone is ignored with one warning.

## Routing (`parsers/__init__.py::resolve`)
- A registered `source_type` is authoritative: an explicit product label (e.g.
  `tools/agent_log_shipper.py --source-type linux_ssh`) is never overridden by
  content.
- **Exception — `generic_syslog`:** WS-1's UDP listener stamps this label on
  every datagram, so it means "unidentified syslog line", not a product claim.
  For a text line under this label, content-sniff runs first (CEF line start,
  then sshd markers, then a strict `%ASA-N-NNNNNN:` tag, then dnsmasq
  `query[`); a marker counts only where the writing program puts its tag
  (`parsers/origin.py`: line start, or right after the syslog header, a relay's
  header, a log forwarder's tag or a container name), and the sniffed parser is
  used only if it actually parses the line.
  Otherwise (no sniff hit, or the specific parser declines, e.g. an sshd
  "Connection closed" line) the line stays on `generic_syslog`, exactly as
  before. A `{`-prefixed (JSON) line under this label is not structured-sniffed.
  A syslog-header-wrapped CEF record (`<134>Oct 11 22:14:15 relay01 CEF:0|...`)
  is unwrapped (`generic_syslog._unwrap_syslog_message`) and parsed by `cef`
  (test_syslog_udp_routing.py test_3b).
- **Declared text-line type, line declined:** when the payload's `source_type`
  is a text-line type other than `generic_syslog` (`Parser.TEXT_LINE`, the set
  `parsers.TEXT_LINE_SOURCE_TYPES`: `cef`, `cisco_asa`, `dns_query`,
  `linux_ssh`), `raw` is a non-JSON string and that parser returns None, the
  line is not dead-lettered: `parsers.resolve_declined` gives it what an
  unidentified syslog line gets (the content sniff, the declined parser
  excluded, then `generic_syslog`). The event carries
  `unmapped.declared_source_type` and `/metrics` counts it in
  `declared_text_fallback`. Typical sources: a ws1 port declared for one
  product (`SYSLOG_EXTRA_LISTENERS`) that a relay also feeds other lines, or an
  HTTP batch of text lines. A raising parser, JSON-shaped `raw` and structured
  types dead-letter exactly as before (`test_port_source_type.py`).
- Missing/unknown `source_type`: the same text sniff with `generic_syslog` as the
  catch-all; structured (JSON/dict) payloads go through the field/value sniff,
  and an ambiguous payload returns None → dead-letter.
- WS-1 metadata (`ingest_id`, `trace_id`, `tenant_id`) reaches the event
  unchanged whichever parser wins; the specific parsers also map `received_at`
  → `metadata.logged_time` (`generic_syslog` never did). The sender IP is only
  the bus key — WS-1 does not put it in `meta`, so endpoint IPs come from the line;
  `type_uid` is always derived by `base_event`. Regression test:
  `test_syslog_udp_routing.py` (incl. a UDP-shaped sshd burst → brute-force
  alert through WS-2 → WS-4).

- **Event time:** from the record, else `meta.received_at`, never this service's clock; a record with neither is
  dead-lettered (`contracts/bus-topics.md`, "Event time comes from the record"). `test_no_clock_in_parsers.py` fails
  when a parser, adapter or enrichment step reads a clock.

## Produces
- Topic `normalized.events` — OCSF event (Contract A), partition key = `src_endpoint.ip`.
  ADR-012 additive optional fields: `siem.sender`, `siem.key_scope`,
  `actor.process.uid` / `parent_process`, `actor.session.uid`, `connection_info.uid`.
  **`siem.sender` stamping rule:** WS-2 copies `meta.shipper_ip` -> `siem.sender.ip`
  and `meta.source` -> `siem.sender.source` from ws1's `meta` ONLY (sanitised,
  capped at 128, omitted when absent or not a string), and `meta.sender_auth`
  -> `siem.sender.auth = {method, id}` (ADR-012 amendment S2: written by the ws1
  HTTP listener only for a per-sender token; copied only when ws1's signature
  `meta.sender_auth_sig` verifies under `FENGARDE_SENDER_AUTH_KEY`, which must be
  the same value as ws1's (`shared/sender_auth.py`; checked on the payload as
  received, before a shipper adapter rewrites it; drops are counted on `/metrics`:
  `sender_auth_rejected` when WS-2 has a usable key and the signature is missing,
  malformed or wrong (also when ws1 signs with a different key: if every
  per-sender event is rejected, compare the two keys first), `sender_auth_unkeyed`
  when WS-2 has no usable key, so nothing is copied), and only when both
  parts are strings of at most 128 characters, never truncated). Any `siem.sender` a parser
  put on the event is DROPPED first, so meta is the only source. Sender fields in
  the record body are ignored; `source` is a self-label for display, never an
  authorization decision.
  **Key stamping (ADR-012 WP 3, parsers only populate fields, no links):** `sysmon` sets
  `actor.process.uid` (ProcessGuid; EID 10: SourceProcessGUID) and `actor.process.parent_process.{uid,pid,name}`;
  `windows_eventlog` (4624 TargetLogonId, 4672/4648 SubjectLogonId) and `active_directory` (4624 TargetLogonId) set
  `actor.session.uid`. All values go through `shared.causal_keys` canonicalisers; a rejected value (null GUID, `0x0`,
  `-`, over-length) is dropped. A key is written only together with `siem.key_scope = {host, sensor}` (host = the
  record's `Computer`; no host, no key; `boot` stays absent). 4688 sets no process uid.
  `mcp_agent` (ADR-012 `agent_session`, S12) keeps the session id in `unmapped.mcp.session_id` and stamps
  `siem.key_scope = {sensor: "mcp_agent", runtime: <agent id>}` only when the session id passes
  `canon_agent_session` and an agent id string (at most 128 chars) is present; no `host`. No agent id, no key. The agent id is the agent's self-reported name, not an instance id: ws4 qualifies it with `siem.sender` (ip, else source) before hashing. Fixtures are template-derived,
  not real captures.
- Topic `raw.events.deadletter` — unparseable/invalid inputs with errors. Payload is
  the ORIGINAL `raw.events` payload verbatim (`source_type`/`raw`/`meta` at top
  level, so `tools/dlq_peek.py --requeue` genuinely re-processes it) plus
  `errors` (top-level, read by `eval/detection_accuracy/evtx_eval.py`) and a
  `deadletter` metadata object (`stage`, `key`, `deadlettered_at`). The entry
  key inherits the original message's partition key (`meta.ip`/`meta.mac`).

## Parsers (one per source type, registry in `parsers/__init__.py`)
- `cisco_asa` → Network Activity (4001), sector common. The message number decides the outcome and where the two
  addresses stand (lists in `parsers/cisco_asa.py`, after Cisco's message guide). Any other number: a denial only when
  the message begins with "Deny" or "Denied", else activity 0 with status Unknown, never Accept; no address from the
  text, the source is the sender of the log line
- `active_directory` → Authentication (3002), sector bank
- `vmware_vsphere` → API Activity (6003), sector datacenter
- `linux_ssh` → Authentication (3002), sector common
- `generic_syslog` → catch-all RFC 3164 and RFC 5424 syslog → OCSF, sector common
- `windows_eventlog` → Authentication (3002) / Kernel-Process (1002) / Account Change (3003), sector common
- `db_audit` → Datastore Activity (6005), sector bank. Reads only the `operation` field. Limits: a bare command tag
  such as `ALTER TABLE` is a privileged op, as nothing says what it changed; so are `FOREIGN KEY`, `REFERENCES`,
  `CHECK`, `CASCADE` and other clauses it does not know. Over 384 characters a text is not read for a role switch.
  Holding the words SET and ROLE (or AUTHORIZATION), it then raises the alert, whether or not it switches a role, if it
  has a `;` before its end (also one inside a string or a comment), or does not start with a word, or starts with
  `SET`. Up to eight plain `/* */` comments before the first word are allowed for, if that word ends within the first
  4096 characters. Over 2048
  characters a structure change is not read, so a long `ALTER` alerts. Some quotings of a setting name are not
  recognised. A role switch made by a function call or inside a routine body is not necessarily seen. Not checked
  against logs from a real database. Slowest cases found on a laptop: about 10 ms for a text at a reading limit, and
  about 0.1 s for a text of 1 MiB.
- `mcp_agent` → API Activity (6003), sector common (v0.4: MCP/AI-agent tool-call audit logs)
- `opcua_audit` → Authentication (3002) / API Activity (6003), sector datacenter (v0.4: OPC UA industrial audit events)
- `n8n_audit` → API Activity (6003) / Authentication (3002), sector common (v0.4: n8n automation-platform audit logs)
- `dns_query` → DNS/HTTP Activity (4002), sector common (v0.5: dnsmasq/BIND query logs; first class-4002 producer)
- `k8s_audit` → API Activity (6003), sector datacenter (v0.5: Kubernetes audit-webhook events)
- `cef` → Authentication (3002) / Network Activity (4001), sector common (v0.5: generic CEF-emitting appliances; feeds existing common_* rules)
- `cloudtrail` → Authentication (3002) / API Activity (6003), sector common (v0.5: AWS CloudTrail; first cloud-control-plane producer)
  A call that turns off logging, threat monitoring or a KMS key (`parsers/cloudtrail_controls.py`) also carries `api`, `resources` (what was turned off), `unmapped.cloud.turned_off` (`logging` or `key`; not on a call that AWS only throttled), `unmapped.cloud.principal` (the role behind an assumed-role session, else the actor) and, when AWS refused it, `api.response.error` and `unmapped.cloud.error_code`. WS-4 copies `message`, `api` and `resources` into the alert.
  Limit: a record without an ARN (AWS's failed IAM sign-in) is named `arn:aws:iam::<account>:user/<userName>`. For a user with an IAM path, and in AWS GovCloud (`arn:aws-us-gov:`), that differs from the ARN on the same user's successful records: two people are never joined, and the alerts still fire, but the incident that would join one user's failures to the rest is lost.
- `modbus_anomaly` → Network Activity (4001), sector datacenter (M7, 2026-07-22: Modbus/TCP protocol-anomaly detector -- NOT a vendor audit-log parser, see its module docstring; second OT source after opcua_audit)
- `sysmon` → Kernel/Process Activity (1002) / Network Activity (4001) / File System Activity (1001), sector common (P0-3: Sysmon process/network/file events; first class-1001 producer)
- `inventory_diff` → Network Activity (4001), sector datacenter/ot (M7 Track Y, 2026-08-05: normalizes WS-6's new-device-on-segment notifications; see `services/ws6-inventory/bus_consumer.py` for the producer side)
- `mail_gateway` → Email Activity (4009), sector common (2026-10-14: secure-email-gateway message log; attachment summary incl. macro-capable flag; read by `email_macro_attachment_delivered`)
- `m365_audit` → API Activity (6003) / Authentication (3002), sector common (2026-10-14: Microsoft 365 unified audit log; `UserLoggedIn`/`UserLoginFailed` map to 3002, everything else to 6003; mailbox-rule facts under `unmapped.m365.inbox_rule`, read by `m365_inbox_rule_external_forward`)

23 parsers total, re-synced 2026-12-15 against `parsers/__init__.py`'s `_REGISTRY`.
- `suricata_eve` / `zeek_json` → Network Activity (4001) / DNS Activity (4002) (WP-1.5, 2026-11-05: JSON logs of the packet-capturing sensors Suricata 8 `eve.json` and Zeek 9 `LogAscii::use_json`; alert/flow/dns/modbus/dnp3 and conn/dns/notice/modbus(+ICSNPP `modbus_detailed`); activity 99 for IDS alerts, notices and OT application events so no Deny/Accept rule consumes them (an IPS `blocked` action stays in `unmapped.ids.action`, not Deny); Close events are stamped with the flow/connection END (Suricata `flow.end`, Zeek `ts`+`duration`); Suricata DNS v1/v2 (`query`/`answer`) and v3 (`request`/`response`) both map; Zeek Modbus needs Zeek >= 5.1.0 (`unit` column) and one transaction can yield several events; `raw` is a dict or one JSON line; fixtures are real sensor runs on public pcaps, see `parsers/test_fixtures/*_real.json` headers and the module docstrings)
- `siemens_netsyslog` → Authentication (3002) / Account Change (3003) / Network Activity (4001), sector common (2026-12-08: Siemens SCALANCE and RUGGEDCOM RX1400 security syslog, from the message templates in Siemens Industry Online Support doc 109805218 V1.0, 12/2021. Logon, logoff, failed and default-account logons → 3002 (`unmapped.siemens.default_account`), account create/delete and password changes → 3003 (changed account in `unmapped.target_user`), SCALANCE firewall ACCEPT → 4001/7 and REJECT/DROP → 4001/6; device = syslog hostname in `unmapped.siemens.device`. Account lockout → 3002/99 `Lockout`, `Device configuration changed.` → 5019/1 with the hostname in `device` (2026-12-24). RUGGEDCOM `audit user:` echo lines, BFA alarms, VPN, WLAN, session and backup messages return None (dead-letter), see the module docstring. Routed by `source_type=siemens_netsyslog`. From `generic_syslog` (the ws1 syslog listener's label) the firewall record, the RUGGEDCOM `login failed,` record and its `username: ... usid:` session line are sniffed; a plain SCALANCE sentence (`<iface>: User <u> ...`) is claimed only when the parser fully parses it, its PRI facility is local0 (when it has a PRI) and the interface word is one of the documented ones (`SCALANCE_PREFIXES`: Console, WBM, UDP, TCP, Telnet, SSH, PNIO, PB, OPC); anything else stays generic. Proven through ws1 -> WS-2 -> WS-4 by `test_siemens_syslog_e2e.py`. Tested on synthetic lines only, no device capture; the document's text is not copied, the regexes are this project's own)
- `ruggedcom_ros` → Authentication (3002) / Account Change (3003), sector common (2026-12-15: Siemens RUGGEDCOM ROS switch security syslog, from the message templates in the public RUGGEDCOM ROS v5.5 Configuration Manual, C79000-G8976-1472-01, 10/2020, section 1.3; remote syslog is RFC 3164 over UDP per its section 4.6.4. An RFC 5424 line, as a relay would re-frame it, is read too when APP-NAME is nil (synthetic lines only). Console and network logons (password or public key), failed logons and logouts (manual or timed out; the console session-locked-after-inactivity entry has the logout's text and maps with it) → 3002; `Passwords <Level> Password - MODIFIED` → 3003/3 (`unmapped.siemens.account_level`); a user name emptied (`old: <u>, new: - MODIFIED`) → 3003/4 with the old name in `unmapped.target_user`. Device under `unmapped.siemens.device` with `family = ruggedcom_ros`. The two 802.1X port-security messages (port authorized / authentication failed, 2026-12-24) → 3002/1 and 3002/4 with no account, the client MAC in `src_endpoint.mac`, `unmapped.siemens.switch_port` and `vlan` (their number format is inferred). A locked service → 3002/99 `Lockout` and `Configuration changed` → 5019/1 (2026-12-24); other setting lines and factory defaults (wording not recorded), `Secure port … learned addr`, `closing connection`, RADIUS, clearlogs, firmware and backup messages and renames return None. Routed from `generic_syslog` only when the parser fully parses the line (tried before the other sniffed parsers, so an account name cannot hand a ROS line to them); over HTTP ingest a line is sent as text. Synthetic lines only, no device capture: `parsers/test_ruggedcom_ros.py`, `test_contract.py`, `test_ruggedcom_ros_e2e.py`)
`sysmon` also maps EventID 5 (ProcessTerminate) and EventID 10 (ProcessAccess, 2026-10-20) to 1002.

Adding a source = new module + one registry line. `type_uid` always derived.
A parser can also ship as an external, installable Python package via the
`fengarde.parsers` entry-point group (M4.5, `discover_plugin_parsers()`,
`docs/guides/plugin-development.md`) — no fork of this repo required; a plugin whose
`SOURCE_TYPE` collides with a built-in parser is skipped, the built-in wins.

## Adapters (WP-1.3, `adapters/`)
Shippers (Fluent Bit, Winlogbeat, Docker) emit shapes that differ from the
parsers' dict convention. The adapter stage rewrites such records BEFORE
`resolve()` — the parsers themselves are untouched.

| adapter id (`meta.shipper`) | shipper record | target parser(s) | fixture provenance |
|---|---|---|---|
| `fluentbit-winevtlog` | Fluent Bit `winevtlog` in `event_data_as_map: true` mode (flat PascalCase keys, `TimeCreated` as a formatted string) | `sysmon` (ProviderName `Microsoft-Windows-Sysmon` or EventID 1/3/5/11) else `windows_eventlog` | REAL capture (fluent-bit 2.0.6, 2023-01-17, ClickHouse community post); Security shape template-derived |
| `winlogbeat` | ECS shape (`winlog.*` nesting; `winlog.time_created` ISO) | `sysmon` / `windows_eventlog` (same routing) | field catalog (elastic.co exported-fields-winlog) — template-derived, values model a real 4688/4624 |
| `fluentbit-journald` | journald field map (`MESSAGE`, `_HOSTNAME`, `_PID`, `SYSLOG_IDENTIFIER`, `_SOURCE_REALTIME_TIMESTAMP`) | `generic_syslog` (rebuilds the RFC 3164 line; `sshd` identifier → text-sniff hands auth failures to `linux_ssh`) | field names per systemd `journal-fields(5)` — schema-derived |
| `docker-json` | `{"log","stream","time"}` json-file line (+ `docker_id`/`docker_name` added by the shipper config) | `generic_syslog` (RFC 3164 header rebuilt from record fields only) | Docker docs canonical example — documented, not captured |

Rules (contract tests in `test_adapters.py`):
- selection: `meta.shipper` (the sender's `X-Fengarde-Shipper` header on the
  HTTP ingest edge) wins; without it, deterministic shape sniffing; no
  match -> payload returned UNCHANGED (never mangled);
- each `adapt(payload)` is a pure TOTAL function — it never raises, on any
  input (extreme-value sweep, same approach as `parsers/test_extreme_values.py`);
- source_type routing within a family is authoritative (a mixed
  Security+Sysmon channel is the documented winlog setup); everything else
  stays on the sender's label;
- record fields the parser doesn't read are preserved, never dropped
  (`unmapped_winlog` for winlog.user/record context, `meta.docker_time` as
  evidence only — never the receipt clock);
- id-less docker json-file lines have nothing honest to build a syslog header
  from -> adapter no-op, dead-letter with the normal "set source_type" hint
  (the shipping recipe adds the ids itself; Fluent Bit has no `docker` filter).

## Contract tests
- `python test_contract.py`  (memory bus; validates every parser's output against the schema)

## Run locally
- `python main.py`
