# ADR 012: Causal evidence keys (process tree, logon session, network flow, agent session) for the incident graph

**Status:** Accepted by the owner on 2026-11-13, as ONE blanket decision given in chat
("PRs oeffnen, Status Accepted"), together with ADR-011, which this ADR depends on. The
sign-off checklist at the end was NOT ticked item by item and stays open as the
list of sub-decisions and conditions. Accepting changes no file in `services/`,
`contracts/` or `eval/`; each of those changes needs its own work package and PR. **Checked 2026-12-25:** built and live since
(`services/shared/causal_keys.py`, `services/ws4-detection/causal_alert.py` and `lineage.py`, `links[]` in
`services/ws8-correlation/correlator.py`); `logon_session` keys still make no links. **Date:** 2026-11-06 (statements below that call PR #152 or PR #153 open or unmerged were true on that date; **merged since: both on 2026-11-19**). **Builds on:** ADR-011 (event-time ordering of
graph evidence; Accepted 2026-11-13). **Amends, if
accepted:** the no-transitive-inference rule of ADR-009 / ADR-010 by adding ONE
narrowly defined exception (cross-alert link on an equal causal key), and the
`incident.graph` v2 payload (additive optional field `links[]`; `version` stays
2). Everything else in ADR-009 / ADR-010 / ADR-011 is kept: per-entity tracks
never merge, the `incidents` payload is untouched, partition key
`incident_id`, determinism under redelivery.

**How to read the claims below.** Code facts cite `file:line` in the worktree
at `origin/docs/ws8-edge-time-adr` (ADR-011 tip, `39dd67c`, merged into this branch, on top of
`origin/main` `182a4ab`). Numbers marked **[MEASURED]** come from throwaway
scripts kept OUTSIDE the repo
(`.../scratchpad/adr012/m1_fixture.py`, `m2_twin_keys.py`, plus a fixture count
over `git show origin/wp/1.5-zeek-suricata:...`); each states what was run.
Anything I could not run or open is **[UNVERIFIED]**. I changed no service,
contract or eval code and ran no test tier.

## Context

### The owner goal

Bring the incident graph to a genuinely **causal** level, not only time-ordered.
ADR-011 adds event-time evidence intervals to edges, which gives *order*. Order
is necessary and nowhere near sufficient for causation. What can make a link
causal in a log pipeline is a **shared identifier that the producing system
itself assigned to a single process, session or conversation** (a Sysmon
`ProcessGuid`, a Windows `LogonId`, a Zeek `uid`), plus an order that does not
contradict it. This ADR defines that, and what must be built to earn the word.

### Owner's measured-facts list, verified (corrections first)

| # | Owner's statement | Verdict | Evidence |
|---|---|---|---|
| 1 | No parser reads Sysmon `ProcessGuid`/`ParentProcessGuid` or any `LogonId`/`TargetLogonId`/`SubjectLogonId` | **Confirmed** | `grep -ri` for the six names over the worktree hits only: the two adapters' fixture text (`adapters/fluentbit_winevtlog.py:50,55,57`, `adapters/winlogbeat.py:69,72,106`), and `eval/twin/blind_oracles/2026-10-14-phishing-bec-blind.yaml:237,241`. No file under `parsers/` reads any of them. |
| 2 | "Sysmon reads `ParentImage`/`ParentProcessId` only" | **Wrong in one name.** Sysmon reads `ParentImage` (`sysmon.py:286`), `ProcessId` (`:200`), `SourceProcessId` (`:203`), `Image`, `User`. `ParentProcessId` is NOT read; it appears only in the docstring example (`sysmon.py:85`) and test fixtures. Windows 4688 reads `NewProcessId` (`windows_eventlog.py:319`) and `ParentProcessName` (`:341`), not the creator `ProcessId`, not `ParentProcessId`, not any LogonId. |
| 3 | `flow_id` is read only by `n8n_audit` | **Wrong.** `grep -rnw flow_id` over `*.py/*.md/*.json/*.yml/*.yaml` on this tree: **0 hits**. `n8n_audit.py:115` reads `workflowId`/`workflow_id` (an n8n workflow id, not a network flow id; the earlier grep matched the substring). On PR #152's branch (`origin/wp/1.5-zeek-suricata`, `34048eb`) `suricata_eve.py` reads `flow_id` for `alert` (`:92`) and `flow` (`:104`) records only, and `zeek_json.py` reads `uid` for conn (`:97`), dns (`:116`), notice (`:130`). The `unmapped.*` home means none of this is a top-level field. |
| 4 | The OCSF contract has no process-parent/session fields | **Confirmed.** `contracts/ocsf-event.schema.json:68-92` has `actor.user{name,uid,domain}` and `actor.process{name,pid}` only; no `uid` on process, no `parent_process`, no `session`. (The schema root has `additionalProperties: true`, line 17, so extra keys validate today, which is exactly why they would be silently unversioned.) |
| 5 | ws8 edges come from ONE alert's entity pairs (actor, ip, device); typed kinds come from MITRE tactic labels; `caused_by` has no shipped evidence | **Confirmed, with a nuance.** Edges: `_EDGE_KINDS` (`correlator.py:166-172`), one alert per edge. Typed kinds read `mitre.tactic`, `mitre.technique` and one scalar `unmapped.ot.anomaly_type` (`correlator.py:275-304`); `caused_by` needs that scalar on the *alert*, but `make_alert` forwards a fixed field list with no `unmapped` (`ws4-detection/main.py:660-700`), and the code itself says "`caused_by` is not evidenced by any shipped alert" (`correlator.py:285-290`). Nuance: `make_alert` DOES copy `actor` wholesale (`main.py:689`), so any `actor.process.*` / `actor.session.*` field a parser sets would ride on the alert with no ws4 change. |

Two more corrections to the briefing (updated 2026-11-07 against PR #153,
branch `origin/wp/1.4-shipper-recipes-v2`, tip `018d09e`, read with `git show`;
it is open and unmerged, so its facts are cited as "on #153"):

- **The Sysmon record in the adapter's own fixture is a 2023 transcription of a
  Windows Server specimen, not a Windows 11 capture.**
  `adapters/fluentbit_winevtlog.py:22-31` (on `origin/main`) says it is the output
  of fluent-bit 2.0.6 (2023-01-17, computer name `EC2AMAZ-...`, an AWS Windows
  Server) transcribed from a ClickHouse blog post; no capture file is stored.
  #153 keeps it as a labelled hand transcription
  (`docs/guides/shipping/samples/windows-sysmon.fluentbit.json`, "not byte-verified").
- **A REAL Windows 11 capture does exist on #153, but not of a causal source.**
  `docs/guides/shipping/samples/windows-application.fluentbit.json` is a record captured
  on Windows 11 with Fluent Bit 4.2.8 on 2026-11-05 (Application channel,
  EventRecordID 61384, Windows Error Reporting 1001, computer name scrubbed to
  `WIN11-LAB`). `docs/guides/shipping/windows.md` on #153 records the run: Application
  and System channels only, normal user. What it settles: with
  `Event_Data_As_Map true` the record is **not flat**: system fields sit at the top
  level and the named event data is nested under `EventData` (1,544 of 2,640
  records); providers whose template cannot be resolved (System 7045 among them)
  carry only positional `StringInserts` and no `EventData`. #153's adapter now
  flattens `EventData` into the top level (system keys win on collision). It also
  records that `TimeCreated` carries the current, not the event-time, UTC offset
  (DST), which matters for ADR-011 ordering. What it did NOT settle: on that date the
  project had captured no Security (needs administrator) or Sysmon record, so whether real
  Sysmon `ProcessGuid` / `ParentProcessGuid` / `LogonGuid` / `LogonId` appear in
  `EventData` was **[UNVERIFIED]**. #153's `windows-sysmon-eventdata.fluentbit.json` and
  `windows-security.fluentbit.json` are template-derived (values invented), and
  its `windows.md` says so; they show the adapter and parser handle that
  *assumed* shape, nothing more.
- **On `origin/main` the transcribed record carries its causal keys only inside
  the `Message` text** (`ProcessGuid: {f51ddac1-...}`, `LogonId: 0xCE96D`,
  `ParentProcessId: 7720`, `adapters/fluentbit_winevtlog.py:47-58`); no flat
  `Image`, `ProcessId` or `ParentImage`. **[MEASURED]** (`m1_fixture.py`, on
  `main` code): adapted and parsed by the real `SysmonParser`, the event is class
  1002 with `actor = None` and `unmapped.process_launch = {"suspicious": false}`:
  no process identity at all, not merely no GUID. That record predates map mode,
  so it says nothing about map-mode output. #153 states the same limit for its
  copy (the event reads `Process created: ? (by ?)`, asserted in its test). With
  #153's flattening, a map-mode Sysmon record whose `EventData` holds
  `ProcessGuid` would reach the parser as a flat key; whether the Sysmon parser
  then keeps it is the WP-3 change below, and whether real output has the key
  was **[UNVERIFIED]** until a lab capture, which made the Windows 11 lab capture of
  Security and Sysmon the first thing to obtain.
  *(Added 2026-12-22: Security and Sysmon records have been captured since, from 2026-11-13. Sysmon 1 records carry
  `ProcessGuid` (Status, "Real lab slice") and `LogonGuid` (Status, "Sysmon `LogonGuid` observed").)*

### What is in the real or captured data (inventory)

Fixtures available locally (on `main`): the transcribed Fluent Bit Sysmon EID 1
record above (1 record, a hand transcription with no capture file); `winlogbeat.py` fixtures
(template-derived, not captured: 4688 with `NewProcessId`, `ParentProcessId`,
`SubjectLogonId`; 4624 with `TargetLogonId`). On unmerged #153 additionally: one
REAL Windows 11 Application-channel record (no causal key) and template-derived
Sysmon / Security samples;
Suricata/Zeek fixtures on the unmerged PR #152 branch (REAL capture-derived, from
public OISF pcaps, Suricata 8.0.8 and Zeek 9.0.1 per their provenance blocks).
**The Sysmon/EVTX corpus is absent locally**: `eval/detection_accuracy/evtx-samples`
does not exist (GPL-3.0 corpus, fetched on demand per its README). `SSOT.md` row
"0.12.0 prep" records one CI full-corpus run (EVTX 278 files / 2,082 records) but
those bytes are not on this machine; I did not fetch them. `benchmark/` holds
results and raw timing files only, no event corpus.

Per source, causal keys that exist in the real log format versus what the parser
keeps today. "Real format" claims about Microsoft/Sysmon event layouts are from my
knowledge of the documented schemas, not from a capture in this repo, and they were
**[UNVERIFIED]** when written. Lab captures were made later, from 2026-11-13 (private,
not in this repo); the table has not been re-checked field by field against them, so
treat such a claim as unverified unless the Status section records the observation.

| Source (parser) | Causal keys in the real format | Kept today | Dropped today | Strength |
|---|---|---|---|---|
| Sysmon EID 1 (`sysmon.py`) | `ProcessGuid`, `ParentProcessGuid`, `LogonGuid`, `LogonId`, `ProcessId`, `ParentProcessId` | `ProcessId`->`actor.process.pid` (`:200`), `ParentImage` name only (`:286`) | **all GUIDs, LogonId, ParentProcessId** | GUID: strong (globally unique per process start). PID alone: weak (reused). |
| Sysmon EID 3 / 10 / 11 | `ProcessGuid` (EID 10: `SourceProcessGUID`, `TargetProcessGUID`), `ProcessId` | pid (EID 10 `SourceProcessId`, `:203`) | GUIDs | strong (GUID) |
| Windows 4688 (`windows_eventlog.py`) | `NewProcessId` (new), creator `ProcessId`, `SubjectLogonId`, `TargetLogonId` (new process token), `NewProcessName`, `ParentProcessName` | `NewProcessId`->pid (`:319`), `NewProcessName`, `ParentProcessName` name only | creator pid, both LogonIds | pid is host-local and reused: **weak** unless paired with start time (4688 has none) |
| Windows 4624 / 4672 / 4648 | 4624 `TargetLogonId` (+ `LinkedLogonId`); 4672/4648 `SubjectLogonId` | none | all | LogonId: strong **within one host between reboots**; not unique globally |
| Active Directory (`active_directory.py`) | same 4624/4768-9 family; `TargetLogonId` on 4624 | `TargetUserSid` only (`:141`) | LogonId | as above |
| Suricata (`suricata_eve.py`, PR #152) | `flow_id` on every record kind; `community_id` only if enabled | `flow_id` on alert, flow | **`flow_id` on dns, modbus, dnp3** (fixtures: 3/3, 4/4, 2/2 carry it) | strong within one sensor; `flow_id` is NOT comparable across Suricata instances or to Zeek `uid` |
| Zeek (`zeek_json.py`, PR #152) | `uid` on conn, dns, modbus, modbus_detailed; `community_id` only with a package | `uid` on conn, dns | **`uid` on modbus / modbus_detailed** (fixtures: 4/4 and 3/3 carry it); notice fixture has no `uid` | strong within one Zeek deployment |
| `mcp_agent` | `session_id`, agent id | `unmapped.mcp.session_id` (`:383`); `actor.user.name = agent or session` | not on the alert (`make_alert` drops `unmapped`) | medium: a self-declared id from the agent runtime, forgeable by the agent |
| `n8n_audit` | `workflowId` (workflow, not execution) | `unmapped.n8n.workflow_id` (`:138`) | execution id (not in the parser) | weak: a workflow definition id groups runs, it does not identify one |
| `linux_ssh`, `cisco_asa`, generic syslog, `dns_query` | none that name a process, session or flow (syslog `sshd[pid]` is a PID only) | n/a | n/a | **never causal-grade** |
| `cloudtrail`, `k8s_audit`, `m365_audit` | request/session ids exist in the real formats (e.g. CloudTrail `requestID`, `sessionContext`) | not examined in this ADR | **[UNVERIFIED]** | out of scope for the first pass |

### What the twin can show today [MEASURED]

`m2_twin_keys.py`, seed 7, every storyline in `scenario_registry.ALL` run through
the real WS-2 path (11 storylines, **494 events**), counting raw records that
carry any key from five families and which of them survive normalization:

| Family authored in raw twin events | Events | Pairs sharing a key value | Survives normalization |
|---|---|---|---|
| `ProcessGuid` / `ParentProcessGuid` | **0** | 0 | n/a |
| `LogonId` family | **0** | 0 | n/a |
| `flow_id` / `uid` | **0** | 0 | n/a |
| PID-like (`SourceProcessId` on one Sysmon EID 10 in each of 5 storylines) | **5** | **0** | yes, `actor.process.pid` |
| session-like: `mcp_agent` `session_id` (65 events: 2 in `ai_to_ot`, 63 in `supply_chain_ci`), `n8n` `workflowId` (1) | 66 | 1774 (1 + 1773) | `unmapped.mcp.session_id` on 65 events; **not on the alert, not read by ws8** |

Reading: **ground-truth parent/child and logon-session links authored in the twin
by construction: 0.** The twin builders author *steps*, and the oracle's
`allowed_relationships` are step-level (`causal_kind: execution`,
`credential_reuse`, e.g. `oracle_it_intrusion.yaml:42-44`), not event-level
process or session links. So the number the task asked for ("how many true links
exist per storyline and how many are recoverable from the current normalized
events") is: **true key-level links 0 (none authored); recoverable from current
normalized events 0 for process/logon/flow, and 1,774 `session_id` pairs on
normalized events that are then lost at the alert.** Nothing is recoverable at
the graph level today. A causal-edge precision/recall metric therefore cannot be
computed on the present twin; building the keyed storylines is a work package
(WP-7), not a measurement I could run. Seeds other than 7 were not measured
(a second run produced log lines on stdout that broke my JSON pipe; not
re-run). **[UNVERIFIED]** for other seeds.

## Decision (proposed)

### 1. What "causal" will mean, per edge basis

A **causal link** is a record between two member alerts of ONE incident, stored
beside (not instead of) the entity edges. The entity edges (`used_ip`,
`authenticated_as`, `caused_by` typed by MITRE, ...) **stay "entity-linked"
forever**: their typed kinds come from tactic labels, so renaming them "causal"
would repeat the mistake ADR-011 documents. The word "causal" is allowed in the
product ONLY for a link that satisfies all three conditions:

1. **A key condition.** Both alerts carry a causal evidence key with the same
   *namespace* and the same *canonical value within the same scope*, where the
   namespace's semantics says "this identifier names one process / session / flow
   / conversation". The accepted namespaces:

   | basis | key (self role -> related role) | scope the value is unique in | direction rule |
   |---|---|---|---|
   | `process_tree` | child `ParentProcessGuid` == parent `ProcessGuid` (Sysmon); or (4688) creator `ProcessId` == earlier `NewProcessId` on the SAME host **and** the child event time falls inside the parent's lifetime window known from logged events; PID-only matches without a start time are **not** causal-grade | tenant + host (Sysmon GUID embeds a machine part, still scope it) | parent -> child |
   | `network_flow` | same Suricata `flow_id` on one sensor, or same Zeek `uid` in one deployment, across conn/dns/modbus/alert | tenant + sensor id (not comparable across sensors) | none: **symmetric**, order from ADR-011 only |
   | `agent_session` | same MCP `session_id` (and optionally agent id) | tenant + agent runtime | none: symmetric; **self-declared**, so a link carries `trust: "declared"` and the UI must say so |

   **`logon_session` is NOT claimable until a boot-epoch source exists.** A
   Windows LogonId (4624 `TargetLogonId` == 4688/4672/4648 `SubjectLogonId`) is
   unique per host only until reboot, so its scope must be (tenant, host, boot
   epoch). No event provides the boot epoch: a 4624 carries no boot time, and
   the candidates (Sysmon Event 4 service-start, Security 4608 startup) are
   different events that would have to be correlated into every logon's scope,
   which no parser does and no capture had shown when this was written
   (2026-11-07). The Sysmon `LogonGuid` may be a per-logon id that needs no boot
   epoch; this was **[UNVERIFIED]** when written, because the only
   `EventData`-shaped Sysmon samples in the repo (on #153) were template-derived
   with invented values, and it was still marked so at acceptance. Real records were looked at on
   2026-12-22 (see Status, "Sysmon `LogonGuid` observed"): within each capture
   `LogonId` and `LogonGuid` matched one to one, but two separate machine
   launches had the same `LogonGuid` for the three service logons, so it is
   **not unique across machines**. Both launches also reported the same computer
   name, so scoping by host does not separate them. The colliding logons are the
   three service ids a basis must drop anyway, and no user-logon collision was
   seen. The layout is observed; the vendor documentation was not searched for
   it. `LogonGuid` remains a candidate, not a designed basis, and whether it is
   enough is the owner's decision. Until one is verified, `logon_session` is
   listed but emits no links (the `links[].basis` enum does not include it), and
   `LogonId` extraction in WS-2 is optional groundwork only. A LogonId
   match scoped by host alone is exactly the false-link case the Risks section
   calls a release blocker.

   Not in scope until grounded in a real capture: CloudTrail/Kubernetes request
   ids, n8n execution ids, CI run ids (listed in the inventory as unexamined).
   A key outside this table, or a PID without a start time, makes a link at most
   `entity-linked`.

   **Scope trust (who vouches for the scope).** The scope (a `Computer` name, a
   sensor id) is read from the record body, which any holder of the ingest
   token can write; ws1 has ONE shared bearer token
   (`FENGARDE_INGEST_TOKEN`), and `X-Fengarde-Source` is a sender-chosen label
   that the code itself says is "only trusted as far as the bearer token ... never
   an authorization decision" (`http_json_collector.py:83-84`). What ws1
   stamps into `meta` today (`handle_batch`, `:281-287`): `shipper_ip` (the TCP
   peer address, `self.client_address[0]`, not a header, so a sender cannot choose
   it, but behind a reverse proxy or NAT it is the proxy's address), `source` (the
   self-label, only if sent) and `shipper` (self-label of the adapter). **None of
   these reaches the normalized event today**: `shipper_ip` is read nowhere
   outside ws1 and the OCSF `siem` object has no field for it. So the scope trust
   is defined as follows, and WP 2/3 must carry `meta.shipper_ip` onto
   `siem.sender` (a contract addition, see 2a):

   | scope trust | meaning | how it is produced |
   |---|---|---|
   | `observed` | the scope is bound to an authenticated sender: the key hash includes the sender identity, so keys from two different senders can never be equal whatever the body claims | **sender identity = `siem.sender.ip` (ws1 `meta.shipper_ip`) when ws1 is reached directly, with no proxy/NAT in front; the operator must declare that (a ws1/ws4 setting, WP 5), default off.** A per-sender credential (token per host) mapped to a source id would be stronger and is out of scope here. `meta.source` alone never qualifies (self-label). |
   | `asserted` | the scope comes only from the record body; the sender is unauthenticated or shared (proxy, relay, flat token, no `siem.sender`) | the default today |
   | `declared` | the id is set by the monitored software itself (agent session) | `agent_session` |

   *2026-12-02, Proposed (S2, owner decides):* the `observed` row above is replaced by "Amendment S2" below: the
   identity comes from a credential ws1 verified (per-sender ingest token, or since S2-M a client certificate), never from
   `siem.sender.ip`, and `FENGARDE_WS1_DIRECT` is retired. B8 measured why: behind Docker Desktop's gateway every
   sender has the same address.

   Effect of binding the sender: an attacker holding the shared token, sending
   from their own address with `Computer: victim-host`, hashes to a different
   key than the victim's genuine events, so no link is forced. A host that
   changes address, or a log relay that forwards many hosts, loses links (recall
   only). A compromised host can still forge keys within its OWN sender scope;
   that is the existing trust in the host itself, stated in Risks.

   **Which links may be called what:** `causal` requires scope trust `observed`.
   An `agent_session` link is NEVER causal: it is at most `key-linked`, always
   labelled "declared by the agent" (owner-ratified amendment 2026-12-01; the
   earlier text allowed `declared` for `agent_session`). A link
   whose scope is `asserted` is at most `key-linked` and is labelled
   `trust: "asserted"`. The README claim with only asserted scope is the
   ADR-011 wording plus "key-linked (scope asserted by the log record, not
   authenticated)"; the word "causal" is not allowed.

2. **An order condition (ADR-011).** For a directed basis the parent/logon
   event must not be *strictly later* than the child by ADR-011's rule
   (`parent.last_ts_ms < child.first_ts_ms` is `before`; overlap or tie is
   `concurrent` and still allowed, since process creation and its first event can
   share a millisecond). A link whose logged order is *reversed* is emitted as
   `order: "conflict"`, **never labelled causal**: it is evidence of clock skew
   or forged time and is counted, not hidden. Symmetric bases take their order
   straight from ADR-011.

3. **A hop condition.** A path of links is causal only if **every hop** is a
   key link satisfying (1) and (2). No hop may be an entity edge or a tactic
   label. Maximum path length 8 (a design parameter; the ADR does not claim 8 is
   tuned).

Everything else, including all edges built today, is `entity-linked`. The
vocabulary is fixed so the product text can be checked: `entity-linked`
(shared actor/ip/device in one alert), `time-ordered` (ADR-011 intervals ordered,
no key), `key-linked` (condition 1 only, order concurrent on a symmetric basis,
or missing; owner-ratified amendment 2026-12-01: a tie keeps causal eligibility
only on the directed `process_tree` basis), `causal` (1 + 2 + 3).

### 2. Contract changes

**2a. OCSF event (Contract A, WS-2 output).** Use OCSF 1.1.0's own attribute
names. I checked the 1.1.0 schema pages (via `schema.ocsf.io`, a fetch tool
summarised them; confirm against the schema before coding **[UNVERIFIED]**
beyond the names):

| Field | In OCSF 1.1.0? | Use here |
|---|---|---|
| `process.uid` (string, "unique identifier for the process, assigned by the producing tool, used to correlate events") and `process.pid` | yes (`pid` or `uid` required) | `actor.process.uid` = Sysmon `ProcessGuid`; for 4688, `actor.process.uid` stays absent unless a start-time-qualified key is built (see PID rule) |
| `process.parent_process` (process object) | yes | `actor.process.parent_process.{uid,pid,name}` from `ParentProcessGuid` / `ParentProcessId` / `ParentImage` |
| `process.session` and `actor.session` (session object with `uid`) | yes (session object is embedded by Actor, Process, Authentication, Network Connection Info) | `actor.session.uid` = canonical LogonId; on 4624 the **new** session is `Authentication.session.uid` = `TargetLogonId` |
| `network_connection_info.uid` (string, "unique identifier of the connection") | yes; the 1.1.0 object has `uid`, `direction`, `protocol_name` but I did not find `community_uid` there | `connection_info.uid` = Suricata `flow_id` / Zeek `uid` |
| a per-sensor scope for the flow key | no OCSF equivalent found | **extension**: `siem.key_scope` (see below) |
| `siem.key_scope` (object `{host, sensor, boot}`; `boot` stays absent until a boot-epoch source exists) | **FENGARDE extension**, in the existing `siem` namespace ("never collides with OCSF fields", schema comment) | carries the uniqueness scope so a key on host A does not match one on host B. The host is the name the record reports: two machines under one name (clones of one image) are told apart only by a per-sender credential (S2). Without one, or with one token copied in the image, records can link across them. An equal `ProcessGuid` gives a wrong `process_tree` link, which reads `causal` when both machines send the copied token. An equal 4688 pid does so only with the same program name, and that link is only ever `reconstructed` (`eval/real/test_process_link_gaps.py`, made-up records) |
| `siem.sender` (`{ip, source}`) | **FENGARDE extension**; copied by WS-2 from ws1 `meta.shipper_ip` / `meta.source` (not carried today) | the authenticated-sender part of the key hash (see "Scope trust" above); `source` is a self-label and is recorded for display only |

The restricted profile in `contracts/ocsf-event.schema.json` is hand-written, so
these are additive optional properties on `actor.process` / `actor.session` /
`connection_info`; nothing already required changes; old events remain valid.
Raw values are canonicalised in WS-2: GUID lowercase without braces, LogonId as
lowercase hex without leading zeros, Suricata `flow_id` as a decimal string, all
capped at 128 chars; an empty, `0x0`, `-` or `{00000000-...}` value is dropped
(Windows uses `0x0` and `-` as "none"; treating them as keys would join every
unrelated event, so they are explicit negative tests).

**2b. Alert payload (WS-4 `make_alert`).** Add one optional field:

```
"causal_keys": [ {"ns": "proc"|"logon"|"flow"|"agent",
                  "role": "self"|"parent"|"issuer"|"member",
                  "h": "<first 16 hex of sha256(canonical_json([tenant, ns, sender, scope, canonical_value]))>",
                  "scope_trust": "observed"|"asserted"|"declared"} , ... ]
```

- **Hash input encoding (normative).** The tuple is serialised as canonical
  JSON (a JSON array of five strings, `ensure_ascii`, no whitespace, UTF-8) and
  that byte string is hashed. A plain `a|b|c|d` join is **forbidden**: for agent
  sessions both scope and value are free text from the log, so with `|` as a
  separator `("a|b","c")` and `("a","b|c")` hash identically and a sender can
  force a link between unrelated events. Canonical JSON (or an equivalent
  length-prefixed encoding) is injective over string tuples, so the delimiter
  cannot be forged. `sender` is `siem.sender.ip` when the operator declared ws1
  directly reachable, else the empty string (and `scope_trust` is `asserted`).
  The 16-hex truncation (64 bits) is a collision-rate choice, not a security
  boundary against a chosen-key attacker; an attacker who can choose both
  inputs still cannot make unequal tuples collide without a 64-bit preimage
  search, which is accepted for a `declared`/`asserted` label and noted in Risks.

- Computed from the **trigger event only**, by one shared helper (a pure function
  in `services/shared/`, so ws4 and the tests use the same code; ws8 never
  imports ws4). A stateful rule's alert still has one trigger event; keys of the
  other contributing events are NOT carried. This is a stated limit: a link can
  be missed (recall), never invented (precision). `event_ids` remains the drill
  down.
- **Size.** At most 6 entries, 16-hex digest each: about 70 bytes per key, under
  500 bytes per alert worst case, constant regardless of rule or event size. Hash
  not raw value: bounded, no PII/host path in the field, and equality is all ws8
  needs. The raw `actor.process.uid` etc. still ride on the alert through the
  existing `actor` passthrough (`main.py:689`) for display; `causal_keys` is
  what ws8 trusts. Alternative of passing raw values: Rejected (below, G).
- Absent field means "no key", never "no link possible".

**2c. ws8 linking (incident.graph v2, additive).** For each incident ws8 already
rebuilds the graph from live member entries (`_build_incident_graph_v2`,
`correlator.py`). Add `links[]` computed in the same pass:

```
"links": [ {"from_event_id": "...", "to_event_id": "...", "basis": "process_tree"|"network_flow"|"agent_session",
            "order": "forward"|"concurrent"|"conflict"|"unordered",
            "from_ts_ms": int|null, "to_ts_ms": int|null, "trust": "observed"|"asserted"|"declared"} ]
```
(`logon_session` is not in the `basis` enum until a boot-epoch source exists.
`trust` is the weaker `scope_trust` of the two endpoints' keys.)

Rules, all inherited from ADR-010 and made explicit:

1. **Scope: members of ONE incident only.** Keys never move an alert into an
   incident, never merge two incidents, never merge two per-entity tracks (ADR-010
   "tracks never merge" is untouched). A key shared by members of two different
   incidents produces no link and increments a counter (open question 2).
2. **The one exception to no-transitive-inference.** ADR-010 forbids joining two
   alerts "that merely share an entity". A causal key is not an entity: it names
   one process/session/flow instance. The amendment is exactly: *two alerts may be
   linked iff they carry an equal `(ns, h)` pair with compatible roles*, and a
   multi-hop path is allowed *iff every hop is such a link*. Shared actor/ip/device
   never links.
3. **Union by key, deterministically.** Members are grouped by `(ns, h)` into
   link groups (union-find over sorted member ids); within a directed group, a
   `self`/`parent` match yields parent -> child; within a symmetric group every
   pair is linked through its time-ordered neighbour chain, not a clique (a group
   of n members emits at most n-1 links, bounded by the 200-member cap and
   therefore <= 199 links per group, <= 600 per incident by the existing 3 x
   members bound for edges. That "<= 600" is the EDGE bound
   (`correlator.py:582`), not a links bound: a member carries up to 6 keys, so
   links per incident can reach 6 x 199 = **1,194** (200 members all in the same
   6 groups). Links therefore get their own cap of 1,000 with a
   `links_truncated` flag; that cap is reachable by design, truncation follows
   the deterministic sort below, and a test must hit it. Payload size is
   **unmeasured [UNVERIFIED]**).
4. **Determinism and idempotency.** Links are a pure function of the live member
   side table (keys captured at store time as `entry["causal_keys"]`, same pattern
   as `cooccur`/`typed_signal`), sorted by `(basis, from_event_id, to_event_id)`.
   Redelivery overwrites the member's own entry; a fresh instance must emit
   byte-identical payloads; `_graph_signature` must include the keys (a test must
   prove a changed key invalidates the cache). Eviction can drop a link
   (non-monotone, as ADR-011 documents for intervals).
5. **No fabrication.** A key with no counterpart emits nothing; an
   un-canonicalisable value is dropped at WS-2, not guessed.
6. **Dashboard/WS-3** treat `links` as unknown optional data: absent/ignored is
   safe. The consumer-strictness check ADR-011 requires covers this field too.

`caused_by` as a typed MITRE-derived entity-edge kind is left as is (no behaviour
change) but this ADR records that it is a **label, not evidence**, and the docs
must not describe entity edges as causal after this ADR.

### 3. Evaluation: causal-link precision/recall, with controls

Ground truth. The twin knows parent/child and session links *by construction*
only after its builders author the keys (the measured result above: they do not
today). WP-7 extends selected storylines so each builder emits, for every step
pair it intends to be linked, the same key on both raw events, and the oracle
YAML gains `causal_links: [{from, to, basis}]` derived from the builder, not
typed by hand. Truth is therefore independent of ws4/ws8 behaviour, which is the
property `oracle_derive.py`/`oracle_provenance.py` already guard for steps.
**[UNVERIFIED]** how much of that tooling can be reused; WP-7's first task is to
read those files.

Metric (names provisional), computed from the **emitted `incident.graph.links`**
(pipeline output, not the harness's event list), mapping alerts to steps through
`event_ids`/`trigger_event_id`:

- `causal_link_precision` = |predicted key links that are in truth| / |predicted|
- `causal_link_recall` = |truth links recovered| / |gradable truth links|, where
  *gradable* = both endpoint steps produced an alert inside one incident
  (unalerted endpoints are counted and reported as `unalerted`, never silently
  removed or scored as misses)
- `causal_direction_accuracy` = among matched directed links, fraction with
  `order: forward`; `conflict` counts against it
- `causal_coverage` = alerts in incidents carrying >= 1 key / all alerts in
  incidents (headline honesty number; **0.0 today** by the measurement above)

Controls (each must collapse the metric it targets, or the metric is rejected;
the existing `eval/adversarial/order_controls.py` pattern):

| Control | What it does | Must happen |
|---|---|---|
| `mirror` | reverse event times (existing control) | key links unchanged (recall stays), `causal_direction_accuracy` collapses; shows keys and order are separate evidence |
| `swap` | swap timestamps of two linked steps | direction accuracy drops, `conflict` count rises |
| `shift_1h` | shift all times | no change in links (keys are time-free) |
| **`key_shuffle` (NEW)** | permute key values among events **within each namespace and scope**, preserving the multiset of values | `causal_link_precision` and `causal_link_recall` each fall to <= 0.25 x baseline (and toward the analytic chance rate p0 = truth links / candidate same-namespace pairs); if they do not, the linker is matching on something other than the key and the gate fails |
| `key_drop` (NEW) | delete all causal keys | recall -> 0, `causal_coverage` -> 0, every link reverts to `entity-linked`; no link may remain labelled causal |
| `key_collide` (NEW) | give two unrelated events the same bare PID (no start time) or `0x0` LogonId | zero causal links produced (the weak-key and null-value rules hold) |
| `key_forge` (NEW) | a second sender (different `siem.sender.ip`) replays another host's `Computer`/scope and key values; and `("a\|b","c")` vs `("a","b\|c")` as scope/value | zero links between the forged and genuine events (sender is in the hash; the encoding is injective) |

Minimum n (owner to ratify, same style as ADR-011): at least **40 gradable truth
links**, over at least **4 keyed storylines**, covering at least **2 bases**,
no storyline contributing more than 40 %, and at least **15 links per basis**
for a per-basis claim; Wilson 95 % intervals reported. With 0 false links in 40
the Wilson lower bound on precision is about 0.91; at 15 it is about 0.80, which is
why per-basis claims need their own n. Below the minimum the harness prints
`insufficient_n`, not a score. Storylines whose logs have no keys (all syslog,
ASA, DNS, CloudTrail, k8s, OPC UA at present) are listed as `no_keys`, excluded
from the link denominators, and counted in `causal_coverage`, so a high link score
cannot hide a low coverage.

Quality floors on the pooled links (**owner decision 2026-12-23**, see the amendment of that date): Wilson 95 % lower
bound of precision >= **0.90**, recall >= **0.80**, direction accuracy >= **0.95**. These are the numbers behind
"precision gate" and "threshold" in the table below. Enough data but one floor missed, or a metric undefined, is `fail`.
Variants of one attack count as **one** storyline.

Claim wording by outcome (to be used verbatim in README/SSOT/dashboard):

| Outcome | Allowed wording |
|---|---|
| WP-7 not built, or n below minimum | "typed entity graph with event-time evidence" (ADR-011 wording). No "causal". |
| Precision gate passes on a basis, controls collapse, coverage reported | "key-linked causal links for <basis> on sources that emit <key> (coverage X %)". Per basis, per source. |
| Precision passes but `causal_direction_accuracy` below threshold (0.95) or `conflict` common | "key-linked", not "ordered causal"; investigate clocks. Below 0.95 the gate verdict is `fail` |
| `key_shuffle` does not collapse | no causal claim; defect in the linker |
| Gate passes on process_tree only, scope `observed` (authenticated sender) | "causal on Sysmon process trees" and nothing about logons, network or cloud |
| Gate passes but scope is only `asserted` (shared token, proxy/relay, no `siem.sender`) | "key-linked (scope asserted by the log record)"; the word "causal" is not allowed |
| Any basis with `trust: declared` (agent_session) | at most "key-linked", always shown as "declared by the agent", never "observed" and never "causal" (amendment 2026-12-01) |
| `logon_session` | no wording: not claimable until a boot-epoch source exists |

### 4. Honest scope

Can honestly claim causal links **once built**, and only at scope trust
`observed`: Sysmon-sourced process trees (GUID), Suricata/Zeek flows within one
sensor. **Not claimable yet**: Windows logon-session to activity (LogonId needs a
boot epoch no event provides; see section 1). **Conditional**: Windows
4688-only process trees (PID reuse), `agent_session` (self-declared). With scope
only `asserted`, every basis is capped at `key-linked`.
**Never**, from the current formats: syslog text (`sshd[pid]` is a PID with no
start time), Cisco ASA messages, DNS query logs, any source with no id the system
itself assigned. A `src_ip` match, a shared username or a MITRE tactic order is
`entity-linked` or `time-ordered` and is not upgraded.

What the owner had when this was written (2026-11-07): a real Windows 11 Fluent Bit 4.2.8 capture of the
Application channel (on #153; it settled the nested-`EventData` shape), but no
Windows Security or Sysmon capture yet. A Windows 11 lab with Sysmon installed
and an administrator-run Security channel was to produce EID 1/3/10/11 with
GUIDs and Security 4624/4688 with LogonIds; that capture was the missing
real-data input for whether real map-mode Sysmon output
carries `ProcessGuid` / `ParentProcessGuid` / `LogonGuid` in `EventData`. Security and Sysmon records have been
captured since, from 2026-11-13 (see Status; the captures are private). The EVTX corpus is available only through the
CI lane (not local).

### 5. Work packages (order and size)

| WP | Work | Size | Depends on |
|---|---|---|---|
| 0 | Owner decisions on this ADR and ADR-011 acceptance | S | ADR-011 accepted (order condition) |
| 1 | Windows 11 + Sysmon lab capture (owner): Sysmon EID 1/3/10 and (administrator) Security 4624/4688/4672 via Fluent Bit (Security and Sysmon channels were never run on #153's Application/System capture) and Winlogbeat; also look for a boot-epoch source and check Sysmon `LogonGuid`; commit as labelled fixtures | S (owner) / M (integrate) | none |
| 2 | OCSF restricted-profile additions + `siem.key_scope` + `siem.sender` (WS-2 copies ws1 `meta.shipper_ip`/`meta.source`); canonicaliser + negative tests (`0x0`, `-`, null GUID); **key-hash tests: canonical-JSON/length-prefixed tuple encoding, with a collision test where `\|` appears in scope and value (`("a\|b","c")` must not equal `("a","b\|c")`)**; `bus-topics.md` | S | 0 |
| 3 | WS-2: Sysmon + Windows 4688/4624/4672/4648 + AD parsers read the keys; Fluent Bit `Message` handling decided from WP 1 | M | 1, 2 |
| 4 | After PR #152 merges: read `flow_id` / `uid` on **all** record kinds (dns/modbus/dnp3, modbus.log); decide cross-tool `community_id` (not claimed) | S | #152 merged |
| 5 | WS-4: shared key helper + `causal_keys` on alerts (sender in the hash; `scope_trust`; operator setting declaring ws1 directly reachable, default off) | S | 2 |
| 6 | WS-8: key capture at store time, links, ordering with ADR-011 intervals, `INTERFACE.md`, tests (redelivery, fresh-instance, cache invalidation, no cross-incident link, null-key, PID-collision, **links cap: a 200-member incident with 6 shared keys yields 1,194 candidates and exactly 1,000 emitted with `links_truncated`**, forged-scope/second-sender, `asserted` never labelled causal) | L | 5, ADR-011 implemented |
| 7 | Twin: keyed storylines (start with `win_credential_theft`, `ransomware`, `phishing_bec`, `supply_chain_ci`; `logon_session` storylines wait for a boot-epoch source), oracle `causal_links`, metric, the seven controls (incl. `key_forge`), minimum-n guard, scorecard rows | L | 3, 6 |
| 8 | PR #153 (open, unmerged; adapter flattens `EventData`, changes `fluentbit_winevtlog.py`, `windows_eventlog.py`, System 7045 `StringInserts`) merge ordering with WP 3/5: WP 3 must be written against the flattened shape, so it should land after #153 | S | #153 merged |
| 9 | Product wording and dashboard rendering of `links` | M | 7 passes |

## Consequences

- The graph gains a second, separate layer. Entity edges are unchanged and still
  honest; the causal claim lives only on `links`.
- The cost is real: GUID/LogonId extraction in WS-2, one alert field, one ws8
  pass, and keyed twin storylines (the large item). Nothing here helps a source
  that emits no ids.
- `causal_coverage` will be low for a long time (0.0 today). The ADR forces that
  number next to any precision figure.
- The no-transitive rule gets one named exception; reviewers must check that no
  other join sneaks in through it.

## Risks

- **Key and scope forgery.** `agent_session` and any logged id are
  attacker-influenced; Sysmon GUIDs are only as trustworthy as the host. The
  scope is also read from the record body and ws1 has one shared ingest token,
  so a token holder could claim another host's scope: mitigated by putting the
  authenticated sender (`siem.sender.ip`) into the hash and by capping any
  link whose scope is merely `asserted` at `key-linked`. Not mitigated: a
  compromised host forging its own keys, a proxy/NAT that makes all senders
  share one address (then everything is `asserted`), and a 64-bit
  hash truncation against a chosen-collision attacker. The `key_collide`
  control covers accidental collisions; `key_forge` covers the scope and
  delimiter attacks.
- **Scope bugs** (LogonId reused after reboot, Suricata `flow_id` reused across
  sensors) would create false causal links; `siem.key_scope` and the collide tests
  exist for this and must be treated as release blockers.
- **Missed links** from trigger-event-only keys.
- **Twin circularity.** If the builder and the parser share the key-extraction
  helper, truth and prediction are not independent. The builder must emit raw
  source-shaped records and use its own key generation. **[UNVERIFIED]** until
  WP 7.
- Fixture realism: on `main` the only Windows Sysmon record is a transcribed,
  Message-only record from a Windows Server host and the winlogbeat fixtures are
  template-derived. On #153 there is one real Windows 11 record, but from the
  Application channel with no causal key; the Sysmon and Security samples there
  are template-derived. The one real Sysmon record in the repo is that transcription:
  a Sysmon event 1 from a published 2023 post, in `adapters/fluentbit_winevtlog.py`
  (`test_adapters.py:76` calls it "The REAL capture"), not byte-exact and with no
  capture file. No Sysmon or Security record from the project's own captures is
  committed (real records have been read since 2026-11-13; the captures are private).

## Alternatives considered and rejected

- **A. Infer causality from MITRE tactic order alone.** Rejected: it is the
  `caused_by` situation today (a label, no evidence); two unrelated actors doing
  tactics in kill-chain order would be "causal". The twin's own
  `false_correlation_rate` 1.0 (ADR-011 fact 1) shows what join-without-evidence
  looks like.
- **B. ML-based linking.** Rejected: not deterministic under redelivery, not
  explainable per link, and no labelled real data exists to train or validate it
  honestly. May be revisited only as a *suggestion* layer clearly marked
  `inferred`, never as `causal`.
- **C. Merge tracks / incidents by key.** Rejected: violates "tracks never merge"
  and makes incident membership depend on key presence.
- **D. Treat bare PID as a key.** Rejected: PIDs are reused; only a PID plus a
  verified start-time window can be a weak key, and it is `trust`-labelled.
- **E. Cross-sensor flow join (Suricata `flow_id` to Zeek `uid`).** Rejected: the
  ids are unrelated; the only portable key is Community ID, which is not present
  in either fixture set and is not claimed here.
- **F. Change entity edge kinds to "causal" when a key exists.** Rejected: mixes
  two evidence classes in one field the harness pins.
- **G. Put raw key values on the alert.** Rejected as the ws8 input: unbounded
  size and a PII/path-leak surface; the raw values stay on `actor.*` for display.
- **H. Do nothing; change wording only.** Remains the fallback and is already
  ADR-011's alternative I.
- **I. New topic for links.** Rejected: ADR-011 already puts evidence on
  `incident.graph`; a second topic adds a consistency problem for no gain.
- **J. Carry every contributing event's keys on a stateful alert.** Rejected for
  now: unbounded; revisit if recall is the binding constraint.

## Amendment S2 (2026-12-02): sender identity by credential, never by address

**Checked 2026-12-25:** step 1 is merged (PR #245) and live: `observed` needs a sender that ws1 verified by credential
(`services/ws4-detection/causal_alert.py`), and `FENGARDE_WS1_DIRECT` has no effect. The status line below is from
before the merge.

**Status: Proposed, owner decides.** The owner set the direction on 2026-12-02 ("identity by credential":
`observed` must be reachable on real deployments, including behind NAT and Docker Desktop's gateway, and never
granted on an address). The PR that adds this section (roadmap S2) also implements step 1 below; merging that PR is
the decision for step 1. Until then, the section 1 "Scope trust" table above stays in force on `main`. Principle the
owner set the same day: claim exactly, build boldly. Label each capability at the level it is proven, and build the
path to the stronger label.

**Why the section 1 rule fails.** Section 1 made `siem.sender.ip` the identity "when ws1 is reached directly". Nothing
checks that topology at run time, and the only measured deployment breaks it. B8
(`docs/reports/live-verification-2026-12-02.md` section 5) measured this on Docker Desktop with published ports: every
outside sender reaches ws1's HTTP listener as the gateway `172.21.0.1`, so `FENGARDE_WS1_DIRECT=1` would make keys
`observed` while one shared address vouches for every host. A UDP source address can be forged: B8 saw a forged
`10.66.6.6` accepted as the peer inside the Docker network. A peer address is a routing fact, not an identity.

**Rule.**

1. A causal key is `observed` only when its trigger event carries `siem.sender.auth = {method, id}`. The `method`
   must be one ws4 accepts (`causal_alert.AUTHENTICATED_METHODS`) and `id` must be non-empty. The sender part of the
   key hash is the canonical JSON `["<method>", "<id>"]`, so `("a", "b:c")` and `("a:b", "c")` cannot collide.
   `siem.sender.ip` is never hashed as the sender and never decides trust.
2. Only ws1 writes the marker, in `meta.sender_auth`, at the moment its channel verified a credential that names
   ONE sender. WS-2 copies it from `meta` only, never from the record body, as it already does for `shipper_ip`. An
   id that is too long is dropped, never cut. Since 2026-12-04 ws1 also signs it and WS-2 copies it only with a valid
   signature (see "Integrity on the bus" below), so a producer that writes the bus directly cannot set it.
3. These are never an identity, so they always give `asserted`, whatever `FENGARDE_WS1_DIRECT` says:
   - any peer address: direct, gateway, NAT, proxy, or an `X-Forwarded-For` hop, even one from a trusted proxy;
   - UDP and plain TCP syslog: no credential exists on these channels;
   - HTTP with the shared `FENGARDE_INGEST_TOKEN`: every holder presents the same token, so it says "a sender", not
     which one;
   - `X-Fengarde-Source` / `meta.source`: a self-label;
   - anything in the record body.

   A gateway- or NAT-stamped address is never an identity. The rule does not try to detect gateways, which would
   need topology knowledge ws1 does not have. It never uses an address at all, so a gateway address cannot become one.
4. **`FENGARDE_WS1_DIRECT` is retired.** It no longer upgrades trust and no longer changes the hash. ws4 logs a
   warning at start if it is still set. Bundled default: no compose file on `main` sets it, and B8 found that ws4's
   compose does not pass it through, so the shipped behaviour (`asserted` everywhere) does not change. Proposed
   bundled default for credentials: none issued. The shipped stack stays `asserted` until an operator gives a sender
   its own credential, and that applies to Docker Desktop too.

   **Follow-up (S3 hardened profile, PR #238):** that profile provisions only the shared `FENGARDE_INGEST_TOKEN`. After
   S2 a hardened install therefore gets no `observed` keys until it also provisions `FENGARDE_INGEST_SENDER_TOKENS_FILE`
   (one token per shipper, mounted read-only into ws1). This is correct behaviour, not a regression, but the profile
   should provision the file, or at least document the step, so `observed` can actually be reached there. Owned by
   the S3 work package; not changed here.
   Checked 2026-12-25: done. The profile mounts the file into ws1, and `tools/hardened_env.py --add-sender` issues the tokens.

**Credentials and what each proves.**

| method | channel fact ws1 verifies | sender id | state |
|---|---|---|---|
| `token` | the HTTP ingest request presented a per-sender bearer token listed in `FENGARDE_INGEST_SENDER_TOKENS_FILE` | the sender id that token is registered to | **built (S2 PR)**, tested end to end behind a shared gateway address |
| `mtls` | the ws1 client-certificate HTTPS listener itself verified a TLS client certificate against the operator's client CA | the certificate's subject CN (see "Client certificates" below) | **built (S2-M, 2026-12-15)**, zero-infra tested: two certificates behind one gateway address give two identities |
| `syslog_tls` | RFC 5425 syslog over TLS with a client certificate ws1 verified the same way | as `mtls` | **built (S2-M)**, same test |
| `proxy_mtls` | the S3 Caddy edge verified a client certificate and forwards its identity in a header | as `mtls` | **not built**. Accepted only from a peer in `INGEST_HTTP_TRUSTED_PROXIES`, only when the proxy strips any client-supplied copy of the header, and never derived from `X-Forwarded-For` |

**Token design (built).**
- *Mapping.* One `<sender_id> <token>` per line. The id uses the device-label character class (`[A-Za-z0-9._:@-]`,
  at most 31 characters; tokens are at least 32, so the two columns cannot be confused). The token, not the address or the label, names the sender: the label stays a display
  label.
- *Scope.* The key scope is the host or sensor from the record. The token's identity is added to the
  hash, so a key is scoped to (token sender, host). A sender can therefore only forge within its own identity, which
  is the "compromised host" limit already in Risks. A flow record with no host (every Zeek record) is scoped by
  (sensor, qualifier); under a token the qualifier is the token sender, not the peer address, so an authenticated
  sensor whose address changes (gateway, DHCP, dual-homed) keeps its flow links (S2 follow-up L3, 2026-12-03).
  Unauthenticated flows keep the old fallback (peer address, then the self-label).
- *Ingest ids and rate buckets (S2 follow-up L4, 2026-12-03).* Under a token, the idempotent `ingest_id`
  (`X-Fengarde-Idempotency-Key`) also hashes the sender, so another sender who knows the key and the exact record
  cannot produce the same id, and the per-source rate bucket is keyed by (sender, label), so one sender cannot
  drain another's bucket by claiming its label. Shared-token and unauthenticated requests are unchanged.
- *Refused at start.* Any of these refuses the HTTP listener, and because a sender token file is configured, ws1
  then exits with status 2 instead of staying up (a listener refused at construction counts as "not configured"
  to ws1's `/health`, so a silently missing listener would read healthy): a token that is not 32-512 printable ASCII characters, a
  sender id longer than 31 characters (so a line written as `<token> <id>` cannot pass), a token listed for
  two senders or twice, a token equal to the shared token, a malformed line.
- *Comparison.* Every presented token is compared in constant time against every registered token, with no early
  exit.
- *Issuance.* The operator generates one random token per shipper (for example `openssl rand -hex 32`), adds the
  line, restarts ws1 and configures the shipper. The token travels as `Authorization: Bearer`, so it must only ever
  cross TLS: the reverse proxy in front of ws1.
- *Rotation.* Up to four lines may share one sender id. Add the new token, switch the shipper, delete the old line,
  restart ws1. Both tokens name the same id, so the sender's keys stay equal across the rollover. After the old line
  is removed, the old token gets a 401.
- *Revocation.* Delete the line and restart.
- *Not built.* Hot reload without a restart, and a ws1-side token store.

**Client certificates (built, S2-M, 2026-12-15).** Code: `services/ws1-collectors/collectors/tls_identity.py`;
tests: `services/ws1-collectors/test_client_cert_identity.py` and section (g) of `tools/test_sender_trust_s2.py`.
- *Listeners.* Two opt-in ws1 listeners terminate TLS themselves: HTTPS ingest (`INGEST_MTLS_*`, port 8555, method
  `mtls`) and syslog over TLS (`SYSLOG_TLS_*`, port 6514, octet-counting framing, method `syslog_tls`). The
  bearer-token HTTP listener stays plain behind the reverse proxy and unchanged. A certificate listener takes no
  bearer token and no dev switch: one way in per port.
- *What is verified, at the handshake.* A client certificate is required (no certificate, no connection); it chains
  to a CA in the client-CA file, is inside its validity period, is usable for client authentication (OpenSSL's
  `ssl_client` purpose), is RFC 5280-conformant (`VERIFY_X509_STRICT`), and, with a CRL file, is not revoked. TLS 1.2
  or later, no session tickets.
- *Sender id: the subject CN, not subject plus fingerprint.* The table above first named "subject plus SHA-256
  fingerprint". A fingerprint changes with every re-issued certificate, so a rotation would split one sender's keys
  in two, unlike token rotation, which keeps the id. The CA is the registry instead: every certificate it signed
  names the sender in its CN. Exactly one CN of 1-64 characters of `[A-Za-z0-9._:@-]`; anything else gets 403 (HTTP)
  or a closed connection (syslog), never a substitute field. The id is hashed as `["mtls", CN]` or
  `["syslog_tls", CN]`, so a certificate sender never equals a token sender with the same name. The validity period
  is re-checked per request, and a syslog connection is closed when its certificate expires.
- *Consequence.* The client CA must issue FENGARDE sender certificates and nothing else; a corporate or public CA
  would let any holder of any certificate it signed speak as that certificate's CN. The same holds for any sub-CA
  below it (OpenSSL accepts the chain), so the sender CA carries `pathLenConstraint=0` and issues no intermediates;
  ws1 does not limit the chain length (Python before 3.13 cannot read the verified chain; the image runs 3.12).
- *Load.* `INGEST_MTLS_MAX_CONN_PER_PEER` caps the connections one address holds on the HTTPS listener, so a host
  that never finishes its handshake cannot take every slot. It is off by default: behind NAT or a Docker Desktop
  gateway every sender shares one address, and the cap would let one host lock all of them out (likewise
  `SYSLOG_TLS_MAX_CONN_PER_PEER`, defaulting to the connection cap). Without it, a host
  that can reach the port can hold the `INGEST_HTTP_MAX_CONCURRENT` slots for the handshake timeout (10 s) at a
  time. The syslog-over-TLS listener has its own dispatcher and rate budget: unauthenticated UDP or TCP traffic
  cannot spend the budget of verified senders.
- *On the bus.* Exactly like a token identity: `meta.sender_auth = {method, CN}` plus ws1's signature under
  `FENGARDE_SENDER_AUTH_KEY` (next section), so WS-2's check stays the single gate. Without a usable key a certificate
  listener refuses to start. A configured listener that does not start (missing setting, unreadable file, a CA file
  without a CA, a CRL file without a CRL, no key, bind failure) stops ws1 with status 2.
- *Rotation.* Issue a new certificate with the same CN before the old one expires; both name the same sender, so its
  keys stay equal. *Revocation.* Put the certificate on the CA's CRL, replace the CRL file, restart ws1 (the CRL is
  read at start; the restart also closes open syslog connections). Without a CRL, a certificate stays valid until it
  expires or the CA is replaced. With a CRL file, OpenSSL needs a current CRL for every CA in the client-CA file: a
  certificate from a CA without one, and every certificate once the CRL is past its nextUpdate, is refused, so the
  CRL is replaced before nextUpdate. ws1 refuses to start (status 2) with a CRL past its nextUpdate or not valid
  yet, a CA in the client-CA file whose subject key identifier no CRL's authority key identifier matches (when all
  CRLs carry one; otherwise a start warning, since names compare only after OpenSSL's normalisation), or a
  certificate in the CRL file (it would become a trust anchor). Not checked: a CRL's signature. A CRL that goes stale
  while ws1 runs is not detected: every handshake then fails (`*_tls_handshake_failed` rises). *CA rollover.* Put both CAs in the client-CA file (with a CRL file: a CRL of each), move the senders,
  remove the old CA, restart.
- *Not built.* `proxy_mtls` (a certificate verified by the Caddy edge and forwarded in a header); OCSP; CRL reload
  without a restart; certificate pinning; a spool on the certificate HTTP listener (a bus outage answers 503 and the
  shipper retries). Not measured: a live stack, a real shipper as the client.

**Integrity on the bus (2026-12-04, owner task after the #279 review).** Before this change WS-2 trusted
`meta.sender_auth` as it arrived on `raw.events`, so any producer able to write the bus (a Redis login, no ws1) could
name any sender and get `observed` keys. Decision: ws1 signs, WS-2 verifies (option B of the owner's task).
- *Mechanism.* ws1 writes `meta.sender_auth_sig`: HMAC-SHA256 under `FENGARDE_SENDER_AUTH_KEY` over the canonical
  JSON of a version tag, the method, the id, and the event it is stamped on (`ingest_id`, `tenant_id`, `received_at`,
  `source_type`, the raw record; ASCII-escaped JSON, so any record ws1 accepts can be signed). WS-2 checks it on the
  payload as received, before a shipper adapter rewrites `source_type` and the record, and copies `sender_auth` only
  when the signature is 64 lowercase hex characters and matches in constant time; a missing, malformed, wrong,
  truncated or moved signature drops it and counts it (`sender_auth_rejected` on WS-2's `/metrics`). A WS-2 without a
  usable key copies nothing and counts the drop apart (`sender_auth_unkeyed`), so a misconfiguration does not look
  like forgery attempts. A ws1/WS-2 key mismatch still counts as `sender_auth_rejected`: if every per-sender event is
  rejected, compare the two keys first. A record ws1 cannot sign, or cannot digest for an idempotency key (for example one nested
  too deep), is skipped like a malformed one; the rest of the batch is accepted. Code:
  `services/shared/sender_auth.py`.
- *Key.* At least 32 characters with at least 8 distinct ones, the same value in ws1 and WS-2, nowhere else (the base compose file passes it to
  those two services only). ws1 refuses per-sender tokens without a usable key (exit status 2 when the token file is
  set); WS-2 without the key copies no sender id. Both fail closed: a missing or mismatched key can only cost
  `observed`, never grant it. `tools/check_open_surfaces.py` reports which refusal a configuration triggers
  (row `sender-auth-integrity`; per-sender tokens without the key in ws1, or without the same key in WS-2, are
  OPEN, so `make up-hardened` stops first). The hardened profile generates the key (`tools/hardened_env.py`) and
  requires it for ws1 and WS-2. Rotation: change the value in both services and restart both
  (`make rotate-hardened ROTATE_ARGS="--only FENGARDE_SENDER_AUTH_KEY"`; never part of the default set). There is no
  old-and-new key window: events signed under the old key and still queued then read `asserted`.
- *What it does not stop.* The signature covers the fields named above and nothing else in `meta`. A copy of a
  signed event keeps its signature: it carries the same `ingest_id`, which every consumer already treats as one
  event, but its unsigned meta fields (`shipper_ip`, `shipper_proxy_ip`, `source`, `shipper`, `format`, `trace_id`)
  can differ from the original. A process that holds the key (ws1, WS-2, or anyone
  who reads their environment) can sign. Bus writers can still inject `asserted` events (Redis AUTH, SECURITY.md
  section 2, is the control for that).
- *Why not Redis ACLs only (option A).* Per-producer Redis users would stop a second producer on the live stack, but
  not in the memory-bus tests (nothing to test there), and they would also have to admit the other legitimate
  writers of `raw.events` (the spool replay inside ws1, `tools/dlq_peek.py --requeue`), which then could forge
  again. The signature travels with the event, so it is checked the same way on every path, including spool and
  requeue (both re-produce the payload unchanged). ACLs stay a reasonable second layer for the hardened profile; not
  built here.

**What changes for measured claims.** W3c (2026-11-30) measured the observed pass under `FENGARDE_WS1_DIRECT=1`
with the IP in the hash. After S2, the twin's observed pass gives each twin shipper its own per-sender token
identity, one per shipper IP, which is the same partition the IP gave. The scope negatives now run with the retired
flag set:
- no authenticated sender: must stay `asserted`;
- no `siem.sender`: must stay `asserted`;
- one shared gateway address with the shared token: must stay `asserted`. This was a recorded "operator error" row
  before; it is now a pass criterion;
- the same gateway with one token per host: must read `observed`, and a forger with its own token must join no
  genuine event.

`observed` in the twin means "the harness injected a per-sender token marker for every shipper" (no ws1 listener is
involved; the HTTP path itself is proven by `tools/test_sender_trust_s2.py`). It is not evidence that any real
deployment issues tokens.

**Residual risks.** A leaked per-sender token lets its holder speak as that sender: keys bind to the credential, not
the machine. Rotation limits the window. A producer that writes `raw.events` directly can still set any `meta` field
(`meta.shipper_ip` included), but since 2026-12-04 not a sender id WS-2 accepts: that needs ws1's signature (see
"Integrity on the bus"). Error messages and logs name a line number, never a token, an id or the key.

**Open question 5** (below) is answered by this amendment if accepted: per-sender credentials, not the direct-ws1
address.

## Amendment S13 (accepted 2026-12-02 in PR #243, implemented 2026-12-09): reconstructed process links

Design: `docs/design/proposals/2026-12-reconstructed-process-links.md` (owner answers in its section 9). This section records
what the amendment changes in this ADR and what the implementation does and does not do.

**Vocabulary.** A fifth label, terminal and never upgradable: entity-linked < time-ordered < **reconstructed** <
key-linked < causal (German "rekonstruiert"). A reconstructed process link is built by FENGARDE from host + PID +
process start time when the source assigns no process id (Windows Security 4688 / 4689 without Sysmon). It is shown,
graded and labelled, and it is **never causal**, at any scope trust.

**Path rule (amends condition 3).** A path that contains a reconstructed hop is labelled `reconstructed`, whatever the
other hops are; `ws8.causal_path_label` returns it after the entity-linked check. A producer-key link (`process_tree`)
beats a reconstructed one on the same hop.

**Implementation (branch `wp/s13-reconstructed-build`).**

- ws2 (`windows_eventlog.py`): 4688 maps `ProcessId` / `ParentProcessName` to `actor.process.parent_process`; 4689 is
  mapped (Process Activity, activity 3, "Process exited"); both stamp `siem.lineage = {family: win_security, op, host,
  pid, ts_ms, image, ppid?, parent_image?}` (contract `ocsf-event.schema.json`) only when host, PID (0 < pid < 2^32) and
  time parse. No `type_uid` or class is hand-set; no causal key is stamped.
- ws4 (`lineage.py`, `LineageTracker`): per (tenant, sender, bound, host, family) state of process lifetimes. The
  one-hop lookup of proposal 3.3: latest start at or before the child; hard rejects for an exit before the child (1 s
  tolerance, graded down), a `ParentProcessName` mismatch, a tombstone, a cold host (60 s after the tracker first sees
  it), a parent start never seen (never a bare-PID guess), a clock-step epoch boundary and a pid whose holder changed
  before the child. Grades `lifetime_tracked` / `lifetime_untracked` (no exit telemetry within 15 min, missed-exit
  rate above 1 %, exit within the tolerance, or exit unknown); the weakest hop names the chain. Ancestor walk at most
  8 hops, never past a failed hop. Identity `rproc` = `shared.causal_keys.rproc_hash` (namespace `rproc`, sender in the
  hash, NOT a `causal_keys` entry; the 6-key cap is untouched). The alert carries `lineage = {family, self,
  ancestors: [{h, hops, grade}], trust}`.
- ws8: an alert links to its **nearest alerted ancestor** in the same incident (proposal 3.6), basis
  `process_reconstructed` with `hops` and `grade`; a hit held by another incident is suppressed and counted
  (`ws8_reconstructed_links_cross_incident_suppressed_total`); an `rproc` smuggled into `causal_keys` is dropped.
- ws3 / ws7: the NIS2 draft and the console edge view (B5) label the link `reconstructed` / `rekonstruiert` with its
  grade and "via N unalerted processes"; `evidence_kind.link_verdict` and `evidence.ts` return kind `reconstructed`,
  never declared, never causal.
- Eval (`eval/twin/reconstructed_links.py`, section `reconstructed_links` of `scenario_matrix.latest.json`, ratchet
  `reconstructed/...`, scorecard rows): a SYNTHETIC 4688 / 4689 estate (4 hosts, 2 with exit auditing, a 160-value PID
  pool reused many times, six 4688 attack storylines per host) through the real ws2 -> ws4 -> ws8, graded against the
  builder's process tree, with every proposal 6.3 control. `eval/twin/causal_links.py` excludes the basis
  (`reconstructed_excluded`), so a reconstructed link can never enter a `causal/...` metric.

**Measured 2026-12-09 (seed 7, synthetic, builder-authored).** Gate per family / grade (proposal 6.4): `win_security /
lifetime_tracked` precision 1.0, Wilson lower bound 0.997, n 1453, 2 hosts; `win_security / lifetime_untracked` 1.0,
0.997, n 1468, 2 hosts; both `pass`. Recall 0.990 (misses: the cold-host guard), coverage 0.987; nearest-alerted-
ancestor links 48 / 48 (hop 1: 16, hop 2: 8, hop 3+: 24; small n). Gating controls all hold: `mirror` (127 links left
of 2921, precision 0), `swap`, `shift_1h`, `pid_shuffle` (precision 0.074), `pid_compress` (legitimate reuse from 64
values: 1.0), `drop_exits` (every link untracked, precision delta 0), `drop_parent_starts` (recall against the
baseline set 0.65, precision 0.995), `state_loss`, `clock_step`, `cross_host` at observed scope (0 cross-stream links),
`ancestor_chain` a-d, the B3 alert-level order controls and `never_causal`.

**Honest limits (each with its path to yes).**

1. Synthetic pass only. The first real capture (RD1 Windows Sandbox, 2026-12-10, one machine) was graded with the
   proposal 6.1 Sysmon pairing by `eval/real/rd1_capture_grade.py` (aggregate in `eval/real/rd1-grade-2026-12-10.json`,
   claims row `reconstructed-real-capture`: INSUFFICIENT). The tracker emitted 2 links, both correct, so each grade is
   `insufficient_n`: one host, and 22 gradable children of 4060. The churn's parent (the capture script) started
   before the capture began reading, and 20 of the 22 gradable children fall in the 60 s cold-host window. The
   earlier local B7 slices (61 s, no 4689) gave no grade either. Path: churn from a parent started after the capture
   begins and after the cold-host guard, a second machine (`run-lab.ps1` on a lab VM), and a host without 4689 for
   `lifetime_untracked`.
   On that capture the first grade (PR #321) found `mirror` failing the twin's pooled bar, 9 links against a baseline
   of 2, with the two sides covering different children (the 60 s cold-host guard holds the baseline down and
   mirroring moves that window to the end). The mechanism was in the tracker: under mirror a 4689 arrives before its
   own 4688, an exit with no earlier start was dropped, and the reused lifetime stayed open.

   **Held exits (design note, 2026-12-15).** An exit that finds no start at or before it on its PID, or only one that
   is already closed, is now HELD instead of dropped: for `EXIT_HOLD_MS` = 10 s of the host's event time (the jitter
   the twin holds at, limit 2), at most `EXIT_HOLD_CAP` = 512 per host (the oldest arrival is forgotten,
   `lineage_exit_held_capped_total`), and counted against `MAX_LIFETIMES` with lifetimes and tombstones (limit 9).
   When a start of that PID arrives at or before a held exit, the held exit closes it (oldest first,
   `lineage_exit_held_applied_total`); a held exit naming another image tombstones the PID, as an in-order exit does.
   A held exit is only applied within `EXIT_HOLD_MS` of the host's present: a clock step back forgets the held exits
   dated past the new present and expiry works on both sides (review of PR #325 by a separate AI session, F1: before that, an exit
   held from the clock left behind, or dated a day ahead, closed the next start of its PID in the new epoch far too
   late, its real exit was then held and expired, and a child long after the real exit linked `lifetime_tracked`).
   Two more rules make the bound hold for every exit, not only held ones: an exit EARLIER than the one a lifetime was
   closed with ends it there, and the later exit is held again for its own unseen holder
   (`lineage_exit_displaced_total`); an exit after a lifetime's `end_unknown` (another image held the PID by then) is
   held, never applied (review F6, also on main before: it used to make the dead lifetime alive until that exit). So
   every exit only ends a lifetime earlier, tombstones a PID or waits; it cannot add a link. Its cost is recall, when
   it belongs to a holder whose start is never seen and closes the next start instead. A redelivered held exit is
   dropped. Contract tests: `services/ws4-detection/test_lineage.py` (`held_exit_cases`, 12 cases: same-second
   reorder, the mirror mechanism, a 5 s reorder, image mismatch, expiry, cap, memory guard, in-order exits never held,
   a 1 h step back and an exit dated +1 day, a displaced exit, an exit after `end_unknown`, compaction with a held
   exit, redelivery caught by the held table; the four NEGATIVE review cases link on the tracker before the fix).
   Twin, seed 7: every ratchet atom and gating control unchanged (`mirror` 127 of 2921); 60 s jitter lower bound
   0.950, recall 0.025 (was 0.949 and 0.02); `pid_compress_overlap` (reported) untracked precision 0.942 (was 0.941).

   Re-measured on the RD1 capture: under `mirror` 3678 exits held and 3583 applied (the baseline run: 5 held, none
   applied); the baseline is unchanged (2 of 2 correct with the guard; 22 of 22 with the guard off,
   `guard_off_counterfactual`). `mirror` now emits 3 links, all wrong, with the guard on and with it off (9 with the
   tracker before held exits, measured locally). On the guard-off baseline of 22 (a baseline the guard does not
   suppress) the bar is 1.1 links, so `mirror` still FAILS; the bar is unchanged. Residual mechanism (traced on the
   capture): under mirror a lifetime's own exit precedes its start by the whole lifetime, so every exit of a reused
   PID is applied one holder off: it arrives while the PID's previous holder (earlier in mirrored time) is still open
   and closes that one instead of its own process. The wrong parent then ends exactly at the child's whole second,
   counts as alive at the child, and the 3 links are graded `lifetime_tracked`. A hold long enough to wait for the
   right start would also close real PID reuses, so the hold does not reach these. All 12 proposal 6.3 controls now
   run on the real records with the twin's bars (results in the committed JSON, `controls`); a control with nothing
   to exercise is never a pass. `controls_ok` stays false because `mirror` fails and `swap`, `pid_compress`,
   `clock_step` and `ancestor_chain` c / d cannot be exercised on this capture (no swappable pair, no cell with
   n >= 300, no baseline link straddling the step point, no chain deeper than 8 hops, no child with two alerted
   ancestors). Path: the kit change above, which raises the baseline the same 5 % bar is measured on and adds a deep
   chain, a double-alerted chain, a swappable pair and a link across the middle of the capture; and, if the residual
   stays above 5 % there, a tracker decision for a parent whose exit falls on the child's own second (the
   one-holder-off case), taken only if the twin shows it costs no recall. Every real-capture count here is in the
   committed JSON except the one marked local; the mechanism trace was a local probe on the capture.
2. Delivery jitter: holds at 10 s; at 60 s the lower bound is 0.950 and recall 0.025, because reordered records read
   as clock steps and no hop crosses an epoch (held exits, limit 1, only cover an exit delivered before its start).
   On the RD1 capture (limit 1) no jitter level emits a link with the guard on. Path: a bounded reorder buffer per
   host before `observe`.
3. A lost parent start whose PID and image match an older process with no exit record links to that older process.
   On a host without 4689 that link is graded `lifetime_untracked` (10 wrong of 1924 links with 20 % of starts
   dropped). On a host WITH 4689 it needs the old process's exit to be lost too (or delivered after the child), and it
   is then graded `lifetime_tracked`: the tracker cannot tell a lost exit from a live process (review of PR #311,
   probes R2b / R5; not measured by a twin control yet). Without an exit record the tracker cannot know the old
   process died. Path: exit auditing (4689), which the customer docs recommend with Sysmon, and a
   `drop_exits_and_starts` control that measures the tracked-grade case.
4. Two live holders of one PID (impossible on a real host, `pid_compress_overlap`, reported) drop untracked precision
   to 0.942.
5. Scope asserted: without a per-sender token two streams under one host name share one tracker (10 cross-stream
   links in `cross_host` at asserted scope). Path: S2 per-sender tokens (observed scope: 0).
6. Memory backend only: lineage is off when `FENGARDE_WS4_REPLICAS` > 1 or `FENGARDE_LINEAGE` is falsy (owner answer
   6). Path: a Redis-backed tracker state, not built.
7. `arrival_jitter`, OpTC scale (proposal 6.2, owner: later) and ETW / DCStart snapshots (proposal 3.5) are not built.
8. The parent is the parent of record: PPID spoofing changes what 4688 and Sysmon both report (shared limit with
   `process_tree`).
9. Capacity (review of PR #311, B1). Eviction at `HOST_CAP` and at `MAX_HOSTS` uses lazy heaps, O(log n) per record:
   the earlier full scan cost 15.7 ms per start at 8 192 lifetimes. Each PID unit evicted at `HOST_CAP` leaves a
   tombstone, and tombstones only age out after `HORIZON` in event time, so a stream whose records share one
   timestamp never pruned them (delta review of PR #311, S3: 291 808 tombstones after 300 000 such starts, growing
   with every record). Now a host holding more than `TOMB_CAP` (4 x `HOST_CAP` = 32 768) tombstones is dropped whole
   and comes back cold, and tombstones count against `MAX_LIFETIMES` (default 250 000,
   `FENGARDE_LINEAGE_MAX_LIFETIMES`) with lifetimes: past it, whole least-recently-touched hosts are dropped and come
   back cold. Trade-off: a tombstone is never dropped alone before `HORIZON`, because it may be what blocks a false
   link, so the cap costs recall instead: a host that sustains more than about 45 new PIDs per second past
   `HOST_CAP` (32 768 tombstones within the 15-minute horizon) is dropped each time. A dropped host (at `TOMB_CAP`,
   `MAX_HOSTS` or `MAX_LIFETIMES`) loses every lifetime it held: it is cold for 60 s, and after that a child of any
   process started before the drop still never links, because no start for its parent is held (rule 6); only
   processes started after the drop can be parents again. Eviction is FAIR-SHARE per sender (re-reviews of PR #311,
   S6, S7 and S9; owner's choice): at `MAX_HOSTS` the least recently ARRIVED host of the sender most past its
   reservation goes, and the `MAX_LIFETIMES` guard does the same in lifetimes plus tombstones plus held exits (at
   most `EXIT_HOLD_CAP` = 512 per host, limit 1). The sender is the
   authenticated token or client certificate when bound; everyone else counts together as one sender ("Token-less
   senders" below), shared out inside by peer address, else source label. Always per tenant: token ids are
   chosen per ws1 instance (one `TENANT_ID` each), so the same id in two tenants is two senders (S9: merging them let
   tenant t2's "collector" burst take tenant t1's "collector" from 3 000/3 000 links to 0/3 000, reserved or not; per
   tenant it is 3 000/3 000). Eviction priority only, never a link or a trust claim. Arrival order, never the
   sender's clock (S4: hosts dated ten years ahead used to be never evicted). A collector token can hold a RESERVED
   share (`FENGARDE_LINEAGE_RESERVED_HOSTS`, `[<tenant>/]<sender id>=<hosts>` pairs, `default` tenant when left out,
   1 to 9 ASCII digits, adding up to less than `MAX_HOSTS`; a reservation names one (tenant, token) sender, so it is
   held once; a reserved sender also gets that fraction of `MAX_LIFETIMES`; an invalid value reserves nothing, ws4
   logs why and still starts: N21; a bare `collector=8000` is the `default` tenant's, so a collector in tenant t1
   needs `t1/collector=8000`, and `lineage_reserved_unseen` counts reservations no host has arrived for since start
   (never unmarked once seen), since a typo reserves for nobody and shrinks the unreserved slots). The sender whose
   record forces an eviction takes the slot from the sender most past its reservation only when that sender holds
   more; on a tie it gives up its own least recently arrived host, so two senders never take hosts from each other in
   turn. Who is safe, in every order of arrival: a reserved collector while it holds no more than its reservation,
   against any number of other identities; and any verified sender holding no more than its reservation (if any) plus an
   equal share of the unreserved slots (`MAX_HOSTS` minus the reservations, divided by the verified senders holding
   hosts past their reservation, plus one for all token-less ones); the memory guard applies the same condition to
   lifetimes. A verified sender holding MORE is safe from
   token-less senders only for the hosts it holds before they fill the table ("Token-less senders" below). Measured at
   the default caps, collector token A with 8 000
   hosts against a 10 000-host burst from token B, links to parents started before the burst: A reserved at 8 000
   keeps 8 000/8 000 whether it is quiet during the burst or keeps shipping. A sender holding more than its share can
   lose ALL its pre-burst ancestry: A unreserved, quiet during the burst and returning after it, 0/8 000 (1 000/8 000
   if it keeps shipping during the burst: it is cut to 5 000 slots and its hosts cycle through them); A holding 8 000
   hosts with only 5 000 reserved, the same 0/8 000 and 1 000/8 000. A with 5 000 hosts, no reservation: 5 000/5 000
   (3 814/5 000 before S7); A with 3 000: 3 000/3 000. Before S6, one token's 10 000-host burst took other senders'
   links from 50/50 to 0/50; it is 50/50 now. What remains: k colluding tokens split the unreserved slots
   with the other verified senders. **Token-less senders** (built 2026-12-24; before, each peer address was a sender of
   its own, so 10 000 addresses with one host each took a quiet, unreserved collector token's 8 000 hosts from
   8 000/8 000 links to 0/8 000): a peer address or a source label can be made up (UDP addresses can be spoofed, an
   IPv6 /64 holds many), so shares go out in two levels, in the host table, the `MAX_LIFETIMES` guard and the
   dropped-host table alike. Level one: every verified sender is one sender, and all senders ws1 did not verify are ONE
   sender together. Level two: they share what they hold among themselves by address or label, by the rule above. On top
   of that a token-less record never takes a place from a verified sender: when no other token-less host can go, its
   host is refused or dropped, which counts as a drop, so its covered time is kept (`lineage_tokenless_refused_total`).
   A verified sender that needs a slot takes it from the token-less ones while they hold at least as much as any other
   sender past its reservation and more than it does itself. Measured with the change: the same collector keeps
   8 000/8 000, quiet or shipping, when it was there first. When the 10 000 addresses come first (they can after a ws4
   restart) or arrive mixed in, it takes slots from them only up to an equal part and then gives up its own oldest
   host for each new one: 5 000 slots, 0/8 000 links (0/8 000 before the change too). The limit is exact: 5 000 hosts
   keep 5 000/5 000, 5 001 that send in turn keep 0/5 001; with 5 000 reserved it is 7 500 and 7 501; with 8 000 reserved all 8 000 keep
   their links in every order (`test_lineage.py`, `arrival_order_cases`).
   *How a deployment without tokens is recognised:* it is not. There is no switch and no detection that could be wrong or
   flip: with no verified host held there is nobody to share level one with, so level two has the whole table and is
   the rule from before (checked against the code before the change on 810 000 random records: same hosts, dropped
   hosts, chains and counters; `test_lineage.py` keeps comparing twelve addresses alone with twelve tokens alone). The
   first verified sender takes slots one by one as it needs them. The rejected alternatives: a setting (one more thing
   to get wrong), and "a token was seen once" (one record would change the shares of a whole deployment at once).
   *What it costs:* in a mixed deployment all token-less senders together get one part, however many real forwarders
   they are; a token-less forwarder with many hosts is the sender most at risk, from verified senders' demand and from
   other addresses (0/3 000 links after 10 000 addresses with one host each), and token-less hosts behind one forwarder
   share its address as one identity. And because a verified host never goes for a token-less one, verified senders that
   fill the table first leave the token-less ones only the slots they hold at that moment, down to none; that number
   does not grow back while those hosts are held, and held hosts do not expire (a ws4 restart clears them). THIS LIMIT IS
   NEW with the change and needs no attacker: a token with 10 000 hosts, then an honest token-less forwarder with 3 000
   hosts, 0/3 000 links, where it had 3 000/3 000 before. It is counted and logged:
   `lineage_tokenless_lost_total` goes up for every record refused and every token-less host pushed out while verified
   senders hold hosts, and ws4 logs one warning with that count, at most every 10 minutes.
   `lineage_tokenless_refused_total` alone would miss it: with 100 token-less slots held nothing is refused, the
   forwarder's hosts push each other out of those. Path to yes for such a forwarder: a per-sender token and a reservation
   (a reservation names a token, so it does not cover input without one).
   Input with no token, address or source label shares one identity per tenant. A DROPPED host that comes back
   rejects a link when the child, or the parent start it would link to, falls at or before the latest event time its
   dropped state covered (`host_dropped`; re-reviews S8, S10). That time is the latest of its last clock epoch and of
   earlier epochs it left by a step back of at most `HORIZON` (a late record or a small correction), never the
   all-time high (N20: a host whose clock ran an hour, or ten years, ahead and was corrected before the drop links
   again 60 s after it returns). Before these fixes a child could link to an OLDER start of its parent pid, a wrong
   parent: after a clock step on the returning host (probe R), after one record 110 s late before the drop (R2), and
   for a child later than everything the drop covered when the parent kept running and a late older start of it
   arrived (G). Not covered: a step back of more than `HORIZON` just before the drop is taken as a clock correction,
   so the earlier epoch's time is not kept and an R2-shaped wrong link is possible then. The covered time never ages
   out (re-review S11: before, it was cleared once the host's clock was `HORIZON` past it, and a late older start of
   a parent that never exited linked again, probe GL). The cost (LG): a TRUE parent whose start record arrives after
   the return, dated inside the covered time, never links either; it cannot be told apart from G, and it is the same
   rule as a child of a process started before the drop never linking. The covered times are held for the last 32 768
   dropped hosts (128-bit key digests), SHARED OUT PER SENDER like hosts, reservations and the two levels included: a
   reservation covers the same fraction of this table as of `MAX_HOSTS` (8 000 of 10 000 hosts: 26 214 entries), all
   token-less senders count as one, and a token-less entry never pushes out a verified sender's. Past the cap, the
   oldest entry of the sender most past its reserved entries is forgotten (`lineage_dropped_floors_forgotten_total`), so
   a verified sender holding no more than an equal share of the table keeps its entries whatever another sender drops,
   and one holding more can lose its oldest down to that share (two tokens: 20 000 entries fell to 16 384 after the
   other's 200 000 drops; with 8 000 hosts reserved all 20 000 stay). The same 16 384 are left when token-less entries
   filled the table first and the 20 000 came after them; in the other order all 20 000 stay. Before the share,
   42 768 new-host records from one other token, 2.1 s, made the tracker forget a dropped host's time and probe R's wrong link came back; once the table
   was full, 32 768 records did. Before token-less senders counted as one, 42 769 records from distinct peer addresses
   did the same to a verified sender's single entry, 22 769 to the oldest of 10 000, and 65 535 to all of them. What
   remains: about 32 768 colluding tokens that each drop one host make it forget another token's single unreserved entry,
   and as many token-less addresses do that to a token-less sender's (never to a verified one's), which is also
   forgotten when verified senders' entries fill the table. A
   covered time in the future (a host whose last epoch is future-dated when dropped) blocks that host's links until
   its clock passes it (recall, that sender's own host only). A host whose first record is future-dated is cold from
   its first real record, not until that date (N16). Memory (S5): images are held as 128-bit digests, so a lifetime
   costs the same with any path length, and a host's tables are rebuilt once it holds less than a quarter of a peak
   of at least 8 entries (N17). Highest measured at the default caps, with the inputs named in ws4 `INTERFACE.md`:
   177.8 MiB (tracemalloc), plus a full dropped-host table measured on its own: 6.25 MiB when one sender's drops fill
   it, 17.9 MiB when every drop comes from a different sender (195.7 MiB summed, from separate measurements). This is
   a measurement,
   not a proven bound: strings in the host key (tenant, sender,
   host name) are held per host and per redelivery identity. A
   host without 4689 never prunes unique-PID lifetimes, so it fills `HOST_CAP` after about 8 192 starts and then
   holds about the last 8 192. The 10-second prune pass scans one host's PIDs and its tombstones (at most `HOST_CAP`
   + `TOMB_CAP` entries), about once per 10 s of event time per host. Path: measure on an RD1 / OpTC-scale capture.
10. Replay (review of PR #311, S1 / N3). A redelivered record changes nothing: it is dropped before the clock check,
   against the held state and a bounded set of recent record identities (32 768). A UNIQUE record more than 1 s late
   still opens a clock epoch (limit 2). After a ws4 restart the tracker is cold, so a redelivered trigger re-emits
   its deterministic `alert_id` with a different (usually empty) `lineage`; ws8 keeps the first copy it saw.
    Amended 2026-12-25 (before the second Windows recording): a start counts as redelivered only when the pid, the
    time, the image **and** the parent pid match. 4688 times have whole seconds, so a pid reused at the second an
    older holder started at, after a clock step back, was taken for that holder and linked across the step (found
    by the `clock_step` control on simulated captures). Still not told apart: two starts that agree in all four;
    and both processes keep the same `rproc` identity, which is made of host, pid and start time.
    Amended 2027-01-01, second exit: a pid and its reuse can also **exit** in the same second, and the second 4689
    was dropped as a repeat, so the reuse stayed alive and a later child linked to it. Now only the same record under
    the same `siem.ingest_id` is certainly a redelivery. An exit naming another image than the lifetime ended at that
    second is a new record. Any other exit that only matches an applied one is still not counted and moves no clock,
    but every lifetime of the pid started by that second ends "unknown" there: no later child links to it. The host
    remembers (pid, second) for such an exit, and for a held exit pushed out at the per-host cap, so a start that
    arrives late is born ended "unknown" too, also after a clock step back. One entry per pid, counted and capped
    like tombstones; a repeat never takes a held-exit place. Cost (recall only): a re-send under a new id does this
    to a pid reused in that second. Still open: two exit lines identical byte for byte from a sender whose ids are
    derived from the line; and, as before, a held exit that expires (10 s of event time) or is forgotten at a clock
    step before its start arrives: that start then looks alive, and a later child of a reused pid can get a **false**
    `lifetime_tracked` link.
11. Grading gaps (review of PR #311, N1 / N2). A child 4688 without `ParentProcessName` (pre-Windows 10 / Server
   2016 builds) skips the reuse name check, so that hop is graded `lifetime_untracked`. ws8 links to the nearest
   alerted ancestor that is still a live member of the incident: an ancestor that was alerted but has aged out of
   the window or the member cap is skipped, so the hop count can pass over an alerted process.

## Amendment 2026-12-23: quality floors, variants, own-lab captures

Owner decisions of 2026-12-23 (dialog, relayed by the coordinating session), taken **before any real network capture
exists**, so that no result could influence them.

1. **Floors.** Until now the gate checked how many links there are and that `key_shuffle` collapses, not how many are
   right. A `pass` now also needs, on the pooled links: Wilson 95 % lower bound of precision >= 0.90, recall >= 0.80,
   direction accuracy >= 0.95. Recall and direction are the plain rates; only precision uses the interval. With 80
   links drawn, 2 wrong ones pass (0.913) and 3 fail (0.896); with 40, none may be wrong. A run with enough data that
   misses a floor is `fail`, not `insufficient_n`. An undefined metric never passes.

   **Each basis also has to hold on its own** (owner decision 2026-12-23, after the review of PR #362, before any real
   network capture). The pooled rates let a perfect process half carry a network half with every link wrong. A basis
   with >= 15 gradable links counts towards the two bases, and is claimable, only if on its own links recall >= 0.80,
   direction accuracy >= 0.95 and its own `key_shuffle` collapses to <= 0.25 x baseline. A basis that misses one makes
   the verdict `fail`, with the basis named. The precision of one basis must also be >= 0.90 as a plain rate. There is no Wilson bound per basis, because it cannot be met at this size:
   24 of 24 gives 0.862. A wrong link counts against the basis it was drawn on, also outside every storyline. An
   undefined metric never counts.
   Links in one tree, and repeated runs of one tree, are not independent. The Wilson bound is a fixed pass mark (at
   most 5 wrong of the planned 118), not 95 % confidence about new attacks. Repeats add links, not evidence. Network
   direction is right by construction, and an alert that FENGARDE misses shrinks the number of gradable links: the
   result reports planned links beside gradable ones.
2. **Variants.** Variants of one attack count as ONE storyline, for the minimum of 4 and for the 40 % share. Their
   results may still be shown one by one. For the planned network capture, all `FBLAB-N<n>` markers are one storyline.
3. **Own lab.** A capture from the owner's lab is enough for `why-evidence`, `cap-causal-graph`, `causal-key-linked` and
   `causal-real-capture`, always labelled **"real recording, own lab, not independent"**.
   Added 2026-12-24 (owner decision, before any recording exists): the network recording runs on a cloud machine, which
   counts as the owner's lab for this, and is labelled **"real recording, own cloud lab, not independent"**. Windows
   recordings on the owner's PC keep the label above. The grader takes the label from the recording's own description
   and refuses any other value.

**Which capture counts** (owner decision 2026-12-23). The first complete Windows capture and the first complete network
capture, by the start time in their own metadata, count for the gate. All others, failed or incomplete attempts
included, are reported next to them and never pooled. Zeek is the sensor that counts; Suricata is reported separately.
The grader lists every capture it is given with its time and state. A capture that was made and not handed to it cannot
be noticed by it: the operator lists every attempt. The plan must not change after recording: the grader refuses a
counted Windows capture whose `kit_plan_sha256` or per-marker attack differs from the repo's plan. The grader trusts
these times. Captures made before 2026-12-23 do not count (owner decision 2026-12-23). A complete
capture from the old kit, without `workload.json`, is listed and never counted. If a tie is refused and the operator
leaves a capture out, the report names it. Two captures it cannot put in order are refused, and a
damaged capture that would count stops the run; a later damaged one is listed.

**Effect on earlier results: none changes its verdict.** The synthetic pool has 61 of 61 (lower bound 0.941, recall and
direction 1.0; per basis 40 of 40 `process_tree` and 21 of 21 `network_flow`) and stays `pass`. The one real capture (2026-12-10) stays `insufficient_n`.
Checked 2026-12-25: a real network recording was graded since (`docs/reports/network-recording-2026-12.md`): 36 of 36
planned `network_flow` links, none wrong, verdict still `insufficient_n`. There is no Windows recording beside it yet.

**Windows storylines (owner decision 2026-12-23, second the same day).** The kit's five storylines were one process tree
run five times, so by decision 2 they were one storyline. The owner decided to add three clearly different attacks before
any capture. The kit's plan now holds four (takeover, document host, destruction, persistence), says which one each
`FBLAB-S<n>` marker runs, and `storyline_gate.py` counts all runs of one attack as one storyline; a marker without an
attack is not gradable. The plan is 8 runs, 82 process links, each tree with at least 4 parents so that `key_shuffle` still
collapses (design note, section 4). Planned and simulated only: the Windows capture has not been run.

## Amendment 2026-12-25: links between two alerts of one process (`same_process`)

Owner decision of 2026-12-25, relayed by the coordinating session: show these links, and leave them out of the 90 %
floors for recordings. Before it, two alerts of one process had no link at all (roadmap D9, gap 1).

**The link.** `links[]` basis `same_process`: two member alerts of one incident hold the same `proc` key with role
`self`. The alerts of one key are chained in time order (at most n-1 links, never one from each to each). It reads
"the same program". It never reads "caused by". Trust, `order`, the cross-incident rule and the determinism rules are
those of the other key links. It is **not** an entry of the key table of section 1: it adds no key, and it is not in
the producer's basis map.

**Its label, from the rules of section 1.** Condition 1 (an equal key naming one process) holds. A causal claim also
needs a relation between a cause and an effect, and there is none here: the two alerts are two observations of one
program, neither made the other, and the only order between them is time, which section 1 calls `time-ordered`, not
causal. `network_flow` may read causal on a forward order; that is not carried over, because a process makes many
unrelated actions in its life. So a `same_process` hop is **`key-linked` at most** (the vocabulary's word for
"condition 1 only"), at any trust or order. By the hop rule (condition 3, "a path is at most as strong as its weakest
hop") a path that uses it is therefore never `causal`; with a `process_reconstructed` hop it stays `reconstructed`.
Where the same hop also has another key link, that link carries it: the path does not depend on `same_process`.

**Grading.** The real-capture graders and the synthetic grader share `causal_links.grade_storyline`. It leaves these
links out of precision, recall and direction, and out of the order controls' conflict and link comparisons, and counts
them in `same_process_excluded` (`same_process_links` in the storyline gate's output). No floor, threshold or other
rule of the gate changes. These links are therefore **ungraded**: no figure says how often they are right.

**Controls.** On made-up records (`eval/real/test_process_link_gaps.py`): `key_shuffle` leaves at most a quarter of the
right pairs; `mirror` keeps the pairs and turns every direction round, so, as on `network_flow`, the direction is the
time order and is never evidence.

**Older readers.** `links[].basis` is a new value of an existing field; `version` stays 2. A console or report
template from before this amendment treats an unknown basis as `entity-linked` with "no accepted key" and prints the
raw name: it claims less than the data, never more. The key annotation gives such a link no keys. A grader from before
it would count the link as a wrong one, so grade with a grader that knows it.

**Limits.** The key is only as good as section 1's: two clones under one host name that share a `ProcessGuid` can be
joined as one program (gap 4). A Security 4688 alert holds no key, so it is joined to nothing (gap 3). A child whose
start raised no alert is still not joined to its alerted parent (gap 2).

## Open questions

1. Should `links` also appear on the `incidents` payload? Proposed no (that
   payload stays byte-for-byte untouched).
2. Cross-incident key hits: count only, or emit a `related_incidents` hint later?
3. Boot epoch for LogonId scope: no event carries boot time reliably;
   **[UNVERIFIED]** which field (Sysmon `Event 4` start, Security 4608, or
   Sysmon `LogonGuid`) is usable. Sysmon `LogonGuid` was observed on real
   records on 2026-12-22 (Status, "Sysmon `LogonGuid` observed"); Sysmon
   `Event 4` and Security 4608 were not examined. **Open, owner decides:**
   whether `LogonGuid` is enough. Scoping by host did not separate the two
   launches that collided; they collided only on the three service ids a basis
   must drop anyway, and no user-logon collision was seen. Until answered,
   `logon_session` is not claimable (section 1).
4. Does the dashboard need to draw `links` at all before WP 7 passes?
5. Sender authentication: is `siem.sender.ip` (direct ws1, no proxy) enough for
   `observed`, or does the owner want per-host ingest credentials mapped to a
   source id? The former ships sooner; the latter is the only fix behind a proxy.
   Checked 2026-12-25: answered by Amendment S2 as built: credentials, never the address.

## Owner sign-off checklist

Tick each line (or edit it) before any code starts.

- [ ] 1. Confirm the corrected fact list in the Context table (notably: `flow_id`
  is read by nobody on `main`; Sysmon does not read `ParentProcessId`). Confirm
  the Windows record facts as updated against #153: the old adapter fixture is a
  2023 transcribed Windows Server Sysmon specimen (keys only inside `Message`),
  while #153 carries a real Windows 11 Application-channel capture (no causal
  key) showing the `EventData` nesting that its adapter flattens; the project
  had captured no Security or Sysmon record when this was written (both have
  been captured since, see Status).
- [ ] 2. Approve the vocabulary: `entity-linked`, `time-ordered`, `key-linked`,
  `causal`, and that entity edges are never called causal.
- [ ] 3. Approve the three conditions (key, order via ADR-011, every hop keyed)
  and the namespace table, including that PID-only and `declared` keys are weak,
  that `logon_session` is not claimable until a boot-epoch source exists, and the
  scope-trust rule (`observed` needed for "causal"; `asserted` caps at
  `key-linked`; sender in the key hash; canonical-JSON hash encoding).
- [ ] 4. Approve the amendment to no-transitive-inference (equal-key links within
  one incident only; tracks and incidents still never merge).
- [ ] 5. Approve the contract additions: OCSF `actor.process.uid`,
  `parent_process`, `actor.session.uid`, `connection_info.uid`; extensions
  `siem.key_scope`, `siem.sender`; alert `causal_keys` (hashed, <= 6, trigger
  event only);
  incident.graph optional `links[]` (`version` stays 2).
- [ ] 6. Ratify the evaluation: metrics, seven controls (incl. NEW `key_shuffle`,
  `key_drop`, `key_collide`, `key_forge`), minimum n (>= 40 links, >= 4 storylines, >= 2 bases,
  <= 40 % per storyline, >= 15 per basis), Wilson intervals, `no_keys` handling.
- [ ] 7. Ratify the claim-wording table.
- [ ] 8. Commission the Windows 11 + Sysmon capture (WP 1) and confirm it comes
  before parser work.
- [ ] 9. Confirm sequencing against ADR-011 acceptance and PRs #152 / #153.
- [ ] 10. Confirm A, B, C, D, E, F, G, I, J stay rejected and H is the fallback.

## Status

Proposed 2026-11-06 (revised 2026-11-07 after review). Accepted 2026-11-13 by blanket owner decision (checklist items open).
**Owner-ratified amendments 2026-12-01** (relayed by the planning session; recorded in B3, PR #221): (1) `agent_session`
links are never causal: they cap at `key-linked` and are always labelled "declared by the agent" (section 1 "Which links
may be called what" and the outcome table). (2) Ties: `concurrent` keeps causal eligibility only on the directed basis
`process_tree`; on a symmetric basis a tie is `key-linked` (the vocabulary line). ws8 `causal_path_label` and the console
(`evidence.ts`, #220/#222) implement both.
**Proposed 2026-12-02 (S2, owner decides):** sender identity by credential, never by address; `FENGARDE_WS1_DIRECT`
retired. See "Amendment S2" above; it replaces the `observed` row of the section 1 "Scope trust" table if accepted.
(Checked 2026-12-25: step 1 is merged and live.)
No code, contract, schema or eval file is changed by this document.
**Amendment S13 (accepted 2026-12-02, PR #243; implemented 2026-12-09):** the `reconstructed` tier for Windows
4688 / 4689 process links, never causal. See "Amendment S13" above for what is built, the synthetic grade and the
limits.

**Review status.** An independent Opus review of 2026-11-06 found six issues;
each was checked against the files and all six were real. Fixed in this
revision: (1) stale statements about the Windows record, #153 and map-mode
output, now updated with the facts on #153 (real Windows 11 Application capture,
`EventData` nesting, 7045 `StringInserts`), with the still-unknown parts (no
Security/Sysmon capture, Sysmon GUID presence in real output) kept
**[UNVERIFIED]**, and checklist item 1 reworded; (2) the key hash joined fields
with `|`, which is forgeable for free-text scope/value, now canonical-JSON with a
required collision test (WP 2); (3) scope came from the record body, now
sender-bound in the hash with a three-level scope trust and rules for which
links may be called causal; (4) the link bound "<= 600" was the edge bound, now
1,194 against the 1,000 cap; (5) `logon_session` is moved to not claimable until
a boot-epoch source exists; (6) the branch was rebased onto ADR-011's current
tip by merge (see git history). Not fixed because outside a docs change: the
code and contract work itself, and every measurement still marked
**[UNVERIFIED]**.

**Measured 2026-11-26 (W3b, branch `wp/w3b-causal-gate`, stacked on PR #205).** The section 3 gate is now wired into
`eval/twin/report.py`, `eval/adversarial/scenario_matrix.py` (section `causal_links`), the ratchet (`causal/...` atoms)
and `eval/SCORECARD.md`; thresholds are unchanged (40 gradable links, 4 storylines, 2 bases with 15 each, 40 % per
storyline, `key_shuffle` to <= 0.25 x baseline). Pooled over the 9 storylines whose oracle declares `causal_links`
(seed 7, real parsers, real ws4, real ws8): 61 gradable links (40 `process_tree`, 21 `network_flow`), largest storyline
share 0.131, precision, recall and direction accuracy 61/61, `key_shuffle` precision 0.125 and recall 0.098, verdict
`pass`. **All telemetry is synthetic and builder-authored**; no real Sysmon, Zeek or Suricata capture goes into this gate, and sender
scope is asserted by the record, so the allowed wording stays "key-linked", not "causal". Two honest limits: the
shuffle collapse has a chance component (19 of 20 seeds collapse; seed 1 leaves precision 0.275), and `key_forge` is
not run on the real storylines (ws4 hashes the raw key material away).

**Measured at scope trust `observed` 2026-11-30 (W3c, branch `wp/w3c-observed-scope`, stacked on #213).** The same gate, seed and thresholds with `FENGARDE_WS1_DIRECT=1` and `siem.sender.ip` in the key hash: 61 gradable links (40 `process_tree`, 21 `network_flow`) over 9 keyed storylines, precision, recall and direction accuracy 61/61, `key_shuffle` precision 0.125 and recall 0.098, verdict `pass`. `scope_trust` is `observed` on all 171 graded keys and all 61 emitted links (checked on the data). `key_forge` runs on the real storylines and produces no link between a forged and a genuine event. This is the section 3 outcome-table row "gate passes at scope `observed`" on SYNTHETIC, builder-authored telemetry, where `observed` means the pipeline was configured with ws1 directly reachable; it is not evidence that a real deployment is, and behind a proxy the flag must stay unset (set wrongly, keys read `observed` while one ip vouches for no host). Which README word this licenses is the owner's decision. **Known gap (roadmap B3), closed 2026-12-01 (next paragraph):** the `mirror`, `swap` and `shift_1h` order controls were not run on the causal links and there was no mixed-path hop test, so direction accuracy 61/61 was not backed by an order control and the section 3 outcome row was not fully met. `key_forge` runs at the shared-hash level and as an event-level forgery through the real ws4 (same-sender replay as positive control; mutation-tested against a ws4 that labels keys `observed` while leaving the sender out of the hash).

**Order controls and hop rule measured 2026-12-01 (B3, branch `wp/b3-order-hop-controls`).** `eval/twin/link_order_controls.py` runs the section 3 `mirror`, `swap` and `shift_1h` controls on the causal links in BOTH passes (asserted and observed). They rewrite the alert `time` that ws4 hands to ws8, leave the keys untouched and re-run the real ws8; raw events are not rewritten, so ws4's windows are not re-run (a raw rewrite would measure ws4, not the linker). The checks were written before the storylines were measured. Same 9 keyed storylines, seed 7, SYNTHETIC builder-authored telemetry, identical numbers in both passes: **baseline** direction 61/61, 0 `conflict` links; **mirror** precision and recall unchanged at 61/61, direction 0/61, 40 `conflict` links (every `process_tree` link; no tie, so no link is immovable); **swap** (the two steps of one truth link per storyline exchange start times: a `process_tree` link on 5 storylines, a `network_flow` link on the 4 flow-only ones) direction 42/57, `conflict` 0 -> 11; **shift_1h** links and grades identical, direction 61/61. Per basis: `process_tree` 40/40, mirror 0/40, swap 29/40; `network_flow` 21/21, mirror 0/21, swap 13/17. `swap` also requires the swapped pair itself to be emitted and flipped (it is, on all 9). A mutant per control turns it red: a ws8 whose `_link_order` ignores time fails `mirror` and `swap` on the fixture and on the real storylines, but only through the 5 storylines with `process_tree` truth links (40 links): **on the 4 flow-only storylines `mirror` and `swap` pass by construction, and a time-blind ws8 still passes there**, because a flow link always runs earlier -> later. `shift_1h` is a positive control and its only demonstrated failure is a harness mutant (the processing clock frozen at the unshifted run's latest event), not a product mutant. Two findings, recorded, not tuned away: (1) under `swap` precision and recall fall to 57/61, because a `network_flow` group of 3 or more members is linked as a time-ordered neighbour chain, so on that basis the clock decides WHICH pairs are linked, not only their order; keys and order are separate evidence for `process_tree` and for 2-member flows only. (2) The 21 `network_flow` links count in direction accuracy, but their "direction" is that chain order, so `mirror` flips them by construction; only the 40 `process_tree` links test a direction the key itself carries. **Hop condition.** ws8 emits single-hop `links[]` only and composed no paths, so condition 3 had no code. `correlator.causal_path_label` (pure, read-only, not on the emit path, no consumer yet) now labels a path of member events over one incident graph: `causal` only if every hop is an emitted key link (directed for `process_tree`), every hop `forward` in path direction (a `concurrent` tie only on the directed `process_tree`; on `network_flow` and `agent_session` a tie is `key-linked`), every hop `observed` and none on `agent_session` (an agent hop is `key-linked`, labelled declared), and at most 8 hops (both rules as amended by the owner on 2026-12-01, see Status); otherwise `key-linked` or `entity-linked`. Of parallel links on one pair the strongest carries the hop. `services/ws8-correlation/test_causal_hops.py` runs the real Correlator: a path A -proc-> B ~ C ~ D -flow- E whose middle hops are only entity edges (a shared device with a tactic-derived `caused_by` kind, a shared ip) and tactic labels yields exactly the links A->B and D-E, and no path through B ~ C or C ~ D is `causal`; a 9-hop keyed chain is capped at `key-linked`, its first 8 hops are `causal`. Mutation proofs: weakening `_path_hops_keyed` to "any hop", a `_causal_link_candidates` that also links members sharing only the entity track, removing the cap, accepting ties on every basis and accepting `declared` / `agent_session` hops as causal each turn the test red. ADR-012 condition 3 is implemented as a tested labelling function (`causal_path_label`); ws8 emits single-hop links only and no product surface composes or labels multi-hop paths yet. With both in place the section 3 controls all exist and pass on this data; the wording the outcome table allows is still the owner's decision, and everything above is synthetic, builder-authored telemetry.

**Keyed coverage split measured 2026-12-02 (B4, branch `wp/b4-keyed-coverage`).** Section 3 asks for `causal_coverage` as the headline honesty number; `eval/twin/keyed_coverage.py` now publishes it per trigger source, per rule family and per rule, next to precision on the scorecard. 126 of 297 attack alerts (0.424) carry keys, every one triggered by a Sysmon (61 of 69), Suricata (34 of 34) or Zeek (31 of 31) record; by rule family `common` 76/166, `win` 50/77, every other family 0 (agent 0/17, ot 0/13, dc 0/11, bank 0/8, n8n 0/2, cloud, email, m365 0/1). Unkeyed 171, reason read off ws4's own key extraction: 146 `source_emits_no_key`, which is CORPUS-relative (no record of that source in this corpus had a key): 18 of them are twin data, Windows 4624 (17) and 4672 (1) records authored without TargetLogonId / SubjectLogonId, which the Windows parser maps to a logon key when present; for the other Windows triggers (4104, 1102, 7045, 4728 / 4732 / 4726, 5136) the parser maps no key for that record type; the rest come from sources with no producer id (Active Directory 4625, syslog, ASA, DNS, CloudTrail, OPC UA, Modbus, vSphere, ...). 17 `scope_missing`: the mcp_agent parser stamps no key scope (the ADR-012 agent_session scope is not implemented), so no agent key reaches an alert. 4 `pid_only` and 4 `no_producer_key_on_record`: twin Sysmon records built without ProcessGuid (real Sysmon carries it). 0 `key_not_on_alert`. The twin has no Security 4688 or 4662 trigger. `keyed_linkable` beside `keyed` (owner decision 2026-12-02: only keys ws8 can link, proc / flow / agent; a logon key is keyed, never linkable): 126 of 297, equal to keyed, because no twin alert carries a logon key; on real Windows Security data the two differ (the B7 lab's keyed 4624 / 4648 carry logon keys only). So keys exist where a producer assigns an id ADR-012 accepts AND the corpus record carries it: the twin's Windows triggers carry none (logon fields not authored, or a record type the parser maps no key for), and the mcp_agent parser stamps no key scope. Real lab slice (B7, measured locally on one machine, not in the repo): Sysmon 1 / 5 / 11 records always carry ProcessGuid, Security 4688 never (PID only), and the real Security 4624 / 4648 records were keyed (logon); only 2 of 12 alerts carried a key, and every lab key was scope trust asserted (no shipper_ip, FENGARDE_WS1_DIRECT unset). This is a measurement of the synthetic corpus, not a coverage target, and nothing was tuned.

**Twin logon fix measured 2026-12-03 (B4 follow-up, branch `wp/twin-logon-ids`).** The twin's Windows 4624 / 4672 records were the data gap above; they now carry `TargetLogonId` / `SubjectLogonId` (`scenario_kit.logon_id`, a deterministic id per host, user and time), and `eval/twin/test_keyed_coverage.py` (f) checks every twin 4624 / 4672 / 4648 record for it, runs one storyline through the real parser and ws4, and strips the ids again as a mutant. 144 of 297 attack alerts (0.4848) carry keys, 126 of them (0.4242) a key ws8 can link (`keyed_linkable`: proc / flow / agent); the 18 more are the twin's Windows 4624 (17) and 4672 (1) records, which now carry the TargetLogonId / SubjectLogonId real Windows records carry, so the parser maps a logon key that ws4 puts on the alert but ws8 cannot link (no logon basis). By source: `windows_eventlog` 18/51 (linkable 0), Sysmon 61/69, Suricata 34/34, Zeek 31/31, every other source 0; by rule family `common` 94/166 (linkable 76), `win` 50/77. Unkeyed 153: 95 `source_emits_no_key` (sources with no producer id: Active Directory 4625, syslog, ASA, DNS, CloudTrail, OPC UA, Modbus, vSphere, ...), 37 `no_producer_key_on_record` (33 Windows record types the parser maps no key for, 4104 / 1102 / 7045 / 4728 / 4732 / 4726 / 5136, which moved here from `source_emits_no_key` because the source now keys other records; and the 4 twin Sysmon EID 3 records without ProcessGuid), 17 `scope_missing` (mcp_agent), 4 `pid_only`, 0 `key_not_on_alert`. In the four flow storylines each lateral 4624 is now logged and shipped by the host it happened on (its own `meta.ip` / `meta.shipper_ip`, one per target host, no longer the source workstation's), so at observed scope its logon key carries that host's per-sender token identity and is `observed` like every other graded key (scope check holds at both scopes). No twin storyline has a real 4624 / 4672 session pair: all 47 twin 4624 / 4672 records at seed 7 carry distinct logon ids and neither 4672 shares a host with a 4624 of its storyline, so no two logon keys are ever co-held. Causal links, precision, recall, direction accuracy and the order controls are unchanged. One control number moved, by RNG noise: the `key_shuffle` negative control's gate-seed precision went 0.125 -> 0.1333 (recall 0.0984). The new logon key groups draw from the seeded shuffle before the process groups (`logon` sorts before `proc`); with logon held out of the draw it is 0.125 again and only `pdf_exploit_lateral` moves (1/8 -> 1/5), reproduced by `eval/twin/test_key_shuffle_rng_shift.py`. It still collapses at <= 0.25 x baseline and 19 of 20 sweep seeds collapse as before. The sweep worsts (precision 0.2745 -> 0.26, recall 0.2295 -> 0.2131) moved only because the worst seed changed, not because the control got stronger. The linkable number is the one this ADR's causal claims rest on, and the logon fix did not move it: a logon key names a session on one host between reboots, and ws8 has no logon basis (section 1). S12 (next paragraph) moved it to 143 of 297, but the 17 more are declared agent keys that the gate never grades, so the causal-eligible proc / flow count stays 126 of 297.

**agent_session scope implemented 2026-12-03 (S12, branch `wp/s12-agent-session-scope`).** The mcp_agent parser stamps `siem.key_scope = {sensor: "mcp_agent", runtime: <agent id>}` (section 3's "tenant + agent runtime"), and ws4 scopes the `agent` key by canonical JSON `[runtime, qualifier]` (qualifier = `siem.sender.ip`, else `siem.sender.source`, as for a flow), never by a host; no agent id or no qualifier, no key. The runtime is the agent's self-reported name (a product name like `claude-code`, not an instance), so without the qualifier two machines running the same agent would share a key on a shared session string (S12 review SF1; negative test: two sender hosts, same agent and session, two keys, no link). Re-measured on the same twin, seed 7, on top of the twin logon fix above: 161 of 297 attack alerts (0.5421) keyed and 143 of 297 (0.4815) keyed_linkable, the 17 more linkable ones through a declared agent key only; source `mcp_agent` 17/17, family `agent` 17/17; unkeyed 136 (95 `source_emits_no_key`, 37 `no_producer_key_on_record`, 4 `pid_only`, 0 `scope_missing`). Every agent key is `declared`; the `agent_session` links it forms (ai_to_ot 1, supply_chain_ci 2) are key-linked, declared by the agent, never causal. The pooled gate never grades them, in code: `eval/twin/causal_links.DECLARED_BASES` makes an agent_session truth link non-gradable (reason `declared_basis`) and an emitted declared link neither a prediction nor a false positive, so the basis can never become claimable (S12 review SF2; gradable by basis stays process_tree 40, network_flow 21). Test: `tools/test_agent_session_keys.py`.

**Before any logon basis (follow-up, not started).** Two gaps a `logon_session` basis must close first, both found in the #268 review: (1) `shared.causal_keys.canon_logon_id` keeps the well-known service-session ids `0x3e7` (SYSTEM), `0x3e4` (NETWORK SERVICE) and `0x3e5` (LOCAL SERVICE), which every boot of every host reuses, so two unrelated events on one host can share such a key; a basis must drop them. (2) The logon key's scope is the host (`Computer`) with no boot qualifier, so a LogonId reused after a reboot collides; this is the boot-epoch source this ADR already requires before `logon_session` is claimable. Today neither gap reaches a link: ws8 links no logon key.

**Sysmon `LogonGuid` observed 2026-12-22 (open question 3; no decision changed).** Looked at: three Windows Sandbox
captures (two of 2026-12-08, one of 2026-12-10) and three host lab captures of 2026-11-13. The captures stay private and
are not in the repository, so this cannot be reproduced from it.

- Every Sysmon 1 record carries `LogonGuid`. Within each capture `LogonId` and `LogonGuid` matched one to one.
- In all 14 distinct decoded id / GUID pairs (20 rows, counted per capture) the GUID read as: a prefix (first group),
  the logon time in epoch seconds (groups two and three), and the `LogonId` (last 8 bytes, little endian). The prefix
  was the same in all three Sandbox captures although one had a different computer name, so it does not identify a
  machine.
- For the two logons that also had a fresh Security 4624, the embedded time equalled the 4624 time to the second.
- The SYSTEM logon (`0x3e7`) time was 10 seconds after the host's boot event (Kernel-General 12). One
  host boot was checked.

Limits:

- The Security 4624 `LogonGuid` was all zeros in all 25 records (10 distinct logon ids). These were service and
  local-account logons, so only for those is it shown that Security records join through `LogonId` alone; no domain
  logon was looked at.
- Two separate Sandbox launches on 2026-12-08 shared the **same** `LogonGuid` for `0x3e7`, `0x3e4` and `0x3e5`, so it
  is **not** unique across machines. (That both started from one image snapshot is inferred from their equal logon
  times, not checked.) Both launches reported the same computer name, so scoping by host does not separate them. The
  colliding logons are the three service ids a basis must drop anyway ("Before any logon basis" above); no user-logon
  collision was seen. The key hash also holds the authenticated sender, which was not examined.
- The layout is observed; the vendor documentation was not searched for it.

`logon_session` stays unclaimed: no parser, contract or `links[].basis` changes here, and whether this observation
satisfies the boot-epoch condition of section 1 is the owner's decision.

**Measured on real recordings 2026-12-25 (no decision changed).** Label: real recording, own lab, not independent
(Windows Sandbox, owner's PC) and real recording, own cloud lab, not independent (network, 2026-12-24). Report:
`docs/reports/windows-recording-2026-12-25.md`; aggregate: `eval/real/storyline-gate-2026-12-25.json`.
The grader stamped the sender token itself and ws1 was not in
the path; without a token the same process links come out as `asserted`, which section 1 does not allow to be called
causal. `eval/real/storyline_gate.py` gives `pass`: 118 gradable links (82 `process_tree`, 36 `network_flow`), 5 storylines,
largest share 0.3051, precision, recall and direction accuracy 118/118 (Wilson 95 % lower bound 0.9685), `key_shuffle`
precision 0.1136 and recall 0.0847, no order control failed. The first complete Windows capture counts (the second
attempt); the incomplete first one and the third (planned variant without exit records) are listed, graded on their
own (`insufficient_n` each) and not pooled.

Keyed coverage per basis and source (section 3), never pooled: `process_tree`, Windows: 110 of 222 alerts carry any key
(49.5 %), 102 (45.9 %) a process key; the other 8 are logon keys from event 4672, which never link. Security 4688
alerts carry no key, so every process link runs between Sysmon alerts. `network_flow`, Zeek: 222 of 222. How hard the
test was: a guess by process number alone gets 82 right of 83 drawn on the storylines, and the 82 links are 41
different ones, each run twice. Only direct parent-child pairs count.

What it licenses, by section 3's outcome table. The row applied is "Precision gate passes on a basis, controls collapse,
coverage reported", with the wording "key-linked causal links for <basis> on sources that emit <key> (coverage X %)".
Both bases meet it, each only where every sender has its own ingest token:
"key-linked causal links for process_tree on sources that emit ProcessGuid (Sysmon)" (coverage 45.9 % with a process
key) and "key-linked causal links for network_flow on sources that emit a Zeek uid", within one sensor (coverage
100 %). The label "real recording, own lab, not independent" goes with both. The rows "n below minimum" and "scope is only `asserted`" do not apply.

What it does not license:

- Section 1 says "`causal` requires scope trust `observed`". `observed` here comes from a per-capture sender token that
  the grader stamps itself, as in the twin; ws1 is not in the path. No real deployment is shown to issue tokens.
- No statement about direction on `network_flow`: the basis is symmetric and its order is the time order. Only
  `process_tree` is evidence for direction.
- Nothing about `logon_session`, `agent_session` or Suricata as the counted sensor (reported beside: 36 of 36, never
  pooled), nothing about reconstructed links, no rate for new attacks, not "the first alert caused the second", and not
  "independent".
- `key_drop`, `key_collide` and `key_forge` were not run on the recordings.
- Self-made attacks, one PC, one sandbox image, one network lab, and no attacker who avoids or forges keys.

**Reconstructed links (S13) on the same PC.** With exit records (`eval/real/rd1-grade-2026-12-25.json`): 1396 emitted,
all correct, 1397 gradable. Without exit records (`eval/real/rd1-grade-2026-12-25-noexit.json`): 1397 emitted, 1396
correct (the other has no Sysmon partner record), 1396 gradable, Wilson 95 % lower bound 0.996. Verdict
`insufficient_n` for one reason, one host; `pid_compress` is the one control not met, for lack of a graded cell. S13
limit 2 reads differently here than on the twin: on both captures the precision gate holds up to 1 s of arrival jitter
only.
