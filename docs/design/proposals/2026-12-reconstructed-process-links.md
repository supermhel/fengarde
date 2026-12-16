# Proposal: ADR-012 amendment, a separately labelled "reconstructed process link" tier

**Status: Accepted with amendments by the owner, 2026-12-02** (relayed by the planning session). The amendments are
worked into the text below: ancestor linking (3.6, control in 6.3), a local B7 measurement step before code (WP-R0b),
an ETW producer-key check before the ETW parser (WP-R6b), R3 after S2's sender identity (3.1, WP table), the gate's
host definition (6.4), and R1 started now. Section 9 records each answer. Still a design record: no file in
`services/`, `contracts/`, `eval/` or the console changes because of this document. The accepted text moves into
`docs/design/adr/012-causal-evidence-keys.md` as a dated amendment, and each work package below gets its own PR.
**Date:** 2026-12-02. **Amends, if accepted:** ADR-012 section 1 (vocabulary and namespace table), 2b (alert
`causal_keys`), 2c (`links[]`), 3 (evaluation) and 4 (honest scope). ADR-010 / ADR-011 are unchanged.

**Owner rule this answers (2026-12-02):** "claim exactly, build boldly". Don't hide a capability to stay honest.
Label it at the level it is proven, and build the path to the stronger label.

**How to read the claims.** Code facts cite files on `origin/main` `0813fc41`. Facts about real Windows captures come
from the B7 local measurement (2026-12-01, numbers only, the slice stays outside the repo). OpTC field facts come from
PR #241 (`docs/optc-drop`, open), which records a 2 GB head sample read on 2026-12-02. Anything I did not run or open
is marked **[UNVERIFIED]**. Sizes and costs marked **[ESTIMATE]** are arithmetic, not measurements.

## 1. Problem

ADR-012 allows the word "causal" only with a key the producer itself assigned: Sysmon `ProcessGuid`, Suricata
`flow_id`, Zeek `uid`. On top of that it needs an order that isn't contradicted, every hop keyed, and an `observed`
scope. That rule is honest, and it has a cost:

- **Windows estates without Sysmon get no process link at all.** `windows_eventlog.py` deliberately sets no process
  `uid` on 4688 (comment at the logon-key block: "its pid is host-local and reused, and no start-time-qualified key
  exists"). On the real lab capture (B7), Security 4688 carried a process key on **0 of 189** and **0 of 125**
  records. In the same capture, every Sysmon 1 carried `ProcessGuid` and `ParentProcessGuid`. The same lab action
  produced a keyed alert where Sysmon saw it and a key-less alert where only 4688 saw it. Most real companies run
  Security auditing without Sysmon.
- **The owner dropped the DARPA OpTC dataset** (PR #241, RD2). OpTC's ETW kernel Process Start records carry
  `ProcessId`, `ParentId`, `UniqueProcessKey` (a kernel object address, child only), `CommandLine`, `ImageFileName`
  and `UserSID`. They carry no process GUID and no parent key, so ADR-012 can extract nothing from them.

The product today shows *no* parent/child relation for these sources. That is the "hide it to stay honest" outcome
the owner rule rejects. This proposal adds a tier that shows the relation, grades it, and never calls it causal.

## 2. Vocabulary (question 1)

### 2.1 Name and place

**Kind name: `reconstructed`.** Full label: **"reconstructed process link"**. Link basis in data:
`process_reconstructed`. Hash namespace: `rproc` (carried in the alert's `lineage` field, 3.6, not in `causal_keys`).

Why not "inferred": ADR-012 Alternative B reserves `inferred` for a future ML suggestion layer. Two different
mechanisms must not share one word. "Reconstructed" says what happened: FENGARDE rebuilt the link, and the log source
did not state it.

Place in the fixed vocabulary (weakest to strongest evidence of a parent/child relation):

| Kind | Evidence | Who assigned the identity |
|---|---|---|
| `entity-linked` | shared actor, IP or device in one alert | nobody (shared attribute) |
| `time-ordered` | ADR-011 intervals ordered, no key | nobody |
| **`reconstructed` (new)** | FENGARDE matched (host, PID, start time) while it tracked process start/exit events | **FENGARDE**, from fields that are not unique by themselves |
| `key-linked` | a producer-assigned key is equal on both sides; some causal condition fails | the producer (Sysmon, Suricata, Zeek, agent) |
| `causal` | producer key + order + every hop keyed + `observed` scope | the producer |

`reconstructed` sits **below** `key-linked`: a producer-assigned key is stronger than a key FENGARDE builds from reused
fields. It is a **terminal tier**. No condition upgrades it: not `observed` scope, not forward order, not a high
precision score. The only way to a stronger label is a different source (Sysmon on that host), not more checks.

### 2.2 Path rule (amends ADR-012 condition 3)

A path containing **any** `process_reconstructed` hop is labelled at most `reconstructed`. That holds even if every
other hop is `causal`. `causal_path_label` must return `reconstructed` for such a path, never `key-linked` or `causal`.
The weakest hop names the path.

### 2.3 Exact wording

English and German, because the console and the NIS2 template are both bilingual (`graph.i18n.ts`,
`nis2_template.py`).

| Surface | English | German |
|---|---|---|
| Console kind chip | `reconstructed` | `rekonstruiert` |
| Console kind gloss (beside the existing three in `graph.i18n.ts`) | "FENGARDE rebuilt this parent-to-child link from host, process ID and start time. The log source carries no process ID that is unique by itself. Not causal." | "FENGARDE hat diese Eltern-Kind-Verknüpfung aus Host, Prozess-ID und Startzeit nachgebaut. Die Logquelle liefert keine eindeutige Prozess-ID. Nicht kausal." |
| Console "not causal because" reason | "it is reconstructed by FENGARDE from host, process ID and start time, not a key the log source assigned." | "sie von FENGARDE aus Host, Prozess-ID und Startzeit rekonstruiert ist, nicht über einen Schlüssel der Logquelle." |
| Console grade sub-line (see 3.4) | "parent lifetime tracked" / "parent lifetime not tracked (no process-exit events from this host)" | "Lebensdauer des Elternprozesses verfolgt" / "Lebensdauer des Elternprozesses nicht verfolgt (keine Prozessende-Ereignisse von diesem Host)" |
| NIS2 timeline per-link gloss (beside `entity-linked` / `key-linked` / `causal`) | "reconstructed: FENGARDE matched host, process ID and start time between the two events; the source log carries no unique process ID. This is a reconstruction, not causal evidence." | "rekonstruiert: FENGARDE hat Host, Prozess-ID und Startzeit beider Ereignisse abgeglichen; das Quell-Log enthält keine eindeutige Prozess-ID. Das ist eine Rekonstruktion, kein kausaler Nachweis." |
| README / SSOT / CLAIMS.md claim (only after the gate in section 6 passes) | "Reconstructed process links for Windows Security 4688/4689 (and ETW process events): precision P [Wilson 95 % L-U], recall R on N links, graded against Sysmon ProcessGuid on the same hosts. Not causal." | n/a (README is English) |

Visual rule: the console must not draw `reconstructed` links with the color, line style or icon of `causal` or
`key-linked`. Proposed: dashed line, its own neutral color, and the chip text always visible (not only on hover).
Forbidden anywhere for this tier: "causal", "kausal" (except in "not causal" / "nicht kausal"), "proven", "process
tree" on its own (allowed: "reconstructed process tree"), "key-linked".

## 3. Key construction (question 2)

### 3.1 Identity of one process

A process instance is `(tenant, host, source_family, pid, start_ms)`:

- `host` = the same `siem.key_scope.host` ADR-012 already stamps (the `Computer` field), sender-bound in the hash
  exactly as ADR-012 "Scope trust" says.
- `source_family` = `win_security` (4688/4689) or `etw_kernel` (ETW Process Start/End). Families are **never mixed**
  in one key: a 4688 `TimeCreated` and an ETW timestamp for the same process differ, so equality across families
  would be luck.
- `pid` = the integer process ID (4688 `NewProcessId` hex canonicalised to an integer; ETW `ProcessId`).
- `start_ms` = the **event time of the process-start record itself** (4688 `TimeCreated`; ETW event timestamp),
  canonicalised to integer ms UTC. It is the logging time, not the kernel creation time. That doesn't matter, because
  both ends of a key read it from the same record type on the same host.

Canonical value `"<pid>@<start_ms>"`. Hash input, reusing ADR-012's normative canonical-JSON encoding:
`[tenant, "rproc", sender, json([host, source_family]), "<pid>@<start_ms>"]`. Same 16-hex truncation as
`shared.causal_keys.key_hash`. Separate namespace `rproc`, so an `rproc` hash can never equal a `proc` hash, even for
the same host and pid.

**Sender dependency (owner, 2026-12-02).** `sender` here is ADR-012's sender identity. Roadmap S2 (in progress)
replaces `siem.sender.ip` with a credential-based identity (per-sender token or mTLS). R3 lands after S2 and uses S2's
definition of `sender`; it does not freeze the IP-based one.

**Where the identities ride (amended by 3.6).** The reconstructed identities are carried in a separate optional alert
field `lineage`, **not** in `causal_keys`. That keeps them out of the 6-key cap and out of every code path that reads
`causal_keys` for the causal gate.

### 3.2 Child side: no state needed

The child's own start record (4688 or ETW Start) gives `NewProcessId` / `ProcessId` and its own time. Its `self`
key is a pure function of the event, like ADR-012's other keys.

### 3.3 Parent side: needs the parent's start event

A 4688 names the creator by `ProcessId` (the creator PID; **not read by the parser today**, see WP-R2). ETW names it
by `ParentId`. Neither names the parent's start time. So the parent key needs the **parent's own start record**,
which only a component that saw it can supply. That component is the lineage tracker (section 5).

Lookup for child C on host h with parent pid p at time t_C:

1. Candidates = start records for `(h, family, p)` with `start_ms <= t_C`.
2. Take the latest candidate S.
3. **Hard reject** if S has a recorded exit with `end_ms < t_C`. A parent is alive when it creates a child. The rule
   allows a small tolerance `eps` (proposed 1 s) for log write order. Within `eps` the link is still made but graded
   down (3.4).
4. **Hard reject** if a 4688 child carries `ParentProcessName` and it differs from S's `NewProcessName` (both
   canonicalised: lowercase, full path). This is a free PID-reuse check that 4688 already provides (Windows 10 and
   later). ETW Start has no parent image name, so this check is unavailable there. The link records
   `parent_name_check: null` rather than pretending.
5. **Hard reject** if S is behind a tombstone for `(h, p)` (eviction or state loss, see 4.4).
6. Otherwise emit `parent` key = H(h, family, `p@S.start_ms`).

### 3.4 Grades inside the tier

| Grade (`grade` field on the link) | Conditions | Shown? |
|---|---|---|
| `lifetime_tracked` | parent start seen; exit tracking confirmed for host h (an exit event from h within the last horizon); S has no exit before t_C; name check passed or unavailable; host's missed-exit rate below threshold (4.2) | yes, `reconstructed` |
| `lifetime_untracked` | parent start seen, but no exit telemetry from h (4689 auditing off, the default on Windows), or missed-exit rate above threshold, or exit within `eps` | yes, `reconstructed` with the sub-line "parent lifetime not tracked". Owner question 3 |
| parent start never seen | tracker has no start for (h, p) before t_C: process started before collection began, before a tracker restart, or the record was lost | **no link** (recommended). The name-level `ParentProcessName` stays visible as an attribute of the child, as today. Owner question 4 |

What happens when the parent start was never seen: **no link** is the recommendation. A "PID-only hint" would be a
bare-PID match, which ADR-012 Alternative D rejected for good reason. On a cold start every long-running parent
(`services.exe`, `explorer.exe`) would be a guess.

### 3.5 Snapshots

- **ETW rundown (`DCStart`, opcode 3 in the kernel process provider)** lists processes alive when a trace session
  starts. Whether OpTC's records include rundown events, and whether DCStart carries a creation time, is
  **[UNVERIFIED]** (the #241 head sample names only Process Start, opcode 1). If DCStart has no creation time, a
  snapshot record proves "pid p existed at snapshot time T" but gives no `start_ms`. The proposal then treats it as a
  start record with `start_ms = T` and flag `from_snapshot`, and links from it only at grade `lifetime_untracked`
  with the sub-line "parent known from a process snapshot".
- **A possible producer key on newer ETW (check before R7).** The planning session recalls that the Windows 10+
  manifest provider `Microsoft-Windows-Kernel-Process` writes, on ProcessStart, a per-boot **process sequence
  number** for the process and for its parent, next to `CreateTime`. This is **[UNVERIFIED]**. If it holds, a live
  ETW source would carry a producer-assigned, boot-scoped process identity. ADR-012 would then treat it as a producer
  key (scoped by host and boot, the same boot-epoch question as `logon_session`), and that beats this tier. WP-R6b
  checks it from the provider manifest and a short trace in the sandbox. It would not help OpTC: OpTC's records come
  from the classic kernel logger (`MSNT_SystemTrace`), and the #241 head sample shows PID and parent PID only.
- **4688 history** has no snapshot equivalent. The tracker is cold until it has seen starts. Warming it by replaying
  the Security log backlog at first connect (a WS-1 shipper option, Fluent Bit `Read_Existing_Events`) is possible,
  and that backlog is subject to the same reuse checks.

### 3.6 Ancestor linking: the nearest alerted ancestor (owner amendment, 2026-12-02)

The immediate parent is often not alerted. Example: `winword.exe -> cmd.exe -> powershell.exe`, with alerts on
`winword` and `powershell` only. Linking only immediate parents would leave those two alerts unconnected. So the link
goes to the child's **nearest alerted ancestor**.

**Walk.** For a child alert's trigger process, the tracker walks up the chain: parent, grandparent, and so on. Each
hop is a full 3.3 lookup with all its hard rejects. The walk stops at the first hop that fails, at a process whose
start was never seen, or at **8 hops** (ADR-012's path cap). It never skips a hop.

**What the alert carries.** WS-4 does not know which ancestors are, or will be, alerted: a stateful rule can fire on
an ancestor after the child's alert. So WS-4 does not pick the ancestor. It sends the whole verified chain, and WS-8,
which holds all incident members, picks the nearest alerted one:

```
"lineage": {"self": "<16 hex>",
            "ancestors": [{"h": "<16 hex>", "hops": 1, "grade": "lifetime_tracked"|"lifetime_untracked"}, ...],
            "trust": "observed"|"asserted"}
```

- `self` = the trigger process's own `rproc` identity hash (3.1). `ancestors[k]` = the hash of the ancestor k+1 hops
  up, in order, at most 8 entries.
- `grade` on entry k is the **weakest grade of hops 1..k**, so the weakest hop names the link.
- Size: at most 9 hashes plus small fields, under 500 bytes **[ESTIMATE]**. The field is outside the 6-key cap and
  outside `causal_keys`.

**WS-8.** For each member with `lineage`, take the smallest `hops` whose `h` equals another live member's
`lineage.self` in the **same incident**. Emit one link from that member to the child: basis `process_reconstructed`,
plus `hops`, `grade` from that entry, and `trust` as the weaker of the two. Only the nearest alerted ancestor is
linked, not every alerted ancestor; the path rule (2.2) covers longer paths. Cross-incident matches emit nothing and
are counted, as in ADR-012 2c rule 1. Order-independent: the link appears whenever both members are live, whichever
alert came first.

**Display.** Console and NIS2 add "via N unalerted processes" (German: "über N Prozesse ohne Alarm") when `hops` > 1.
The intermediate process names are drill-down data from WS-4's chain, not graph members.

**Accuracy.** Errors compound per hop: if each hop is right with probability p, a k-hop link is right with roughly
p^k. Precision is therefore printed per hop bucket (1, 2, 3 or more) next to the pooled number (6.4).

## 4. PID reuse, clocks, state loss (question 3)

### 4.1 PID reuse

Windows reuses PIDs quickly (multiples of 4, small space). Defenses, in order of strength:

1. **Exit events** (4689 / ETW Process End / Sysmon 5) close a lifetime. A later start for the same pid opens a new
   one. Rule 3.3-3 then rejects links to the closed one.
2. **Start-time ordering**: the latest start at or before t_C wins (3.3-1/2).
3. **Name check** on 4688 (3.3-4).
4. Optional: ETW `UniqueProcessKey` of the parent's own start record is kept on S. If two starts for (h, p) within
   one lifetime window ever appear with different keys, that is a reuse signal and both are tombstoned. Whether
   kernel object addresses are themselves reused fast enough to matter is **[UNVERIFIED]**.

### 4.2 Missing exit events

Exit events are optional on Windows. Process Termination is a separate audit subcategory, off by default. Note that
both `lab/windows/run-lab.ps1` and the RD1 kit (`lab/windows/sandbox/sandbox-capture.ps1` on PR #237) enable
**only** Process Creation `{0CCE922B-...}`, so today's captures contain **no 4689** (they do contain Sysmon 5).

- Host-level: no exit event from h within the horizon means grade `lifetime_untracked` for every link on h.
- Record-level: a new start for (h, p) while the tracker holds an open record for (h, p) means an exit was missed.
  The old record is closed as `end_unknown_before = new.start_ms` and the counter `rproc_missed_exit_total{host}`
  goes up. A per-host missed-exit rate above a threshold (proposed 1 %) drops h to `lifetime_untracked` for the
  horizon. This is a self-measurement, and it shows on the operator page.

### 4.3 Clock skew

- **Between sources:** key equality never crosses sources (3.1). Skew between, say, a firewall and a Windows host
  affects only ADR-011 ordering against other evidence, exactly as today.
- **Within one host (NTP step back, VM resume):** a child start earlier than its candidate parent's start fails rule
  3.3-1, so no link (recall only). A host whose event times step backwards by more than `eps` relative to arrival
  order is counted (`rproc_clock_step_total{host}`), and links whose parent and child straddle the step are not
  emitted.
- **4688 `TimeCreated` DST offset** (ADR-012 Context: Fluent Bit stamps the current, not the event-time, offset). A
  DST change between parent and child start would shift one side by an hour. Canonicalisation to UTC from the
  record's own offset field must be tested across a DST boundary (WP-R2 negative test).

### 4.4 Collector restarts and state loss (WS-4/WS-8 state is per replica)

- **Tracker restart with in-memory state:** all records are gone, and the tracker is cold. Every lookup fails until
  new starts arrive: recall loss, no false links. Danger case: after the restart the tracker sees a fresh start for
  pid p (unrelated process Q). A child of the *old* p created before the restart was already processed, so nothing
  changes. A child created later whose real parent is Q is correct. A late-arriving child (delivery lag) whose real
  parent was the pre-restart p would be linked to Q. Mitigation: the tracker records `warm_since` per host, and a
  child with `t_C < warm_since + lag_guard` gets no link.
- **Eviction:** evict per `(host, pid)` **as a unit** (the whole lifetime list), never the newer start alone, and
  write a tombstone `(h, p, evicted_at)` that blocks lookups for p on h at times at or before `evicted_at` (3.3-5).
  Evicting the newer start while keeping an older one would turn a reuse into a false link, so a unit test must pin
  this.
- **Replicas:** `normalized.events` is partitioned by `src_endpoint.ip` (`contracts/bus-topics.md`). Windows
  Security events usually have no `src_endpoint.ip` (the partition key falls back to `0.0.0.0` in
  `ws2-normalization/main.py`), so today they happen to land on one partition. That is accidental, not a contract.
  Two replicas with in-memory trackers would each see part of a host's starts, and a lookup on one replica would miss
  the newer start seen by the other: **a false link, not only a miss**. So the memory backend is allowed only with
  one WS-4 replica or a host-affine partition key. Multi-replica deployments need the shared backend (5.2). This must
  be a startup check, not a doc line (owner question 6).
- **Late or out-of-order delivery:** lookups use event time, not arrival time, so a late *parent* start only loses a
  link. A late *exit* or a late *newer start* can be missing at lookup time and produce a wrong link. Mitigations:
  grade rules, the name check, and the `arrival_jitter` control (6.3), which measures how much this costs. Holding
  an alert back until a per-host watermark passes would close it, but it delays alerts and is not proposed.

## 5. Where state lives, memory bound, cost (question 4)

### 5.1 Options

| Option | Sees every process start? | Fit |
|---|---|---|
| WS-2 normalization | yes | **No.** Stateless by design and scaled freely; making it stateful breaks that. |
| **WS-4 detection (recommended)** | yes (every normalized event) | Already stateful (windows); already builds `causal_keys` at alert time (`causal_alert.py`), which is where the parent key is needed. |
| New stage between WS-2 and WS-4 | yes | Cleanest separation, but adds a topic and a hop. ADR-004 bus-only coupling allows it; cost not justified for one lookup. |
| WS-8 correlation | **no** (only alerts) | The parent's start is usually not an alert, so WS-8 cannot reconstruct. It only links matching `lineage` hashes (3.6). |

### 5.2 Design (recommended)

`services/ws4-detection/lineage.py`: a `LineageState` interface with `MemoryLineageState` and `RedisLineageState`,
mirroring WS-8's `TrackState` (`docs/design/ws8-shared-correlator-state.md`). Every normalized 4688/4689/ETW
Start/End event updates it before rule evaluation. `make_alert` fills the alert's `lineage` field (3.6) from it;
`build_causal_keys` is unchanged.
Redis keys `ws4:lin:<tenant>:<host-hash>:<pid>` → small sorted list of `(start_ms, end_ms|null, image_hash,
from_snapshot)`, with EXPIRE = horizon. Writes are idempotent per `(host, pid, start_ms)` (at-least-once safe).

### 5.3 Memory bound and eviction **[ESTIMATE]**

- Per host: live processes (workstation ~150 to 300, server up to a few thousand), plus exited lifetimes kept for a
  lag horizon L (proposed 15 min) so late children and reuse checks still work.
- Entry ~40 bytes of payload. In CPython, a dict entry plus a tuple is ~150 to 250 bytes.
- Workstation: ~300 live + 15 min x ~5 starts/min ≈ 375 entries ≈ 75 KB. 1,000 hosts ≈ **75 MB**.
  OpTC-scale 500 hosts ≈ 40 MB.
- Hard cap per host (proposed 8,192 lifetimes) and per tenant. Eviction order: exited beyond L first, then the oldest
  pid units (with tombstones). Hitting the cap is counted and drops the host to `lifetime_untracked`.
- All numbers are to be measured in WP-R4; none is measured here.

### 5.4 Cost

- CPU: one dict or Redis lookup per process event, negligible next to rule evaluation **[ESTIMATE]**.
- Redis backend: one round trip per process event (pipelining possible).
- **Customer ingest cost:** turning on 4689 roughly doubles process-event volume from Windows Security. That is the
  real cost of the `lifetime_tracked` grade, and it has to be stated in the shipping docs.
- Payload: one optional `lineage` field per process alert (3.6, under 500 bytes, outside `causal_keys`), plus optional
  `hops` / `grade` / `checks` fields per reconstructed link in `incident.graph` v2 (additive; `version` stays 2).
- Ancestor walk: up to 8 lookups per process alert (not per event) **[ESTIMATE]**: negligible next to rule
  evaluation.

## 6. Evaluation (question 5)

### 6.1 Ground truth: Sysmon on the same host

On a host that logs both Sysmon 1 and 4688 (the RD1 kit captures both; B7 had 140/189 and 80/125), truth comes from
the producer key:

1. **Pair** each 4688 with its Sysmon 1 twin by `(host, pid, |Δt| <= 1 s, image path)`. Only unique pairs count.
   Ambiguous or unpaired records are counted and reported, never silently dropped. The pairing itself is unkeyed, so
   its ambiguity rate is reported next to the score.
2. **Truth parent** of a 4688 child = the 4688 twin of the Sysmon process whose `ProcessGuid` equals the child twin's
   `ParentProcessGuid`.
3. **Run** the tracker on the 4688/4689 stream **only**, with all Sysmon records removed. The truth source must never
   reach the system under test (same independence rule as ADR-012 "Twin circularity").
4. **Metrics**, per grade: `reconstructed_precision` = correct / emitted; `reconstructed_recall` = correct /
   gradable, where gradable = children whose truth parent's 4688 is in the stream; `reconstructed_coverage` = 4688
   children with a link / all 4688 children. Wilson 95 % intervals. Below minimum n: `insufficient_n`, no score.

Precondition: the RD1 kit and `run-lab.ps1` must also enable Process Termination (`auditpol` subcategory
`{0CCE922C-69AE-11D9-BED3-505054503030}`; confirm on the VM with `auditpol /list /subcategory:* /v`). Without it, only
`lifetime_untracked` can be graded. Sysmon 5 can stand in as an exit source for the *tracker* only if the owner
accepts mixing families for exits (owner question 8). The recommendation is no, so the 4688-only result is what a
Sysmon-less customer would get.

A benign-heavy lab slice has little reuse pressure. The kit should also run a **PID-churn phase** (thousands of
short-lived processes in a loop) so reuse actually happens inside the capture.

### 6.2 OpTC as a scale benchmark, not link truth

OpTC labels are per event (`suspicious_activity`), per host (`compromised`) and a red-team timeline (#241). That is
**no parent/child truth**, so OpTC cannot give a precision number for this tier. It can give:

- scale: memory per host, throughput, eviction and tombstone rates over 500 hosts;
- self-measured quality: missed-exit rate, clock-step rate, reuse-check rejections;
- **chain recall against labels**: the fraction of red-team-labelled process events that the reconstructed chains
  connect to the labelled root on the same host. Reported as "chain connectivity on labelled events", never as
  precision.

**Timing (owner, 2026-12-02): later.** OpTC runs only after the sandbox grade (6.1, 6.4) has passed.

Handling: stream the tarball and decompress on the fly, keep only kernel-process Start/End (+ DCStart if present)
records, and write a transient filtered file outside the repo. Nothing committed, nothing redistributed. This
reopens OpTC for this tier only. PR #241's verdict (no causal grading) stays true and would gain one sentence (owner
question 9).

### 6.3 Controls (B3 style; each must move the metric it targets, or the metric is rejected)

The B3 order controls (`eval/twin/link_order_controls.py`) rewrite only the alert time that ws4 hands to ws8, on
purpose ("a raw rewrite would measure ws4, not the linker"). For this tier **ws4's tracker is the system under
test**, so the controls run at the **raw event** level as well:

| Control | Level | What it does | Must happen |
|---|---|---|---|
| `mirror` | raw | reverse event times per host | links collapse to ~0 (parents now start after children; rule 3.3-1) |
| `swap` | raw | exchange start times of one truth parent/child pair per host | that pair is not linked; others unchanged |
| `shift_1h` | raw | shift all times on all hosts | links and grades identical (positive control) |
| `mirror` / `swap` / `shift_1h` | alert | as B3 | as B3: ws8 order labels flip, `reconstructed` never becomes `causal` |
| `pid_shuffle` | raw | permute PIDs among processes within a host, keep times | precision to <= 0.25 x baseline (the key analogue of `key_shuffle`) |
| `pid_compress` | raw | remap PIDs into a small space (for example 64 values) to force reuse | precision stays at or above the gate, or the reuse checks are inadequate; reported per check (exit, name) |
| `drop_exits` | raw | delete all 4689 | every link becomes `lifetime_untracked`; report the precision delta, which is the measured value of exit auditing |
| `drop_parent_starts` | raw | delete a random 20 % of starts | recall drops; precision does not (no fallback guessing) |
| `arrival_jitter` | delivery | reorder delivery within a host by bounded jitter (1 s, 10 s, 60 s), event times unchanged | precision reported per jitter level; the shippable claim names the jitter it holds at |
| `state_loss` | tracker | restart the tracker mid-stream (memory backend) | zero links whose child predates `warm_since + lag_guard`; no precision drop |
| `clock_step` | raw | step one host's clock back 30 s mid-stream | no link across the step; counter fires |
| `cross_host` | raw | copy host A's process stream onto host B's name from a second sender | zero links across A/B (the `key_forge` analogue; sender and host are in the hash) |
| `ancestor_chain` | raw + truth | truth ancestors come from the Sysmon `ParentProcessGuid` chain. (a) Delete one intermediate start; (b) give one intermediate hop a wrong `ParentProcessName` (reuse); (c) build a 9-level chain with alerts only at both ends; (d) alert on two ancestors at different depths | (a) and (b): no link reaches past the broken hop (no skipping); (c): no link (8-hop cap); (d): only the nearer ancestor is linked. Precision per hop bucket is printed; a mutant that skips failed hops or links the farther ancestor turns it red |
| `tier_leak` (mutation) | code | a ws8 that maps `rproc` to `process_tree` | the eval and `test_causal_hops.py` turn red; `reconstructed` links never appear in `causal_links` metrics |

### 6.4 What number makes it shippable (accepted by the owner, 2026-12-02)

Gate, per grade and per source family:

- n >= **300** gradable links from >= **2 hosts**, no host above 60 %. **Host = a distinct machine or OS install.**
  Several sandbox runs on one machine count as one host;
- precision **Wilson 95 % lower bound >= 0.95**. For scale: 0 errors in 300 gives a lower bound of ≈ 0.987; 5
  errors in 300 gives p̂ ≈ 0.983 and a lower bound of ≈ 0.962;
- every control in 6.3 behaves as stated;
- precision also printed per hop bucket (1, 2, 3 or more) for ancestor links (3.6);
- recall and coverage reported next to precision, with no gate. A tier with high precision and 10 % recall is still
  shown, but the claim must print the recall.

Below the gate the tier can still be built and shown in the console, labelled `reconstructed` with "(ungraded)".
That is the owner rule: claim exactly. No README or CLAIMS.md line until the gate passes for that grade and family.

## 7. What it unlocks and what it must never do (question 6)

**Unlocks**

- Parent/child context for Windows estates that run Security auditing without Sysmon: 4688-triggered process alerts
  get linked into the incident they belong to, with a visible, graded label.
- OpTC as a 500-host scale and label-connectivity benchmark (6.2), the first real multi-host process data the project
  can run.
- A measured, per-customer argument for Sysmon: the console can say "this link is reconstructed; with Sysmon it would
  be key-linked or causal".

**Must never**

- **Feed the causal gate.** `rproc` is not in WS-8's `_KEY_BASIS` for `process_tree`. `reconstructed` links are
  excluded from `causal_link_precision`, `causal_link_recall`, `causal_direction_accuracy`, `causal_coverage`, the
  ratchet `causal/...` atoms and the B3 counts. They get their own `reconstructed/...` atoms.
- **Upgrade scope trust or kind.** `observed` scope on a reconstructed link stays `reconstructed`. A reconstructed
  hop caps any path (2.2).
- **Write `actor.process.uid`.** That field means a producer-assigned id (ADR-012 2a). The reconstructed identity
  goes to a FENGARDE extension field (`siem.lineage`) and to the alert `lineage` field only (3.6).
- **Move alerts between incidents, merge tracks or incidents** (ADR-010 and ADR-012 2c rule 1 apply unchanged).
- **Link across source families or hosts**, or fall back to a bare-PID guess when the parent start is missing.
- **Look like causal in any surface** (2.3 visual rule).

Fail-closed today: `evidence_kind.link_verdict` and the console's `evidence.ts` return `entity-linked` /
`noAcceptedKey` for an unknown basis, and WS-8 skips unknown namespaces. So a partial rollout (ws4 emits `rproc`
before ws8 or the console knows it) understates and never overstates. That ordering property should be kept as a
test.

## 8. Work packages (accepted 2026-12-02; order as amended)

| WP | Work | Size | Depends on |
|---|---|---|---|
| R0 | Owner decisions (section 9, done 2026-12-02) and ADR-012 amendment text | S | this proposal |
| R0b | **Step 0, before R3-R6 (owner amendment):** on the owner's local B7 slice, count how many 4688-only alerts would gain a link (a) to the immediate parent and (b) to the nearest alerted ancestor (3.6), with hop counts. Local only, numbers only; nothing from the slice is committed | S | R0 |
| R1 | RD1 kit and `run-lab.ps1`: enable Process Termination (4689); add a PID-churn phase. **In progress now** (owner amendment), before the owner's first sandbox run | S (owner runs) | PR #237 |
| R2 | WS-2: 4688 reads creator `ProcessId` → `actor.process.parent_process.pid`; 4689 parsed (class 1002, activity Terminate); `siem.lineage` extension in the restricted profile; DST and hex-PID negative tests | S | R0 |
| R3 | WS-4: `lineage.py` (memory + Redis), lookup rules 3.3, grades 3.4, ancestor walk 3.6, tombstones, `warm_since`, replica startup check; alert `lineage` field | M | R2, R0b, **S2 merged** (sender identity, 3.1) |
| R4 | WS-8: `lineage` → links with basis `process_reconstructed`, nearest alerted ancestor, `hops` / `grade` / `checks` on links, path rule 2.2 in `causal_path_label`; tier-leak mutation test | S | R3 |
| R5 | Eval: Sysmon-twin pairing harness, metrics, the controls in 6.3 (incl. `ancestor_chain`), scorecard rows, `reconstructed/...` ratchet atoms | L | R1, R3, R4 |
| R6 | Console (`evidence.ts`, `graph.i18n.ts`) and NIS2 (`evidence_kind.py`, `nis2_template.py`) wording from 2.3 and 3.6; consistency test that both sides agree | M | R4 |
| R6b | **Before R7 (owner amendment):** check whether Windows 10+ `Microsoft-Windows-Kernel-Process` ProcessStart carries a per-boot process sequence number for the process and its parent (3.5). If yes, write the ADR-012 producer-key option for live ETW sources (boot-scoped) before building R7 on this tier | S | none |
| R7 | ETW parser (Process Start/End, DCStart) for OpTC; streamed filter; scale run | M | R3, R6b, sandbox gate passed (6.2) |
| R8 | Claim lines in README / SSOT / CLAIMS.md | S | R5 gate passes |

## 9. Owner answers (2026-12-02, relayed by the planning session)

Decision: **accepted with amendments** (see Status). Questions 1-6, 8, 10 and 11: the proposed default is accepted.

1. **Name:** `reconstructed` / "reconstructed process link" / German "rekonstruiert". *Answered: default accepted.*
2. **Place:** below `key-linked`, terminal (never upgradable). *Answered: default accepted.*
3. **Show `lifetime_untracked`:** yes, with the sub-line. *Answered: default accepted.*
4. **Parent start never seen:** no link. *Answered: default accepted.*
5. **State location:** WS-4 `lineage.py`. *Answered: default accepted.*
6. **Replicas:** refuse to start, or disable reconstructed lineage emission, with the memory backend and more than one
   replica. *Answered: default accepted.*
7. **Gate:** n >= 300, >= 2 hosts, no host above 60 %, precision Wilson lower bound >= 0.95, per grade and family,
   recall printed. *Answered: accepted.* Amendment: a host is a distinct machine or OS install (6.4).
8. **Exit source mixing:** Sysmon 5 does not close a 4688-family lifetime. *Answered: default accepted.*
9. **OpTC:** *Answered: later*, only after the sandbox grade passes (6.2).
10. **ETW snapshot (DCStart):** snapshot-known parents allowed at `lifetime_untracked`. *Answered: default accepted.*
11. **Customer docs:** state the 4689 ingest cost and recommend Sysmon in the same paragraph. *Answered: default
    accepted.*

Added by the owner: ancestor linking (3.6), step R0b, check R6b, R3 after S2 (3.1), and R1 now.

**Known shared limit (both tiers):** the "parent" is the parent *of record*. PPID spoofing (setting a different parent
at process creation) changes what 4688, ETW and Sysmon all report. Neither this tier nor ADR-012's `process_tree`
detects it. It belongs in the risks of the amended ADR.
