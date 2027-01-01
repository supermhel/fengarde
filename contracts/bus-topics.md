# Contract B — Message Bus Topics

The bus is the **only** coupling between workstreams. No service calls another directly.
Abstraction: Redis Streams (the only networked backend, in dev AND production —
this is the same stack `infra/docker-compose.yml` runs), with an in-memory backend for tests. Kafka is a CANDIDATE for a
future scaled/central tier, not implemented (there is no `_KafkaBus` in
`services/shared/bus.py`) — this contract's topic names/payloads are chosen to be
backend-agnostic so a third backend could slot in without a schema change, but
nothing here should be read as "Kafka already works."

## Topics

| Topic              | Producer        | Consumer(s)       | Payload                              | Partition key            |
|--------------------|-----------------|-------------------|--------------------------------------|--------------------------|
| `raw.events`       | WS-1 Collectors, WS-6 Inventory (M7 Track Y follow-up: a genuinely new device, `source_type=inventory_diff`) | WS-2 Normalization| `{source_type, raw, meta}`           | `meta.ip` (WS-1: the peer IP on the UDP and TCP syslog path, the sender's `source` label or else the peer IP on the HTTP path, `meta.ip` of the payload on the mock SNMP/NetFlow/syslog path; it is not `src_endpoint.ip`, which only exists after WS-2) / `mac` (WS-6) |
| `normalized.events`| WS-2 Normalization | WS-3, WS-4       | OCSF event (Contract A)              | `src_endpoint.ip`        |
| `scored.events`    | WS-4 Detection  | WS-3               | OCSF event + `siem.score`            | `src_endpoint.ip`        |
| `ai.requests`      | WS-4 Detection  | WS-5 AI worker(s) | `{event_id, event, tier, reason}`    | `event_id`               |
| `ai.results`       | WS-5 AI         | WS-3               | `{event_id, tier, verdict, summary, level, classification, engine, model}` (2026-08-20: `engine`/`model` added -- which analyzer actually produced this verdict, `"ollama"`+model name or `"stub"`; `None`/`None` on the classifier tier, which never calls an LLM) | `event_id` |
| `alerts`           | WS-4, WS-5      | WS-3 (`cg-index`, plus `cg-webhook` for outbound webhooks), WS-8 (2026-08-18, second consumer group `cg-correlate` on the same topic — the bus's consumer-group model already fans out one topic to multiple independent groups, see "Delivery semantics" below), WS-9 (2026-08-28, group `cg-entity`, `services/ws9-resolver/main.py` — gap-hunt 2026-09-04: this row omitted it) | enriched alert (optional `causal_keys`, ADR-012: <= 6 hashed `{ns,role,h,scope_trust}` keys of the trigger event, absent when none; optional `lineage`, ADR-012 S13: `{family, self, ancestors:[{h,hops,grade}], trust}` reconstructed from a 4688 start, never causal) | `alert_id` (WS-4: deterministic `alert_id`; WS-5: the bare event id from `_stable_event_id`, `services/ws5-ai/main.py`, not the `ai-` prefixed alert id) |
| `incidents`        | WS-8 Correlation (2026-08-18, new) | WS-3            | correlated incident (entity track promoted on >=2 distinct MITRE tactics), with `incident_day` since 2027-01-01 (see "One document per incident" below) | `incident_id` |
| `incident.members` | WS-8 Correlation (2026-12-24, new) | WS-3 (`cg-index`: stored create-only in `incident-members[-{tenant}]-YYYY.MM.DD`, 365 days) | one alert that leaves an entity track, see "Incident members" below: `{v: 1, incident_id, tenant_id, alert_id, alert_time, incident_day}` | `incident_id` |
| `entity.updates`   | WS-9 Resolver (2026-08-28, new — see ADR-009). WS-6 Inventory is ADR-009's planned second producer but does NOT produce this topic yet (2026-09-02 review: corrected, was listed as already producing) | WS-9 (self, `cg-entity-self`), **WS-3 (`cg-index`, Phase 5, 2026-09-04)** — indexed into day-bucketed `entities[-{tenant}]-YYYY.MM.DD` indices, one document per id (S7b, `services/ws3-indexer/canonical.py`), exposed at `GET /entities/{entity_id}` (`services/ws3-indexer/main.py`'s `TOPICS`, `router.py::route()`) | `{entity_id, entity_type, tenant_id, entity_value, first_seen_ms, last_seen_ms, attributes}` — deterministic `entity_id` = `sha256(tenant|type|canonical_value)`, idempotent under redelivery | `entity_id` |
| `incident.graph`   | WS-8 Correlation (2026-08-28, new — see ADR-009; **upgraded to `version: 2` 2026-09-02, owner-ratified — see ADR-010**). WS-9 Resolver does NOT produce this topic (2026-09-02 review: corrected, was listed as a producer — see `services/ws9-resolver/INTERFACE.md`'s "Deliberately not built (this pass)") | **WS-3 (`cg-index`, Phase 5, 2026-09-04)** — indexed into day-bucketed `incident-graphs[-{tenant}]-YYYY.MM.DD` indices, one document per id (S7b, `services/ws3-indexer/canonical.py`), exposed at `GET /incidents/{incident_id}/graph`; also feeds `GET /incidents/{incident_id}/evidence`'s on-demand `evidence_package.build_evidence_package_v2()` call (`services/ws3-indexer/main.py`'s `TOPICS`, `router.py::route()`, `triage_api.py::route_get_incident_graph`/`route_get_incident_evidence`). WS-9 still does not consume it | `{version: 2, incident_id, tenant_id, nodes: [{entity_id, entity_type, entity_value, label}…], edges: [{from, to, kind, event_id, ts_ms, first_ts_ms?, last_ts_ms?, evidence_count?, timed_evidence_count?}], tactic_sources, links?, links_truncated?, incident_day?}` — **ADR-012 (additive, `version` stays 2):** `links[]` = `{from_event_id, to_event_id, basis: process_tree|network_flow|agent_session|process_reconstructed, order: forward|concurrent|conflict|unordered, from_ts_ms, to_ts_ms, trust: observed|asserted|declared, hops?, grade?}` (`hops`/`grade` only on `process_reconstructed`, S13: nearest alerted ancestor, never causal) built from member alerts' `causal_keys`, one incident only (never merges incidents; cross-incident keys emit no link and bump `ws8_links_cross_incident_suppressed_total`), capped at 1,000 with `links_truncated`; no link is a causal claim (asserted/declared = key-linked; logon keys emit none); absent == empty — **ADR-011 (additive, `version` stays 2):** the four optional edge keys are the min/max sanitized event time and the distinct/timed counts over all member alerts carrying both endpoints (fallback-timed members counted in `evidence_count` only; both times `null` iff `timed_evidence_count` is 0; absent == `null` == no time claim; `ts_ms` meaning unchanged) — **v2 (WP-3-A/ADR-010):** SUPERSEDES v1 as the emitted payload; nodes are WS-9-canonical sha256 `entity_id` digests (entity_type/entity_value/label preserved for readability); edges gain typed kinds `caused_by`/`invoked`/`authenticated_as`/`wrote_to`/`changed` alongside v1's `used_ip`/`used_device`/`seen_at_ip` — a typed kind is a label on a single-alert-evidenced edge, NEVER a transitive join; still no transitive inference; edges carry `event_id`+`ts_ms` provenance. v1 builder stays in code byte-for-byte as the compat reference (emission is v2 only; consumers distinguish by `version`) | `incident_id` |
| `assets.updates`   | WS-1            | WS-6 Inventory    | `{mac, ip, hostname, seen_at}`       | `mac or ip or "unknown"` |
| `seal.leaves`      | WS-3 Indexer (ADR-013 WP-3, `services/ws3-indexer/seal.py`; `WS3_SEAL_LEAVES=0` turns it off) | WS-10 Sealer (`cg-seal`, since WP-2b, `services/ws10-sealer/main.py`) | `{v: 1, tenant_id, doc_type, doc_id, doc_sha256, recorded_at_ms}` (hash only, never content; see "Evidence sealing" below; a leaf input over 4,000 bytes, i.e. a too-long `doc_id`, is dead-lettered, ADR-013 Amendment 1) | `tenant_id` |
| `seal.checkpoints` | WS-10 Sealer (ADR-013 WP-2b, `services/ws10-sealer/service.py`) | WS-3 (`cg-index`, ADR-013 WP-3: stored create-only in `seal-checkpoints[-{tenant}]-*`) | `{v: 1, tenant_id, kind, tree_size, root_hash, time_ms, key_id, signature, prev_tree_size, consistency_proof, store}`, plus `map_root, map_size, map_from` on a v2 checkpoint (ADR-013 Amendment 1) | `tenant_id` |
| `seal.catchup`     | WS-3's one-shot catch-up command (ADR-013 Amendment 1, `services/ws3-indexer/seal_catchup.py`) | WS-10 Sealer (`cg-seal-catchup`) | `{v: 1, tenant_id, leaf_index, doc_type, doc_id, doc_sha256}` (one stored receipt below WS-10's index start; hash only) | `tenant_id` |
| `seal.receipts`    | WS-10 Sealer (ADR-013 WP-2b, `services/ws10-sealer/service.py`) | WS-3 (`cg-index`, ADR-013 WP-3: one document per leaf in `seal-receipts[-{tenant}]-*`) | `{v: 1, tenant_id, tree_size, leaves: [{leaf_kind, doc_type, id, sha256, leaf_index}…]}` (<= 1,000 leaves per message; `doc_type` added in WP-2b) | `tenant_id` |
| `<topic>.deadletter` | any consumer (`services/shared/runner.py`'s generic redelivery-cap logic), plus `raw.events.deadletter` produced directly by WS-2 on unparseable input, WS-3 (not on `seal.*`), WS-4 and WS-6 for a tenant not on a configured allow-list (`{topic, group, reason, payload}`, acked), and `seal.leaves.deadletter` produced directly by WS-10 for a message that fails validation or whose `tenant_id` is not on the deployment's tenant allow-list (`{topic, group, reason, payload}`, acked) | operator (`tools/dlq_peek.py`) | `{topic, group, id, delivery_count, payload}`. `--requeue` puts such an entry back on `<topic>` as it stands, key included; the runner of every consumer opens it for the one `group` it names and acknowledges it unprocessed for the others (`services/shared/deadletter.py`). `{topic, group, id, parse_error, raw}` (the entry held no JSON) stays | inherits the original message's key |

**WS-3 and WS-7 do not have the same bus relationship.** WS-3 (indexer) is the
real consumer of `normalized.events`/`scored.events`/`ai.results`/`alerts`/
`incidents` — it's the only service that persists them. WS-7 (dashboard)
never touches the bus at all; it's a static UI that reads alert/rule/
inventory/incident data over HTTP via nginx proxies to WS-3's REST API (see
`services/ws7-dashboard/INTERFACE.md`). An earlier version of this table
listed WS-6 as a `normalized.events`/`assets.updates` producer-or-consumer
beyond its actual `assets.updates`→`raw.events` role, and WS-5/WS-7 as
`scored.events`/`ai.results`/`alerts` consumers they never were — corrected
2026-08-07 against the real `bus.produce`/`bus.consume` call sites, not
assumed from an earlier draft.

## WS-8 correlation (2026-08-18)

**Never imports WS-4 or WS-3** (bus-only, ADR 004/007). Consumes `alerts` as
a second, independent consumer group alongside WS-3's `cg-index` — the two
groups each get their own copy of every alert, per Redis Streams consumer-
group semantics; WS-8 dying or lagging cannot block WS-3's indexing path.
Reuses `services/shared/window.py`'s `RedisWindowCounter`/
`DequeWindowCounter` primitive for per-entity sliding-window state (see
`docs/design/adr/007-cross-alert-correlation-separate-service.md` and
`services/ws8-correlation/INTERFACE.md` for the design). Produces `incidents`, consumed only by WS-3. Full topic/
payload/partition-key entries are in the table above.

### Incident members (`incident.members`, 2026-12-24)

An incident lists its newest alerts only (`CORRELATION_MEMBER_CAP`, `CORRELATION_HORIZON_SECONDS`).
**All members = the `member_alert_ids` of the incident plus the `alert_id` of every record with its `incident_id`.**
That holds when the incident reads `members_recorded: true`, see below.

- WS-8 publishes the record **before** it takes the alert out of the track, whether an incident exists yet or not. If
  the publish fails, the alert stays and its message is delivered again. A record whose incident never forms points to
  nothing and expires.
- `alert_time` and `incident_day` are epoch milliseconds. `incident_day` is 00:00 UTC of the day the number in the
  incident id stands for (the alert's own day if that is not a day of the last 400), so it is the same on every
  delivery and names the index. The incident and its graph carry the same day.
- Records repeat (redelivery, two replicas). The document id is a hash of tenant, incident id and alert id, and the
  first one stored stays. A message of another shape goes to `incident.members.deadletter`; it is never routed as an
  incident.
- `incidents` carries two more fields: `members_left` (true once an alert left, for the cap or with the horizon;
  `truncated` still means the cap only) and `members_recorded` (true only when it is certain that each of them has a
  record). It is false for a track that began before WS-8 wrote records, for a track whose member table was lost, and
  for an id that an older WS-8 gave where an earlier incident may have had it. Missing on incidents of an older WS-8:
  read that as "not recorded".
- **`members_recorded: true` can still be wrong** when
  - all of a track's state was lost (Redis data lost; every restart with `BUS_BACKEND=memory`);
  - an older WS-8 ran beside a new one, or during a rollback;
  - an alert or a record ended in the dead letters (`alerts`, `incidents` or `incident.members`);
  - several WS-3 replicas read `incidents`: they can store two messages of one incident in the wrong order. The
    document then keeps the older state until the incident's next alert. In a review with two replicas that was so for 9
    to 17 of 200 incidents per run.
- With several WS-8 replicas the last message about an incident carries the newest state of its track, on `incidents`
  and on `incident.graph`. Every alert that belongs to an incident sends one message
  at once; a replica that finds its message out of date sends another (`services/ws8-correlation/INTERFACE.md`).
- One reader group, `cg-index`. The group reads from the first message on, so records sent before WS-3 knew the topic
  are not skipped, and nothing may be trimmed before that group exists.

### Incident ids (`incident_id`)

`{tenant_id}:{entity_type}:{entity_value}:{number}`, for example `default:actor:mallory:20254` or
`default:actor:mallory:1750113000000`. **Treat it as opaque:** it names one incident and is safe as a link; read the
entity and the times from the incident's own fields.

- The number is normally the time bucket of `first_seen` (`first_seen` divided by `CORRELATION_HORIZON_SECONDS`, by
  default the day). Since 2026-12-25 it is the time at which WS-8 began the track, in epoch milliseconds, whenever an
  earlier incident of the same entity may already have the bucket's number: when the bucket does not start later than
  one horizon, less 10 minutes, before the track began. That is so for events that arrive late, from before the current
  bucket, and for a track that begins in the last 10 minutes of a bucket.
- So an attack that comes back after its track expired (one horizon without an alert) gets an incident of its own, also
  if its event times are those of the first one: a log uploaded in parts, a device clock that stands still. The older
  incident, its graph, reports and records stay as they are. Before, the new incident replaced it.
- An incident keeps its id for as long as its track lives: a second delivery, a restart, another replica, a late alert.
  An incident that is open during the upgrade keeps the id it has.
- **The other side of it:** old alerts that are sent once more when their track has expired make a second incident
  that lists the same alerts. Before, they updated the first one.
- An `entity_value` that does not fit into the id is cut there with a hash (OpenSearch takes 512 bytes); the incident
  has it in full.
- **Lost state** (Redis data lost; every restart with `BUS_BACKEND=memory`) while an attack goes on: WS-8 cannot know
  that there was an incident, and what follows depends on the id.
  - A short id comes back, and the new incident, which lists only the alerts since the loss, replaces the document.
  - If the id before or after the loss ends with a creation time (events that arrive late, a track that begins in the
    last 10 minutes of a bucket), one attack becomes two incidents. The first one stays as it was.
- An older WS-8 beside a new one still gives ids of the old kind. The rule assumes that the clocks of the WS-8 replicas
  differ by at most 5 minutes.

### One document per incident (`incident_day`)

- WS-3 stores an incident under its `incident_id` in `incidents[-{tenant}]-YYYY.MM.DD`, and its graph under the same id
  in `incident-graphs[-{tenant}]-YYYY.MM.DD`. Both payloads name the day: `incident_day` (2027-01-01, additive), 00:00 UTC
  in epoch milliseconds of the day the number in the id stands for. It follows from the id alone, so a late alert that
  lowers `first_seen` does not change it, and several WS-3 replicas write all messages of one incident into one index.
- That day is never more than one horizon before the time WS-8 began the track (an id from an older WS-8 can name an
  earlier one). So an incident made from old logs is filed under the day they arrived; `first_seen` has the time of its
  first event.
- `incident_day` is absent when the number gives no day of the last 400 (an id made under another
  `CORRELATION_HORIZON_SECONDS`), and from an older WS-8. WS-3 then takes the day of `first_seen` (the graph: of its
  oldest edge) for a new document and updates a stored one where it is. **Without the field two WS-3 replicas can store
  an incident twice** when two of its messages name different days and are written within about a second, before a search
  finds the first one. A look-up by id then returns the document in the later index, which can be the older state.
- **An incident that still gets alerts more than 330 days after its day** is written into today's index, because its own
  is deleted at 365 days. The old document stays until then, so the incident is listed twice for up to about 35 days;
  reads by id take the new one.

## Envelope v1 (M1 correctness gate, additive)

The fields the combined roadmap's M1 milestone asked to formalize. All are
**additive** — `tools/validate_contract.py` never enforces `additionalProperties:
false` on nested objects, so no fixture or producer breaks by their absence.
Implemented in `services/shared/envelope.py` + `Parser.base_event()`
(`services/ws2-normalization/parsers/base.py`).

| Field | Where | Meaning |
|---|---|---|
| `schema_version` | `metadata.schema_version` | Version of *this* contract (bus-topics.md + ocsf-event.schema.json), not the OCSF `metadata.version`. Currently `"1.0"`. Absent = pre-v1. |
| `tenant_id` | `siem.tenant` | **Pre-existing field, now actually wired.** Was declared in the schema since Phase 0 but no producer ever set it. WS-1 collectors stamp it from `TENANT_ID` env (default `"default"`) via `envelope.stamp_meta()`; every parser propagates it through `base_event(meta=...)`. Single-tenant deployments never need to touch `TENANT_ID` — this is the field M4 (multi-tenancy) keys on, not a new concept. |
| `trace_id` | `siem.trace_id` | **New.** Generated once per raw event at WS-1 ingest (`envelope.new_trace_id()`), carried unchanged through `raw.events` `meta` → the normalized OCSF event → `scored.events` (WS-4/WS-3 pass the event dict through, they don't rebuild `siem.*`). An alert does not carry it; it names its events in `event_ids`/`trigger_event_id`. One trace_id = one source event's journey collector → scored event. Foundation for M7's OTel tracing. |
| `event_time` vs `ingest_time` | `time` (event_time) vs `metadata.logged_time` (ingest_time) | **Pre-existing, now explicitly documented as the answer to this roadmap item.** `time` is when the event happened per the source log; `logged_time` is epoch ms when the collector received it. They differ under replay, clock skew, or forwarded/batched logs. |
| dedup key | `siem.ingest_id` (per-event) | **Pre-existing, now explicitly documented.** UUID assigned by the collector; consumers must be idempotent on this, not on the bus message/stream id (redelivery reuses the same `ingest_id`, a fresh stream id). The correlated-alert analog is the deterministic `alert_id` (WS-4, T7) — a different key for a different granularity, not a second dedup mechanism. |

Not covered by envelope v1: `siem.tenant` being populated is the prerequisite,
not the isolation itself. M4 built that on top: per-tenant OpenSearch indices
(`services/ws3-indexer/router.py`) and per-tenant rule enablement
(`services/ws4-detection/tenants.py`). Data streams and per-tenant ILM are not built.

## Event time comes from the record

`time` never depends on when WS-2 parses a record: the same record with the same `ingest_id` and `trace_id` gives the same event, also a year later. WS-2 takes,
in this order:

1. the record's own time, when its parser reads one and it can be read. An RFC 3164 date has no year: it gets the year
   that fits `meta.received_at`, so a line from 31 December that arrives on 1 January keeps the old year.
   `linux_ssh`, `cef`, `dns_query`, `siemens_netsyslog` and `ruggedcom_ros` read the date in the line and mark the
   event `siem.time_from_line: true` (`docs/guides/syslog-tcp.md`, "Which time an event gets").
2. `meta.received_at`: for a date that does not exist (30 February, hour 29) or that no log can have (up to 1970, after
   9999), for a time that cannot be read, for a line date more than 7 days before or 1 day after receipt (the five types
   above, and an RFC 5424 header read by `generic_syslog`), and always for `cisco_asa`, which does not read the date in
   the line.
3. Neither: **no event**. The record goes to `raw.events.deadletter` with the error `no usable time: neither the record
   nor meta.received_at has one`, each time it is delivered.

So every producer of `raw.events` stamps `meta.received_at` (epoch seconds or milliseconds) or sends a time in the
record itself. WS-1 always stamps it, and so does WS-6 on `inventory_diff`, whose own
time (`seen_at`) is null when the `assets.updates` producer sent none. A parser, a plugin's too, returns
`time` 0 when it finds none; WS-2 then applies 2 and 3. An event with `time` 0 is never published.

## Enrichment on `normalized.events` (A5, additive)

WS-2 adds optional OCSF-additive fields to events post-normalize (offline, local
data only): `src_endpoint.reputation` (score + categories, local IOC list) and
`src_endpoint.location` (country, local CIDR→country map). These are **additive
extensions** — an event without them is still a valid Contract A event; downstream
(WS-3/WS-4) are tolerant readers and nothing hard-depends on them. No topic or
partition-key change.

## Causal-key fields on `normalized.events` (ADR-012 WP 2, additive)

Optional Contract A fields, all absent on old events: `siem.sender` (`{ip, source, auth}`,
copied by WS-2 from ws1 `meta.shipper_ip` / `meta.source` / `meta.sender_auth`; `auth = {method, id}`
is written by the ws1 HTTP listener only for a request that presented a per-sender ingest token,
ADR-012 amendment S2, and is the only thing that makes a causal key `observed`; ws1 signs it in
`meta.sender_auth_sig` (HMAC-SHA256 under `FENGARDE_SENDER_AUTH_KEY`, `services/shared/sender_auth.py`)
and WS-2 copies it only with a valid signature, so a `raw.events` producer other than ws1 cannot set it), `siem.key_scope`
(`{host, sensor, runtime, boot}`; `runtime` is the agent id an MCP record reports, S12: a self-reported name, so ws4 scopes the agent key by `[runtime, siem.sender ip or source]`), `actor.process.uid`, `actor.process.parent_process`
(`uid`/`pid`/`name`), `actor.session.uid`, `connection_info.uid` and `siem.lineage` (ADR-012 S13: `{family: win_security, op: start|exit, host, pid, ts_ms, image?, ppid?, parent_image?}` from Windows Security 4688 / 4689, read only by ws4's lineage tracker). Values are
canonicalised by `services/shared/causal_keys.py`. Tolerant readers; no topic or
partition-key change.

## Evidence sealing (ADR-013)

The topic shapes ADR-013 (accepted 2026-12-03) fixes for its work packages. Produced and consumed today:
`seal.leaves` (WS-3 -> WS-10, WP-3), `seal.checkpoints` and `seal.receipts` (WS-10 -> WS-3, WP-2b and WP-3),
`seal.catchup` (WS-3's catch-up command -> WS-10, ADR-013 Amendment 1).
Still planned: raw leaves from `raw.events` (WP-5).

- **WS-10 Sealer** (`services/ws10-sealer`, WP-2) is the only holder of the signing key and the only writer of
  the per-tenant Merkle logs. It has no OpenSearch credentials (its prod gate refuses OpenSearch settings).
  One replica per deployment: an OS lock on the store refuses a second writer.
- **`raw.events`, new consumer group `cg-seal` (WP-5).** WS-10 reads ws1's raw records directly, not via WS-3.
  WS-1 adds `meta.raw_sha256` (sha256 of the raw record, additive). WS-10 recomputes it from `raw` and appends
  the raw leaf `[tenant_id, ingest_id, received_at, raw_sha256]` only when the two match; a mismatch is
  counted, not sealed. No change to the payload's other fields or the partition key.
- **`seal.leaves`** (WS-3 -> WS-10, WP-3): one message per event or alert write WS-3 acks (on
  `normalized.events`, `scored.events`, `alerts`; `ai.results` payloads do not route today), sent after the
  write and before the ack, so no such message is acked before its leaf is on the bus; a failed publish
  leaves it unacked. Repeats of one id in a batch coalesce to one write and one leaf, for the payload
  written; a write that stored nothing gets none. `doc_type` is
  `event` or `alert` (from the index family it routes to); `doc_id` is the id WS-3 indexes it under
  (`siem.ingest_id` / `alert_id`); `tenant_id` is the tenant its index was chosen for; `doc_sha256` is
  `shared.sealing.doc_sha256` of the document as WS-3 recorded it from the bus, **without the unsealed
  fields**: exactly `triage` (`services/ws3-indexer/seal.py` `UNSEALED_FIELDS`), the only field changed on a
  stored document outside the bus write. Every version WS-3 writes is sealed on its own (an event's
  normalized and scored copies, each re-emission of an alert). `recorded_at_ms` is WS-3's clock at publish.
- **`seal.checkpoints`** (WS-10 -> WS-3, WP-2): every signed checkpoint. `kind` is `regular` or `backfill`
  (a backfill checkpoint proves the state at backfill time, not arrival). `signature` is Ed25519 over the
  checkpoint body; `key_id` names the key. `consistency_proof` links it to the tenant's previous checkpoint
  `prev_tree_size`. `store` is `object-lock` or `local` (local = not write-once). A v2 checkpoint (ADR-013
  Amendment 1) also signs `map_root`, `map_size` and `map_from`: the root of WS-10's per-document map (each
  document's newest leaf and hash), its entry count, and the lowest leaf from which every input is in it.
- **`seal.catchup`** (WS-3's `seal_catchup.py` -> WS-10, ADR-013 Amendment 1): opt-in, one-shot. Stored
  receipts below WS-10's index start, newest leaf first; WS-10 records one only for the leaf just below the run
  it holds and only if it hashes to the leaf on disk (gap-free, owner answer 2); the rest is counted, logged and
  acked. A record is not acked while its tenant's log is stopped, or while the record it needs still waits.
- **A stopped log** (damaged, or not readable) holds back only its own tenant's `seal.leaves` and `seal.catchup`
  messages: they stay unacked, and after half to all of `BUS_REFUSED_MAX_WAIT_HOURS` go to `<topic>.deadletter`, from
  which `tools/dlq_peek.py --requeue` puts them back.
- **`seal.receipts`** (WS-10 -> WS-3, WP-2): the leaf index WS-10 assigned to each leaf, so WS-3 can find a
  document's leaf without calling WS-10. `leaf_kind` is `raw` or `doc`; `doc_type` (`event` or `alert`, on
  `doc` leaves) is there because an event and an alert may share an id. **When (WP-2b):** receipts are
  published per consumed batch, once its leaves are fsynced and before the batch is acked, not per
  checkpoint as ADR-013's text says: a redelivered message hits WS-10's dedupe map and gets its receipt again,
  so a crash between fsync and publish loses no receipt and needs no side file. `tree_size` is the log size
  right after the append; a leaf is covered by the first checkpoint whose `tree_size` is greater than its
  `leaf_index`. Every valid message gets an entry, a duplicate one with the original index.
- **Delivery:** at-least-once like every topic. A redelivered `seal.leaves` or raw record may append a second,
  identical leaf; that is harmless (the verifier accepts any leaf whose hash matches), and WS-10 suppresses the
  duplicates it still remembers. WS-3 is idempotent on `(tenant_id, tree_size)` for checkpoints and on
  `(tenant_id, leaf_kind, id, leaf_index)` for receipts, for identical messages: its document ids carry a
  digest of the content, so a *different* checkpoint at the same `(tenant_id, tree_size)` (a forked or forged
  log) is stored beside the first, never over it, and stays visible to the verifier (WP-3).
- **Partition key** `tenant_id`: each tenant's log has one writer and one order.
- Proofs are computed from the log's tiles (hashes only), which WS-10 writes to the checkpoint store and WS-3
  reads read-only. That is a data dependency like OpenSearch, not a service call (ADR-004 stays intact).
  The files are `leaves.bin` (32-byte leaf hashes, append-only) and `nodes.bin` (the tree's interior hashes,
  `services/ws10-sealer/tile_store.py`); WS-3 reads them at `WS3_SEAL_TILES_DIR` (`services/shared/seal_tiles.py`).
- **Checkpoint publishing (WP-2b):** a timer (`SEAL_TICK_S`, default 5 s) cuts due checkpoints (60 s or
  10,000 new leaves, which is also the most one covers: a backlog comes as several) and publishes every stored checkpoint not yet published, in order per tenant: a failed
  publish stops that tenant's run until the next tick, so none is skipped. WS-10 keeps how many went out per
  tenant across restarts; when that record is lost it republishes them all, which WS-3's
  `(tenant_id, tree_size)` idempotence absorbs.

## Why partition by `src_endpoint.ip`

`normalized.events` and `scored.events` carry the source IP as key so that a partitioned
backend can send **all events from one host to the same worker**. The Redis backend does
not route by it: the key is stored with the message, and a consumer group hands each message
to any free worker. Several WS-4 workers therefore share their brute-force counters in
Redis (`RedisWindowCounter`, `services/shared/window.py`).

## Decoupling the AI funnel

`ai.requests` is a **buffer**, not a synchronous call. WS-4 only enqueues events above
the score threshold (Contract D). WS-5 workers consume at their own pace. If volume
spikes, add workers — nothing else changes. The LLM never sits inline on the log path.

## Delivery semantics

At-least-once. Consumers must be idempotent on `ingest_id` / `event_id` / `alert_id`.
Consumer groups are per consuming role, not strictly one per workstream: `cg-normalize` (WS-2), `cg-detect` (WS-4), `cg-ai` (WS-5), `cg-inventory` (WS-6), `cg-index` (WS-3, also on `seal.checkpoints`/`seal.receipts` since ADR-013 WP-3) and `cg-webhook` (both WS-3, the second so a slow webhook receiver cannot delay indexing), `cg-correlate` (WS-8), `cg-entity` and `cg-entity-self` (WS-9), `cg-seal` (WS-10 on `seal.leaves`, ADR-013 WP-2b), `cg-seal-catchup` (WS-10 on `seal.catchup`). Planned: `cg-seal`
on `raw.events` (WS-10, ADR-013 WP-5).

## A Redis that is nearly full

With a `maxmemory`, a topic takes new messages only up to a share of it, higher the closer the topic is to the store
(`FILL_UP_TO` in `services/shared/bus.py`: `raw.events` 92 %, `normalized.events` 94 %, `scored.events` and `alerts` 96 %,
`seal.leaves` 98 %, the one-shot `seal.catchup` 92 %, every other topic 100 %). Above it `produce` raises the error Redis raises when it is full. So after a
long outage each stage still has room to write what lets it release its input. Payloads, keys and order do not change.

## Consumer groups the clean-up waits for

WS-3 regularly deletes what every reader of a topic has finished with (`start_stream_reaper`,
`services/shared/runner.py`). It deletes nothing from a topic until every group in this table is
registered on it: a new group starts at the beginning of the stream, so what is deleted before it
registers would be lost to it. The table is also in code (`services/shared/bus_groups.py`);
`services/shared/test_bus_trim_acked.py` fails when the two differ. A new consumer group needs a row
here in the same change.

| Topic | Expected groups |
|---|---|
| `raw.events` | `cg-normalize` |
| `normalized.events` | `cg-index`, `cg-detect` |
| `scored.events` | `cg-index` |
| `ai.requests` | `cg-ai` |
| `ai.results` | `cg-index` |
| `alerts` | `cg-index`, `cg-correlate`, `cg-entity` |
| `incidents` | `cg-index` |
| `entity.updates` | `cg-index`, `cg-entity-self` |
| `incident.members` | `cg-index` |
| `incident.graph` | `cg-index` |
| `assets.updates` | `cg-inventory` |
| `seal.leaves` | `cg-seal` |
| `seal.checkpoints` | `cg-index` |
| `seal.catchup` | `cg-seal-catchup` |
| `seal.receipts` | `cg-index` |

`cg-webhook` reads `alerts` only where webhooks are configured; WS-3 then adds it itself. A webhook
configured later starts with the alerts that are still on the stream. `seal.catchup` is not on
WS-3's clean-up list: it only carries what an operator's catch-up command puts there.

**A service that is switched off keeps its topics.** What it has not read is not deleted, Redis
grows, and WS-3's clean-up (every 5 minutes) logs a warning that names the topic and the group: from
its second pass on if the group was never registered; if it ran before and left its group behind,
once messages are waiting and no consumer of the group has asked for any for an hour. Start the
service, or name its group in `BUS_GROUPS_OFF` (comma-separated, on WS-3) if it is off on purpose.
The clean-up then ignores that group, registered or not (it does not delete the group), and WS-3 logs
the ignored groups as a warning when it starts. Name only groups that are really off: a running
service whose group is named loses what it has not read yet. A service that comes back later does not
get what was deleted in the meantime.

## Dev adapter

`infra/docker-compose.yml` runs Redis (the same instance used in production, not a
dev-only stand-in). The shared `bus.py` helper (provided in each service skeleton)
exposes `produce(topic, key, payload)` and `consume(topic, group)`, with `BUS_BACKEND`
selecting between the three IMPLEMENTED values: `redis` (real deployments),
`redis-sentinel` (HA, needs `REDIS_SENTINEL_HOSTS`) and `memory` (zero-infra tests,
the default). See the note at the top of this file — Kafka is not one
of the options `BUS_BACKEND` currently accepts.
