# WS-3 Indexer — Interface Declaration

## Consumes
- Topics `normalized.events`, `scored.events`, `alerts`, `ai.results`,
  `incidents`, `entity.updates`, `incident.graph` (group `cg-index`). The
  last two are Phase 5 (2026-09-04) — see `contracts/bus-topics.md`, both
  existed on the bus since Phase 2/3 with WS-3 only reaper-trimming the
  stream, no real consumer, until this.
- `incident.members` (group `cg-index`, 2026-12-24), from WS-8: one record per alert that left an incident's list.
  Behind the tenant allow-list, stored create-only, not sealed. No route or report reads them yet. A message of another
  shape goes to the dead letters.
- `seal.checkpoints` and `seal.receipts` (group `cg-index`, ADR-013 WP-3), from WS-10; see
  "Evidence sealing" below.
- Contracts: A (events), E (index templates / ILM), B (bus).

## Tenant allow-list (`shared/tenant_gate.py`)
Same list, variables and order as ws10-sealer: `FENGARDE_TENANTS` (comma-separated), else the file
`FENGARDE_TENANTS_FILE` (default `contracts/tenants/allowed-tenants.txt`).
- **Enforced only when a list is configured.** With neither variable nor file, every tenant is indexed,
  as before: one warning at start, metric `tenant_allow_list_enforced` = 0. `TENANT_ID` alone enforces
  nothing here (ws10-sealer does seal only `default` plus `TENANT_ID` then).
- Enforced, a message of an unlisted tenant on any consumed topic except `seal.*` is not stored, gets
  no seal leaf and no webhook. It goes to `<topic>.deadletter` as `{topic, group, reason, payload}`, is
  acked, counted (`unknown_tenant_deadlettered`) and logged (at most 10 lines a minute). After the tenant
  is listed, `tools/dlq_peek.py --requeue <topic>.deadletter` replays it: the group that wrote the entry
  unwraps it, and every other group on the topic skips it (`shared/deadletter.py`, applied by the runner).
- **`seal.checkpoints` and `seal.receipts` are not checked against the list**, so that a tenant taken off it
  keeps the proof of what was already sealed. WS-10 is their only producer in the code and applies the list
  to what it seals. With Redis passwords set, the bus enforces that: only WS-10's user may write these topics
  (docs/guides/redis-users.md). Without them any client that can reach Redis can, for any well-formed
  tenant id, and each new id can add `seal-*` indices.
- While a list is enforced, a message is judged by `tenant or "default"`: one with no tenant passes only if
  `default` is listed; a malformed or non-string tenant is refused. Without a list they are handled as before.
  A webhook is judged by the alert's `tenant_id`, the value the webhook filter reads.
- **`ai.results`** carries no tenant (WS-5's contract): a message without any tenant field goes on as
  before the list, one with a tenant is judged.
- **Dead-letter limits:** a refused message is **dropped** (acked, not requeueable, logged under its own
  limit of 10 lines a minute) when its entry would be larger than 16 KiB serialized
  (`unknown_tenant_dropped_oversize`) or the stream already holds `FENGARDE_TENANT_DEADLETTER_MAX` entries
  (default 10,000, other entries in the stream included; `unknown_tenant_dropped`). No stream is trimmed.
  A refused SSH event is about 850 bytes an entry, so a full stream of them is about 8.5 MB; at the size
  limit a full stream is about 164 MB, and refused traffic on several topics adds up, which can pass the
  homelab overlay's 768 MB: lower the entry limit there if that matters. The length is asked from the bus
  at most every 5 s or 500 own writes, so several writers can overshoot it by what they add in between.
  0 drops all.
- The file is looked at no more than every 5 s, on traffic or a `/metrics` scrape. A file that goes away or
  turns unusable while running keeps the previous list (`tenant_list_stale`, `tenant_list_errors`).
  Nothing is saved across restarts, unlike ws10: `FENGARDE_TENANTS_FILE` naming a missing or unusable
  file, or an unusable file at the default path, refuses the start (exit 2); a file at the default path
  that was removed leaves enforcement **off** after a restart. Set `FENGARDE_TENANTS_FILE` to avoid that.
- **Upgrade note:** an install that already has a list (made for sealing) now has every tenant it leaves
  out refused here and at WS-4, not only left unsealed, including messages with no tenant if `default` is
  not listed. Refused messages above a dead-letter limit are gone. Check the list before updating.
- Limits: the triage API's own writes are not checked against the list. A refused message leaves one
  dead-letter entry per consumer group that refuses it (two for a `normalized.events` event: ws3 and ws4;
  two for an alert with webhooks on). WS-6 inventory applies the list to `assets.updates`; its HTTP API
  is not checked against it (`services/ws6-inventory/INTERFACE.md`). Requeued incidents, incident graphs and entities are written as current state, so
  requeuing an old one can overwrite a newer one.

## Produces
- Writes to OpenSearch indices: `events-{bank|dc|common}-YYYY.MM.DD`,
  `alerts-YYYY.MM.DD` for the default tenant. A non-default `siem.tenant` (M4.1
  multi-tenancy) gets its own index per family: `events-{family}-{tenant}-
  YYYY.MM.DD`, `alerts-{tenant}-YYYY.MM.DD` (`router.py`, `tenant_id` validated
  and rejected — never normalized — before it reaches an index name).
- The other families (`router.py` `route()`) are one-document-per-id stores:
  `incidents[-{tenant}]-YYYY.MM.DD` (WS-8 incidents),
  `entities[-{tenant}]-YYYY.MM.DD` (WS-9 `entity.updates`) and
  `incident-graphs[-{tenant}]-YYYY.MM.DD` (WS-8 `incident.graph`),
  incidents and graphs dated by WS-8's `incident_day` (the day in the incident id; without one by
  `first_seen` / the oldest edge, inside the window below), entities by first-seen, when an id is new; an existing
  record is updated where it lives, including the flat pre-S7b indices, and is
  written to today's bucket when its own nears retention (the old copy stays until its index is deleted); a new id whose
  first-seen bucket is already that old (a backfill) starts in today's bucket (`canonical.py`,
  `docs/guides/sizing.md`). The batch path looks up where ids already live once per
  batch and family (`canonical.place_many` -> `StorageAdapter.locate_canonical`:
  one `terms` search on `_id` per 500 uncached ids on OpenSearch; a failed lookup
  fails every uncached message of that family). New buckets take the
  `entities` / `incident-graphs` index templates (one shard, `dynamic: false`).
  `incident-members[-{tenant}]-YYYY.MM.DD` holds the `incident.members` records, dated by `incident_day`; the
  document id is a hash of tenant, incident id and alert id.
  Generated reports (alert and incident) are written
  by the triage API to `reports-YYYY.MM.DD` (`reporting._report_index()`),
  pre-created at startup.

### Which day (`router._day_index`, one rule for every day that comes from a sender's date)
The day in the name is the document's own date (`time`, `first_seen`, `first_seen_ms`, the oldest edge)
only if that date lies between `WS3_INDEX_PAST_DAYS` (default 7) days before and 1 day after a
**reference time**; otherwise it is the day of the reference time. The date comes from whoever sent the
log, and every new date costs an index, so without a limit one sender could open indices until
OpenSearch refuses new ones for everybody.

- **Not under this rule: `incident_day`.** WS-8 takes it from the incident id, not from a sender, and names the same
  day in every message of one incident. WS-3 uses it as it is for incidents, graphs and incident members, as long as
  it is a possible date. Limiting it could give two messages of one incident different days and so two documents.
  The rule applies to an incident or graph that carries none (from an older WS-8).
- **Reference for events:** WS-1's receipt time, `siem.received_ms` (WS-2 stamps it from
  `meta.received_at`; WS-1 and WS-6 both set it). It is part of the message,
  so a redelivery or a replay from the bus days later picks the same index, and so do the normalized and the
  scored copy. WS-3's own clock cannot promise that. An event without a usable receipt time (from an older
  WS-2 or another producer) is measured against WS-3's clock: the limit holds, but if it is late and its
  message is redelivered on another day, it depends on the lookup below.
- **Reference for alerts, entities, and incidents and graphs without an `incident_day`:** WS-3's clock; they carry no receipt time. They are
  written where their id already is, so a later version does not move.
- **Alerts and late events are looked up first.** A record its sender repeats under the same idempotency
  key gets a new receipt time, and versions of one alert can carry different dates, so two copies can be
  measured differently. For every alert, and for an event outside the window or less than 6 hours inside it,
  `canonical.place` / `place_many` ask the store whether the id is already in an index of the same tenant and
  family (`StorageAdapter.locate_dated`, one `terms` search per 500 ids) and write there. Copies in one batch
  go to one index, and a memory cache (300 s) covers the time until a search sees a new document. A later
  version of an alert with another date now updates the stored one instead of being skipped. If the write finds
  the alert under another day than the lookup did (a missing shard came back in between), it updates it there,
  and the memory cache is corrected. Of several copies of one alert the one an analyst triaged last counts
  (`triage.updated_at`), else the newest: for this lookup and for `find_alert` / `find_alerts`. An event further
  inside the window costs no lookup. The 6 hours are a judgement, not a measurement: they cover a sender that
  retries through an outage of a few hours, and stay below 10 hours, from where a device with a wrong time zone
  (up to 14 hours ahead) would cost a lookup for every log.
- **A failed lookup leaves those messages unacked**, and so does an answer without some shards (`_shards.failed`,
  a shard without a copy, `timed_out`) that is still incomplete when asked again at once, because the id may be on
  a missing one. This holds for every batch lookup, entities, graphs and incidents included. When such answers
  have kept coming for 2 minutes, WS-3 logs a warning and goes on with them: otherwise one old shard lost for good
  would keep every alert from being stored. Complete answers in between do not prolong the 2 minutes,
  because all messages of a tenant and family share them. After 2 minutes without a partial answer the next one
  starts a new wait: each outage gets its own, and with a shard lost for good an alert that follows a quiet spell
  is stored about 2 minutes late. The 2 minutes apply only while at least one shard answers. If every index of
  that tenant and family is on a missing shard, for example a tenant with one alert index, OpenSearch answers with
  HTTP 503, the same as during an outage, and the messages wait until a shard is back. The waiting uses up none of the
  message's redeliveries: to the runner it is "no answer in time" (see "When OpenSearch does not take a message"
  below).
- **The rule rewrites nothing and drops only a `time` that is not a number** (text, NaN, infinity: a breach of the
  event contract; WS-3 cannot route such a document). `time` stays the sender's date, and `siem.received_ms` and
  `siem.clock_skew_ms` stand beside it. All reads search `events-*`, `alerts-*` and so on and filter on `time`,
  so a search finds a late event under its own date, not under the day it arrived. Only a tool that picks
  one daily index by name must know the rule. Sealed hashes cover the document, not the index name.
  Retention counts from the day an index was created, so it is not affected either.
- **The bound.** On its first day of receipt a sender can cause at most 9 daily indices per family and tenant
  (7 days back, that day, 1 ahead), after N days at most N + 8. It can reach 7 families (events common,
  bank and dc; alerts, incidents, incident graphs, entities): at most 63 indices per tenant on the first day,
  7 more per further day, each 1 primary and 1 replica. The tenant is set by the collector, not by the
  sender. With another `WS3_INDEX_PAST_DAYS` P: P + 2 per family on the first day.
- **Importing old logs:** with the default they are all stored in the index of the day they arrive, one shard
  per family. For a large import raise `WS3_INDEX_PAST_DAYS` (1 to 400) first, count one index per day,
  family and tenant, and set it back when the import has drained. Not for bank events: `events-bank-*`
  indices become read-only 30 days after they were created (`ism-events-400d-pci.json`), so with a raised
  window an event dated to such an existing index is refused and ends in the dead-letter stream. Import old
  bank logs with the default.
- **Why not limit `time` in WS-2:** that would replace the sender's date in the stored evidence and its sealed
  hash, and shift WS-4's windows and time-of-day rules, incident ordering and every evaluation set with fixed
  dates. The index name is storage only.
- **Still possible as two documents** (the price of closing the first five would be to look up every event, as for alerts):
  - a record whose `time` is the receipt time and that its sender repeats on another day, for example a retry
    across midnight UTC. That is a record with no date of its own, and also every record of a source whose parser
    does not use the date in the line. Not new: the index always followed `time`.
    Sources that do not use it: OpenSSH (`linux_ssh`), Cisco ASA (`cisco_asa`), RuggedCom (`ruggedcom_ros`),
    Siemens (`siemens_netsyslog`), CEF (`cef`), dnsmasq (`dns_query`);
  - an event dated more than 1 day ahead that is repeated more than 6 hours later, when its date is inside
    the window (without a receipt time, a redelivery from the bus is enough);
  - a late event repeated after `WS3_INDEX_PAST_DAYS` was raised so far that its date is now inside;
  - an event received inside the window and again more than 6 hours later outside it, when the later copy is
    stored first, for example because the first one failed and came back by a dead-letter replay;
  - an event received inside the window and again more than 6 hours later outside it, when both copies are
    handled within OpenSearch's refresh delay (1 s by default) but in different batches, for example while WS-3
    works through the backlog after an outage;
  - two copies of a late event, or two versions of an alert with different days, handled by two WS-3 processes
    (or before and after a restart) within the refresh delay;
  - a record on a shard that OpenSearch leaves out of its answers for more than 2 minutes, all the time or now
    and then (above). Without batch writes (`WS3_BULK=0`), lookups for incidents, graphs and entities do not
    notice a missing shard at all.
- **What a missing shard means for a triaged alert.** If a new version of an alert arrives while the shard with the
  stored one has been missing for more than 2 minutes, WS-3 stores it as a new alert, **without the triage**: an
  alert that an analyst closed is open again. The old copy keeps status and note.
  - While the shard is missing, every reader sees only the new copy.
  - When it is back, the triage API, reports and evidence packages, which look an alert up by its id, use the
    triaged copy again. Later versions go there too, after at most 300 s (memory cache). If both copies were
    triaged, the one triaged last counts, and the other's note stays in its own copy only.
  - **Lists still show both copies** (`GET /alerts`, the console feed, dashboards), the second as `new`. Changing
    its status in the console does not help: that changes the triaged copy. The second one can hold the newer
    version of the alert until the next version arrives.
  - What to do, after the warning "answers without some shards":
    1. Bring the shard back (`GET _cat/shards`) and wait 5 minutes, until WS-3 no longer remembers the second copy.
    2. List the alerts stored twice: `docker compose exec ws3-indexer python alerts_twice.py`. It reads every alert id
       and names each copy: `WS-3 uses` is the one that look-ups by id, triage and later versions go to, `extra` the
       other. Exit code 3: some were found, 0: none, 2: no answer (a shard is still missing, for example).
    3. Compare the copies (`GET <index>/_doc/<id>`).
       - **One was triaged:** WS-3 uses that one. The extra one can be deleted if it is not the newer version. If it is
         (later `time`, more `event_ids`), save it first: its content is not in the triaged copy.
       - **Both were triaged:** the one triaged last is used. Copy the other's note over by hand before you delete it.
       - **None was triaged:** WS-3 uses the one in the index of the newest day. No analyst's work is at stake, so delete the extra
         one, or save it first if it is the newer version. Or triage the alert in the console: that marks the
         copy WS-3 uses, and the extra one stays in the lists as `new`.
    4. Delete the extra copy by its index and id (`DELETE <index>/_doc/<id>`). WS-3 deletes nothing itself.

    If the shard is lost for good, the triage on it is lost too, unless a snapshot has it.
  - **The limit of that list:** a copy written in the last second or while it runs can be missing, so run it again if
    in doubt. An index whose `alert_id` is not a keyword (made before the index templates) ends it with exit code 2.
    500,000 alerts took 14 s on a cloud machine with 4 CPUs and one OpenSearch node.
    Do not use a `terms` aggregation with `min_doc_count: 2` instead: from about 1,500 alerts in a daily index on it
    misses some without an error (each shard sends only its first 1,510 ids). Measured on OpenSearch 2.13 with 20 alerts
    stored twice among 40,020: that query found 2, the command 20.

Tests: `test_index_window.py` (memory store and the OpenSearch request), `test_store_outage.py` (a missing shard through
the real worker); `storage/test_opensearch_live.py` has a check for the lookup on a real cluster. Run once on a real
OpenSearch, a missing shard included: `docs/reports/index-window-2026-12-25-cloud.md`.

## Evidence sealing (ADR-013 WP-3, `seal.py`)
WS-3 never holds the signing key (ADR-013 decision 1). It checks a signature in one place, with public keys
only: before the evidence route calls a block `sealed` (see "What WS-3 checks itself" below).
- **Produces `seal.leaves`** (key `tenant_id`): `{v: 1, tenant_id, doc_type, doc_id, doc_sha256,
  recorded_at_ms}` for every message on `normalized.events`, `scored.events`, `alerts` and `ai.results`
  that routes to an `events-*` (`doc_type: event`) or `alerts*` (`doc_type: alert`) index, hash only,
  never content. (`ai.results` payloads carry no `alert_id` or `siem.ingest_id`, so today none routes and
  nothing on that topic is sealed; the WS-5-enriched `ai-*` alert arrives on `alerts` and is sealed there.) Incidents, incident graphs, entities and reports are not sealed.
  - **Order:** the write, then the leaf, then the ack. A failed write publishes nothing; a failed publish
    leaves the message unacked, and its redelivery rewrites the document (idempotent on `siem.ingest_id` /
    `alert_id`) and publishes the same leaf again (WS-10 dedupes on the leaf hash). A benign no-op (a
    create-only 409) still
    publishes, because an earlier delivery may have written and then failed to publish. A write that stored
    nothing (`main.NOT_WRITTEN`: an alert id found only in another tenant's index, CAS retries exhausted outside the
    daemon's strict mode) is acked as before, without a leaf. In a batch, repeats of one id coalesce to one
    write and get one leaf, for the payload written (the last for an upsert, the first for create-only);
    the first failed publish leaves that message and every later one in the batch unacked. So no stored
    event or alert message is acked before its leaf is on the bus, apart from the unhashable case below.
  - **What is sealed:** `doc_sha256 = shared.sealing.doc_sha256(doc without the unsealed fields)`. The
    unsealed list (`seal.UNSEALED_FIELDS`) is exactly `("triage",)`: the only field changed on a stored
    document outside the bus write (`POST /alerts/{id}/triage`, carried across re-emissions by the CAS
    merge). Every version WS-3 writes from the bus is sealed on its own: an event's normalized copy and its
    scored copy (with `siem.score`) are two leaves, and so is each re-emission of an alert. A verifier
    hashes the stored document minus `triage` and looks for a receipt with that hash: a document changed
    in OpenSearch to content no sealed version had has none. Rolling a document back to an EARLIER sealed
    version (the normalized copy of a scored event, an earlier emission of an alert with fewer
    `event_ids`) still has a receipt; WP-4's verifier must report a document's sealed versions to catch
    that.
  - A document that is not canonical JSON (NaN or infinity) is counted (`leaves_unhashable`) and logged,
    and has no leaf: the evidence package will report it unsealed.
  - A document whose `doc_id` is too long to seal (leaf input over `shared.sealing.MAX_DOC_LEAF_INPUT`,
    4,000 bytes) is counted (`leaves_unsealable`) and logged, and has no leaf: it reads unsealed, and no
    gap opens in WS-10's index (review of #340, M1).
  - `WS3_SEAL_LEAVES=0` switches leaf publishing off (default on). `/metrics` reports `seal`
    (`leaves_published`, `leaf_publish_errors`, `leaves_unhashable`, `leaves_unsealable`) and, per seal topic, `seal_docs` and
    `seal_invalid`.
- **Indexes `seal.checkpoints` and `seal.receipts`**, create-only, per tenant:
  `seal-checkpoints[-{tenant}]-YYYY.MM.DD` (day of `time_ms`, id `{tree_size}-{digest}`) and
  `seal-receipts[-{tenant}]-YYYY.MM.DD` (day WS-3 stored it; one document per leaf, id
  `{leaf_index}-{digest}`). The digest is the full SHA-256 of the stored fields (a receipt's without `tree_size`), so a
  redelivery is idempotent, and a different checkpoint at the same `(tenant_id, tree_size)`, a forked or
  forged log, is stored beside the first instead of over it. A redelivered receipt processed on a later
  day is an identical copy in that day's index; readers dedupe on the fields. Each message is checked
  for shape (version, tenant id, kinds, sizes, hex formats, `leaf_index < tree_size`, at most 1,000
  leaves); a message that fails is dropped, counted and logged with the field's name, never its content.
  Bulk requests carry at most `WS3_BULK_MAX` documents, and the receipts consumer reads `WS3_BULK_MAX / 100`
  messages per pass (a receipts message holds up to 1,000 documents), so a backlog never builds an
  oversized `/_bulk` request.
  Templates `seal-checkpoints.json` / `seal-receipts.json`, retention `ism-seal-400d.json` (400 days, the
  longest document retention, so a document's leaf and checkpoint outlive it).
- **What these indices are, and are not.** They are a lookup aid, not evidence: anyone who can write
  OpenSearch can edit them too. A changed or deleted receipt or checkpoint can make a document unprovable
  (reported unsealed, or mismatch when WS-10's signed map names another version), never falsely proven:
  since ADR-013 Amendment 1 the evidence route reads the checkpoint, the per-document map, the inputs and the
  proofs from WS-10's own files, and uses receipts only to find an older version's leaf (each checked against
  the tiles). The verifier checks the checkpoint signature against a pinned key, each inclusion proof against
  the signed root and each map lookup against the signed map root.
- **Evidence package v3 (ADR-013 Amendment 1; v2 before WS-10's first v2 checkpoint).**
  `evidence_seal.plan()` reads WS-10's store read-only from `WS3_SEAL_TILES_DIR`
  (`services/shared/seal_tiles.py` `IndexReader`; the compose mounts the `seal-log` volume `:ro` at
  `/var/lib/fengarde/seal-tiles`): the newest checkpoint from WS-10's `checkpoints.jsonl` (its root checked
  against the tiles), the per-document map and the inputs WS-10 received after it. Each alert and event block
  gets a `seal` status: sealed (the map names this version), pending (WS-10 received it after the
  checkpoint), superseded (the map names a later seal entry of the document, and a receipt of this one is on disk),
  mismatch (WS-10 has no record of this version: 409), or unsealed. Receipts are queried per document,
  newest first (`find_doc_receipts`). Alerts and events of another tenant than the incident's get no block.
  Unset or unreadable store: every block is unsealed, never pending or sealed.
  Every map record a lookup reads, the root record included, must match the checkpoint's signed `map_root`;
  otherwise the block is unsealed and the reason names the record. When a v2 checkpoint's position in
  `inputs.log` (it is not signed) is not one in that file, or the file is missing or cannot be read, WS-3 cannot
  tell which versions wait for a checkpoint: every block is unsealed, with the reason, and the route answers 200.
- **What WS-3 checks itself (roadmap C4).** Before a block reads `sealed` or `superseded`, WS-3 runs the offline
  verifier's own check on it (`evidence_package.verify_seals`, once per package): the stored content's hash, its
  leaf, the inclusion proof, the map lookup, and the checkpoint's signature with a key from `WS3_SEAL_TRUSTED_KEYS`.
  `sealed` is what `fengarde-verify --trusted-key` passes with the same keys. Otherwise the block keeps its fields and
  proofs, plus a `reason`:
  - `invalid`: WS-3 checked, and it does not hold (a proof does not match, the signature does not verify, or a key
    that is not in the list signed the checkpoint). Logged once per package as an error. A block that was
    `superseded` keeps its `newest` version. A key change gives this status too until the new key is listed
    (`WS3_SEAL_TRUSTED_KEYS` below).
  - `unverified`: the proofs match the checkpoint, but something is not proven. Either WS-3 cannot check the signature
    (`WS3_SEAL_TRUSTED_KEYS` unset or unusable, or `cryptography` not installed: the state of an installation where
    nobody has set the key yet), or nothing signed says that this version is the newest (its leaf is below the
    checkpoint's `map_from`, which `seal_catchup.py` below repairs, or the checkpoint is v1). Not a sign of tampering.
  - `superseded` with a `reason`: WS-3 cannot check the signature. The status stays.
  `superseded` itself means that the signed map names a later seal entry of this document than the stored content's.
  A rollback or a stale copy does that. So does the order of two seal entries for one event, the normalized copy
  sealed after the scored one, with nothing changed in the store.
  All of these answer 200. `fengarde-verify --trusted-key` checks such a block like a sealed (or superseded) one, so the
  reader's key decides, not WS-3's. `mismatch`, `pending` and `unsealed` come from WS-10's files alone; WS-3 does not
  check the signature behind them. A signed checkpoint over an empty log covers nothing, so the package cites none and
  received versions read `pending`. The list routes
  (`/alerts`, `/incidents`, `/events`, `/dashboard/*`) return no seal status and never open WS-10's store.
- **`seal_catchup.py` (ADR-013 Amendment 1, opt-in).** `python services/ws3-indexer/seal_catchup.py
  --tenant T [--below N]` replays the stored receipts below WS-10's index start onto `seal.catchup`, newest
  first, and stops at the first leaf without a receipt (gap-free, owner answer 2). With WS-10's store mounted
  it then waits (`--wait`, default 60 s) and reads WS-10's frontier again: exit 0 when WS-10 holds every record
  sent, exit 3 with the real frontier when one was refused (a forged or edited receipt) or WS-10 is behind.

## The list of lost entries (ADR-013 Amendment 4, `seal_lost.py`)

When WS-10's store is put back to an earlier state (an old backup, a swapped volume), the documents sealed since
then are missing from the log. WS-3 still holds their receipts. Run in WS-3's container:

```
python seal_lost.py --tenant acme --upto SIZE ROOT
```

SIZE and ROOT are a size and root hash that WS-10 signed (`SIZE:ROOT` also works). The command reads WS-10's store at `WS3_SEAL_TILES_DIR` (read-only is enough) and the receipts from
`seal-receipts-*`. It writes nothing.

**Where SIZE and ROOT are today:** `tree_size` and `root_hash` of a signed checkpoint, taken from an evidence
package exported before the loss that passes `fengarde-verify --trusted-key`, or from `checkpoints.jsonl` of a
newer copy of the store. They reach only as far as that checkpoint; later entries are listed as not proven.
WS-3's `seal-checkpoints-*` documents hold the same fields, but on their own they are no proof: neither WS-3 nor
this command checks their signature, and whoever can write to OpenSearch can delete the newest ones or add one.
With the second copy of the signed tail record (ADR-013 Amendment 4, off by default) WS-10 prints both values when it
refuses to start on a log that lacks entries (`services/ws10-sealer/INTERFACE.md`, "The second copy").

Example output (a log of 9 leaves put back to 6):

```
seal_lost: tenant acme: the log here has 6 leaves.
PROVEN: the list below leaf 9 is complete and unchanged.
Missing below leaf 9: 3 document(s).
  leaf 6  event  ev-10  sha256 10527a7f9aa1a44f27e9880c8d88dd2459e42141d28b7dc1b9b4b9711e94aaf3
  leaf 7  event  ev-11  sha256 71ccb4242d3f605c2940d28f0b1827ecf585fd0ec1341fbd84b1d514318c209a
  leaf 8  event  ev-12  sha256 c980093549476f54503ae01966777ded98621b43aab87177aefa7478b4d70f38
A seal checkpoint that WS-3 stored covers 9 leaves, the log here has 6: something is missing, or not all of it could be read from OpenSearch.
Next: keep this list. A receipt still on the bus is not in it: let WS-3 catch up and run this again.
      If a newer copy of WS-10's store still exists, put it back (keep this one too).
      Only if WS-10 refuses this log and its newer files are gone: follow "The signed tail" in WS-10's INTERFACE.md.
```

- **PROVEN** is about the leaves below SIZE only: the lost leaves are rebuilt from the receipts, put into the
  log's tree, and the root is ROOT. Whoever can write to OpenSearch can make this fail, not make a wrong list
  pass. The proof is only as good as SIZE and ROOT: take them from the signed record, not from the store that
  was put back.
- **NOT PROVEN** comes with the reason: no `--upto`; no receipt at all; a number below SIZE with neither a leaf
  nor a usable receipt; two different receipts for one number that the log does not hold; a leaf with 1,000 or
  more stored receipts (not all can be read); a receipt that cannot be used; or a root that differs.
- Receipts from SIZE on are listed apart. No signature covers them, so they are never proven.
- A tenant without a log directory counts as an empty log, and the output says so. A store that cannot be
  listed, or a log that cannot be read, gives no answer.
- **Exit codes:** 0 nothing missing below SIZE, and every receipt found is in the log. From SIZE on (and
  everywhere without `--upto`) that proves nothing: a receipt that was deleted, is still on the bus or was not
  returned by OpenSearch does not show. 3 something is missing (also when the log does not have ROOT at SIZE);
  2 no answer possible. With nothing known to be missing: 2 if there is no receipt at all, a receipt cannot be
  used or read, or the newest seal checkpoint that WS-3 stored covers more leaves than the log or cannot be read. That checkpoint
  is not verified, so it can only stop a 0. 3 wins over 2.
- **Limits:** receipts are kept 400 days (`ism-seal-400d.json`). It lists leaves, not checkpoints, and repairs
  nothing. Raw leaves have no receipt it can use (no producer seals them today).

## Triage API — HTTP, separate listener (grown well past v0.3 C1; refreshed 2026-07-21)
- `TRIAGE_PORT` (default `8013`), on its own thread alongside the bus consumer.
- **`{id}` in a path** can hold any character, because an id holds what the log's author wrote. The path is split as
  sent, then the id is decoded once (`triage_api.py`, `_id_from_path`; no other code decodes it), so `%2F` is part of
  the id and never of the route. An id with a dot segment goes into the query: `/incidents/-/graph?id=x%2F..%2Fy`.
  Rules: `contracts/triage-api.yaml`, "Ids in the path". Tests: `test_ids_in_path.py`, and through the real nginx
  `services/ws7-dashboard/live_id_routes_check.py`.
- `GET /alerts/{id}/triage` → current `{status, note, updated_at}` (defaults to
  `status: "new"` for an alert with no triage yet — tolerant reader).
- `POST /alerts/{id}/triage` → `{status?, note?}`; partial update (an omitted field
  is preserved), status enum-validated, note length + body size capped,
  concurrent writes to one alert serialized (in-process) + OpenSearch optimistic
  concurrency (`find_alert_versioned`/`index_cas`) across replicas. Adds an
  OCSF-additive `triage` field to the existing alert doc.
- `GET/POST /alerts/{id}/report` (v0.4 Track R) — existing draft report, or
  generate one (`?template=nis2` for the M5 German/English NIS2 generator,
  otherwise the generic markdown backend). Every report is `status: "draft"` with
  a mandatory disclaimer.
- `GET /incidents` — newest-first (by `last_seen`) correlated-incident listing
  (WS-8 incidents), same bounded/filtered convention as `GET /alerts`.
- `GET /dashboard/alerts|events|ai-triage` (WP-6.2) — the console feeds nginx used to
  read straight from OpenSearch, now served here as `{"hits":{"hits":[{"_source":..}]}}`
  (alerts: newest 50 with `rule_title`; events: newest 100; ai-triage: newest 200
  with `alert_id` prefix `ai-`; `?gte=<epoch ms>` on alerts/events, invalid means 0).
  Caller must hold a session or `FENGARDE_API_KEY` (401 otherwise whenever RBAC is
  on). Scope: non-admin session = its own tenant (a `tenant_id` param cannot widen
  it); `admin` and the key = all tenants (`tenant_id` narrows); RBAC off + no key =
  open. Storage: `StorageAdapter.dashboard_hits(kind, tenant_id=, gte_ms=)`
  (memory + OpenSearch; other adapters answer 501).
- `GET /auth/check` (any valid credential) and `GET /auth/check-admin` (WP-6.2: key or
  `admin` session only; 401 anonymous, 403 other roles) — nginx `auth_request`
  targets; `/api/ops/*` and `/api/prom/*` use the admin one.
- `GET /entities/{id}` (Phase 5, 2026-09-04) — a WS-9-resolved entity's
  current canonical state (`entity.updates` topic, indexed).
- `GET /incidents/{id}/graph` (Phase 5) — the typed entity graph WS-8 emitted
  for this incident (`incident.graph` v2, indexed). When the graph carries
  ADR-012 `links`, the RESPONSE (never the stored doc, never the bus payload)
  adds to each link `keys` (`[{ns, h, from_role, to_role, from_trust,
  to_trust}]`: the hashed keys of the link's namespace that both endpoints'
  member alerts hold with the roles WS-8 links on) and `from_alert_ids` /
  `to_alert_ids` (`graph_links.py`, ADR-012 WP 9; test
  `test_graph_links.py`). Alerts of another tenant never contribute. An empty
  `keys` means the member alerts were not found or hold no matching key; the
  link is served as WS-8 emitted it. A `process_reconstructed` link (ADR-012
  S13) never has keys: its evidence is `hops` + `grade` from the alerts'
  `lineage`, so an empty `keys` there is by design. A graph without links is served
  unchanged.
- `GET /incidents/{id}/evidence` (Phase 5; v2 since ADR-013 WP-4, v3 since Amendment 1) — builds,
  hash-verifies, and serves this incident's evidence package (`fengarde.evidence-package.v3`, with per-block
  seals, map lookups and the signed checkpoint; see "Evidence package v3" above). A block whose stored copy
  WS-10 has no record of (`mismatch`) is a verification failure, so the route answers 409 naming the block;
  the body's `detail` reads "changed after sealing (WS-10 has no record of this version)". A version WS-10
  received but has not checkpointed reads `pending` (200), not 409. So do `invalid` and `unverified`, what WS-3
  could not confirm: a 200 means that the package's hash chain is intact, and each block's `seal.status` says whether
  its seal is proven. The console shows the two separately. The package also names what it does not hold:
  `missing_events` (events the alerts cite) and, only when there is one, `missing_alerts` (alerts the incident
  names). Both are recomputed from the chained blocks by `fengarde-verify`, which reports the package INCOMPLETE
  (exit 1 under `--require-complete`). The same holds for an incident a cap cut: past WS-8's member cap
  (`truncated`) older alerts are not named, and past WS-4's per-alert cap (`uncited_by_cap`) events are not
  cited. WS-8 also drops an alert `CORRELATION_HORIZON_SECONDS` (default 24 h) after it last **processed** it
  (processing time, not the alert's own time) and leaves `truncated` false. WS-3 guesses from what is left:
  older alerts are missing when a tactic of the incident has no listed alert, or when the incident spans 24 h
  or more (event time) and no listed alert has its `first_seen`. Below 24 h, a `first_seen` earlier than every
  listed alert changes no verdict, since it usually means an alert was raised again with a later time; the
  report, the console and `fengarde-verify` say so, each from the listed alerts (the package holds no field for it).
  A missing or broken `first_seen` never by itself reads as cut. **This rule cannot notice every
  loss**, and WS-3 does not know the horizon: with a shorter setting, or backlogged data whose event times lie
  within 24 h although processing took longer, alerts can leave unnoticed, as can alerts that took neither the
  first time nor a whole tactic with them. The other way round, such a re-raised alert in an incident spanning
  24 h or more reads as cut. WS-8's record of each alert that leaves (roadmap C27) is to replace the rule.
  The incident document is not sealed: an alert id removed from it in the store is not noticed. Serves the package on demand
  (`evidence_package.py`'s first real HTTP consumer); 409 (never a silent
  200) if a freshly-built package fails `verify_evidence_package()`.
- `POST /incidents/{id}/report` — builds and verifies the incident's evidence
  package, then renders and stores an incident-level draft report from it
  (`route_post_incident_report`; the same draft/disclaimer rules as the alert report). The report says two things
  apart: `evidence_chain_intact` (the package is consistent) and `evidence_seals` (alerts and events per seal
  status), plus `evidence_gaps` (`alerts`, `events`, `alerts_without_events`: the ids of what is named and not
  there), `evidence_cut` (`member_cap_reached`, `older_alerts_missing`, `alerts_kept`, `uncited_events`: what the
  incident no longer holds) and
  `evidence_complete`, which is false for either. So a cut is told from a loss: a cut shows in `evidence_cut` with
  empty `evidence_gaps`. `evidence_verified` is true only when the chain is intact, the package is complete and
  every block is `sealed`, so it
  is false on an installation without sealing or without `WS3_SEAL_TRUSTED_KEYS`.
- `/api/v1/...` (M4.3) — versioned aliases for every route above (`/alerts`,
  `/incidents`, `/events`, `/rules`, `/audit`, `/auth/*`, the entity/graph/evidence
  and admin routes), alongside the unchanged bare paths. Spec-vs-code drift is
  CI-tested against `contracts/triage-api.yaml` (`test_route_contract.py`: every
  route in both, in both directions).
- `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` (M4.2, RBAC — see
  Auth below) — session cookie + `csrf_token`. Every session-authenticated
  `POST` (including `/alerts/{id}/triage` and `/alerts/{id}/report`) must echo
  the token back as `X-CSRF-Token` or gets 403. Every route that changes
  something checks the whole access (session or key, role, customer, CSRF
  token, second factor) again once the request body is there and right before
  the write, after the last read from a store; only that answer counts
  (`Handler._check_write`, `test_late_write.py`). `/auth/me` answers 503 when
  the session store does not answer: only a 401 means "not logged in".
- `POST /auth/mfa/enable`, `POST /auth/mfa/verify` (E3, 2026-08-06, opt-in
  per-user TOTP) — both require the acting user's own current password in
  the body (session cookie alone is not sufficient to touch MFA config),
  rate-limited separately from login lockout, every outcome audited.
  `FENGARDE_REQUIRE_ADMIN_MFA=true` (S3b, set by the hardened profile) makes
  TOTP mandatory for admins: an admin without active TOTP still logs in, but
  that session reaches only `/auth/me`, `/auth/logout` and these two routes
  (own account); everything else, `/auth/check` and `/auth/check-admin`
  included, answers 403 `{"error": "mfa_setup_required"}` until the code is
  verified. The second factor is per session: only a login with a code, or
  the session that verified the enrolment, becomes a full admin session;
  verify ends the account's other sessions. If they could not be ended,
  `enable` answers 503 (send the same request again) and `verify` 200 with a
  `warning`, because its code is used up. While TOTP is active, `enable`
  answers 409 unless the body carries a current `totp_code` (own account) or
  `"reset": true` (an admin resetting another user); wrong codes at enable
  and verify lock out per account (429). Login and `/auth/me` return
  `mfa_setup_required`; `/auth/me` also returns `mfa_active`. Other roles and
  the machine key are not affected.
- `GET /audit` (E1, 2026-08-06, admin-only) — recent entries from the
  append-only, capacity-capped, fail-open audit log
  (`services/ws3-indexer/audit.py`); records login/triage/report events.
- **Admin routes (2026-10-15, RBAC mode only, role=admin; any other role gets
  404, no session 401; every write needs the session's `X-CSRF-Token`; every
  write is audited; none exist when RBAC is off).** Handlers live in
  `admin_api.py` and `inventory_write.py`; `do_PUT`/`do_PATCH` mirror `do_POST`.
  - `GET /users`, `POST /users {username,password,role,tenant_id?}`,
    `PATCH /users/{name} {role?,password?,disabled?}` — password min. 12
    characters (`shared/users.py password_problem`); a role change, reset or
    disable ends that user's live sessions (503 if they could not be ended: send
    the same change again). Admins who set their own password keep the session
    they do it in, their other sessions end; the last active admin cannot be
    demoted or disabled (409); `password_hash`/`totp_secret` never leave the
    store; the audit entry names the changed fields, never a password.
  - `GET /webhooks` — `contracts/webhooks/*.yml` reduced to scheme + host,
    `secret_env` (the variable NAME), `min_score`, `tenant_id`, and `enabled`
    (whether that variable is set in this process). Read-only.
  - `PUT /rules/{id}/enabled {enabled, tenant_id?}` — edits the tenant's
    `disabled_rules` in `contracts/tenants/<tenant>.yml` (atomic replace;
    never touches rule conditions). WS-4 re-reads a changed tenant file on the
    next event (no restart). In compose the file lives on the shared
    `tenants-config` volume (rw here, ro in ws4-detection).
  - `POST /inventory/assets {mac,hostname?,ip?,sector?,type?,tenant_id?}` —
    validates strictly, then calls WS-6 `POST /assets/upsert` server-side
    (`INVENTORY_URL`, optional `INVENTORY_API_KEY`); WS-6 400 is relayed, any
    other WS-6 failure is a 502. nginx's `/api/inventory/` stays GET-only.
- Outbound webhooks (M4.4, `services/ws3-indexer/webhooks.py`) run in a
  separate thread on their OWN consumer group (`cg-webhook`) on the `alerts`
  topic — a slow/down receiver can never delay or duplicate indexing itself.
  Opt-in via `contracts/webhooks/*.yml`; no configs = no thread started.
- **Auth is opt-in, not absent**: `FENGARDE_API_KEY` (shared-secret, `services/
  shared/authz.py`) gates the triage/report/webhooks-config surface;
  `FENGARDE_RBAC_DB` (SQLite users + scrypt + sessions + roles) additionally
  gates everything behind a real session when set. Both default OFF (every
  pre-M4 deployment stays fully open, unchanged) — "unauthenticated write
  surface" is the default state, not the only state; see SECURITY.md §7.

## Storage adapter (swappable)
- `MemoryStore` (default, tests) / `OpenSearchStore` (env `STORAGE_BACKEND=opensearch`).
  Request construction is unit-tested against a fake transport; live-verified against
  a real OpenSearch cluster (idempotent upsert, real 409 CAS conflict, transient-retry)
  via `services/ws3-indexer/storage/test_opensearch_live.py` (`make test-live` /
  CI's `redis-integration`-adjacent live lane).
- Idempotent on `siem.ingest_id` / `alert_id` (at-least-once delivery).
- **When OpenSearch does not take a message**, it waits on the bus instead of using up its redeliveries
  (`storage/outage.py`, `shared/dependency.py`):
  - Nobody listens, the name does not resolve, no route, 401: nothing can get through. The topic stops, and
    the oldest message is tried again after 1, 2, 4 ... 30 s. None is dead-lettered for it.
  - 403, 429, 502, 503, 504, no answer in time, the shard limit (400 `validation_exception`): this message
    waits and the others go on. The waiting ones are tried again and again, with pauses of up to 30 s. A message
    is dead-lettered after half to all of `BUS_REFUSED_MAX_WAIT_HOURS`, if more others got through in that time
    than are waiting. Only time in which others got through counts, so it takes longer when few messages
    arrive (or very many wait). A restart begins that time anew. The same holds with several indexers: each keeps
    its own time, and none starts it again while another one is just trying the message.
  - **While OpenSearch takes fewer messages than arrive or wait** (429, after an outage or in a busy hour), valid
    messages are refused only until it is their turn. The oldest are tried first, so a message is not given up
    as long as an older one got through at a later try in that time. One that is refused for ever is overtaken
    by younger ones and given up, but later than usual: Redis keeps what came after it until then.
    In our simulations with the default (memory bus, not a real OpenSearch; examples, not limits):
    - Busy hour, 60 messages a minute for an hour, otherwise 20, 40 taken, five refused for ever: none of 6,400
      valid messages given up. The five were given up after 62 to 137 minutes, depending on when they arrived
      and how the 40 a minute were spread.
    - Two hours of outage, then 20 a minute arriving and 40 taken: messages refused for ever were given up as
      late as 191 minutes after they arrived, the outage included.
  - **Limit: permanent overload.** If more arrives than OpenSearch takes for good, the pile of waiting messages
    itself grows, and messages refused for ever may stay in it. Only more capacity or less input helps.
  - **Limit: no traffic.** When nothing else gets through, the time stands still and refused messages stay.
  - **Limit: refusals at random.** The oldest waiting message can be unlucky at every try while younger ones get
    through. In our simulations with the setting at `0.25`, 30 minutes of outage in which one try in a hundred
    got through, then 20 messages a minute arriving and 40 taken, 0 to 6 of 1,400 valid messages were given up
    (0 to 2 when a try took 5 ms, 0 to 6 at 20 ms). `tools/dlq_peek.py --requeue` brings such messages back.
  - Every write carries `timeout`, a third of the client's own: OpenSearch would wait a minute for a missing
    shard, and the client would leave before it hears that the other documents of the request were written.
  - Every other 4xx and 500 is counted, as before: dead letter after 5 redeliveries.
  - `/ready` names the topics with waiting messages, since when and what for (`others_pass`: do others get
    through?). It answers 503 when nothing of a topic has got through for 60 s, at once when nothing can.
    `<topic>.waiting_s` on `/metrics` rises; an error line is logged once a minute. `/health` stays 200: a
    restart would not help.
  - **Order.** On `alerts`, `incidents`, `entity.updates` and `incident.graph` a message replaces the document
    an earlier one wrote. A message that is tried again is dropped (metric `replaced`) when a newer version of
    its document has been processed, so the newest version OpenSearch accepted is the one that stays. Not
    covered: a second indexer of the group that writes a newer version at that very moment.

## Environment (read by `main.py` / `triage_api.py` / `audit.py` / `reporting.py`)
- `STORAGE_BACKEND` (`memory` default | `opensearch`) — which storage adapter `main.py` builds.
- `BUS_REFUSED_MAX_WAIT_HOURS` (default `1`, `0` = never) — when a message OpenSearch keeps refusing goes to the
  dead letters (above). Read by `shared/runner.py`; a value that is no number of hours stops the start.
- `WS3_SEAL_LEAVES` (default on; `0`/`false`/`no`/`off` = off) — publish `seal.leaves` (ADR-013 WP-3).
- `WS3_INDEX_PAST_DAYS` (default `7`; `1` to `400`, anything else = default with a warning) — how old a
  document's own date may be to name its daily index; see "Which day" above.
- `WS3_SEAL_TILES_DIR` (unset = every block reads `unsealed`) — WS-10's store, mounted read-only.
- `WS3_SEAL_TRUSTED_KEYS` (unset = nothing reads `sealed`, at best `unverified`) — the Ed25519 public keys WS-3
  trusts to have signed WS-10's checkpoints: 64 hex characters each, separated by commas or spaces. The one-shot
  `ws10-seal-keygen` prints it at every start as `public_key=`. **For a key change, add the new key here first**, then
  let WS-10 sign with it: until the new key is listed, a genuine checkpoint reads `invalid` with an error in the log,
  the same as a foreign one. Keep the old key in the list. One unusable entry makes the whole list unusable, and the reason says so. Copy the key by hand: read
  from WS-10's store, whoever can change the checkpoint could change the key with it.
- `FENGARDE_OPT_IN_RULES` and `FENGARDE_PLUGIN_RULE_DIRS` — read by `rules_view.py` so
  `GET /rules` and the rule switch show what WS-4 actually evaluates (default-off rules
  opted in for every tenant; rules shipped in plugin packs). WS-4 reads the same two
  variables for detection itself; keep the values in sync across both services.
- `RATE_LIMIT_TRUST_PROXY_HEADER` (`1`/`true`/`yes`) — rate-limit per the client IP in the
  proxy's forwarded header instead of the socket peer (nginx reverse-proxy topology).
- `TRIAGE_PORT` (default `8013`) — HTTP listener port.
- `PORT` — alias read by the runner for the health/metrics listener host/port
  wiring (see `shared/runner.py`).
- `OPENSEARCH_URL` — storage endpoint (else `http://localhost:9200`); may be a
  comma-separated node list (multi-node write failover, FIX H6).
- `BUS_BACKEND` / `REDIS_URL` / `REDIS_USERNAME` / `REDIS_PASSWORD` / `REDIS_SENTINEL_HOSTS` /
  `REDIS_SENTINEL_MASTER` — bus backend (memory / redis / redis-sentinel).
- `FENGARDE_API_KEY`, `FENGARDE_REQUIRE_AUTH`, `FENGARDE_RBAC_DB`,
  `FENGARDE_ADMIN_PASSWORD` — auth (see SECURITY.md §2).
- `FENGARDE_SESSION_BACKEND` (memory|redis) and `FENGARDE_SESSION_SECRET`
  (required non-empty for the redis session backend — signing). A session's
  Redis key is `fengarde:session:` + SHA-256 of its token; Redis never gets the
  token.
- `INVENTORY_URL` (default `http://ws6-inventory:8000`), `INVENTORY_API_KEY` —
  target of the admin add-device route (`inventory_write.py`).
- Startup pre-creates today's `reports-*` index so the first report on a fresh
  stack does not pay OpenSearch's lazy index creation inside nginx's 5s timeout.
- `STREAM_REAP_INTERVAL_S` — acked-stream reaper cadence.
- `BUS_GROUPS_OFF` — consumer groups this installation does not run on purpose
  (comma-separated). The reaper deletes nothing from a topic until every group that
  `contracts/bus-topics.md` expects there is registered, and warns while one is missing.
  A group named here is ignored, registered or not, and what it has not read is deleted; the
  names are logged as a warning at start.
- `REPORT_BACKEND` (template|http), `REPORT_BACKEND_TIMEOUT`,
  `FENGARDE_SEC_REPORT_URL` — incident-report backend seam (`reporting.py`).
- `RATE_LIMIT_REQUESTS_PER_MIN` (default off / ≤0) — per-IP request rate cap.
- `FENGARDE_AUDIT_LOG` and `FENGARDE_AUDIT_MAX_ENTRIES` — audit JSONL path /
  capacity cap (`audit.py`; fail-open, never breaks a request).

## Contract tests
- `python test_contract.py`  (MemoryStore; routing + idempotency)
- `python test_seal.py`  (ADR-013 WP-3: leaf order and content, triage unsealed, checkpoint/receipt
  indexing and shape checks, and end to end with the real WS-10 service: every stored event and alert
  verifies against a signed checkpoint, a document changed to content no sealed version had does not;
  a batch seals only the payloads it wrote; seal bulk requests stay bounded)
- `python test_seal_status.py [test_name ...]`  (roadmap C4: what may read `sealed`, compared with the offline tool
  and the same key; forged receipts, a changed or foreign-signed checkpoint, damaged tiles, a missing key, the
  incident report's wording, and the cost)

## Run locally
- `python main.py`  (memory store + memory bus by default)
