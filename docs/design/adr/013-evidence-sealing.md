# ADR 013: Sealing evidence at ingest (proving stored data is unchanged since arrival)

**Status:** Accepted (2026-12-03), with the owner's answers to the six open questions (see "Owner answers").
**Amendment 1** (accepted 2026-12-16, with the owner's answers): the newest version under the signature and a
WS-10 per-document index; see "Amendment 1" below. Built by WP-4b.
**Amendment 2** (accepted 2026-12-23 in PR #359, with the owner's answers; only step 1 built): compacting WS-10's map;
see "Amendment 2" below.
**Amendment 3** (accepted 2026-12-23 in PR #361, with the owner's answer; steps 1 to 3 built): signing the entries that
wait for a checkpoint; see "Amendment 3" below.
**Amendment 4** (proposed 2026-12-23, with the owner's five answers; nothing built): a second copy of the newest record
on another volume, and proof outside the host (WP-6, WP-7). It replaces parts of decisions 2 and 3; see "Amendment 4"
below.
**Amendment 5** (accepted 2026-12-25, with the owner's eight answers; only step 1 built, no service uses it): signed
batches of raw lines instead of a hash per line. It drops WP-5 and replaces the "Raw leaves" part of decision 1; see
"Amendment 5" below.
Proposed 2026-12-02. Roadmap S1. This document changes no file in `services/` or `eval/`; it adds the planned
sealing topics to `contracts/bus-topics.md` (marked planned, nothing produces them yet). Each work package
below is its own PR with a deep review and the owner's per-PR merge OK.
**Builds on:** the evidence package of WP-3-B (`services/ws3-indexer/evidence_package.py`), the offline
verifier of roadmap R3 (`tools/verify_evidence.py`, `fengarde-verify`) and the `missing_events` field of
roadmap S11 (its PR is open at the time of writing; where this ADR says "S11" it means that change).

**How to read the claims.** Code facts cite files on `origin/main` as of 2026-12-02. Anything I did not run
or could not check is marked **[UNVERIFIED]**. Prices and third-party service limits are not quoted as facts;
they are flagged where they matter.

## Context

### What the evidence package proves today

`GET /incidents/{id}/evidence` builds a package on request from the store
(`triage_api._build_incident_evidence`, `now_ms=int(time.time() * 1000)`). Its blocks (incident, alerts,
events, graph) form a linear hash chain, and `verify_evidence_package()` recomputes every content hash, every
`prev_hash` link, the head, the block count and the `package_id` digest. `fengarde-verify` runs the same check
offline.

That proves **internal consistency of what was exported**, nothing more:

- **The package is rebuilt from the store each time.** Whoever can write the store (OpenSearch) can change an
  alert or event and the next package hashes the changed document and verifies. The chain has no anchor
  outside the system that built it.
- **Not hashed today** (pinned as a known limit in `tools/test_verify_evidence.py`): top-level `tenant_id`,
  `primary_alert_id`, `built_at_ms`, `provenance`, extra top-level keys and extra keys inside a block. S11 adds
  `missing_events`, which the verifier recomputes from the chained blocks, so it cannot be faked, but the
  other envelope fields stay editable.
- **Nothing is signed.** There is no key, no timestamp from outside, no public or write-once copy.

The claim register states this as the guard row `evidence-tamper-evident` (NOT TESTED) and the README
qualifies "verified" accordingly.

### Who can write what (the threat model's starting point)

| Actor | What they can do today | Source |
|---|---|---|
| Holder of the ingest token | Send any raw record to ws1. ws1 has ONE shared bearer token; `X-Fengarde-Source` is a self-label | ADR-012 s.1, `http_json_collector.py` |
| Anyone who reaches Redis | Publish to any bus topic (raw, normalized, alerts, incidents) | `infra/docker-compose.yml`: `REDIS_PASSWORD` is opt-in, unset by default = no auth (Track S3) |
| Anyone who reaches OpenSearch | Read, change and delete any index: the default compose runs it with `DISABLE_SECURITY_PLUGIN=true` | `infra/docker-compose.yml` |
| A compromised or modified ws3 | Index anything, build any package | by construction |
| A compromised ws10-sealer (after this ADR) | Sign any checkpoint with the deployment key; it holds no OpenSearch credentials | Decision 1 |
| The operator / host admin | Everything above, plus the code and any key on the host | by construction |

Retention (`contracts/opensearch-mappings/ism-*.json`): `events-common-*` and `events-dc-*` delete after 90 d,
`events-bank-*` after 400 d, `alerts-*`, `incidents-*` and `reports-*` after 365 d. An incident therefore
outlives its events: after 90 d a rebuilt package cannot contain them (S11 now lists them as missing instead
of verifying silently).

### What "sealed at ingest" has to mean

A verifier holding a package (and nothing from the operator except a public key or an external reference)
should be able to check:

1. every event and alert in the package is byte-identical to what FENGARDE recorded when it arrived;
2. when that was (an upper bound from a clock FENGARDE does not control, if the owner wants that);
3. the package envelope (tenant, primary alert, build time, provenance, missing events) is covered too;
4. what is missing, and why (aged out, never stored), stays visible.

It cannot prove that a source told the truth, that nothing was dropped before ws1, or that an operator
who holds every key did not rewrite history before the first external anchor. Those limits go into the
Consequences, not under the rug.

## Options

### A. Per-tenant append-only hash log with signed checkpoints, stored outside OpenSearch

Each tenant gets a Merkle log (the shape of a Certificate Transparency log, RFC 9162 **[UNVERIFIED which
revision to follow]**). A **sealer** appends a leaf for every document at the moment it is first recorded:

- **raw leaf** at ws1: `sha256(canonical([tenant, ingest_id, received_at, sha256(raw bytes)]))`;
- **document leaf** at ws3 index time for events and alerts:
  `sha256(canonical([tenant, doc_type, doc_id, sha256(canonical(doc))]))`.

Every N seconds (proposal: 60 s, or every 10,000 leaves) the sealer signs a **checkpoint**
`{tenant, tree_size, root_hash, time, key_id}` and writes it to storage outside OpenSearch (option D for the
medium). A package then carries, per block, the leaf index and an **inclusion proof** against a checkpoint,
plus that signed checkpoint. A later checkpoint plus a **consistency proof** shows the log was only appended
to.

- Detects: any change to a stored event or alert after its checkpoint (the document hash no longer matches
  the leaf), any rewrite of the log (consistency proof fails), any substitution of documents across tenants
  (tenant is in the leaf).
- Does not detect: a change made before the checkpoint is signed (window = checkpoint interval), or a
  rewrite by whoever holds the signing key AND can replace the stored checkpoints (that is what B, C and D
  are for).
- Cost: one sha256 per document and O(log n) hashes per append; the log stores 32-byte hashes, not content
  (1 M documents/day is about 32 MB/day of leaves plus tree nodes **[estimate, not measured]**); checkpoints
  are a few hundred bytes each. The sealer is a new component or a new duty of ws3 (see Decision).

### B. RFC 3161 timestamps on checkpoints

Each checkpoint root is sent to a Time Stamping Authority; the signed timestamp token is stored with the
checkpoint. It proves the root existed no later than the TSA's time, from a clock and key FENGARDE does not
hold.

- Adds: an external upper bound on time, and an anchor the operator cannot re-issue.
- Needs: a TSA (public free ones exist with no availability promise; commercial ones cost per request
  **[UNVERIFIED: no prices quoted]**), network egress from the sealer, and the TSA's certificate chain in the
  verifier. A timestamp per checkpoint, not per document, keeps the request count at about 1,440/day/tenant at
  60 s.
- Does not add: protection against a TSA that colludes, or against a backdated rewrite before the first
  timestamp.
- Legal weight (owner answer 5): only a timestamp from an **eIDAS-qualified** trust service provider carries the
  presumption of accuracy in EU law; a free or non-qualified TSA gives a technical time bound, not that legal
  weight. The docs must say so where the opt-in is configured.

### C. Sigstore / Rekor anchoring

Checkpoint roots (hashes only, no content) are logged to a public transparency log such as Rekor. Anyone can
check that a root was published and when.

- Adds: a public, append-only witness; the strongest "the operator cannot rewrite this" property of the four.
- Costs: data leaves the deployment (only hashes plus a signature and key, but a public log reveals that a
  given deployment publishes roots and how often), dependence on a public service's availability and rate
  limits **[UNVERIFIED]**, and verifier code for Rekor entries. Many operators of a self-hosted SIEM will not
  accept outbound publication; it must be optional and off by default.
- Privacy (owner answer 5): the docs must state plainly that enabling Rekor **publicly reveals that the
  deployment exists and when it is active** (entry times and frequency), even though no content is published.
- Note: the project already signs its release artifacts with Sigstore (`SECURITY.md`), so the tooling is
  familiar, but release signing and evidence anchoring are different trust questions.

### D. WORM / object-lock storage

S3 Object Lock (compliance mode), Azure immutable blobs, MinIO object lock or a local append-only volume store
objects that cannot be changed or deleted before their retention date, even by the account owner (in
compliance mode).

- As the **medium for checkpoints and sealed packages**: small, cheap, and it closes the "replace the stored
  checkpoints" gap of option A without any external service.
- As the **medium for all events**: strongest, but it duplicates the store, its cost grows with volume, and it
  collides with deletion duties (GDPR erasure, the 90 d event retention): data under compliance-mode lock
  cannot be erased early. Not proposed for raw data.
- Needs: an object store with lock support in the deployment; the default Docker compose has none.

### Rejected outright

- **Sign every document individually.** Same key-holder problem as A without the append-only property, and a
  signature per event costs more than a hash per event.
- **Rely on OpenSearch's own audit log / security plugin.** Lives in the system it would audit; the default
  compose runs with the security plugin off.
- **A blockchain.** Option C gives the public-witness property without operating or paying for one.

## Decision (accepted 2026-12-03)

**A + D as the base, B and C built as opt-ins, both off by default.**

1. **A separate `ws10-sealer` service holds the only signing key** (owner answer 1). It keeps one append-only
   Merkle log per tenant and is its only writer (one replica; HA is a later question, not a reason to share
   the key). The key never sits next to the OpenSearch write credentials: ws10 has no OpenSearch access, and
   ws3 (which writes OpenSearch) never holds the key.
   - **Raw leaves:** ws10 reads ws1's raw records straight from `raw.events` (its own consumer group
     `cg-seal`), not via ws3. ws1 stamps `meta.raw_sha256` at receipt; ws10 recomputes it from `raw` and seals
     only a record whose hash matches (a mismatch is counted, not sealed).
     *Replaced on 2026-12-25 (Amendment 5): WS-1 signs batches of line hashes, and WS-10 never reads `raw.events`.*
   - **Document leaves:** ws3 publishes the hash of each event and alert it indexes, on the new topic
     `seal.leaves` (document hash only, never content). The leaf covers the document **as first recorded**;
     fields added later by triage (status, notes) are outside the leaf and are listed in the package as
     unsealed fields. WP-3 fixes that list.
   - **Back to ws3:** ws10 publishes each signed checkpoint on `seal.checkpoints` and, per checkpoint, the leaf
     indexes it assigned on `seal.receipts`. ws3 indexes both, so the package builder can find a document's
     leaf without asking ws10. Inclusion and consistency proofs are computed from the log's tiles (hashes
     only, no secret), which ws10 writes to the checkpoint store and ws3 reads read-only. Bus coupling stays
     the only service-to-service path (ADR-004); the tile store is a read-only data dependency like
     OpenSearch. Topic entries: `contracts/bus-topics.md`, "Evidence sealing (ADR-013, planned)".
   - The hashing, Merkle and proof code is a pure library in `services/shared/` (WP-1), shared by ws10, ws3,
     ws1 and the offline verifier, so all of them compute leaves the same way.
2. **Checkpoints** signed with Ed25519, every 60 s or 10,000 leaves, written to an object-lock bucket (D) when
   configured. Without an object store (owner answer 3) they go to a **local append-only checkpoint
   directory**, and every package built on such checkpoints carries, and `fengarde-verify` prints, exactly
   this warning: **"local, not write-once: detects changes made through OpenSearch, not by the host admin"**.
   *Replaced in part on 2026-12-24 (Amendment 4, answer 5): every package keeps this warning, also with a bucket.
   WS-10 always writes locally and signs `store: local`; a separate process copies the checkpoints to the bucket.*
3. **Package v2** (`fengarde.evidence-package.v2`): per block `{leaf_index, inclusion_proof}`, the checkpoint
   and its signature, optional TSA token (B) and Rekor entry (C), and a **manifest block** that hashes the
   envelope fields (`tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, `missing_events`,
   `schema`) into the chain, closing today's NOT COVERED list.
   *Replaced in part on 2026-12-24 (Amendment 4, answer 5): the TSA token and the Rekor entry come as a second file
   next to the package, not inside it.*
4. **Sealed packages at incident close.** When an incident is closed (or on demand), the built package is
   written to the object-lock store in **governance mode for 365 d** (owner answer 4), so evidence survives the
   90 d event deletion as content, not just as hashes. The legal-review note under "Retention interplay"
   stands.
5. **Opt-ins** (owner answer 5), both built, both off by default: `FENGARDE_SEAL_TSA_URL` (B, RFC 3161) and
   `FENGARDE_SEAL_REKOR=1` (C). Their docs carry the eIDAS-qualified-TSA note (B) and the "Rekor publicly
   reveals that the deployment exists and when it is active" note (C).
6. **Backfill** (owner answer 6) is an opt-in command, never automatic. Its checkpoints have
   `kind: "backfill"`, and the verifier labels every block sealed that way
   **"state at backfill time, not arrival"**.

### What the verifier checks (v2)

| Check | Today (v1) | Proposed (v2) |
|---|---|---|
| Block content hashes, `prev_hash` links, head, count, `package_id` | yes | yes |
| Envelope fields (`tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, `missing_events`) | only `missing_events` (recomputed, S11) | all, via the manifest block |
| Each event/alert block equals what was recorded at arrival | no | inclusion proof of its document leaf against a signed checkpoint |
| Raw record unchanged since ws1 | no | the kept record, its batch statement and the collector key's entry (Amendment 5, step 7, not built) |
| Checkpoint signature | no | Ed25519 against a pinned key id; unknown or revoked key = FAIL |
| Checkpoint storage | no | always the "local, not write-once" warning (decision 2, changed 2026-12-24) |
| Backfilled blocks | no | labelled "state at backfill time, not arrival" (decision 6) |
| Log only appended to | no | consistency proof between the package's checkpoint and a later one, when supplied |
| Time from outside | no | RFC 3161 token (B) or Rekor entry (C) from the second file, when present; absent = stated, not failed (decision 3, changed 2026-12-24) |
| Missing events | listed (S11) | listed, plus for each: "leaf present (existed, content deleted by retention)" vs. "no leaf (never recorded)" |

`fengarde-verify` keeps printing exactly what a PASS does and does not cover; a v1 package keeps verifying as
v1 with the current NOT COVERED text.

### Key management

- One Ed25519 signing key per deployment (owner answer 2), `key_id` = first 16 hex of the public key's sha256.
  The `key_id` plumbing is built per tenant from the start (each checkpoint names its key id; ws10 resolves a
  tenant's key through a tenant -> key id map that has one entry for now; the verifier's trust list is keyed
  by key id), so per-tenant keys for MSPs can come later without a format change.
- Storage, best to worst: cloud KMS / HSM sign API (key never on the host); a file readable only by the sealer
  user, outside the OpenSearch volume and backups of it; never in the repo or an env file that ships with the
  compose.
- Rotation: new key id per period (proposal: yearly); old public keys stay in the verifier's trust list so old
  packages keep verifying; checkpoints name their key id.
- Revocation: a signed revocation list (key id, revoked_at); checkpoints signed after `revoked_at` with that key
  FAIL.
- Distribution: public keys published out of band (release notes, `SECURITY.md`, the deployment's own docs) and
  pinned with `fengarde-verify --trusted-key`. A key that only comes inside the package proves nothing.

### Retention interplay

- Events delete at 90 d (400 d for `events-bank-*`), incidents at 365 d. The log keeps leaves (hashes) for the
  incident retention or longer, so a package rebuilt after 90 d can still prove "this event existed with this
  hash at this time" and say "content deleted by retention" instead of "missing".
- Sealed packages at incident close (decision 4) keep content for 365 d in write-once storage. They carry
  personal data: their retention must follow the operator's legal basis, and compliance-mode lock means they
  cannot be erased early. Decided (owner answer 4): governance mode, 365 d (an admin with a separate
  permission can delete, e.g. for an erasure duty); compliance mode only as an explicit operator choice.
  **Legal review is still recommended** before an operator relies on it.
- Hashes of low-entropy fields (a username alone) can be brute-forced; leaves hash whole documents with the
  tenant and ids, never single fields.

### Migration

- Data stored before the cutover has no leaves. Packages mark those blocks `sealed: false`; the verifier
  reports "N blocks unsealed (recorded before sealing was enabled)" and does not fail on them.
- An opt-in backfill command (owner answer 6; never run automatically) appends leaves for existing documents
  under checkpoints with `kind: "backfill"`. It proves the state at backfill time, not at arrival, and the
  verifier labels those blocks exactly "state at backfill time, not arrival".
- `fengarde.evidence-package.v1` stays readable; v2 is additive (new block type `manifest`, new optional
  per-block fields), and ws7's evidence view shows the sealed/unsealed split.

### Cost and effort (estimates, not measurements)

| Item | Estimate |
|---|---|
| Hashing on the hot path | one sha256 per document at ws3, one per raw record at ws1 (recomputed once at ws10); microseconds each **[estimate]** |
| Extra bus traffic | `seal.leaves`: about 150 bytes per document; `seal.receipts`: about 100 bytes per leaf, batched per checkpoint **[estimate]** |
| Log storage | 32 bytes per leaf plus tree nodes; about 32 MB/day at 1 M documents/day **[estimate]** |
| Checkpoints | about 1,440/day/tenant at 60 s, a few hundred bytes each |
| TSA (B) | about 1,440 requests/day/tenant; since 2026-12-23 one an hour for the whole deployment (Amendment 4, answer 3); free TSAs carry no availability promise **[UNVERIFIED pricing]** |
| Rekor (C) | same count; public service limits **[UNVERIFIED]** |
| Object-lock storage (D) | checkpoints: negligible; sealed packages: package size x closed incidents |

### Work packages (order revised 2026-12-03 for the separate ws10-sealer)

Each WP is its own PR, a deep review follows each, and each merges only with the owner's per-PR OK. Nothing
changes the claim row `evidence-tamper-evident` before WP-4 lands and is proven.

| WP | Scope | Size | Needs |
|---|---|---|---|
| WP-1 | `services/shared/` hashing and Merkle library: canonical encoding, raw and document leaf hashes, RFC 9162 tree hash, inclusion and consistency proofs (generate and verify), checkpoint body encoding, `key_id`. Pure stdlib, no I/O, no key | S | - |
| WP-2 | `ws10-sealer` service: per-tenant log, tiles and checkpoints in the local append-only directory (with the decision 2 warning), Ed25519 signing, tenant -> key id map, `seal.checkpoints` and `seal.receipts`; compose and helm entries; the topic contract rows move from planned to produced | L | WP-1 |
| WP-3 | ws3: publish `seal.leaves` at index time, define the unsealed (later-mutable) field list, index `seal.checkpoints` and `seal.receipts` | M | WP-1, WP-2 |
| WP-4 | Package v2 (manifest block, per-block proofs from the read-only tiles) and `fengarde-verify` v2 (`--trusted-key`, the storage warning, unsealed blocks reported). Moves the claim row only for sealed blocks with a valid signature | L | WP-3 |
| WP-5 | Raw leaves: ws1 stamps `meta.raw_sha256`, ws10 consumes `raw.events` (`cg-seal`), ws2 carries the hash onto the event. **Dropped on 2026-12-25, see Amendment 5** | M | WP-2 |
| WP-6 | Sealed packages at incident close and the object-lock adapter (governance mode, 365 d) | M | WP-4 |
| WP-7 | Opt-ins: RFC 3161 TSA (B) and Rekor (C), off by default, with the eIDAS and the Rekor-visibility notes | S each | WP-2, WP-4 |
| WP-8 | ws7 evidence view: sealed/unsealed split, storage warning, backfill label | S | WP-4 |
| WP-9 | Opt-in backfill command with `kind: "backfill"` checkpoints | S | WP-2, WP-4 |

## Consequences

- A PASS can then say "these blocks equal what FENGARDE recorded at arrival, as of checkpoint T signed with
  key K", which today it cannot.
- The limits that remain, stated in the verifier and the README: a source lying, records lost before ws1, and
  a change made inside the checkpoint interval are not detected; an operator holding the key and the
  checkpoint store can rewrite history up to the first external anchor (B or C); without D, checkpoints on a
  local disk are only as safe as that disk.
- New moving parts: a tenth service (`ws10-sealer`), a signing key to protect and rotate, a checkpoint and
  tile store that ws3 mounts read-only, an object store to run, an outbound dependency if B or C are enabled.
- With or without an object store, a package proves only what the warning says: changes made through OpenSearch are
  detected, changes by the host admin are not (Amendment 4, answer 5).
- The "verified" wording in the README and claim row `evidence-tamper-evident` move to PASS only for packages
  that carry a valid checkpoint signature against a pinned key, and only for the sealed blocks.

## Owner answers (2026-12-03)

| # | Question (2026-12-02) | Answer |
|---|---|---|
| 1 | Sealer placement: duty of ws3, or a separate service? | A separate `ws10-sealer` holds the only signing key and reads ws1's raw-record hashes straight from `raw.events`, not via ws3; ws3 publishes document hashes for the sealer, so the key never sits next to the OpenSearch write credentials |
| 2 | One deployment key, or per-tenant keys? | One Ed25519 key per deployment; `key_id` plumbing ready for per-tenant keys later |
| 3 | Checkpoint storage without an object store? | A local append-only checkpoint directory; the package warning says exactly "local, not write-once: detects changes made through OpenSearch, not by the host admin" |
| 4 | Governance or compliance mode, and retention? | Governance mode, 365 d; the legal-review note stays |
| 5 | B (TSA) and/or C (Rekor)? | Both built as opt-ins, off by default; the docs say an eIDAS-qualified TSA is needed for legal weight, and that Rekor publicly reveals that a deployment exists and when it is active |
| 6 | Backfill? | An opt-in command whose checkpoints are labelled "state at backfill time, not arrival" |

## WP-3 implementation note (2026-12-15, confirmed by the owner 2026-12-15)

WP-3 (PR #319) reads "the document **as first recorded**" (decision, document leaves) as **each version
WS-3 writes from the bus**: an event's normalized copy and its scored copy (with `siem.score`) are two
leaves, and each alert re-emission WS-3 writes is one. In a batch, repeats of one id coalesce to one write
and one leaf, for the payload written. The unsealed fields are exactly `triage`. The owner confirmed this
reading on 2026-12-15.

Where the leaf comes from: WS-3 publishes a version's leaf **after** OpenSearch has stored it and before it
acks the bus message (write, then leaf, then ack). A failed write publishes no leaf, a failed publish leaves
the message unacked so it is redelivered, and in a batch only the payloads the bulk call stored are sealed
(`services/ws3-indexer/main.py`; `test_seal.py`: failed write -> no leaf, failed publish -> unacked, batch
seals only written versions). So every sealed version is one OpenSearch really held, and a stored copy that
matches an older sealed version is an older write, not a failed one.

Consequence: a document rolled back in OpenSearch to an EARLIER sealed version (the normalized copy of a
scored event; an earlier emission of an alert, with fewer `event_ids`) still has a receipt. "Has a
receipt" therefore proves only that the content was **sealed at some point**, not that it is the latest
version, and until WP-4 every claim says exactly that. WP-4's verifier reports a document's sealed versions
(receipts by `doc_id`, in leaf order) and gives a stored copy that matches an older sealed version its own
result, **superseded**: neither a pass nor tamper, and it names the hash (and leaf index) of the newest
sealed version. The package shows it the same way. Sealing only the first version instead would leave every
scored event and every re-emitted alert unverifiable.

## WP-4 implementation note (2026-12-16, awaiting owner review)

What WP-4 builds, and where it differs from the text above. The owner decided differences 1 to 4 in the review
of #335 (2026-12-16); each item states the decision.

**Built**

- `fengarde.evidence-package.v2` (`services/ws3-indexer/evidence_package.py`, `build_evidence_package_v2`).
  Every alert and event block carries a `seal` object with one of five statuses: `sealed` (leaf index plus
  inclusion proof against the package checkpoint), `superseded` (the stored copy is an older sealed version;
  `newest` names the newest sealed version's hash and leaf index, with its own proof when that leaf is inside
  the checkpoint), `pending` (a receipt exists but its leaf is not inside a checkpoint yet), `unsealed` (no
  receipt: recorded before sealing, or sealing is not running), and `mismatch` (the stored copy matches no
  sealed version; the package lists the sealed hashes it does know).
- `GET /incidents/{id}/evidence` builds v2 (`services/ws3-indexer/triage_api.py`, `evidence_seal.py`). WS-3
  reads WS-10's tiles read-only (`WS3_SEAL_TILES_DIR`; the compose mounts the `seal-log` volume `:ro`), picks
  the largest indexed checkpoint whose root the tiles reproduce, and computes the proofs from the tiles, not
  from anything in OpenSearch. A receipt whose leaf is not in the tiles, and a checkpoint whose root the tiles
  do not reproduce, are skipped (both indices are writable through OpenSearch).
- `fengarde-verify` v2 (`tools/verify_evidence.py`): `--trusted-key` (repeatable), `--trusted-keys-file`,
  `--require-sealed`, `--allow-unsealed`. It checks the Ed25519 checkpoint signature against the pinned keys,
  every inclusion proof (and the newer version's proof for `superseded`), and prints the storage warning, the
  backfill label, the pending and unsealed lists. With a pinned key, pending and unsealed blocks fail unless
  `--allow-unsealed` is given (review of #335 by a separate AI session, F2). Exit codes: 0 pass, 1 fail, 2 unreadable input or
  bad key, 3 superseded (neither pass nor tamper). Without `--trusted-key` it checks the structure only and
  says "SEALS NOT CHECKED".
- v1 packages keep verifying as v1 with the v1 NOT COVERED text when no key is given (the committed sample is
  v1 and passes). With a pinned key or `--require-sealed` a v1 package fails: it carries no seals (F1).
- The manifest makes every envelope field hashed into the chain, which is consistency, not authentication:
  the signature covers the checkpoint only, so of the envelope only `tenant_id` is authenticated (it must
  equal the signed checkpoint's tenant).
- Tests: `services/ws3-indexer/test_evidence_v2.py` runs real WS-3 and WS-10 (memory bus, real Ed25519 key,
  real tile directory). Each tamper case fails with its own message, and each check is also removed by a
  source mutation in the test to show that test fails without it.

**Differences from the text above**

1. **Strict keys.** v2 is not "additive with optional fields": a v2 package with an unknown top-level, block,
   seal or checkpoint key fails. An extra field would otherwise be uncovered by any hash. Owner: accepted (a new
   field needs a schema bump). One exception: `missing_alerts` was added before v2's first release, without a
   bump (tools built from `main` before it refuse such a package and say "edited after the build"); from the
   first release with v2 on, a new field needs one.
2. **The manifest block is last and is not part of `package_id`.** It covers the envelope, the seal section and
   every block's `seal` object by sha256, and is chained like the other blocks. `package_id` is computed over
   the evidence blocks only, so a rebuild with new seal state (a pending leaf that became sealed) keeps the
   same id. The id names the evidence; the manifest and chain head name this build, so anything citing a
   package cites the chain head too. The manifest makes the envelope hashed (consistency), not signed. Owner:
   accepted.
3. **The API refuses a `mismatch` with 409**, like any other verification failure, and names the block. The
   package shows exactly which stored document no longer matches any sealed version. Consequence: a version
   WS-3 has written but whose receipt has not arrived yet (WS-10 down, or within the checkpoint interval) reads
   `mismatch` until the receipt arrives. This is an availability cost. Owner: keep the 409. Until WS-3 can tell
   the two causes apart, the 409 body (`detail`) and the console say "changed after sealing, or seal receipt
   pending; retry later", not "tamper evident". The next WP (below) lets the API answer "pending" only when
   WS-10 confirms it; anything else stays a 409 for tampering.
4. **`superseded` is stated by the package builder and is not signed.** Receipts are found by `doc_id` in
   `seal-receipts-*`. Someone who can write OpenSearch and deletes the newer receipt together with rolling the
   document back makes the older version read `sealed` (`test_known_limit_receipt_removed` pins this). Wider
   (review of #335 by a separate AI session, F3): whoever holds the package file can relabel a `superseded` block `sealed`
   (drop `newest`, re-hash) and it passes; `test_store_tamper_and_rollback` pins this. Detecting a change still
   works; "is it the latest" is not proven, so `sealed` means "a version FENGARDE recorded", not "the newest".
   Owner: no code in WP-4; the limit stays stated here, in the claim row and in the verifier. Next WP (below).
   Path to yes: the signed checkpoint commits to a `doc_id` -> latest-leaf map root and the package carries a
   lookup proof. A `doc_id` index kept by WS-10 next to the tiles fixes only the builder side.
5. **Shared modules.** The read-only tile reader (`services/shared/seal_tiles.py`) and the trusted-key list
   (`services/shared/ed25519_trust.py`) moved to `services/shared/` so WS-3 and the verifier use the same code
   as WS-10 without importing WS-10. `fengarde-verify` loads them by file path; `cryptography` is an optional
   extra (`pip install -e ".[sealed]"`). Without it the verifier says the seals were not checked.
6. **Incident and graph blocks are not sealed.** WS-3 publishes leaves for events and alerts only (WP-3), so
   those blocks carry no `seal`. The manifest and chain cover them as in v1.

**Not built in WP-4 (each with its path to yes)**

| Item | Path to yes |
|---|---|
| Consistency proof between the package checkpoint and a later one | `fengarde-verify --later-checkpoint`; `shared/sealing.py` already generates and checks consistency proofs |
| Signed revocation list | a `revocations` file signed by the deployment key, read by `--trusted-keys-file` |
| Missing events: "leaf present" vs "no leaf" | look up receipts for each missing event id and list the leaf when one exists |
| Raw-leaf proof | Dropped with WP-5; Amendment 5, step 7 |
| Changes made inside the checkpoint interval | not detectable by design; shorter interval, or WP-6/WP-7 anchoring |
| Live compose path (Docker) | the contract test runs WS-3 and WS-10 in one process; a live run of `make up` with the `seal-log` mount is open |
| "Is it the newest version" (difference 4), and "pending or tampered" for a 409 (difference 3) | **Next WP, an ADR-013 amendment** (now "Amendment 1" below, WP-4b): a WS-10 per-document index holding each document's latest leaf and the hashes received but not yet checkpointed. With it the API answers "pending" only when WS-10 confirms the hash, and anything else stays a 409 for tampering. For offline files, the signed checkpoint commits to each document's latest version (a `doc_id` -> latest-leaf map root, with a lookup proof in the package) |

## Amendment 1: the newest version, signed (accepted 2026-12-16)

**Status:** accepted 2026-12-16 with the owner's answers ("Owner answers to Amendment 1" at the end of this
section). It follows the owner's decisions of 2026-12-16 on the WP-4 limit (differences 3 and 4 above) and
folds in the #335 review follow-ups F5, F6 and F7. Work package **WP-4b** below builds it, in one PR.

### What is wrong today

WP-4 seals content, not recency. Four concrete gaps, each pinned or reproduced:

| # | Gap | Who | Where |
|---|---|---|---|
| G1 | A rollback to an older sealed version reads `sealed` once the newer receipt is deleted from `seal-receipts-*` | OpenSearch writer | `test_known_limit_receipt_removed` |
| G2 | A `superseded` block relabelled `sealed` in the file (drop `newest`, re-hash) passes, exit 0 (#335 F3) | anyone holding the file | `test_evidence_v2.py`, KNOWN LIMIT at the relabel check |
| G3 | The receipts query takes at most 10,000 hits, sorted by `leaf_index` ascending, so the newest receipts are the ones cut: the current version reads `mismatch` (409) or a rolled-back one reads `sealed` (#335 F5) | no attacker needed: a busy document | `storage/opensearch.py`, `find_seal_receipts` |
| G4 | 20 forged checkpoints with a larger `tree_size` push the real ones out of `find_seal_checkpoints(limit=20)`, so every block reads `pending` (#335 F6) | OpenSearch writer | `evidence_seal._pick_checkpoint` |
| G5 | A version WS-3 wrote but whose receipt has not arrived reads `mismatch`, and the 409 cannot say whether that is tampering or lag (difference 3) | nobody (WS-10 down, or the checkpoint interval) | `triage_api.EVIDENCE_409_DETAIL` |
| G6 | `find_alerts` and `find_events` are not tenant-filtered: an incident that names another tenant's alert or event id puts that document's content in this tenant's package, marked `unsealed` (#335 F7, pre-existing) | whoever can make an incident name a foreign id (an OpenSearch writer, or a correlation bug) | `triage_api._build_incident_evidence` |

G1 to G5 share one cause: "which version is the newest" comes from OpenSearch or from the file, never from
WS-10 and never from anything signed.

### Threat model (changes only; the table under "Who can write what" stands)

| Actor | Can today | After this amendment |
|---|---|---|
| OpenSearch writer | G1, G4; delete receipts so a changed document reads `unsealed` | Recency, pending state and the checkpoint come from WS-10's own files, not OpenSearch. Deleting a receipt can only turn a rollback from `superseded` into a 409 (fails closed). For documents sealed before the index existed (below, `map_from`), today's limits remain unless the catch-up has run |
| Holder of a package file | G2 | A `sealed` block must carry a lookup proof against the signed map root; a relabel fails |
| Holder of an older, genuine package | Presents it as current | Unchanged: it passes as "newest as of checkpoint T", and the verifier prints T. Path to yes: `--later-checkpoint` plus a fresh lookup proof (not in WP-4b) |
| WS-10 down or lagging | G5: 409 that may be lag | A version WS-10 has received and fsynced reads `pending` (200; fails with a pinned key unless `--allow-unsealed`). A version WS-10 has not received is a 409, as decided: the API never infers "pending" from OpenSearch or from the document's own timestamps |
| Compromised WS-10, host admin | Sign anything; rewrite the local store | Unchanged (decision 1; the local-store warning) |

### Part 1: a per-document index kept by WS-10 (owner decision 1)

WS-10 already receives `doc_type`, `doc_id` and `doc_sha256` on `seal.leaves`, but keeps only the 32-byte leaf
hash. It will also keep, per tenant, in its store directory (the volume WS-3 mounts read-only):

- **`inputs`**: the leaf input of every leaf, in leaf order, so anyone with read access can recompute a leaf
  hash from it and check it against `leaves.bin`. A leaf WS-10 appends after the upgrade always has its input
  written in the same fsync as its hash.
- **The map** (Part 2): for each document, its newest leaf as of each checkpoint.
- Each checkpoint line in `checkpoints.jsonl` also records where that checkpoint's map root and its position
  in `inputs` are on disk. These are local pointers, not signed; a reader recomputes what it reads from them.

"Received but not yet checkpointed" is then exactly the `inputs` records at index >= the newest checkpoint's
`tree_size`. "The newest sealed leaf" is the map at the newest checkpoint. WS-3's evidence route reads both
through the read-only mount, the same way it reads tiles today. Per stored document (content hash `h`, the
newest checkpoint `C` whose root the tiles reproduce):

| WS-10 says (map at `C`, inputs after `C`) | Status | API |
|---|---|---|
| map entry with hash `h` | `sealed`, newest as of `C` | 200 |
| `h` among this document's inputs after `C` | `pending` (WS-10 has it, no checkpoint yet) | 200 |
| map entry with another hash, and `h` is an older leaf of this document (its leaf index found through a receipt, checked against the tiles) | `superseded` | 200 (CLI exit 3) |
| map entry with another hash, anything else | `mismatch` | 409, "changed after sealing" |
| no map entry, nothing after `C` | as WP-4 for leaves below `map_from` (Part 3); `unsealed` when no receipt exists | 200 / 409 as today |

The 409 text then splits: a `mismatch` reads "changed after sealing (WS-10 has no record of this version)",
and the console says so; the WP-4 wording "or seal receipt pending" goes, because a pending version no
longer reaches 409.

This also removes G3 and G4. The checkpoint is read from WS-10's `checkpoints.jsonl` (each line re-checked:
canonical body, tenant, size order, and its root against the tiles), so nothing in `seal-checkpoints-*` can
push it out (G4). Receipts are needed only to find an older version's leaf index for `superseded`, and are
then queried by `(doc_id, sha256)` pairs, newest first, so the cap no longer cuts the newest ones (G3). The
OpenSearch seal indices stay as they are (search, the console), but the evidence route no longer decides
anything from them alone.

### Part 2: the newest version under the signature (owner decision 2)

The signed checkpoint commits to each document's newest leaf, and a package carries a lookup proof per block,
so the offline verifier can tell `sealed` from `superseded` itself.

**Options compared** (D = documents in the tenant's log, which only grows: leaves are never pruned; K =
checkpoints signed since a block's leaf; B = leaves in one checkpoint, at most 10,000):

| | A. Sparse Merkle map keyed by document | B1. Per-checkpoint list of documents changed (delta) | B2. Per-checkpoint full latest-leaf list | C. Sorted Merkle tree rebuilt per checkpoint | D. Back-pointer to the previous version in each leaf |
|---|---|---|---|---|---|
| Checkpoint body grows by | 3 fields (`map_root`, `map_size`, `map_from`) | one root per delta | O(D) entries, or one root | 1 root | 0 |
| Proof per block | O(log D) hashes: about 25 at 30 M documents **[estimate]** | non-membership in every later delta: O(K log B). K is about 525,000 a year at one checkpoint a minute | O(log D) with a root | O(log D) | proves the past only |
| Verify cost per block | at most 256 + O(log D) hashes, bounded | grows with the package's age | bounded with a root | bounded | - |
| WS-10 work per checkpoint | O(B log D) hashes (only changed documents) | O(B log B) | O(D): every document, every minute | O(D) | 0 |
| WS-10 disk | about 2D live nodes, plus path copies until compaction | O(B) per checkpoint | O(D) per checkpoint | O(D) per kept snapshot | 0 |
| Detects G2 offline | yes | yes, at unbounded cost | yes | yes | **no**: nothing in a leaf can say "nothing came after me" |

B1 keeps WS-10 cheap but makes old packages expensive to verify (K is unbounded); B2 and C make every
checkpoint cost O(D), and D grows for as long as the log lives (at 10 events/s, about 2 leaves per event,
on the order of 300 M documents a year **[estimate]**). D does not solve the problem. **Choice: A.**

**The map (option A).**

- Key: `k = sha256(canonical(["fengarde.seal.mapkey.v1", tenant_id, doc_type, doc_id]))`, 256 bits.
- Value: the document's newest leaf below the checkpoint's `tree_size`, hashed as
  `v = sha256(canonical(["fengarde.seal.mapval.v1", leaf_index, doc_sha256]))`. "Newest" is the highest leaf
  index, the order WS-3 published the versions in (the WP-3 note). A re-sent older version that WS-3 really
  wrote again is a new leaf and becomes the newest, as it is in the store; one WS-10 deduplicates is not.
- Tree: a compact binary trie over the key bits, most significant bit first. An entry node is
  `sha256(0x02 || k || v)`, an inner node `sha256(0x03 || left || right)`, an empty subtree 32 zero bytes. A
  subtree holding one entry is that entry's node (collapsed), so the depth is about log2 D, not 256. The
  prefixes keep map nodes apart from the log's RFC 9162 nodes (0x00, 0x01). This is the shape of the Diem
  "Jellyfish" / compact sparse Merkle tree **[UNVERIFIED: no claim of byte compatibility with any of them]**.
- Lookup proof: the siblings from the entry up to the root, plus the end of the path: the entry itself
  (member), an empty subtree, or another entry whose key shares the prefix (non-member). The verifier
  recomputes the root and compares it with the signed `map_root`.
- **Checkpoint body v2** (`fengarde.seal.checkpoint.v2`): the v1 fields plus `map_root`, `map_size` and
  `map_from`. `map_from` is one more than the highest leaf index WS-10 holds no input for (0 when it holds
  every input). A block's leaf `L` is proven the newest as of the checkpoint exactly when `L >= map_from` and
  the map entry for its document is `(L, h)`. For `L < map_from` the map cannot exclude a newer version that
  sits in a leaf WS-10 has no input for.
- Storage: map nodes are written append-only, path-copied once per checkpoint, so each checkpoint keeps its
  own root and WS-3 can read the newest one while WS-10 writes the next. Older versions are only needed until
  no reader holds them; a compaction that rewrites only the live nodes keeps the file near 2D nodes.
  WP-4b measures the growth; compaction starts when a threshold below is crossed (owner answer 4).
- WS-10's start-up and background verify also re-hash every input against `leaves.bin` and replay the map,
  comparing each v2 checkpoint's signed `map_root`. That adds about O(N log D) hashes to the full verify
  (N leaves); measured: 70.8 s for 160,000 leaves and 200 checkpoints (owner answer 4 below).

### Part 3: migration of existing seals and packages

- **Logs.** WS-10 opens existing logs as today. v1 and v2 checkpoints coexist in one `checkpoints.jsonl`; the
  log verify accepts both schemes. The first v2 checkpoint after the upgrade has `map_from` = the log size at
  the upgrade, because older leaves have no stored input.
- **Catch-up (opt-in, gap-free; owner answer 2).** A one-shot WS-3 command reads `seal-receipts-*` and
  publishes the receipts below `map_from` on a new topic `seal.catchup` (`{v: 1, tenant_id, leaf_index,
  doc_type, doc_id, doc_sha256}`), newest leaf first. WS-10 records an input only if its leaf hash equals
  `leaves.bin` at that index, so a forged or edited receipt is refused; WS-10 still has no OpenSearch
  access. The receipts come from OpenSearch, so a deleted newer receipt would otherwise bake a rollback into
  the signed map: the map would name the older version as the newest. So `map_from` may only move back past
  a leaf when every leaf from there up to the current map start is matched by a verified receipt preimage.
  WS-10 takes a catch-up record only for leaf `frontier - 1`, where `frontier` is the lowest leaf it holds
  an unbroken run of inputs from; one unmatched leaf stops the catch-up there, and the documents below it
  keep today's limits. The next checkpoint applies the newly covered run to the map (an older leaf never
  replaces a newer entry) and signs the lower `map_from`; `map_from: 0` once every leaf is covered. A test
  deletes a newer receipt before the catch-up and checks that no map entry names the older version.
- **Packages.** WS-3 builds `fengarde.evidence-package.v3` when the checkpoint it cites is v2, and v2 (as
  today) when it is v1. v2 files already exported stay verifiable as v2.
- **Bus contract.** `seal.checkpoints` gains `map_root`, `map_size`, `map_from` and `scheme` (WS-3 stores
  them). `seal.catchup` is added as planned. `seal.receipts` is unchanged.

### Part 4: verifier v2 to v3

| Package | fengarde-verify v2 (today) | fengarde-verify v3 |
|---|---|---|
| v1 | as today (chain only; fails with a pinned key) | the same |
| v2 | as today, with the G2 limit | the same checks; every sealed block is "newest not proven (v2 package)", which with a pinned key fails unless `--allow-unsealed` (owner answer 3a) |
| v3 | "unknown schema", exit 1: fails closed, never a silent pass. Users upgrade `fengarde-verify` | below |

v3 per block, with a pinned key:

- `sealed`: the inclusion proof as in v2, and the lookup proof gives exactly `(L, h)` under the signed
  `map_root`. If the signed map names a newer leaf, the file was edited: FAIL, exit 1, naming the newer leaf
  (owner answer 3b). For `L < map_from` (no map entry): "newest not proven (sealed before the per-document
  index)", which with a pinned key fails unless `--allow-unsealed` (owner answer 3a).
- `superseded`: the block's own inclusion proof, and the lookup proof gives `(L', h')` with `L' > L` and
  `h' != h`; the newer version's inclusion proof is kept, as in v2. Exit 3, as today.
- `pending`, `unsealed`, `mismatch`: as v2.
- Strict keys stay (difference 1): a v3 block without its lookup proof fails.

What a PASS then says: "these blocks equal what FENGARDE recorded, and each is the newest version FENGARDE
had recorded of its document as of checkpoint T (signed with key K)". It still does not say the newest
**now**: a package built before a later change carries an older T. The verifier prints T in the headline.

### F7 (pre-existing): another tenant's documents

`_build_incident_evidence` keeps only the alerts and events whose `tenant_id` is the incident's tenant. A
member id of another tenant gets no block: an event shows in `missing_events` as it does when it aged out,
and an alert stays visible as a member id in the incident block without an alert block. No content of
another tenant enters the package. This closes a cross-tenant read, not only a verification gap.

### WP-4b

| Item | Where |
|---|---|
| Map, lookup proofs, checkpoint body v2, entry and inner node hashing (pure, no I/O) | `services/shared/sealing.py` (or a sibling `seal_map.py`) |
| `inputs`, the on-disk map, checkpoint v2 signing, verify and reopen of both | `services/ws10-sealer/` |
| `seal.catchup` consumer, gap-free (owner answer 2), and the WS-3 catch-up command | `services/ws10-sealer/service.py`, `services/ws3-indexer/seal_catchup.py` |
| Read-only reader for `checkpoints.jsonl`, `inputs` and the map | `services/shared/seal_tiles.py` |
| Planner on WS-10's files (G1, G3, G4, G5), receipts by `(doc_id, sha256)` newest first | `services/ws3-indexer/evidence_seal.py`, `storage/*` |
| Package v3, 409 text split, F7 | `evidence_package.py`, `triage_api.py`, console strings |
| fengarde-verify v3 | `tools/verify_evidence.py` |
| Tests that fail on today's code: G2 relabel fails, G1 rollback with the newer receipt deleted reads superseded (not sealed) and with every receipt deleted is a 409, G3 with more than 10,000 receipts, G4 with forged larger checkpoints, G5 pending only when WS-10 has the input, G6 foreign id gives no block; plus a source-mutation sweep over every new check. **Built (WP-4b PR):** each probe fails on main at 2d213274 and passes on the branch | `test_evidence_v2.py`, `services/ws10-sealer/test_seal_index.py` |
| Claim row `evidence-tamper-evident`: moved only to what the tests prove | `docs/claims.yml` |

### What stays out, each with its path to yes

| Item | Path to yes |
|---|---|
| "Newest now", not "newest as of T" | `--later-checkpoint` with a consistency proof and a fresh lookup proof |
| Documents sealed only below `map_from` keep the WP-4 limits | the catch-up (owner answer 2); a deleted receipt stops it, and the gap is stated |
| Live compose run | the L1 lane with the `seal-log` mount |
| Host admin, compromised WS-10 | WP-6, WP-7 (unchanged) |

### Owner answers to Amendment 1 (2026-12-16, relayed by the coordinator)

1. **Commitment: option A.** A sparse Merkle map keyed by tenant, document type and document id; its
   `map_root`, `map_size` and `map_from` are signed in checkpoint v2.
2. **Catch-up: opt-in, and gap-free.** As in Part 3: `map_from` moves back past a leaf only when every leaf
   from there to the current map start is matched by a verified receipt preimage; one unmatched leaf stops
   it there, and the documents below keep today's limits. A test deletes a newer receipt before the
   catch-up and must not produce a map entry that names the older version.
3. **Verifier defaults with a pinned key.** (a) A block whose newest version is not proven (a v2 package, or
   a leaf below `map_from`) fails unless `--allow-unsealed` is given. (b) A v3 block stated `sealed` while the
   signed map names a newer version fails, exit 1.
4. **Map growth: measure in WP-4b against thresholds written here now.** Compaction work starts when either
   is crossed:

   | Threshold | Value | Measured by |
   |---|---|---|
   | `map.bin` size per tenant | above **1 GB** | the file size; the WS-10 metric `map_bytes` |
   | Time to cut one checkpoint at the projected one-year document count | above **1 s** | `test_seal_index.py --bench` |

   The owner's numbers are kept. **Measured in WP-4b** (`python services/ws10-sealer/test_seal_index.py
   --bench 120000`, one Windows laptop, Python 3.13, local SSD; one run, so the numbers are a scale, not a
   benchmark; two runs): 120,000 documents in 200 checkpoints of 800 leaves each (600 new documents and 200 new
   versions of older ones: about 13 leaves a second at one checkpoint a minute).

   | Measured | Value |
   |---|---|
   | `map.bin` | 113.3 MB, 944 bytes per document; the live map is about 19.4 MB of it (2 records of 81 bytes per document) |
   | Growth at that rate | about **816 MB a day**: the **1 GB threshold is crossed after about 1.2 days** |
   | Time to cut one checkpoint (800 changed documents, 120,000 in the map) | median 436 to 438 ms; max 946 ms in one run, **1,394 ms** in the other |
   | Full open of the log (re-hash every input, replay all 200 checkpoints' maps) | 70.8 s for 160,000 leaves |
   | Not in the figures above: `inputs.log` | a full copy of every leaf input, about 100 to 150 bytes per leaf (about 110 to 170 MB a day at that rate), on top of `map.bin`; it grows with the log like `leaves.bin` and is not reclaimed by map compaction (review of #340, N1) |

   **Both thresholds are crossed by measurement, so compaction work starts** (owner answer 4). The size
   threshold is crossed after about a day. The time threshold is crossed already at 120,000 documents in the
   worst checkpoint, and the median is expected to cross it at the projected one-year count (about 400
   million documents at this rate): the time grows with the documents changed per checkpoint times log2 of
   the map size, and log2 grows from 17 to about 29. The full open's replay grows with every checkpoint ever
   cut; the fast open (owner decision 2026-12-15) keeps start-up short, but the background verify inherits
   the cost, so compaction also needs a replay that starts from a verified compacted map.
   The growth comes from path copies: each checkpoint appends a new copy of the path of every document it
   changes, so earlier checkpoints stay readable for replay. Compaction cannot shrink the live part (2
   records per document); that part is disk sizing, like `leaves.bin`, and WS-10's INTERFACE.md states it.
   **Owner decision (2026-12-16): WP-4b is reviewed and merged on its own merits; compaction is the next work
   package, and no release is tagged until compaction lands.** Until then `map_bytes` (the largest tenant's
   `map.bin`, in bytes) is reported on WS-10's `/metrics` so an operator sees the growth (about 816 MB a day
   at the measured rate).

## Amendment 2: compacting the map (accepted 2026-12-23)

**Status:** accepted 2026-12-23 (PR #359; proposed 2026-12-22). Compaction is not built and no claim changes. Step 1,
the check a checkpoint makes of what it reads, is in main since 2026-12-23 (#355). The owner answered the six questions
on 2026-12-22 (at the end). It follows owner answer 4 of Amendment 1 and the owner decision of 2026-12-16: compaction is
the next work package, and no release is tagged until it lands.

### In short

- Compaction writes a new file that holds only the newest checkpoint's map (the **base**). It is computed from the
  previous base and the leaf inputs received since, not copied from the path copies, and it is used only if its
  root equals the `map_root` of a checkpoint that is already signed.
- The next checkpoint line switches to the new file. No existing file is ever replaced, so nothing depends on
  replacing an open file, on Linux or on Windows.
- Nothing signed changes. Checkpoints, packages, proofs and `fengarde-verify` stay as they are.
- **Compaction does not hold 1 GB per tenant.** The live map alone passes 1 GB at about 5 million documents, about
  6 days at the rate of Amendment 1. It moves the crossing from about 1 day to about 3 (question 1).
- **Compaction does not make a checkpoint faster.** The time limit needs two changes of its own (Part 6).
- **Finding, closed:** WS-10 signed over a map record that was changed on disk after the last verify. Careless
  compaction would have made that permanent, so step 1 came first (#355, 2026-12-23).

### What was measured

Scratch scripts (not committed) on one Windows laptop (i5-8365U, Python 3.13, NTFS on SSD), 2026-12-22, on `main` at
ed9dbcbd. They call the real `Sealer`, `apply_updates`, `replay_checkpoint` and record layout. **The machine was
busy with other work (CPU at 100%)**, so process CPU time is given and wall times are pessimistic. "800 changed"
means 600 new documents and 200 new versions, one checkpoint a minute: the rate of Amendment 1.

| Measured | Value |
|---|---|
| Live map | 2.44 records per document = **198 bytes** (12,800, 120,064 and 1,000,192 documents). Amendment 1 said 2 records, 162 bytes; it left out the inner nodes with one child |
| Growth, 800 changed | 0.95 GB a day at 120,000 documents, 1.24 GB at 1 million, **2.0 GB at the one-year path length** (Amendment 1: 0.82 GB at up to 120,000) |
| Whole checkpoint, 800 changed, one-year path length, the code before #355 | CPU median 578 ms, max 641 ms; wall median 941 ms, max 1,335 ms (15 runs) |
| The same with mapped reads and a hash check on every record read | CPU median 469 ms, max 500 ms; wall median 744 ms, max 1,200 ms (15 runs) |
| Whole checkpoint of 10,000 leaves (the policy's leaf limit), one-year path length | CPU 3.6 to 3.8 s, wall 4.7 to 5.0 s, with either reader (2 runs each) |
| Records read by one checkpoint, path-copied file against compacted file | 5,902 in both; from 1,915 against 1,564 distinct 4 KB pages (75,000 documents) |
| New base from the old one (check it, merge, write) | 43 µs CPU per document, 38 MB peak memory (1 million documents plus 48,000 changed) |
| Read a finished base back and check it | 22 µs CPU per document, 54 MB peak |
| Input lines: today's full check against hash and order only | 53 µs against 7 µs CPU per leaf |
| Replay of one checkpoint of 800 leaves (75,000 documents) | 330 ms CPU |
| A cut while a copy loop runs in another thread (two runs, wall median) | 1,591 and 1,311 ms, against 489 and 574 ms alone; 1,073 and 590 ms when the loop waits during cuts |
| `inputs.log` | **150 bytes per leaf** with a 36-character event id (Amendment 1: 100 to 150) |

The "one-year path length" is a small map built so that every changed path is as long as in a map of 315 million
documents (depth 28; 600 new documents a minute for a year). It gives the right number of records per checkpoint
(16,500, against 16,800 expected from the formula for a random trie) but not the disk behaviour of a 62 GB file:
**time with a cold page cache is [UNVERIFIED]**.

Also checked with the scratch code: a base computed from the inputs has the signed root and is byte for byte the
file a copy of the live nodes gives; a base plus the inputs after it reproduces the signed `map_root` of all 15 later
checkpoints; 40 of 40 random one-bit changes to a base are refused by its check.

### Finding: a changed map record got signed (closed by step 1, #355)

This describes the code before #355. A checkpoint read the records on the changed paths and hashed on from them. It
did not compare a record with the hash its parent holds (`seal_index.apply_updates`). Reproduced on ed9dbcbd: document 7 has version 2 as its newest;
its record in `map.bin` is changed back to version 1 (write access to the `seal-log` volume, no key); a new document
lands on the same path; the next checkpoint signs the change. The map lookup then names version 1 as the newest and
**verifies against the signed root**. The background verify does notice (`map.bin does not hold the map update of
checkpoint 2`) and halts, but only at its next run, up to `SEAL_REVERIFY_S` (a day) later, and a package exported in
between keeps verifying.

This needs a writer on the host, which the storage warning already excludes, so no claim is broken. It matters here
because a compaction that kept only checkpoint 3's map would delete the records the verify needs: the copy passes
every check against checkpoint 3's signed root. A base computed from the inputs does not (tried: its root differs).

### Threat model (changes only)

| Actor | What they could try | What stops it, and how it shows |
|---|---|---|
| OpenSearch writer, holder of a package | Nothing new: compaction reads neither | - |
| Anyone who can publish `seal.leaves` for an allowed tenant | Fill the map to keep compaction busy | One run at a time, and a run starts only after the file has doubled or 10,080 checkpoints have been cut (a week at one a minute, sooner in a burst). Shows in `leaves_appended`, `map_bytes`, `map_live_bytes`, `compactions` |
| WS-3 (read-only mount) | Hold the old file open | Costs disk only: on Linux the space is freed at close, on Windows the delete is retried (`map_files_waiting`) |
| Writer on the store, without the key | Change the old map, the inputs or the new base; put an old map file back; point the last line at another file | The computed root must equal a signed one; the new file is read back; every record a cut or a lookup reads is checked up to the signed root; the last line's root record must hash to that line's signed `map_root`. Any mismatch: no switch, or the log refuses to open |
| The same, restoring the whole directory to an earlier state | Hides everything since | Not stopped, as today (local, not write-once; WP-6, WP-7) |
| Compromised WS-10, or host admin with the key | Sign anything | Unchanged. New: compaction removes the old path copies, which could have shown when a map went wrong. `inputs.log`, `leaves.bin` and every signed checkpoint stay, so anyone with read access can still recompute the map of any past checkpoint |

The compactor never calls the signer. At worst it makes the map unavailable; it cannot make a false map look signed.

### Part 1: what is compacted, and when

- **What:** the dead path copies in one tenant's map file. Afterwards the file holds the base, then the records of
  the checkpoints after it, appended as today. Not compacted: `leaves.bin`, `nodes.bin`, `inputs.log`,
  `catchup.log`, `checkpoints.jsonl` (Part 8).
- **Form of a base:** the records of one tree, children before parents, left before right, nothing else. The same
  documents always give the same bytes, which makes the check in Part 2 a single pass.
- **Trigger, per tenant, tested after each checkpoint:** at least 512 MB of dead records, and either the file is
  twice its base or 10,080 checkpoints (a week at one a minute) have been cut since the base. The second bounds how
  much a restart replays. Both are settings.
- **Tenants:** each has its own files and state. One compaction runs at a time across the service, the tenant with
  the most dead bytes first. None starts before every log has passed its start-up verify, except logs whose verify
  keeps failing with I/O errors and is backing off: they do not hold up the others.
- **Disk while it runs:** the old file, plus a full live map, plus what is appended meanwhile. The run does not
  start unless the free space covers the new file plus 10% (at least 1 GB). Work files for the merge (72 bytes per
  leaf since the last base) are deleted as they are used.

Projection for one tenant at the rate above (unit costs from the table, trigger as proposed):

| After | Documents | Live map | Largest map file | Most disk while compacting | One compaction (merge and read-back) | Without compaction |
|---|---|---|---|---|---|---|
| 1 day | 0.9 M | 0.17 GB | 0.6 GB | 0.8 GB | about 1 min | 1.0 GB |
| 3 days | 2.6 M | 0.5 GB | 1.0 GB | 1.4 GB | about 3 min | - |
| 6 days | 5.2 M | 1.0 GB | 1.7 GB | 2.7 GB | about 6 min | 7.6 GB |
| 30 days | 26 M | 5.1 GB | 8.7 GB | 13 GB | about 30 min | - |
| 1 year | 315 M | **62 GB** | 75 GB | 136 GB | about 6 h, once a week | 670 GB |

The verify before each run comes on top (Part 5).

### Part 2: building the new base

In a thread of its own, without the service lock:

1. **Verify first.** The run starts right after a full verify of this tenant's log has passed. `B` is the newest
   checkpoint that verify covered, so every checkpoint in the old file has been recomputed from the inputs. Without
   this, a wrong map signed between two bases would never be looked at again.
2. **Merge.** Read the old base once, in key order, checking it against its own signed root. Read the inputs (and
   catch-up lines) that arrived between the old base and `B`, each checked against `leaves.bin`. The highest leaf
   index per document wins, as in a checkpoint. Write the result to `map-<B>.bin`, where `<B>` is the line number of
   the checkpoint. The file is created exclusively: if the name is still taken (a delete Windows refused), the run
   waits for a later checkpoint. The first compaction has no old base and reads every input.
3. **Compare.** The root and the number of documents must equal `map_root` and `map_size` of line `B`, whose
   signature is checked again with the trusted keys.
4. **Read back.** fsync, close, reopen, and read the file once: exactly one tree in base form, keys ascending, no
   leaf at or past `B`'s tree size, the signed root, the signed size. The pages may come from the cache, so this
   checks what was written, not what the disk holds; the daily verify reads it again.
5. **Catch up.** Apply each checkpoint cut since `B` to the new file with today's replay; each must give that
   checkpoint's signed `map_root`, `map_size` and `map_from`. Repeat until none is left, then fsync the file and, on
   Linux, its directory.

The merge uses memory for one work file at a time. The thread waits whenever the service lock is held: without that,
a cut took two to three times as long. With it, one of two runs still showed a cost, so step 7 measures it again on
a quiet machine; the fallback is a child process. The verify thread runs the same kind of loop today and gets the
same wait.

### Part 3: the switch, and a crash at each step

A checkpoint line's unsigned `local` object gains two numbers: `map_gen` (the line number in the file name; absent
means `map.bin`) and `map_base` (records in the base). At the next checkpoint, if the new file is caught up to the
line before it, the cut appends its records to the new file, fsyncs it, and writes its line naming the new file. If
it is not caught up, the cut goes to the old file as usual: **no checkpoint waits for compaction**. The fsynced
line is the switch. It reuses the crash handling checkpoint lines already have.

The old file is deleted once the log is vouched for, a second checkpoint in the new file is durable, and no verify of
that tenant is running. After a restart, map files the last line does not name are deleted only once the log is vouched
for, by the start-up verify or by a full open. **`checkpoints.jsonl` is fsynced at every open, before any map file is
deleted:** a line written just before the process died can be readable from the page cache without being on disk, and
after a power cut the last line would name a file that is gone. That fsync alone is not enough after one that failed,
so the last line is first written again, byte for byte (step 1 of Amendment 3). Only `map.bin` and `map-<digits>.bin`
are ever deleted, never a `*.torn-*` file. In a tenant directory with `HALT` nothing is deleted.

| Crash | On disk | The next start |
|---|---|---|
| While merging, writing, reading back or catching up | An unnamed `map-<B>.bin`, maybe partial; work files | Opens on the old file. Deletes the rest after the verify; compaction starts again later |
| After the new file got the cut's records, before the line | The same | The same; the leaves are due at once, as today |
| While writing the line | A torn last line | Today's rule: complete and correctly signed, it is kept and the new file is used; otherwise it is cut and the old file is used. Both files exist |
| After the line, before the old file is deleted | Both files; the line may not be fsynced yet | Fsyncs `checkpoints.jsonl`, opens on the new file, deletes the old one after the verify |
| While deleting | One or both | The same |

**Windows.** Tried on this machine with another process holding `map.bin` open for reading, as WS-3 does:
`os.replace` onto it fails (error 5), deleting or renaming it fails (error 32); creating a file beside it and
appending to it work. A file this process has mapped cannot be truncated. So the design never replaces or renames,
retries a refused delete every tick, and unmaps before any truncation. A directory cannot be fsynced on Windows
(INTERFACE.md): after a power cut the line could survive and the new file's directory entry not **[UNVERIFIED]**.
The log then refuses to open, and the rebuild command (Part 5) restores the file. On Linux, deleting an open file
is allowed and a reader keeps its data (POSIX; **not run for this proposal**).

### Part 4: what fails closed

| Fault | Result |
|---|---|
| The verify before the run fails | `HALT`, exit 3, as today. No compaction |
| Old base, an input line, or the computed root does not match | No switch, nothing deleted. A full verify of the old file runs at once and decides: it fails, `HALT`; it passes, the two computations disagree, so compaction stays off for this tenant until a restart, with an error log and `compaction_failures`, and sealing goes on with the old file |
| The read-back or the catch-up does not match | The new file is deleted, counted, and retried with the verify's back-off |
| I/O error or full disk while writing the new file | The same. It never poisons the log: the log's own files are not touched |
| The switching cut cannot read, match, write or fsync the new file | The new file is given up and counted, and the cut goes to the old file: no poisoned log, no `HALT`, because the old file is intact. Today's rules for the map file apply once a durable line names the new file |
| The log was reopened, halted or poisoned meanwhile | The result is dropped |
| A record read by a cut does not match its parent (step 1) | The checkpoint is refused, `HALT` is written at once and the service stops (exit 3), as after a failed verify |
| The file the last line names is missing, short, or has another root | The log refuses to open (exit 2) |

A changed document cannot be hidden and a document cannot be dropped, because either changes the root, and the root
was signed before the run began. A rollback written into the old map before that moment is caught by the verify in
Part 2 if it is in the base or in a path copy, and by a cut only on the paths it changes (step 1). The merge does not
look for one in path copies: it does not read them, it computes the new base from the inputs.

### Part 5: start-up and replay

- **Fast open:** as today, with the file the last line names. Leaves are taken at once.
- **Start-up verify** (nothing is signed before it passes): the tree and every checkpoint signature, as today; every
  input and catch-up line by index and hash against `leaves.bin`, gaps against the signed `map_from`; the base in one
  pass against the signed root of line `B`; then today's full replay of every checkpoint after `B`. For checkpoints
  between `B` and the switch, the two pointers into the old file are skipped; everything signed is still compared.
- **No longer recomputed at each run:** the maps of checkpoints before the base. Each was recomputed before the file
  that held it was given up. Their signatures and tree roots are still checked every time.
- **A small loss:** in a log that already has a gap, an input line below that gap could be turned into another gap
  unnoticed. It changes no answer. A rebuild would fail on it. No production path makes gaps.
- **A reopen while running** is always a full open under the service lock; since #355 it also compares the log with
  what the sealer had fsynced. By the figures below that is about 5 h after a year (over 2 days without compaction),
  and every tenant waits. This misses the 1 s of owner answer 2 in that one case. Path to yes: compare the waiting entries under the
  lock and leave the rest to the background verify, as a start does; its own step after these eight.
- **Rebuild and audit command** (offline, holds the store lock). *Rebuild* recreates the file the last line names, byte
  for byte: the base at `map_gen` from a merge with no old base (none for `map.bin`), then today's replay up to the
  last line. `map_base`, `map_ptr` and `map_records` must match that line. The damaged file is moved aside first; on
  Windows, WS-3 must be stopped for that. *Audit* only compares roots, for any checkpoint asked for. It never signs.

CPU time before a restarted WS-10 signs again (projection; tree cost from INTERFACE.md, longest tail assumed):

| After | Today | With compaction |
|---|---|---|
| 1 day | about 9 min | about 6 min |
| 30 days | over 4 h | about 45 min |
| 1 year | over 2 days, and growing | about 5 h |

The daily re-check costs the same. If 5 hours is too long, the path is a faster base check (the loop here is plain
Python) or comparing a digest kept in memory during one process's life. Both are left out here.

### Part 6: the time threshold

The time of a checkpoint depends on the changed documents times the length of their paths, not on dead records:
the same 5,902 records are read before and after compaction. Compaction helps only by putting neighbours together
(18% fewer pages). What brings the time down:

- **Mapped reads with a hash check on every record** (step 1): faster than the unchecked reads before it, 469 against
  578 ms CPU at the one-year path length. On the busy machine the slowest of 15 still took 1,200 ms wall, so **the 1 s
  limit is not shown to be met yet**.
- **Computing the map update outside the service lock** (step 6). Under the lock, the size (fsynced leaves only, at
  most 10,000 more than the last checkpoint), the tree frontier, the input and catch-up positions and the highest gap
  are fixed together, which is what `log_store.Held` holds, and so is the map file. When more leaves wait, the sealer
  keeps such a snapshot in memory at least every 10,000 leaves, as they are appended or loaded, and a checkpoint
  covers up to one of them. The update is computed without the lock, which is then taken again to sign and write. The signed root comes from that frontier, never from `nodes.bin`:
  a root for a size below the current one is read from disk today (`DiskTree.root`), and signing it would reopen what
  step 1 closed. If the log was reopened meanwhile, the result is dropped. Leaves keep flowing, and those that arrive
  meanwhile keep their own start time; otherwise they would count as due at once, at every tick. This is what a burst
  needs: a checkpoint of 10,000 leaves takes 3.6 to 3.8 s CPU however the records are read, and the sample there held 121,000 records where the formula expects 174,000,
  so a real one is nearer 5 s **[estimate]**. Today every tenant waits for that time.

### Part 7: effect on evidence already issued

- **Packages** carry their checkpoint, inclusion proofs and map lookup. `fengarde-verify` never reads WS-10's files.
  Every v1, v2 and v3 package keeps verifying, with old and new versions of the verifier.
- **Checkpoints:** no line is rewritten. The signed body, the bus message and the scheme do not change.
- **Inclusion and consistency proofs** come from `leaves.bin` and `nodes.bin`, which are not touched.
- **New packages** cite the newest checkpoint, whose map is always in the file its line names. What goes away is a
  lookup in the map of a checkpoint *before* the base. Nothing does that today; the rebuild command can.
- **WS-3's reader** opens the file named by the checkpoint it cites and keeps it open for one package. If the file is
  gone it reads the newest checkpoint again and starts over, at most three times, then reports unsealed as today. It
  already compares the root record with the signed `map_root` (#355).
- **Order of upgrade:** WS-3 first or together with WS-10: an older WS-3 would keep reading `map.bin`. After the first
  switch an older WS-10 refuses the store (it does not know the new `local` keys), so there is no way back to an older
  WS-10 without rewriting the map.

### Part 8: `inputs.log`, `leaves.bin` and the rest

**Out of scope.** Per tenant at the measured rate (1.15 M leaves a day):

| File | Per leaf | A day | A year |
|---|---|---|---|
| `inputs.log` | 150 bytes (measured) | 173 MB | 63 GB |
| `leaves.bin` and `nodes.bin` | 64 bytes | 74 MB | 27 GB |
| `checkpoints.jsonl` | about 560 bytes per checkpoint (measured, test signer) | 0.8 MB | 0.3 GB |
| Live map, for comparison | 198 bytes per document | 171 MB | 62 GB |

About **150 GB per tenant after a year at 13 leaves a second**, plus up to 13 GB of path copies. `leaves.bin` is the
log itself and is kept by decision ("Retention interplay"). `inputs.log` stays because the base is computed from it,
a damaged map can only be rebuilt from it, and it is what lets anyone recheck an old map. Without it the base would
be the only copy. It does hold document ids in clear text, and the id of a stateful alert contains its group value (an
address or a user name), past the retention of the documents themselves: question 3. WS-10 gets a metric for the size
of the largest tenant directory, so the operator sees more than the map.

### Options compared

| | How | Cost | What it gives up |
|---|---|---|---|
| **1. Merge from the last base and the inputs (recommended)** | Parts 1 to 5 | 65 µs CPU per document per run (43 and 22) and 53 µs per new leaf; disk for a second live map | Maps before the base on disk |
| 2. Copy the live nodes from the old file | Walk from the newest root, write a new file | 61 µs CPU per document with an unoptimised prototype, 22 to check, plus random reads all over the old file (cold cost [UNVERIFIED]) | Trusts the path copies: safe only because of the verify before it. Cannot repair a damaged map |
| 3. Compact under the service lock, or only at a restart | The simplest code | Stops every tenant for the whole run: about 1 minute per million documents | The 1 s limit, or a bounded file between restarts |
| 4. **Change the write pattern:** write path copies only every 10th checkpoint | Keep changed nodes in memory in between | Growth falls only to 68% (120,000 documents) or 75% (1 million); 55,000 to 80,000 nodes in memory per tenant | Compaction is still needed; WS-3 has to recompute up to 10 checkpoints for each package |
| 5. **Change the write pattern:** update nodes in place, with a journal (or SQLite) | No dead copies at all | 7.7 MB (120,000 documents) to 13 MB (1 million) of 4 KB pages rewritten per checkpoint: 11 to 19 GB a day, against 1 GB appended | The append-only file: a torn page damages the only copy, readers need snapshots, and the replay has no stored records to compare |
| 6. A new signed format that lets old documents leave the map | A new checkpoint scheme with an expiry field | The only option that bounds the live map (events of 90 days: about 15 GB at this rate) | "Not in the map" would no longer mean "never sealed"; new verifier; WS-10 has to learn each document's retention |

**Recommendation: option 1.** It never reads the path copies, and the old base it does read is checked against its own
signed root. It reads files in order, and the same code does the first compaction, the repair and the audit. Option 6
can follow later.

### Test plan

| Test | How |
|---|---|
| Crash at each step | A child process exits hard (`os._exit`) at each named point of Parts 2 and 3, and during line writes cut at each byte. After reopening: every lookup equals the reference map, no leaf is lost, and only the named file is left after the verify |
| Changes during compaction | One changed record in the old base, a path copy, an input line, a leaf, the new file before and after the read-back, `map_gen`, `map_base`; an old map file put back. Each is refused, with the result named in Part 4, and nothing is signed over it |
| The finding | The reproduction above without compaction (in `test_seal_index.py` since #355; fails on ed9dbcbd), then with a compaction right after it |
| Every check is needed | Each check is removed by a source mutation, as in WP-4b, and a test must then fail |
| Seals while it runs | Appends, checkpoints, catch-up lines and a poisoned reopen during every phase; signed roots equal those of a run without compaction |
| Several tenants | Two tenants over the trigger: one run at a time, no change in the other's files |
| Readers | A package built across a switch and across a delete, never `mismatch` for an unchanged document |
| Old evidence | v1, v2 and v3 packages exported before a compaction verify after it |
| Disk full | A write error at each write of the new file, and too little space before the start: sealing goes on |
| Windows | The file tests (switch, refused delete, unmap before truncate) in a small `windows-latest` job beside `env-file-acl-windows`, and by hand on a developer machine. Linux in the gate |
| Large map | `--bench`: 1 million documents and at least two compactions, and the one-year path length. Once, by hand, a map larger than the memory of the test host |

**Pass criteria.** Step 8 names the reference machine (CPU, disk, load) with the numbers. "One run" is the time from
its trigger to its switch, including the verify before it and the wait for other tenants. The burst is measured with 20
checkpoints of 10,000 leaves at the one-year path length.

| Threshold | Pass |
|---|---|
| Size | Right after a switch the file is exactly the base plus the records of later checkpoints. At every checkpoint of the bench, the file is at most 1 GB or twice the live map, whichever is larger, plus what was appended during one run |
| Time | 100 checkpoints of 800 leaves at the one-year path length on an otherwise idle machine: the slowest at most 1 s, also while a compaction runs and for the switching checkpoint |
| Time in a burst | A checkpoint of 10,000 leaves holds the service lock at most 1 s |
| Restart | After a compaction, the start-up verify replays only the checkpoints after the base |

### Steps, each its own PR

| Step | Scope | Size |
|---|---|---|
| 1 | **Done (#355).** A cut checks every map record it reads against its parent, up to the signed root; WS-3's reader checks the root record; mapped reads. It also checks the leaves and inputs it applies, and what a running WS-10 finds when it reopens a log | S |
| 2 | Reader side of `map_gen` and `map_base` in `shared/seal_tiles.py`, retry in `evidence_seal.py`. Reads old and new lines; nothing writes new ones yet | S |
| 3 | Base builder, base check and merge as a pure file library, with property tests, and the rebuild and audit command | M |
| 4 | Verify and both opens from a base; hash-only check of older inputs; fsync of `checkpoints.jsonl` at every open; deleting unnamed files after the verify | M |
| 5 | Catch-up and switch, called only by tests, with the crash and tamper tests | M |
| 6 | The map update computed outside the service lock. It rewrites the cut of step 5, so the crash and tamper tests of step 5 run again on it, with a changed `nodes.bin` as a case | M |
| 7 | Trigger, thread, waiting during cuts, space check, metrics, settings; on by default | M |
| 8 | Bench against both thresholds, the numbers in this ADR, `INTERFACE.md`, the text of the claim row | S |

**Also before the release, but not part of compaction** (owner decision 2026-12-22): leaves and inputs that wait for a
checkpoint are not signed yet, so after a restart nothing says what they were (`services/ws10-sealer/INTERFACE.md`,
"Not seen"). WS-10 is to sign them as well. That changes the store's format and gets its own amendment, PR and security
review. It comes before step 2, so that steps 4 and 5 (opening a log, the switch) are built once, on the new format.

### What stays out, each with its path to yes

| Item | Path to yes |
|---|---|
| A bound on the live map | Option 6, its own amendment; or a denser base without the lowest inner nodes (about 2.5 times smaller **[estimate]**) |
| Pruning `inputs.log` | Question 3, with the retention work |
| One-year numbers on a real 62 GB map with a cold cache | A test host with the disk for it; until then no statement about it |
| Host admin, compromised WS-10 | WP-6, WP-7 (unchanged) |

### Owner questions and answers (2026-12-22, relayed by the coordinator)

The owner chose option (a), the recommendation, for all six:

1. **Size:** limit the waste. The file may be 1 GB or twice the live map, whichever is larger; the disk need is published.
2. **Bursts:** split the limit. Sealing is never blocked for more than 1 s; the signature may come a few seconds later.
3. **`inputs.log`:** keep the document ids for now, say so in the documentation, decide with the retention work.
4. **Full recompute:** only on command.
5. **Too little disk to compact:** keep sealing, with an error log, a metric and a `/health` warning.
6. **Release:** all eight steps before a release is tagged.

The questions as they were asked:

**1. What should the 1 GB limit mean, now that the live map alone passes it after about 6 days at this rate?**

- (a) *Limit the waste:* the file may be 1 GB or twice the live map, whichever is larger. Disk is planned per tenant
  from a published table.
- (b) *Keep 1 GB hard:* old documents must leave the map (option 6). That is a new signed format, and at this rate
  even 90 days of events are about 15 GB, so a hard 1 GB also means a limit on the event rate.
- (c) *Make the map denser first:* 1 GB then lasts about two weeks instead of six days **[estimate]**. More work, the
  same end.

Recommendation: (a). Consequence: a tenant at 13 leaves a second needs about 165 GB of disk after a year, and about
230 GB while compacting. The documentation has to say so before a release.

**2. Does the 1 s limit cover a burst?** A normal checkpoint (800 leaves) should meet it after step 1: it needs about half
a second of CPU time, but this is not yet shown on a quiet machine. One of 10,000 leaves needs about 4 to 5 s.

- (a) *Split the limit:* a normal checkpoint takes at most 1 s in total; in a burst, sealing of new documents is never
  blocked for more than 1 s, while the signature may come a few seconds later.
- (b) *At most about 1,500 leaves per checkpoint:* every checkpoint stays near 1 s. A burst then makes several
  checkpoints and more map growth.
- (c) *Accept slow checkpoints in a burst:* no extra step. All tenants wait 4 to 5 s each time.

Recommendation: (a). Consequence: step 6 is part of the work package.

**3. May `inputs.log` keep document ids forever?** They are in clear text and can contain addresses and user names,
after the events themselves are deleted (90 days).

- (a) *Keep all for now* and decide together with the retention work, with a legal view.
- (b) *Prune below the newest base after a set time*, for example 365 days. Saves up to 63 GB a year per tenant at this
  rate. A damaged map can then no longer be rebuilt, and old maps can no longer be rechecked.
- (c) *Store only the key and the hash instead of the id* for new leaves. The map can still be rebuilt, but the link
  from a line to its leaf in the signed log is lost, so the rebuild proves less.

Recommendation: (a), written down as an open point. Consequence: personal data stays in the sealing store until it is
decided, and the documentation has to say so.

**4. How often should the whole map history be recomputed from the first input?** After compaction a start recomputes
only what came after the base.

- (a) *Only on command*, for an audit or a repair.
- (b) *Once a month on its own*, at low priority: about 1.5 minutes per million leaves (measured on 68,000), so about
  10 hours after a year at this rate **[estimate]**.
- (c) *At every start*, as today: over 2 days after a year, with nothing signed in that time.

Recommendation: (a). Consequence: an error in a base that also passed every check would be found only by someone who
runs the command.

**5. What should happen when there is not enough disk to compact?**

- (a) *Keep sealing* on the growing file, with an error log, a metric and a warning in `/health`, until the disk is
  full. Then new documents wait unsealed on the bus, as with any full disk today.
- (b) *Stop sealing early*, at a set reserve, so that the operator has to act while there is still room.

Recommendation: (a). Consequence: an operator who ignores the warning ends with a full disk and a pause in sealing. No
sealed evidence is lost.

**6. Which steps must be in before a release may be tagged?** The decision of 2026-12-16 says "until compaction lands".

- (a) *All eight steps*, measured on a normal machine, with the one-year cold-cache case stated as not measured.
- (b) *Steps 1 to 5, 7 and 8:* the size is handled, bursts stay slow and are documented.
- (c) *Step 1 only*, with the growth documented as a known limit.

Recommendation: (a). Consequence: the latest release date, but both limits are answered.

## Amendment 3: signing the entries that wait for a checkpoint (accepted 2026-12-23)

**Status:** accepted 2026-12-23 (PR #361; proposed and revised the same day after a security review by a separate AI
session that did not write it). Steps 1 to 3 are built and no claim changes. The owner decided that WS-10 signs its waiting entries too, in a PR and a security review
of their own, and that this blocks the next release. It lands before step 2 of Amendment 2 (compacting the map).

### In short

- After each batch WS-10 signs one small **tail record**: how many leaves the log holds, their root, where the input
  files end, and how many checkpoint lines there are. It goes to disk after the batch and before the receipts and the
  ack.
- A start compares the files with the record. Entries that changed or are gone: the start is refused. Up to one batch
  past the record: it was never acknowledged, so it is set aside and its messages come again. More than that: refused.
- A log without a record is refused too, so a deleted record does not pass as an old store. An existing store needs one
  command after the upgrade (owner answer at the end). An older WS-10 refuses an upgraded store at once.
- Cost on the test machine: about 3.5 ms more per batch. Checkpoints, packages and `fengarde-verify` do not change.
- **Not stopped:** an earlier state of the directory put back with its record, the last batch, a store made to look as
  if it had never been upgraded, and a host admin with the key (Part 5).

### What is wrong today

A checkpoint signs the log about every 60 s or 10,000 leaves. Until then nothing signed says what the waiting entries
were. A running WS-10 remembers what it fsynced (`log_store.Held`, #355); a new process has nothing to compare with and
takes the waiting entries as they stand on disk (INTERFACE.md, "Not seen"). Changing them needs write access to the
store, which the storage warning excludes, so no claim is broken.

### Threat model (changes only)

| Actor | Today | After this amendment |
|---|---|---|
| Writer on the store, without the key | A change to waiting entries made while WS-10 is stopped, or not noticed before it stops, is signed later | The start is refused. The same for removed entries and checkpoint lines, a removed or edited record, and a record of another tenant; **except the last batch** (Part 5) |
| The same, files placed for a tenant without an open log | See step 1 | At a start: refused, no valid record. While WS-10 runs: a first message may only create a log; one that is already there is refused, with `HALT` |
| The same, putting back an earlier state **with its record** | Opens, hides everything since | **Not stopped.** Changed content does not get signed this way, but acknowledged entries can disappear (Part 5) |
| Compromised WS-10, or host admin with the key | Sign anything | Unchanged |
| OpenSearch writer, holder of a package | - | Unchanged: neither sees the record |

### Part 1: what is signed

The signed bytes are the tag `fengarde.seal.tail.v1`, a zero byte, and the canonical JSON (`sealing.canonical_json`) of
exactly these fields:

| Field | Meaning |
|---|---|
| `tenant_id`, `store`, `key_id` | As in a checkpoint |
| `seq` | Counts the records of this log from 1; tells the newer of two. A number is never used twice by one process, also not after a failed write |
| `size`, `root_hash` | The leaves of the whole log, and their RFC 9162 root |
| `inputs_bytes`, `catchup_bytes`, `last_gap` | Where `inputs.log` and `catchup.log` end, and the highest leaf stored without its input |
| `checkpoints`, `last_checkpoint` | The number of lines in `checkpoints.jsonl`, and the SHA-256 of the last one without its newline (`null` without a line) |

The root fixes every leaf, and a leaf's hash fixes its input line. The numbers say what no hash shows: a line dropped,
added or turned into a gap. `Held` gets the two checkpoint fields: the record is `Held`, signed and on disk.

- **Why not only the number of lines:** a copy of an older line in place of the newest keeps the number, and the fast
  open takes it (tried). Lines further up have no hash of their own: the start-up verify refused every copied v2 line
  there (tried with 4 checkpoints). A copied v1 line passes. That hides a signed checkpoint in this file, but changes no
  entry. (As built, copied lines are refused, v1 and v2: "As built", point 1.)
- **Key:** the deployment key, through the same key map, production allow-list and test-signer guard as checkpoints.
  After a rotation the retired public key must be listed, as for old checkpoints. A signing service over the network
  (not built) would add its delay to every batch; since the record names its key, it could then use a local key of its
  own without a new format.
- **It cannot pass as a checkpoint:** a checkpoint body is JSON and starts with `{`, a record starts with the tag.
  Every check, `fengarde-verify` included, rebuilds the checkpoint body from its fields under a checkpoint scheme, so
  no field value gives the bytes of a record. The other way round, a checkpoint signature fails on a record.
- **It cannot be reused for other content:** the tenant and the store kind are signed, and the root covers the log from
  leaf 0. It does fit every log with these leaves and lines that this key sealed for the tenant, a copied store
  included.
- **It is not evidence.** It says what WS-10 had stored, not that the log was verified. It is never published.

**The file.** `tail.sig` has exactly 8,192 bytes: two slots of 4,096. A slot holds one line, `<SHA-256 of J, hex> J`, a
newline, and zeros up to its end. `J` is the canonical JSON of the fields above plus `signature`, as in a checkpoint
line. At most about 700 bytes are used; a record that does not fit is refused before the tenant's directory is created
(allowed tenant ids have at most 63 characters). The hash is no protection; it tells a torn slot from a whole one:

| Slot | Recognised by | Treated as |
|---|---|---|
| Empty | Only zeros | Not there |
| Torn | Not empty, and no line whose hash fits, or something other than zeros behind it | Not there; a crash can leave this |
| Whole | The hash fits | Must be canonical, with exactly these fields, this tenant and store, and a valid signature of a trusted key. Otherwise the log is **refused**: no crash leaves this. A key missing from the configuration is one cause, and the message says so |
| Not readable | The system reports an error | **An I/O error, not a verdict:** exit 2, nothing changed, try again |

`tail.sig` is opened only as a regular file of exactly this size, never through a link; anything else is refused. Two
whole records with the same `seq` are refused.

### Part 2: when it is written

The file is created under another name with a record of an empty log, fsynced, renamed, and the tenant's directory is
fsynced, all **before** the log's other files get their first entry. It stays open with the log. While WS-10 runs, a
tenant's first message does this only where no file has an entry and no record says more than an empty log; anything
else is `HALT`. A new record always goes into the slot that does **not** hold the last good one. Per batch and tenant
(at most 500 leaves or 1,000 catch-up lines; two constants that the handlers and the start share):

1. append the inputs, the leaves and the nodes (as today);
2. fsync `inputs.log`, then `leaves.bin` (as today). Catch-up lines: fsync `catchup.log`, and the directory if the file
   is new;
3. **sign the record, check the signature, write it, fsync it,** and compare the open file with the one under its name
   (device, file number, size). Only then set `held`;
4. publish the receipts, then ack (as today).

A checkpoint: map records, line, fsync of the line (and of the directory if the file is new), as today; **then a record
that counts the line;** then the index in memory and the publishing. So a record never says more than what is fsynced,
and a checkpoint, which syncs first, never covers more than the record. A crash between line and record leaves one
uncounted line, which a start takes over. Compaction (Amendment 2) rewrites and removes no line, so the number never
falls.

| Failure while running | What happens |
|---|---|
| A write or fsync in step 1 or 2, or of a checkpoint line | As today: poisoned, cut back, reopened |
| The write or fsync of a record | Poisoned and reopened, but **without** today's cut-back: the record may be on disk and must not say more than the files |
| The signature does not verify | Nothing is written, no ack, the service stops (exit 3). No `HALT`: the files are good |
| `tail.sig` is no longer the open file | `HALT`, exit 3: records went to a file nobody will find |

**A reopen** compares with `Held` as today. Then: fsync the directory; write a record of `Held` into the slot that does
not hold the last good one; cut the files to it; take over one uncounted checkpoint line, as a start does (Part 3, step
5). It is retried until it succeeds. The last good slot and the next `seq` are remembered with `Held`, never read from
the file.

| Crash | On disk | The next start |
|---|---|---|
| In step 1 or 2, or before step 3 | The record says the state before the batch; the files may be longer, torn, or filled with anything past it | Sets aside what lies past the record. The batch was not acked, so it comes again |
| While the record is written | That slot is torn, the other one is whole | The same |
| After step 3, before the ack | The record equals the files | Opens. The messages come again, are found as duplicates, and their receipts go out |
| Between a checkpoint line and its record | One uncounted line, whole or torn | Whole: counted now and published. Torn: cut, and the checkpoint is due again |
| During a start | As before that start, or some of its steps further | The same start again |
| While a new log is created | No entry in any file | The creation is finished |

An uncounted line is whole if it passes every check of a stored checkpoint; a missing final newline is added. It is torn
if it does not parse, is not canonical or its signature does not verify: a power cut can leave that, also with a
newline. A correctly signed line that fails another check is refused.

### Part 3: what a start does

**The store.** A regular file named `00000000000000000000000000000000` in the store's root, the **marker**, keeps older
versions out: today's WS-10 refuses a file with a tenant directory's name before it opens anything (tried on cfb4eb34).
It holds one line, `fengarde.seal.tail.v1 accepting` or `fengarde.seal.tail.v1 ready`, is written under another name,
fsynced and renamed, the root is fsynced, and all that comes **before** the first `tail.sig` of the store. It guards
against mistakes, not against an attacker. A log "with entries" has anything beyond the header in `inputs.log`,
`leaves.bin`, `catchup.log` or `checkpoints.jsonl`.

| Marker | Logs | Start |
|---|---|---|
| `ready` | Any | Each log by the table below |
| `accepting` | Any | **Refused:** the command did not finish. Run it again only if you started it yourself |
| Missing | No entries, no `tail.sig` | A new store: writes `ready` |
| Missing | Entries, no `tail.sig` | **Refused.** The message names both causes, an upgrade or removed records, and the command |
| Missing | A `tail.sig` in at least one | Opens only if **every** log holds exactly what its record says, and writes `ready` again. Otherwise **refused:** an older WS-10 may have run |
| Anything else in the file | Any | **Refused** |

**Each log.** The whole record with the higher `seq` counts.

| Record | Files | Start |
|---|---|---|
| Valid | Exactly what it says | Opens |
| Valid | What it says, and at most one batch and one checkpoint line more | Sets the extra leaves, inputs and catch-up lines aside in `*.torn-<ns>`, logs and counts them (`tail_cut_leaves`), keeps a whole checkpoint line, opens |
| Valid | What it says, and more than that | **Refused:** no crash leaves this |
| Valid | Fewer leaves, lines or checkpoints, another last counted line, or a difference inside | **Refused** |
| Valid, but covers less than the newest checkpoint, counted or not | Any | **Refused** |
| Valid, and the uncounted line has no `tail: 1` | Any | **Refused:** an older WS-10 wrote it |
| No `tail.sig`, or a valid record of an empty log | No entries | The creation is finished, missing files included |
| No `tail.sig`, or no whole record in it | Anything else | **Refused** |

"At most one batch" is 500 lines in `inputs.log`, 500 leaves and 1,000 lines in `catchup.log`, each plus a partial one.
Refused means exit 2 for the whole service, as for every log that does not verify today. The refused log is not
changed; logs opened before it in the same start may have been repaired. It needs no `HALT`: the record stays, so every
later start refuses too.

For a log that opens, in this order; up to here nothing was written:

1. fsync the store's root and the tenant's directory. An entry made just before a crash may not be on disk yet;
2. write the accepted record again, **byte for byte, into its own slot,** and fsync it. After a failed fsync the page
   cache can show a record that never reached the disk. The same bytes cannot damage a good one;
3. copy what lies past the record to `*.torn-<ns>` and fsync it. If the disk is full, the start stops here (exit 2);
4. cut the files to the record, and fsync them;
5. if one uncounted line is whole: write it again, byte for byte, fsync it, then write a new record that counts it.

The fast and the full open both do this. The fast open reads the waiting entries only up to the record. A torn leaf or
input line no longer forces the full open. A short `nodes.bin` still does: it is never fsynced, so a power cut can
shorten it, and the full open can take over an hour after a year **[estimate]**.

### Part 4: the command for an existing store

`main.py --accept-unsigned` runs with the service stopped. It takes the store lock and needs the signing key. With a
`HALT` in the store it refuses. Without `--yes` it changes nothing: it lists each log without a record, its leaves, how
many wait for a checkpoint, and the time of the last one. What waits is accepted as it stands, once.

**Without `--tenant`** it accepts only a store that never had records: no marker and no `tail.sig` (valid or not), or
the marker `accepting`; and in both cases no checkpoint line with `tail: 1`. With `--yes`:

1. write the marker `accepting`. From here on an older WS-10 refuses the store;
2. for each log without a `tail.sig`: make the checks of a fast open; cut torn ends as today; write the leaves and
   inputs past the last checkpoint, the last checkpoint line and `catchup.log` again, byte for byte, and fsync them
   (the reason is step 2 of a start); then create `tail.sig` as in Part 2, with the first record;
3. write the marker `ready`.

A crash or an error in between is no dead end: the marker says `accepting`, the service refuses to start, and the same
command goes on with the logs that are left, after an fsync of the directory of every log that already has a `tail.sig`.
The full verify runs after the next start, before anything is signed as a checkpoint, as today.

**With `--tenant ID`** it accepts one log that a start refuses because of its record, or that has none. This is for an
incident whose original files are lost, or after an older WS-10 was started by force. The old `tail.sig` is kept as
`tail.sig.refused-<ns>`, and `seq` starts at 1. It makes the checks and writes of step 2 above for this log. It refuses
while the marker says `accepting`, and in a store without marker, records and `tail: 1` lines: that is the case for the
command without `--tenant`.

**Checkpoint lines get `tail: 1`** in their unsigned `local` object. It tells the command that this store already had
records, and an older WS-10 refuses a line with a key it does not know, also without the marker.

**For the upgrade notes, at the top:** stop WS-10 first. Compose restarts a refused sealer in a loop, and each try
takes the store lock. Then run the command, read the list, run it again with `--yes`, and start WS-10. There is no way
back to an older WS-10 on the same store, only a copy from before the upgrade.

### Part 5: what it cannot stop

- **An earlier state, put back with its record,** opens cleanly: the whole directory, or the files cut to a record that
  was true once. Entries since then are gone, and nothing on this disk says so. If the newest version of a document was
  among them, the next checkpoint names its **older** version as the newest. Only the receipts in OpenSearch tell.
- **The last batch.** `tail.sig` itself holds the record before the last, so the last batch (at most 500 leaves or
  1,000 catch-up lines) or the last checkpoint line can be lost this way without an older copy. A drive that damages
  the newest slot later looks the same. The start logs what it sets aside.
- **A store made to look as if it had never been upgraded, or as if the command had not finished.** Whoever can write to
  the store can do that, and the command then accepts it. Only the operator knows whether the upgrade already happened.
  The list that the command prints says so.
- A tenant directory that is removed completely looks like a new tenant.
- **A host admin with the key** can sign any record and any checkpoint.
- Changes made before the first record of an upgraded store, and entries that never reached WS-10.

The storage warning stays word for word.

### The rules, and what happens without them

**Checked with a model, not with the product:** a scratch script ran random sequences of batches, catch-up lines,
checkpoints, starts, upgrades with the command and attempts to go back to an older WS-10, on two logs. It kills at any
step, lets a power cut keep any prefix of a file's unsynced writes, and loses the data of a failed fsync although later
ones succeed. **60,000 runs with all rules (191,409 starts): no start was refused that should open, and no acked entry
and no published checkpoint was lost.** Refusals that are meant are not counted: a key missing from the configuration,
`tail.sig` replaced while WS-10 runs, and an older WS-10 that ran after somebody had removed the marker. With the
marker in place, no older WS-10 got to run. Then 10,000 runs without each rule:

| | Rule | Bad runs without it |
|---|---|---|
| 1 | The ack comes after the record | 3,644 |
| 2 | The record comes after the fsync of the leaves | 2,312 |
| 3 | Two slots | 518 |
| 4 | A start writes the accepted record again | 18 |
| 5 | After a failed record: first a record of `Held`, then the cut | 94 |
| 6 | The record comes after the checkpoint line it counts | 473 |
| 7 | An uncounted line is written again before it is counted | 171 |
| 8 | A new `catchup.log`: directory fsync before the record | 137 |
| 9 | Directory fsync at a start; at a reopen | 472; 146 |
| 10 | A slot that cannot be read is an I/O error, not a torn slot | 793 |
| 11 | A whole record of an unknown key is refused, not skipped | 2,395 |
| 12 | The marker exists | 2,370 |
| 13 | The marker comes before the first record | 530 |
| 14 | A missing marker is written again only if every log fits exactly | 131 |
| 15 | The command can be run again after a crash | 666 |
| 16 | The command writes the waiting entries again | 181 |
| 17 | The command renames `tail.sig` into place | 47 |
| 18 | The open `tail.sig` is compared with its name | 243 |
| 19 | At most one batch past the record | None alone; 590 instead of 243 without rule 18 |

Rule 19 is a second line: it turns a loss into a refusal when something else went wrong. Rule 4 and rule 9 at a reopen
came out of the model; the first drafts missed them. The model has no real file system and no Windows, and it assumes
that what an older WS-10 covered with a checkpoint is on disk.

**Windows and Linux.** The slot is overwritten in place, so no directory entry and no file size changes, and a power
cut cannot bring back an older file. The design assumes that a drive writes whole sectors and leaves the other slot
alone when it loses power **[UNVERIFIED]**; if both slots are damaged, the start refuses. Windows cannot fsync a
directory (INTERFACE.md), so rules 8, 9, 13 and 17 hold there only as far as NTFS keeps its order **[UNVERIFIED]**.
Windows also refuses to replace the open `tail.sig` (tried); rule 18 matters on Linux.

### Cost, measured

Scratch scripts (not committed) on one Windows laptop (i5-8365U, NVMe SSD, NTFS, Python 3.13, `cryptography` 49, not
the pinned 51), 2026-12-23, on cfb4eb34, with the real `Sealer` and `Ed25519Signer`, without the bus. Other work ran at
the same time. Two runs of 200 batches per size; a range gives both runs. Redis hands over at most 100 messages per
read, redeliveries up to 500.

| Leaves in the batch | Batch today, median | Record (sign, write, fsync), median | Record, worst | Leaves a second, today | With the record |
|---|---|---|---|---|---|
| 1 | 9.9 to 11.6 ms | 2.7 to 2.8 ms | 19.2 ms | 79 to 95 | 61 to 74 |
| 13 | 10.9 ms | 2.7 ms | 10.5 ms | 1,111 to 1,135 | 870 to 903 |
| 100 | 15.7 to 16.6 ms | 2.9 to 3.0 ms | 13.6 ms | 5,933 to 6,006 | 4,989 to 5,008 |
| 500 | 26.1 to 27.0 ms | 2.7 to 2.8 ms | 16.6 ms | 18,206 to 18,681 | 16,316 to 16,861 |

- **Not in the table,** because the review added them: checking the new signature (0.2 ms) and comparing the file with
  its name (0.3 ms, worst 4.6), each measured alone. So about 3.5 ms per batch, and the same per checkpoint; the last
  column is slightly too high.
- **Signing is 0.2 ms of it** (median; worst 7.2 ms), the fsync is most of the rest.
- While one batch is written, the next one fills up, so a low rate has small batches and a high rate full ones. 5,000
  leaves a second is far above the 13 of Amendment 1, and above the about 200 that 100 events a second make.
- **The file must stay open.** Opening it for each record took 5 to 17 ms, depending on the run. Keeping WS-10's other
  files open too saved about 5 ms per batch of 100 (nothing at 13), more than the record costs: a possible follow-up.
- **Linux** was not run for this proposal. It was measured later, on a shared cloud machine: next section.
- **Recommendation: sign every batch.**

### Cost on Linux, measured later on a shared cloud machine

**These numbers do not size a server.** 2026-12-24, after step 3 was built, with the committed `bench_tail.py` (the real
`Sealer` and `Ed25519Signer`, no bus). The record here includes the check of the signature and the comparison of the
file with its name, which the Windows table above leaves out; the Windows figures that include them are in
`services/ws10-sealer/INTERFACE.md` (The signed tail, Cost). The two machines did not run the same test: Windows had
another commit, fewer runs and `cryptography` 49.

- **Machine:** a virtual machine (KVM, Firecracker) with 4 virtual CPUs of an Intel Xeon at 2.10 GHz (model 207) and
  16 GB of memory; Linux 6.18.44, Ubuntu 24.04; Python 3.13.18, `cryptography` 51.0.1 (the pinned one). Nothing else ran
  in it; what ran beside it on the host is not visible.
- **Disk:** a virtio disk of 256 GB. The kind of drive behind it is not visible.
- **File system: ext4 without a journal, mounted `nobarrier`.** So `fsync` hands the data to the virtual disk, but never
  asks it to empty its write cache, although it reports one (`write back`). Such an `fsync` does not show that the data
  would survive a power cut, and it is far faster than one that does.
- **A plain 4 KiB write with `fsync`** (17 runs of 1,000 at three moments of the half hour, the median of each run): in
  place, as `tail.sig` is written, 0.03 to 0.06 ms, worst 1.8 ms; appended 0.10 to 0.23 ms, worst 4.6 ms.

`python services/ws10-sealer/bench_tail.py`, ten runs: five on 23759bc9 with a million leaves, five on d44b1581 with
`--leaves 200000` (between them the sealer's code only moved a module). A range goes from the lowest to the highest median of
a run; "worst" is the worst single batch of all runs. The last column is the same benchmark with `--dir /dev/shm
--leaves 300000` (memory, five runs on 23759bc9): what is left when the disk costs nothing.

| Leaves in the batch | Batch without the record, median (worst) | Record, median (worst) | Leaves a second, without | With the record | In memory: batch, record |
|---|---|---|---|---|---|
| 1 | 0.2 to 0.6 ms (57.1) | 0.2 to 0.6 ms (36.8) | 1,539 to 5,341 | 701 to 2,398 | 0.0 to 0.1, 0.1 to 0.2 ms |
| 13 | 0.4 to 0.8 ms (7.9) | 0.3 to 0.5 ms (5.0) | 14,566 to 31,973 | 9,153 to 18,999 | 0.1 to 0.2, 0.1 to 0.2 ms |
| 100 | 1.4 to 1.8 ms (25.2) | 0.3 to 0.5 ms (10.4) | 53,155 to 68,075 | 42,087 to 54,504 | 0.7 to 0.8, 0.2 ms |
| 500 | 4.3 to 5.7 ms (11.8) | 0.3 to 0.6 ms (2.5) | 83,518 to 121,581 | 74,581 to 112,342 | 2.9 to 3.7, 0.2 ms |

- **Useless for a real server:** every time in the first columns that contains an `fsync`, and all leaves per second.
  Also the worst cases: they may come from the neighbours on the host.
- **Usable as a scale:** the record costs about 0.2 ms of computing here, whatever the size of the batch. On a server its
  one `fsync` comes on top, so measure that first **[estimate: about 0.2 ms plus one 4 KiB `fsync` of that disk]**.
- The second five runs were slower than the first five (100 leaves: 1.6 to 1.8 ms instead of 1.4 to 1.6). Both commits
  run in turn, three times each, gave the same times, so this is the machine and not the code.
- The start of a log of a million leaves with 10,000 waiting took 0.08 to 0.10 s, and 0.08 to 0.11 s with half a batch
  behind the record (five runs, files still in the page cache). Starts of smaller logs: `docs/guides/sizing.md`, Sealing.
- **Not proven:** the cost on a disk that empties its cache, on a file system with a journal, on an idle machine of one's
  own, and a start after a reboot, when nothing is in the page cache.

The plain write was measured with this script (the first argument is a directory on the disk). One pass prints seven runs
for each of the two ways of writing. The 17 runs above are three passes; of the second, only the first three runs of
each way were kept:

```python
import os, statistics, sys, tempfile, time
buf = os.urandom(4096)
for mode in ("in place", "append"):
    for run in range(7):
        with tempfile.TemporaryDirectory(dir=sys.argv[1]) as d:
            fd = os.open(os.path.join(d, "f"), os.O_RDWR | os.O_CREAT)
            os.pwrite(fd, bytes(8192), 0); os.fsync(fd)
            ms = []
            for i in range(1000):
                t = time.perf_counter()
                os.pwrite(fd, buf, (i % 2) * 4096 if mode == "in place" else 8192 + i * 4096)
                os.fsync(fd)
                ms.append((time.perf_counter() - t) * 1000)
            os.close(fd)
        print(mode, statistics.median(ms), max(ms))
```

### Effect on the rest

- **Packages, `fengarde-verify`, bus messages, signed checkpoints:** none.
- **WS-3's reader:** none. It opens a tenant's directory by name, so it never sees the marker; it does not open
  `tail.sig`, ignores the new `local` key, and `pending` means what it did.
- **`Held`:** stays. A running WS-10 trusts its memory more than the record. After a refused reopen, the record on disk
  now makes a later start refuse as well, also when `HALT` could not be written.
- **Deferred verify:** unchanged; nothing is signed as a checkpoint before it passes. Records are signed before it: the
  start has compared the tree with a signed root, and each new record adds only what this process appended.
- **Backups:** a copy made while WS-10 runs can mix moments; a start then refuses it or cuts its last entries. Copy a
  snapshot, or stop WS-10. The copy must include the marker.
- **Amendment 2:** both add keys to `local`; its step 2 extends the list that `tail` starts. Its steps 4 and 5 build on
  the start above; the switching checkpoint is a line like any other and gets its record. A map update computed outside
  the lock (step 6) keeps the rule that a checkpoint never covers more than the record. It deletes only map files, so
  it never touches `tail.sig`.

### Options compared

| | Per batch | Why not |
|---|---|---|
| **1. Ed25519 record, two slots, every batch (recommended)** | about 3.5 ms | - |
| 2. A keyed MAC instead of the signature | 0.05 instead of 0.4 ms (sign and check), the same fsync | Saves a tenth and needs a second secret; the record can no longer be checked with the public key |
| 3. Sign at most every n ms and hold the acks back | Fewer fsyncs at a high rate | Batches already fill up by themselves. Every receipt waits up to n ms longer |
| 4. Write the record as a line of `inputs.log` | No extra fsync | The file is never pruned and would grow with every batch; WS-3 and the compaction read it; after a crash the leaves have to be rebuilt from it |
| 5. Replace the file each time (new file, then rename) | 7 to 8 ms, on Linux a directory fsync on top | Leaves no older record, but on Windows a power cut can bring one back **after** the ack |
| 6. A real checkpoint for every batch | About 0.5 ms per document for the map update, so 50 ms at 100 **[estimate from Amendment 1]** | Too slow, and a line, path copies and a bus message per batch |
| 7. A marker in the signed checkpoint, so that old stores need no command | - | A new checkpoint scheme: every `fengarde-verify` would have to be upgraded. An unsigned marker can be removed |

### Test plan

A killed process keeps its page cache, so killing alone cannot make a test of the order rules fail. Step 3 therefore
commits a **fault layer**: every write, cut, fsync, rename and directory fsync of WS-10's store goes through one small
object, and the tests replace it with one that keeps "what the process sees" and "what is on disk" apart. It can stop
at any call, drop the unsynced writes like a power cut, and fail an fsync whose data is lost while later ones succeed.

| Test | How |
|---|---|
| Crash at each step | The product's own code on the fault layer: kill and power cut at every call of a batch, a catch-up, a checkpoint, a reopen, a creation, a start and the command; the record cut at every byte. The next start opens, every acked leaf is there with its input, every published checkpoint too, redelivery gives each leaf once |
| Failed writes | An error at each write and fsync, and again during the reopen, then a crash. No start is refused that should open. A failed record does not cut the files first |
| Random runs | The model's sequences against the product, with a fixed seed, about 30 s in the gate |
| Every row of the tables in Parts 1 and 3 | Both opens (fast and full), with and without a checkpoint, with catch-up lines and with a gap. A refused log is byte for byte as before |
| Tampering while stopped | A changed, removed, added, reordered leaf with its line; a line turned into a gap and back; a changed `#from`; a record from another tenant, another store or an unknown key; both slots damaged; two records with one `seq`; a link or a wrong size in place of `tail.sig`; the newest checkpoint line removed, or replaced by a copy of an older one. Refused each time |
| Past the record | 500 and 501 leaves, 1,000 and 1,001 catch-up lines, one and two checkpoint lines, a line without `tail: 1` |
| Not a checkpoint | A record's signature in a checkpoint line, a bus message and a package, and a checkpoint's in a record: refused each time |
| First message | Files placed before the start and while WS-10 runs, with and without a valid record; a creation that failed halfway is finished |
| `tail.sig` replaced while WS-10 runs | On Linux: `HALT`, exit 3, no ack |
| Command | A store written by cfb4eb34: refused, listed, accepted, sealed; stopped at every call and run again; refused with a `tail.sig` in any log, with a `tail: 1` line, with `HALT` and with `ready`; `--tenant` for each reason a start refuses |
| Going back | An older WS-10 (cfb4eb34, from git) refuses the store right after the marker, before any record; with the marker removed by hand it refuses at a `tail: 1` line, and what it appended otherwise is refused by the new version, not cut |
| Known limits, pinned | An earlier state with its record opens. The last batch, with the newest slot damaged, is set aside. The pinned test of today (checkpoint and leaves removed) becomes a refusal |
| Every check is needed | One source mutation for each rule 1 to 19, and for each check: signature, tag, tenant, store, field list, root, size, each of the three numbers, checkpoint count, last checkpoint, not older than the checkpoint, equal `seq`, missing record, first message. A test must fail for each |

**Pass criteria.** Step 3 names the machine, the drive and the file system with the numbers. All of the above on Linux
(ext4) in the gate, the file tests also on Windows; packages exported before the change verify after it, and
`fengarde-verify` is not touched; 1,000 batches of 100 on an idle machine: record at most 5 ms median and 50 ms worst;
the start of a log of a million leaves with 10,000 waiting takes at most 2 s, also after a kill in the middle of a
batch (not after a power cut that shortened `nodes.bin`).

### As built: where the text above was open or wrong

Steps 2 and 3 (PR #363) and their security review found these points. Where this list and the text above differ, the list
counts.

1. **A difference below the last checkpoint** (Part 3, "a difference inside") is not read by a fast open. The full verify
   that follows finds it before a checkpoint is signed: `HALT`, exit 3. That includes a copied checkpoint line. The
   replay of the map alone does not notice every copy, so two lines in a row that sign the same are refused. WS-10 never
   writes them, and any other copy goes back in size, time or catch-up position.
2. **No marker:** a log without a record does not fit, even without entries. The start is refused.
3. **No `tenant` file, but a `tail.sig`:** the tenant is taken from the record, which is then checked. Only where no file
   has an entry. With entries and no `tenant` file the start is refused.
4. **The uncounted checkpoint line:** a newline anywhere but at the end, or more than 64 KiB, is refused. A counted last
   line without its newline is refused.
5. **A signer that raises** counts as a failed record: the log is poisoned and reopened. The reopen signs too, so it is
   retried until the signer works; each retry reads the log in full.
6. **Every open writes the last checkpoint line again** (step 1). Kept, but redundant once a record counts the line: the
   line was fsynced before the record was written.
7. **The fault layer is not one small object** in the product. It takes the place of `open`, `os.fsync` and the other
   calls in the modules that write the store, so the product was not changed for it. A write of these modules that goes
   past those calls fails the tests (not watched: the `published` hint and the store lock).
8. **The store's own directory is assumed durable:** WS-10 does not fsync its parent. A directory that WS-10 creates
   itself can be lost in a power cut soon after. In Compose it is a volume's mount point.
9. **`--tenant` in a store that has only `tail: 1` lines,** and neither marker nor records, writes a record but no marker;
   the next start decides. Other logs without a record need `--tenant` too.
10. **Hard links** to `tail.sig` are not refused; symbolic links are.

Added after the review:

- **"Never acknowledged"** ("In short") is true after a crash. After an older `tail.sig` was put back (Part 5, the last
  batch), what lies past it may have been acknowledged. The messages therefore say "not covered by the tail record".
- **The command's list** (Part 4) also names everything that `--yes` would cut, move or write again, in the same words.
- **What `--yes` accepts, the next start opens** (Part 4, step 2). Without a record nothing says how long the files must
  be. The command therefore goes on to the full open, which refuses, when `inputs.log` or `catchup.log` is shorter than
  the last checkpoint says, or when the last checkpoint line does not follow the one before it. What lies below the last
  checkpoint stays with the full verify after the start. Reading it in the command too would cost that verify again:
  28 s instead of 0.07 s for 50,000 documents under 100 checkpoints (one laptop, under load).
- **`checkpoints.jsonl` is checked for its size** before a line is written, like the other files. What somebody else
  added or cut while WS-10 runs is noticed before the next checkpoint is written or published. An older line changed
  without changing the size is not: the next full verify finds it.
- **Open files:** each open log keeps `tail.sig` open. Compose sets the limit, and a start with too many logs is refused
  with the reason (`INTERFACE.md`, Capacity).

### Steps, each its own PR and mergeable alone

| Step | Scope | Size |
|---|---|---|
| 1 | Rules for WS-10's error handling that this amendment builds on. No format change. An I/O error stays one, at every open and reopen, and is retried; a missing file stays a verdict. The `tenant` file is written under another name and renamed. A creation that failed halfway can be repeated: "already there" means a leaf or a checkpoint. A tenant's first message may only create a log (a retried reopen is not one). `durable_size` is derived from `held`. Every open and reopen writes the last checkpoint line again, byte for byte, and fsyncs it | S |
| 2 | The record as a pure module, not used yet: fields, signed bytes, the slot format, the four slot states, choosing the newer one, all as in Part 1, with tests | S |
| 3 | Parts 2 to 4: writing the record, both opens, the reopen, the marker, the command, `tail: 1`, metrics, the fault layer, all tests, `INTERFACE.md`, the upgrade notes, the measured numbers. `TenantLog` gets the signer (today it has only `verify`) and closes `tail.sig` with the log. **Security review.** In one PR: writing without checking protects nothing | L |

All three come before the release and before step 2 of Amendment 2.

### What stays out, each with its path to yes

| Item | Path to yes |
|---|---|
| An earlier state put back with its record; a store made to look never upgraded | A copy of the newest record on another volume (a setting, small) notices both as long as only one of the two is changed. Against a host admin: WP-6, WP-7. All designed in Amendment 4 |
| Entries lost that way, listed | A command that compares WS-3's receipts with the log's size (Amendment 4, A6) |
| A fast start after a power cut that shortened `nodes.bin` | Fsync it before each checkpoint line and compute the rest from the leaves; measure first |
| Host admin, compromised WS-10 | WP-6, WP-7 (unchanged) |

### Owner question and answer (2026-12-23)

The owner chose option (a), the recommendation. The question as it was asked:

**What should happen at the first start after the upgrade, when an existing store has no record yet?** No tagged
release runs WS-10 (v0.13.0 holds only its library), so this concerns installations from `main`.

- (a) *Refuse, until the operator runs one command.* It shows how many entries wait and accepts them once. A record
  missing later always means that something is wrong.
- (b) *Accept by itself, with an error in the log.* No work at the upgrade. But whoever removes the record then gets
  the same treatment: the gap stays open for anyone who can write to the store.
- (c) *Start over:* move old stores aside. Nothing unsigned is accepted, but the documents sealed so far lose their
  proofs for new packages.

Recommendation: (a). Consequence: after the upgrade sealing stands still until somebody runs the command. New documents
wait on the bus and are sealed afterwards. The upgrade notes have to say it at the top.

## Amendment 4: copies of the newest state outside the store (proposed 2026-12-23)

**Status:** proposed; nothing is built and no claim changes. Revised the same day after an independent review. The
owner has answered five questions (at the end); none is open. The fifth replaces parts of decisions 2 and 3. Checked
again on 2026-12-24 against PR #363 as merged; code facts are for 59d385af.

### In short

- **Part A, the second copy, off by default.** WS-10 writes each tail record a second time, byte for byte, into a
  directory on another volume, before the receipts and the ack. At a start, the record that says more counts, and the
  other one must be an earlier state of the same log. So an earlier state put back into the store no longer opens.
- **A copy that fails does not stop sealing.** WS-10 goes on and says so. A start without a readable copy is refused as
  "not available", which says nothing about the log.
- **Part B, outside the host, off by default.** A separate process, the **courier**, sends signed checkpoints to an
  object-lock bucket and one hash an hour to a timestamp service or Rekor. It does not hold the sealing key.
- **At the same time?** Part A and the bucket: yes. The timestamp service, Rekor and a run against a real bucket each
  need something only the owner can choose (Part C). The next release waits for Part A only.
- **Not stopped:** someone who changes both places, and by Part A alone a host admin. Part B makes a rewrite by the
  host admin visible to whoever checks the bucket or the timestamp from elsewhere, from the first copy on.

### Threat model (changes only)

| Actor | After Amendment 3 | With Part A, copy up to date | With Part B |
|---|---|---|---|
| Writer on the store, not on the copy: puts back an earlier state, removes the last batch, a tenant or everything, or makes the store look never upgraded | Opens, or looks like a new tenant or store | Start refused | - |
| The same, and WS-10 ran on the changed store without the copy | Opens | Refused as soon as the copy is back | - |
| `tail.sig` alone damaged, removed or put back | Refused, or the last batch is set aside | Opens with the copy's record if the files hold exactly what it says; otherwise refused | - |
| Writer on the copy only | - | Can make the next start refuse. Cannot change what the log holds | - |
| Writer on both | Opens | **Not stopped** | Visible outside |
| Host admin, with the key | Anything | **Not stopped** | Cannot change what is already outside; a second history shows. Can stop sending |
| Whoever runs the bucket or the timestamp service | - | - | Sees what B3 lists; can refuse service |

### Part A: the second copy

#### A1. The setting, and what is written

`SEAL_COPY_DIR` names a directory on another volume. Empty (the default): nothing changes, and nobody is protected by
this part. The directory must be neither the store, nor inside it, nor around it; otherwise the start is refused.

| File | Content |
|---|---|
| `<copy>/<tenant directory>/tail.sig` | The format of Amendment 3: 8,192 bytes, two slots. A slot gets **the same bytes** as in the store: no second signature, no second format |
| `copy.mark`, in the copy and in the store | One fixed line, `fengarde.seal.copy.v1`. In the copy it tells the copy from an unmounted directory. In the store it says that there is a copy, so a start without the setting is noticed; there only the name counts |

**One way to put a record into a file,** for both places:

- the newest record there is the same: write it again into its own slot, and fsync;
- the newest one there has a lower `seq`: write into the other slot, and fsync;
- otherwise, or without a file or a whole record: create the file again with this record, as in Amendment 3 (another
  name, fsync, rename, fsync of the directory).

The third case is needed because `seq` says nothing about the order between the two places: `--accept-unsigned
--tenant` starts it at 1 again (`log_store.py:685`). Inside one file it does, because a record only ever joins one with
a lower `seq`.

The marks are not signed. They guard against mistakes; what counts against an attacker are the records. They hold no
store id, on purpose: whoever can write to the store could change it there, and so turn "entries are missing" into "not
available". The copy of another store is told by its records: another key, other tenants, or another history. An older
WS-10 lists the store's mark as a skipped entry and goes on (`sealer.py:148`).

#### A2. When it is written

After Amendment 3's step 3 (`log_store.py:631`) the record goes to a writer thread, which keeps the newest one per
tenant. That holds for every record: of a batch, a catch-up, a checkpoint, a first message, and the new one that a
reopen writes. **Nothing goes to the bus before the copy has it:** receipts, acks and checkpoint messages wait for it,
outside the service lock (receipts already go out there, `service.py:487`).

**What does not wait:** WS-3 reads the last line of `checkpoints.jsonl` directly from the store
(`services/shared/seal_tiles.py:291`), and that line is on disk before any record counts it. So a package can name a
checkpoint that the copy does not have yet: for some milliseconds, or for as long as the tenant is `behind`. The
package is complete and verifies. The courier sends only lines that a valid tail record counts (B1).

**Cost:** one more write and fsync per batch. 2.5 ms in the median, 4.8 at worst **[measured on one laptop: 2 x 500
records, both directories on one NVMe SSD, through a thread]**, on top of about 20 ms for a batch of 100 (Amendment 3).
A slower drive costs its own fsync time **[UNVERIFIED]**. Writing after the ack, every few seconds or with each
checkpoint would save little and leave acknowledged entries that are in no copy.

**A copy that is slow, full, read-only or gone.** The state is kept **per tenant**, `ok` or `behind`:

- A batch waits at most 2 s. Then, or at an error, its tenant is `behind`: receipts and acks go on without waiting.
  While one call of the thread hangs for longer than 2 s, no tenant waits. So a dead copy costs one wait, not one per
  batch.
- The thread tries the tenants that are `behind` again every 5 s. A tenant is `ok` when the copy has its newest record.
- After each write the thread compares the open file with its name. When it opens a file (the first time, or again
  after an error), `copy.mark` must be there, and a record in the file must be an earlier state of the open log, as at
  a start (A3). It need not be one that this process wrote: an older copy that comes back is brought up to date.
  Otherwise the file is left alone, only this tenant stays `behind`, and the next start says what is wrong.

**Open files.** As in the store, each tenant's file in the copy stays open, so WS-10 needs two per tenant. The check
that #363 added (`tail_file.py:46`) has to count them twice, and the overlay sets `nofile` to 32,768: 10,000 tenants
need 20,064, and the base file allows 16,384. To open the file anew for each record would cost about 2.7 ms more per
record **[measured on the laptop above: 3 x 300 records]**; not measured on Linux.

Entries acknowledged while `behind` have no second copy: they can be removed as today, until the tenant is `ok` again.
Everything of Amendment 3 still holds for them, which is more than a document waiting on the bus has.

Shown: `/health` stays 200 and gains `copy: off | ok | behind` (`behind` if one tenant is) and the number of tenants
behind. Something that restarts "unhealthy" services would otherwise turn a failed copy into a stopped sealer.
`/metrics`: `copy_behind_tenants`, `copy_behind_s`, `copy_errors`, `copy_repairs`, `copy_same_device`. An error in the
log at the change and every hour, and one line when it ends.

#### A3. What a start does

A start that is refused because of the copy exits with 2. After `refusing to start:` its message begins with one of
these:

- **`copy not available`:** nothing was compared, so this **says nothing about the log**. Nothing was changed. Mount
  the copy and start again.
- **`the log does not hold what its copy says`:** a verdict. The refused log and its file in the copy are not changed.

**First: is the copy there?** WS-10 reads all of it before it opens a log (8 KB per tenant).

| | `SEAL_COPY_DIR` | `copy.mark` in the store | The directory | Start |
|---|---|---|---|---|
| 1 | Empty | None | - | As in Amendment 3, without a copy |
| 2 | Empty | There | - | Not available: this store has a copy, but the setting is gone |
| 3 | Set | Any | Missing, an I/O error (on `copy.mark` or on any other file in it), or no answer in 30 s | Not available |
| 4 | Set | Any | Can be read, but has no `copy.mark`, or one with another content | Not available: not mounted, or never set up. **A start never sets a copy up** |
| 5 | Set | Any | Can be read, with `copy.mark` | Go on with the marker |

**Then: the marker of Amendment 3.** Today `_check_marker` (`sealer.py:162`) runs before the logs are opened. Without a
marker it refuses logs that have no `tail.sig`, and it writes `ready` itself. With a copy it only reads the marker:

| | Marker | Start |
|---|---|---|
| 6 | `ready` | Each log by the next table |
| 7 | Missing | The same, but every log must hold **exactly** what the record that counts says, as in Amendment 3: an older WS-10 may have run. A new store is this case too. `ready` is written when every log has passed |
| 8 | `accepting`, or anything else | Refused, as in Amendment 3 |

**Then each log** that has a directory in the store or in the copy. S is the newest whole record in the store, C the
newest in the copy, each by `seq` inside its file; "none" means no file, or no whole record in it. A record **says at
least as much** as another if none of its five numbers is smaller (`size`, `inputs_bytes`, `catchup_bytes`, `last_gap`,
`checkpoints`).

| | S | C | What counts |
|---|---|---|---|
| 9 | A whole record in either file fails a check of Amendment 3 (signature, key, tenant, store, two with one `seq`), or a `tail.sig` is not a regular file of its size | (either) | Nothing: **refused**. For an unknown key in the copy the message names two causes: the copy of another store is mounted, or a retired key is missing from the configuration |
| 10 | None | None | Nothing: Amendment 3's rows for a log without a record. Only in the copy: without `tail.sig`, ignored; with one but no whole record, refused |
| 11 | Whole | None | S. The tenant was new while the copy failed, or the copy is damaged; logged |
| 12 | Whole | Whole, and S says at least as much | S |
| 13 | None, or whole and C says more | Whole | C |
| 14 | Whole | Whole, and each says more than the other in some number | Nothing: **refused** |

- **S counts:** Amendment 3's table decides, and C, if there is one, must be an earlier state of this log. A crash
  between the two writes leaves this, and a copy that was `behind`. The log line says by how many leaves.
- **C counts:** no crash leaves this, because the store is written first. The store's record was damaged, removed or
  put back. The files must hold **exactly** what C says, and S, if there is one, must be an earlier state. More in the
  files could be entries that were acknowledged while the copy was `behind`, so they are not set aside: the start is
  refused.
- **Anything else is refused:** acknowledged entries are missing, an earlier state was put back and WS-10 ran on it, or
  the copy is from another history. A tenant that is only in the copy needs no row of its own: C counts, and the
  missing files hold exactly what it says only if it is the record of an empty log. So a store whose volume is not
  mounted is refused too; today's WS-10 begins a new one.
- **As without a copy,** a fast open does not read what lies below the last checkpoint. A change there is found by the
  full verify that follows (`HALT`, exit 3), before a checkpoint is signed.

**An earlier state of this log** means: a consistency proof (RFC 9162) leads from the smaller root to the larger one
(an empty log is an earlier state of every log), and the checkpoint line that the smaller record calls the last has
that hash. The proof is read from `nodes.bin` and checked against two signed roots, so a changed `nodes.bin` cannot
fake one. If it fails, the full open runs: it reads every leaf, so it computes the root at the smaller size itself.
Only then is it a verdict.

**For a log that opens,** Amendment 3's steps follow; its step 2 puts the record that counts into the store. Then:
fsync the copy's directories, and put the same record into the copy. If that fails, the tenant is `behind` and the
start goes on, because the comparison is done. When every log has passed, `copy.mark` is written into the store if it
is not there.

**A refused start is urgent for the whole pipeline.** What is on the bus is not lost: entries that a consumer has not
acknowledged are never trimmed (`bus.py:708`). But Redis therefore grows for as long as sealing stands still. At a
memory limit (homelab: 768 MB, `noeviction`) it refuses every write that needs memory, and then **the whole pipeline
stops**: new events wait in the collector's spool if there is one, get a 503, or are dropped (`docs/guides/homelab.md`,
Redis memory cap). The base compose file sets no limit; there Redis grows until the host runs out of memory. How long
that takes was not measured. The operator's page has to say this first.

#### A4. Commands, and the operator's steps

All run with the service stopped, take the store lock, list first, and change something only with `--yes`. After a
crash the same command is run again.

| Command | What it does | It refuses |
|---|---|---|
| `main.py --copy set-up` | Compares as a start does, puts each log's record into the copy, then writes `copy.mark` there, then in the store. **It also replaces a copy that is lost for good,** in a new directory. For a directory without `copy.mark` the list always asks: did this store have a copy before? What it held cannot be compared here, so go on only if there was none or it is lost | If a log fails A3 |
| `main.py --copy stop` | Removes `copy.mark` from the store and leaves the copy as it is. If the copy cannot be read, it says that nothing was compared | If the copy can be read and a log fails A3 |
| `main.py --accept-unsigned --tenant ID --yes --copy-size N` | The only command past a **verdict**, for one tenant. What the files hold now gets a new record as in Amendment 3, also if S alone would open; **then** the copy's file is renamed to `tail.sig.refused-<ns>`. In the other order, a crash in between can leave an old S that cuts entries the copy knew. A tenant without files only loses its file in the copy | Without the right N: the `size` in the copy's record, as the list prints it (0 if the copy has no record for this tenant, or one that fails a check). With an unknown key it refuses any N: correct the mount or the configuration, or run `set-up` in a new directory |

With the setting, `--accept-unsigned` without `--tenant` looks into the copy too, and refuses if a record is there. The
lists name each step in advance, as #363 does (`with --yes: ...`, then `done: ...`).

- **Turn it on for an existing store:** make the directory on another drive, owned by uid 10001, mode 0700. Add the
  overlay `infra/docker-compose.seal-copy.yml` with `SEAL_COPY_HOST_DIR=<that directory>`: it mounts it into
  `ws10-sealer` only, and is written so that Compose stops if the variable is empty or the directory does not exist.
  Stop WS-10, run `--copy set-up`, read the list, run it with `--yes`, start, and check that `/health` says `copy: ok`.
- **Upgrade a store from before the signed tail:** `--accept-unsigned` first (top of `INTERFACE.md`), then `--copy
  set-up`. Without records there is nothing to copy, so `set-up` refuses such a store and names the first command. An
  image from before #363 does not know `--copy` either: it ignores it and starts as the service.
- **A log that `--accept-unsigned` itself refuses** ("the files of this log do not fit together"): `INTERFACE.md` says
  to put the original files back, or to move the log's directory out of the store and keep it. After the move WS-10
  starts with a new, empty log today. With a copy it does not, because the copy still says what is missing. Run the
  command with `--tenant` and `--copy-size` for that tenant; it only sets the file in the copy aside.
- **Move the copy:** stop WS-10, copy the whole directory, change the mount, start. If an old copy turns up later, a
  start compares it like any other.
- **Restore a backup of the store:** leave the copy alone. The start refuses and names, per tenant, how many leaves are
  missing. That is right: they are missing. List them (A6), then accept each tenant. The log goes on from the older
  state and gives those leaf numbers a second time; WS-3 keeps both receipts. **Never put the copy into the same backup
  job:** restoring both together looks like an earlier state of both.
- **Go back:** stop WS-10, `--copy stop --yes`, remove the overlay, start.

#### A5. What it stops, and what it does not

It stops the first two rows of the threat model, repairs most of the third, and catches mistakes: an old backup
restored, a volume swapped or not mounted. It does **not** stop:

- a change to both places to matching earlier states, **a host admin** first of all: in Compose, root on the host
  writes to every volume;
- the removal of entries acknowledged while the copy was `behind`. A newest slot damaged in that time costs the last
  batch, as in Amendment 3 (Part 5), with a line in the log;
- **a command that is run on a changed store.** Three accept what is there without a copy to compare with: `--copy
  set-up` in an empty directory, `--copy stop` while the copy cannot be read, and `--accept-unsigned --tenant`. So the
  answer to "not available" is to mount the copy, and the message does not print a command. Whoever can write only to
  the store cannot cause that message while the setting is there: it depends on the setting, the mount and the copy;
- a start without the setting on a store whose `copy.mark` was removed. `/health` then says `copy: off`;
- an **older** copy, mounted with a store put back to the same or any later state: what was removed since then does not
  show;
- two WS-10 processes on two copies of one store that share a second copy. The next start refuses one of them.

**The same disk.** If both directories are on one file system (the same `st_dev`), WS-10 warns, sets
`copy_same_device`, and goes on, because even that catches a restore of only one of them. Two different numbers prove
nothing: two partitions, a virtual disk or a network share can sit on one drive. So the list of `--copy set-up` asks
the operator: is it another drive or machine, who can write there, and does one job restore both?

#### A6. The command that lists lost entries

`services/ws3-indexer/seal_lost.py --tenant ID [--upto SIZE ROOT]` runs in WS-3's container, because WS-10 has no
OpenSearch access (Decision 1). It reads the log through the read-only mount and the receipts from `seal-receipts-*`,
newest first (`find_receipts_below`, as the catch-up does). It lists each receipt whose leaf the log does not hold,
past its end or with another leaf at that number: leaf number, document type, document id, hash.

- **With `--upto`,** the part below SIZE can be proven. The refusal of A3 prints SIZE and ROOT from the copy's signed
  record. A receipt has every field of a leaf input (`shared.sealing.doc_leaf_input`), so the command rebuilds the
  missing leaves, adds them to the tree and compares the root. Equal: **the list is complete and unchanged for the
  leaves below SIZE,** whoever can write to OpenSearch. For each number it takes the receipt that the log does not hold,
  otherwise the log's own leaf: a log that went on after it was put back has two receipts for a number, its own and the
  lost one. Not equal, a number with neither, or two *different* receipts that the log does not hold, ignoring
  `tree_size` (WS-3 can store the same receipt on two days): it lists what it has as "not proven".
- **Receipts from SIZE on** belong to entries acknowledged after the copy's last record. No signature covers them, so
  they are listed apart, always as "not proven". Without `--upto` nothing is proven.
- **Whoever writes to OpenSearch,** or to a bus without a password, can delete, change or invent receipts. That can make
  the proof fail or an unproven list wrong. It cannot make a wrong list pass.
- **Limits:** receipts are kept 400 days (`ism-seal-400d.json`); one still on the bus is missing, so let WS-3 catch up
  first; it lists leaves, not checkpoints, and repairs nothing.
- **Exit:** 0 nothing missing, 3 something missing, 2 could not read. What is proven is in the output. With `--upto`, 0
  only if the log itself has ROOT at SIZE and no later receipt is missing. A number that has neither a leaf nor a
  receipt counts as missing: 3. If there is no receipt at all and no leaf is known to be missing: 2. 3 wins. A log whose
  directory is gone is an empty log, not an error.

#### A7. The rules, checked with a model

A scratch model (not committed, not the product) of two logs in two places: batches, failed writes and fsyncs, kills
and power cuts at every step, a copy that is unmounted, read-only or exchanged for an older one, damaged slots, all
commands of A4 with crashes in between, and eight kinds of change to the store alone, its marks included. The first
version of this model had neither `--accept-unsigned` nor an exchanged copy, so it missed that `seq` starts again.
**100,000 runs with all rules (991,567 starts): no honest start got a wrong verdict, no acknowledged entry was cut that
the copy had, no change to the store alone made the copy "not available", and no start opened a log that lacked
something the copy had.** 49,309 of them changed a store with a copy: 36,270 were refused, and in the other 13,039
nothing the copy had was missing (the state put back was the newest one, for example). Then 12,000 runs without each
rule:

| | Rule | Bad runs without it |
|---|---|---|
| 1 | The store's record first, then the copy's | 139 |
| 2 | Receipt and ack wait for the copy, unless the tenant is `behind` | 10,189 (the promise itself) |
| 3 | Two slots in the copy | 7 |
| 4 | The copy's directories are fsynced when its files are opened | 0, and 3 in 40,000 |
| 5 | What the records say decides which counts, not `seq` | 72 |
| 6 | The other record must be an earlier state of this log | 243 |
| 7 | A file whose newest `seq` is not lower is created again | 8 |
| 8 | If the copy's record counts, the files must hold exactly that | 176 |
| 9 | A start writes the copy's record again | 21 |
| 10 | Only the command sets a copy up | 3,463 |
| 11 | A copy file opened while running needs `copy.mark` | 2,436 |
| 12 | A copy file opened while running must hold an earlier state | 1 |
| 13 | The command accepts what the files hold: the store first, then the copy | 6 |

Rule 13 came out of the model. Amendment 3's own limit also showed (the newest slot damaged and no copy that has it):
the last batch was lost in 13,045 of these cases, as Part 5 there says. **Not in the model:** a slow copy, checkpoint
lines, catch-up lines, the consistency proof (a prefix comparison stands for it), a typed N that is wrong, and Windows.
A small script checks A3's tables: every combination of setting, marks, directory, marker and records fits exactly one
row.

#### A8. Tests

The fault layer (`fault_disk.py`) works by path, so a second directory needs no change. But it knows the modules by
name: each new module that writes has to be in `STORE_MODULES` and in the list of patched `open` calls, otherwise its
writes are counted nowhere, and no test notices. New in it: a directory that disappears, turns read-only, returns errors
or hangs. The tests run the writer inside the calling thread, so that "stop at every call" stays repeatable; one test
uses the real thread.

| Test | How |
|---|---|
| Rows 1 to 14 of A3, and both cases below them | Fast and full open; a refused log and its file in the copy are byte for byte as before; every combination fits one row |
| A crash or an error at every call | Of a batch, a checkpoint, a first message, a reopen, a start and each command, in both places, with kill and power cut. Every acknowledged leaf is there; no honest case gets a verdict |
| The copy fails while running | Full, read-only, error, unmounted, hanging, exchanged for an older one: one wait of at most 2 s, then acks go on, `behind` shows, and after the repair every file is up to date. One file that is left alone keeps only its tenant `behind` |
| `seq` starts again | Accepted without the copy, then the copy is back, with a lower, equal and higher `seq` |
| The store changed while stopped | Each kind in the threat model, for one tenant and all, marks and marker included; also after WS-10 ran without the copy. A forged `nodes.bin` does not help. Never "not available" |
| Known limits, pinned | Both places put back: opens. Entries from `behind` removed: opens |
| The list | Proven below SIZE, receipts from SIZE on apart, a receipt removed, changed, added, two for one number, a log that went on after it was put back |
| Every check is needed | A source mutation for each rule 1 to 13, and for: the proof, the numbers, the last checkpoint line, signature, tenant, store, the 2 s and 30 s limits, a wrong N, `--accept-unsigned` looking into the copy. A test must fail for each |

**Pass criteria:** all of it on Linux (ext4) in the gate, the file tests also on Windows; the random runs of the model
against the product, about 30 s; on an idle machine at most 5 ms more per batch of 100 in the median with the copy on a
second directory of the same NVMe drive; and the numbers for one drive of another kind, whatever they are.

### Part B: proof outside the host

#### B1. The courier

A host admin can change the store, the copy, the code and the clock, so a check that WS-10 makes itself proves nothing
against him. What counts is something he cannot take back, checked by somebody else on another machine.

Sending needs network clients and credentials, and they do not belong next to the sealing key (Decision 1). So a second
container, `ws10-courier`, with its own image and in an opt-in overlay, does it. It reads the store read-only, as WS-3
does, checks signatures with the public key, and writes only to its own volume `seal-outside`. It has no Redis and no
OpenSearch, and WS-10 does not change for it.

- **It sends only checkpoint lines that the newest valid record in `tail.sig` counts.** An uncounted line can still be
  cut after a crash, and what is outside cannot be taken back.
- **Keys:** it never holds the key that signs checkpoints and tail records. For Rekor it needs a key of its own, which
  signs nothing but the hourly hash. Whoever steals that one can add entries to Rekor, not checkpoints.
- **From Part A it takes** the test "earlier state of this log" as one shared function, the states `ok` and `behind`,
  and the rule that an outage never stops sealing. It does not need the second copy to be set up.

#### B2. What goes out, how often, and how it is checked

| | D: object lock (first half of WP-6) | B: timestamp, RFC 3161 (WP-7) | C: Rekor (WP-7) |
|---|---|---|---|
| Setting | `FENGARDE_SEAL_OBJECT_URL` and a credentials file | `FENGARDE_SEAL_TSA_URL` | `FENGARDE_SEAL_REKOR=1` |
| Sent | Every checkpoint as WS-10 publishes it (`service.py:194`): signature, root, previous size, consistency proof | The hash of an **anchor** | The same hash, signed with the courier's own key |
| How often | As they are cut, at most about 1,440 a day and tenant | Once an hour for the whole deployment (answer 3 below) | The same |
| Kept | In the bucket, locked in governance mode; proposal 400 days, like the receipts. The name has the size and the SHA-256, so a second checkpoint of one size gets its own object | The token, in `seal-outside`, and in the bucket if there is one | The log entry, likewise |
| Checked with | `fengarde-verify --outside DIR`: DIR is what the **auditor** downloaded with his own access, all versions and the bucket's own list included | `fengarde-verify --outside-proof FILE --tsa-cert FILE`, offline | `fengarde-verify --outside-proof FILE`, offline from the entry's own proof **[UNVERIFIED]** |
| Proves | This history was there, and nothing before it was changed | The checkpoints in the anchor existed at that time at the latest, by a clock the operator does not control | The same, and anyone can see it |
| Against | The host admin, if he cannot delete in the bucket | The host admin; not a timestamp service that helps him | The host admin; not whoever runs Rekor |

**An anchor** is one line in `anchors.jsonl` on `seal-outside`: a list of (tenant directory, hash of the tenant's
newest counted checkpoint line), the RFC 9162 root over that list, and the token or entry. The service gets that root.
The line is written only when the answer is there, so **every anchor in the file has a time from outside.** If the
service does not answer, there is no anchor, and the next hour tries again with the newest state: later checkpoints
include the earlier ones, so only the time gets later. That is why the anchors need no chain between them. The price of
an hour: a history can be rewritten up to the last timestamp. The bucket gets every checkpoint, so there it is about a
minute.

**The proof file.** WS-3, which reads `seal-outside` read-only, gives it out on request for a package: the first anchor
that covers the package's checkpoint (or the newest one, if none does yet), the tenant's path in it, the checkpoint
line it names, the consistency proof between the two checkpoints, and the token or entry. It holds everything the check
needs. The verifier prints how many blocks are covered by a time, which time, and how many are newer. Without the file
it says so and does not fail, as decided. It is a second file next to the package, not a part of it (answer 5).

**With `--outside`** the verifier fails if a checkpoint in DIR contradicts the package (the same size with another
root, or no consistency), and says "newer than the newest copy outside" if the bucket is not that far yet. How old the
newest copy is, and how long the longest pause between two copies was, it takes **only from the arrival times in the
bucket's own list** **[UNVERIFIED: format per product]**. The time inside a checkpoint comes from WS-10's clock, and a
courier that was switched off sends everything afterwards. Without that list it prints "arrival time unknown", and no
age and no pause. A pause can also mean that a tenant had no new entries.

**The warning stays** (answer 5). WS-10 signs `store: local` also when a bucket is configured, because it signs before
the object is there. So every package keeps "local, not write-once". Only when the verifier has checked DIR itself does
it add the line "also found in the copy you downloaded". The value `object-lock` for `store` stays reserved, and nobody
signs it.

**An outage** changes nothing for sealing. The courier waits longer after each failure, at most an hour, and shows
`behind` with the age. `checkpoints.jsonl` is never pruned, so it sends the newest line first and the rest after it. If
the newest one it has sent is not an earlier state of the store, it reports `conflict` **and goes on sending:** the
second history then lies next to the first, where the auditor finds it.

#### B3. What leaves the deployment

| | Seen by the other side, besides the sender's address | Not sent |
|---|---|---|
| Bucket | Tenant ids in clear text (they are signed), sizes, roots, times: how busy each tenant is | Documents, document ids |
| Timestamp service | One hash an hour | Tenants, sizes, how busy it is |
| Rekor | The hash, the courier's public key and the time, **public and permanent** | The same |

The hour runs on a fixed clock, also without new entries, so it shows that the deployment runs, not how busy it is. The
notes on Rekor and on eIDAS-qualified services (Decision 5) stay as they are.

#### B4. What the operator needs

- **D:** a bucket with object lock and a default retention that the *bucket* sets, not the sender. Credentials for the
  courier that can write and read, but not delete, change the retention or bypass governance mode. Other credentials
  for the auditor. **A bucket on the same host, or with the same admin, adds nothing,** and no software can see that.
- **B:** the address of a timestamp service and its certificate chain. **C:** Internet access.
- **[UNVERIFIED],** to be checked with the chosen product: that the lock covers a second object under the same name,
  how versions and arrival times are listed, that credentials can be limited like this; prices, request limits and
  availability of every service; whether Rekor takes this kind of entry and key; which library reads RFC 3161 tokens.

#### B5. What it cannot stop

- A history changed before the first copy outside, or since the last one.
- False documents that a host admin with the key seals from now on. The time is right, the content is not.
- A courier that is switched off. When it runs again it sends everything, so nothing is missing afterwards. Only the
  arrival times in the bucket show the pause, if somebody looks. In the timestamps, hours are missing.
- Whoever may bypass governance mode, and a service that helps the operator.
- It repairs nothing: it shows that entries are gone, and A6 lists them.

**The second half of WP-6,** sealed packages at incident close, is a separate step. It stores content with personal data
for 365 days, needs the legal review, and adds nothing to the proof of the newest state.

### Part C: steps and answers

#### What PR #363 changed for this plan

- **Step 1 gets smaller.** `tail_file.py` already creates `tail.sig`, sets it aside and reads the tenant from its
  record. The one function that puts a record into a file (A1) moves to step 2, where the fault layer can test it. What
  is left is pure, plus one read.
- **Step 2 stays large.** Built already: `exact` (rows 7 and 13), `dry` and `plan` (what the commands list),
  `set_aside`, the hint about a missing key. The tenant of a directory that is only in the copy comes from `parse_slot`,
  on the bytes of `read_all` (`claimed_tenant` opens for writing). The directory must have the name of the record's
  tenant, otherwise refused. New work: twice the open files (A2), the module lists of the fault layer (A8), and
  `--tenant` refuses today what A4 needs: a log that a start opens without the copy (`accept_unsigned.py:152`), and a
  tenant without a directory (`:146`).
- **Step 3 does not change.** Step 4 also corrects the places that still say that object lock ends the warning.
- **No step became unnecessary.**

#### Steps, each its own PR

| Step | Scope | Size | Needs | At the same time as |
|---|---|---|---|---|
| 1 | The pure functions of A3, not used yet | S | - | 3 |
| 2 | WS-10 keeps the second copy: all of Part A except the list. **Security review** | L | 1 | 3, 4 |
| 3 | `seal_lost.py`, the list of lost entries (A6) | S | - | 1, 2, 4 |
| 4 | The courier and object lock, `fengarde-verify --outside` (first half of WP-6). **Security review** | M | 1 | 2, 3 |
| 5 | Anchors, the proof file, RFC 3161 (WP-7): courier, `evidence_seal.py`, `triage_api.py`, `verify_evidence.py` | M | 4, a library choice | 7 |
| 6 | Rekor (WP-7): courier, `verify_evidence.py` | S | 5, and the owner's word before any public entry | 7 |
| 7 | Sealed packages at incident close (second half of WP-6): WS-3, courier | M | 4, the legal question | 5, 6 |

Signatures below are fixed where another step or a test depends on them; the rest is up to whoever builds it. Each step
writes its tests first and shows that they fail.

##### Step 1: the pure functions

**Files:** `services/ws10-sealer/tail_record.py` moves to `services/shared/`, unchanged, because the courier needs it
too and no service imports another. New: `services/shared/seal_state.py` and `services/shared/test_seal_state.py`.
Import lines only: `log_store.py`, `tail_file.py`, `test_tail_record.py` (it stays in WS-10, it needs the real signer),
`test_tail_start.py`, `test_tail_command.py`, `test_seal_index.py`. One row in WS-10's `INTERFACE.md`. The new test goes
into `run_all_tests.sh` and into the `services-shared` list of `tools/coverage_gate.py`, where the moved file now
counts.

```python
class Found(NamedTuple):            # the newest whole record of one tail.sig
    record: TailRecord
    slot: int
    raw: bytes                      # the 4,096 bytes of its slot

def read_slots(directory: Path) -> list[bytes] | None
def newest(slots: Sequence[bytes], tenant_id: str, store: str, verify: VerifyFn) -> Found | None
def which_counts(store: Held | None, copy: Held | None) -> Literal["none", "store", "copy", "neither"]
def not_earlier(small: Held, large: Held, *, line: str | None, root: str | None = None,
                proof: Sequence[bytes] | None = None) -> str | None
def where_to_put(have: Found | None, raw: bytes, seq: int) -> int | None
```

- `read_slots` opens read-only; None without the file, `RecordRefused` for a link or a wrong size, any other error stays
  an `OSError`. `TailFile` cannot be used for this: it opens for writing, which a read-only mount refuses.
- `newest` is row 9 (`RecordRefused`), `which_counts` rows 10 to 14.
- `not_earlier` gives the reason, or None for an earlier state. `line` is the hash of the log's checkpoint line number
  `small.checkpoints`. The leaves are shown by `root`, computed from the first `small.size` leaves (the full open), or
  by `proof`, a consistency proof (the fast open, the courier). It compares the five numbers first. If one of `small` is
  larger, that is the reason; then pass neither `root` nor `proof`. Otherwise exactly one. `line` is None without a
  checkpoint.
- `where_to_put` is the rule of A1: a slot, or None for "create the file again".

**Tests that fail first:** every combination of smaller, equal and larger in the five numbers; a record with the higher
`seq` and fewer leaves does not count; right and wrong proofs for every pair of sizes up to 64, an empty log included;
another root, another line; two records with one `seq`, another tenant, store or key; a read-only file, a link, a wrong
size; the four cases of `where_to_put`. One source mutation for each check.

**Must not touch:** what `tail_record.py` does (its golden bytes stay), any behaviour of WS-10, `sealing.py`,
`seal_tiles.py`, `services/ws3-indexer/`, `infra/`.

##### Step 2: WS-10 keeps the second copy

**Files:** new in `services/ws10-sealer/`: `tail_copy.py`, `copy_command.py`, `test_copy_start.py`, `test_copy_run.py`,
`test_copy_command.py`. Changed there: `tail_file.py`, `log_store.py`, `sealer.py`, `service.py`, `main.py`,
`accept_unsigned.py`, `fault_disk.py`, `test_tail_crash.py`, `bench_tail.py`, `INTERFACE.md`. New
`infra/docker-compose.seal-copy.yml`; `infra/docker-compose.hardened.yml`, `infra/hardened-volume-guard.sh`,
`docs/guides/hardened-profile.md`, `docs/guides/homelab.md`, `run_all_tests.sh`. The status of this amendment, also for
steps 1 and 3.

```python
# tail_copy.py
class CopyNotAvailable(RuntimeError): ...
def place_problem(store: Path, copy: Path) -> str | None
def read_all(copy: Path, timeout_s: float = 30.0) -> dict[str, list[bytes] | None]      # by directory name
class CopyWriter:
    def __init__(self, copy: Path, not_earlier: Callable[[str, Found], str | None], *, threaded: bool = True)
    def submit(self, tenant_id: str, raw: bytes) -> None
    def wait(self, tenants: Iterable[str], timeout_s: float = 2.0) -> None
    def info(self) -> dict[str, Any]                                    # for /health and /metrics
    def close(self) -> None
# tail_file.py: the one way to put a record into a file, for both places
def put(directory: Path, have: Found | None, raw: bytes, seq: int) -> TailFile
# TenantLog.__init__, new keywords
other: Held | None = None                                    # does not count, must be an earlier state
given: Found | None = None                                   # the copy's record counts (row 13); implies exact
on_record: Callable[[bytes], None] | None = None             # after each record that is on disk
# copy_command.py
def set_up(store: Path, copy: Path, keys: KeyMap, *, yes: bool) -> int
def stop(store: Path, copy: Path, keys: KeyMap, *, yes: bool) -> int
# accept_unsigned.py and main.py: new keywords
def run(store, keys, *, yes, tenant, copy: Path | None = None, copy_size: int | None = None) -> int
def open_sealer(store, keys, *, copy: Path | None = None, defer_verify=True) -> tuple[StoreLock, Sealer]
```

- **`wait` is called in three places,** always outside the service lock: before the receipts (`service.py:487`), before
  the checkpoint messages of `tick`, and before `handle_catchup_batch` returns.
- **The writer's `not_earlier` runs under the service lock, its file calls never do.** Otherwise a hanging drive stops
  every tenant.
- **`other` is checked before anything is written** (before `_settle`), in both opens. The full open takes the root at
  the other record's size while the leaves stream past; `nodes.bin` is not repaired yet at that point.
- **`given` with the record of an empty log** has to create the log. `exact` skips that today (`log_store.py:548`).
- **Order of a start:** place, copy, marker, each log, then `ready`, then `copy.mark`.
- `CopyNotAvailable` is neither an `OSError` nor a `LogIntegrityError`: `open_sealer` gives both of these other words.

**Tests that fail first:** the pinned limit of today, an earlier state put back with its record
(`test_sealer_core.py:331`): with a copy the start is refused, without the setting it still opens. Then the table in A8.

**Must not touch:** the bytes of the record and of `tail.sig`, `seal_state.py` beyond a fix, `services/ws3-indexer/`,
`seal_tiles.py`, `contracts/`, `tools/verify_evidence.py`. Without the setting nothing changes: the existing tests of
WS-10 pass as they are.

##### Step 3: the list of lost entries

**Files:** new `services/ws3-indexer/seal_lost.py`; tests in `services/ws3-indexer/test_evidence_v2.py`, which already
runs WS-3 and WS-10 together, tests `seal_catchup.py` the same way, and is in the gate; WS-3's `INTERFACE.md`.

```python
class Lost(NamedTuple):
    leaf_index: int
    doc_type: str
    doc_id: str
    sha256: str
class Report(NamedTuple):
    proven: bool
    why: str                        # why not, if it is not proven
    below: list[Lost]               # below SIZE
    after: list[Lost]               # from SIZE on, or all without --upto: never proven
def receipts(store, tenant: str) -> Iterator[tuple[int, list[dict]]]      # newest leaf first, every copy of a leaf
def root_over(reader: TileReader | None, size: int, lost: dict[int, bytes]) -> bytes | None
def lost(store, reader: TileReader | None, tenant: str, upto: tuple[int, str] | None = None) -> Report
def main(argv: list[str] | None = None) -> int
```

- `find_receipts_below` gives at most 1,000 receipts a call. Read on from the lowest leaf of a full page. A leaf that
  has a full page of its own cannot be read to the end: "not proven".
- `TileReader` refuses a tenant without a `tenant` file. If the directory is gone, `reader` is None, an empty log; if it
  cannot be read, exit 2.
- The tree is computed from `leaves.bin` in pieces, not one `leaf_hash_at` for each leaf.

**Tests that fail first:** a store put back lists exactly the documents sealed since, proven with SIZE and ROOT, exit 3;
the same after the log went on; the directory gone; a receipt removed, changed, added, two for one number, each "not
proven"; one receipt stored on two days; receipts from SIZE on listed apart; more receipts than one page; nothing
missing, exit 0; an error from OpenSearch, exit 2. If there is no receipt at all and no leaf is known to be missing: 2.
3 wins.

**Must not touch:** `services/shared/`, `services/ws10-sealer/`, the storage adapters, `run_all_tests.sh`,
`tools/coverage_gate.py`, this document.

##### Step 4: the courier and object lock

**Files:** new `services/ws10-courier/`: `main.py`, `courier.py`, `bucket.py`, `test_courier.py`, `Dockerfile`,
`requirements.txt`, `INTERFACE.md`. New `infra/docker-compose.seal-outside.yml` and `tools/test_verify_outside.py`.
Changed: `services/shared/seal_tiles.py`, `tools/verify_evidence.py`, `services/ws3-indexer/evidence_package.py`,
`run_all_tests.sh`, `infra/docker-compose.hardened.yml`, `infra/hardened-volume-guard.sh`. Then the lists that name each
service, as far as they apply to an overlay: `ci.yml:758`, `release.yml:129`, `.github/dependabot.yml`,
`infra/prometheus.yml`, `tools/check_open_surfaces.py`, `tools/check_lane_coverage.py`,
`tools/test_compose_prod_env.py`, `tools/test_prodcheck.py`.

```python
# seal_tiles.py: two new methods, read-only like the rest of it
class TileReader:
    def consistency_proof(self, first: int, second: int) -> list[bytes]
class IndexReader(TileReader):
    def checkpoint_lines(self, first: int, count: int) -> Iterator[tuple[int, bytes]]
# courier.py
def object_name(tenant_id: str, tree_size: int, line: bytes) -> str
class Courier:
    def __init__(self, store: Path, outside: Path, bucket: Bucket, verify: VerifyFn, *, clock: Callable[[], int])
    def run_once(self) -> dict[str, str]                                # tenant -> ok, behind or conflict
# bucket.py: standard library only; what a product asks for is [UNVERIFIED]
class Bucket(Protocol):
    def put(self, name: str, body: bytes) -> None: ...
# verify_evidence.py
def check_outside(pkg: dict, directory: Path, trusted) -> tuple[list[str], list[str]]   # failures, lines to print
```

- The newest record it has sent under is kept on `seal-outside`. "Earlier state" is `seal_state.not_earlier` with a
  proof from `consistency_proof`; how many lines count comes from `read_slots` and `newest`.
- A line that repeats an older one has the same name, so it is not sent a second time.

**Also corrected here,** because answer 5 made it wrong. The words change in the first four, the behaviour in the last:

| Place | Says today | Has to say |
|---|---|---|
| `services/ws10-sealer/log_store.py:87-88` | The object-lock store closes the gap | Copies in a bucket show it from outside; the warning stays |
| `services/ws10-sealer/test_sealer_core.py:314-315` | WP-6 and WP-7 "are what close it" | The same |
| `contracts/bus-topics.md:125` | `store` is `object-lock` or `local` | Always `local`; `object-lock` is reserved, nobody signs it |
| `services/shared/sealing.py:44-45` | Where a checkpoint was written | The same. The value stays in the tuple: it is in the contract, and WS-10 refuses it (`log_store.py:1306`) |
| `services/ws3-indexer/evidence_package.py:627, 756, 903` | The warning only for `store: local` | Always the warning. No package lacks it today, because nothing else is signed |

**Tests that fail first:** against a test server in the same process: every counted line arrives, the newest first, an
uncounted one never; stopped at each call and run again, none is missing; a store put back gives `conflict`, and sending
goes on; a server that is down, slow or refuses gives `behind`, and WS-10 does not notice. `--outside`: the same size
with another root fails; "newer than the newest copy outside"; "arrival time unknown" without the list; the warning is
printed in each case, also for a checkpoint that says `object-lock`.

**Must not touch:** the code of `services/ws10-sealer/` (only the two comments above), the bus topics and what WS-10
signs, `services/ws3-indexer/test_evidence_v2.py`, `seal_state.py`.

##### Who edits a file that another step edits too

| File | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| `log_store.py` | Import lines | Yes | - | Lines 87 and 88 |
| `tail_file.py`, `INTERFACE.md` of WS-10 | Import lines, one row | Yes | - | - |
| `run_all_tests.sh` | Adds lines | Adds lines | - | Adds lines |
| `infra/docker-compose.hardened.yml`, `infra/hardened-volume-guard.sh` | - | Adds lines | - | Adds lines |

**Steps 1 and 3 have no file in common,** so they can be built side by side, in any order. So can 3 and 2, and 3 and 4.
Where 2 and 4 meet, whoever merges second brings `main` in first and keeps both.

**What has to wait, and why:** the gate can run step 4 against a test server and step 5 against a test authority of its
own. That shows the code, not a provider's promise, so "works with X" needs one run with the operator's bucket or
service. An entry in Rekor cannot be taken back, so not even a test runs without the owner's word. And step 2 comes
before steps 4 and 5 of Amendment 2, because both change how a log is opened.

#### What stays out, each with its path to yes

| Item | Path to yes |
|---|---|
| Putting lost entries back | The receipts hold every field and the copy's record has the signed root, so a log could be rebuilt and proven equal. A command after step 3, if it is ever needed. Until then WP-9 can seal the documents again, labelled "state at backfill time, not arrival" |
| A copy on another machine without a shared volume | The bucket of step 4 |
| WS-10 comparing with the bucket at its start | Not planned: it needs credentials and network next to the key, and proves nothing against a host admin |
| No way out to the Internet for WS-10 (nothing in the compose files stops it today) | A small step of its own |
| A shorter window for timestamps | The setting of the interval, once the service's limits are known |

#### What was checked, and what is assumed

- **Read in the code:** the record is written before receipts and acks, and receipts leave outside the lock
  (`service.py:434-496`). The tree gives consistency proofs from disk (`tile_store.py:318`), and `verify_consistency`
  checks them (`sealing.py:339`). WS-10 refuses a checkpoint whose store is not `local` (`log_store.py:1306`).
  `tools/backup.py` does not read Docker volumes, so no tool of ours backs up the store or the copy today.
- **Compared with PR #363 as merged:** the fields of the record, both slots, the marker, the command and its refusals,
  the rule for repeated checkpoint lines, and what a start and a reopen write. The rules of A3 and A7 did not change.
  The model was not extended: checkpoint lines are still not in it.
- **Tried on e0f2ec79:** after `--accept-unsigned --tenant` a log with 1,170 leaves had `seq` 3, and the record from
  before it `seq` 13 with 1,050. The first draft's rule "the higher `seq` counts" would have cut 120 acknowledged
  leaves.
- **Assumed:** what Compose does with a missing directory; that two named volumes of one Docker host report the same
  `st_dev`; how network shares behave with fsync, file numbers and when they hang (a hanging one may keep even a
  stopped process from ending); that a full volume does not stop writing in place (not so on copy-on-write file
  systems). No Docker, no bucket and no outside service was used. Linux was not measured.

#### Owner answers (2026-12-23, the fifth on 2026-12-24)

| | Question | Answer |
|---|---|---|
| 1 | The second copy fails while WS-10 runs. Go on sealing? | **Go on, and show it.** Entries of that time have no second copy until it is back |
| 2 | WS-10 starts and cannot read the copy. Start anyway? | **Refuse,** until it is mounted again or somebody declares it lost. Until then sealing stands still |
| 3 | Timestamps and Rekor: how often? | **One hash an hour for the whole deployment.** This replaces option B's timestamp for every checkpoint of every tenant (about 1,440 a day and tenant) |
| 4 | What does the next release wait for? | **Part A only (steps 1 to 3).** Step 4 is built at the same time. The release says that a host admin is not covered, and that Part A is off until it is set up |
| 5 | Decision 3 puts the token and the Rekor entry into the evidence package, and decision 2 drops the storage warning once a bucket is configured. Keep that, or change it? | **Change both.** The proofs come as a second file next to the package; whoever passes a package on has to pass on two files, and without the second one the package still passes. Every package keeps the warning "local, not write-once", also with a bucket. Only somebody who has downloaded the bucket's content himself gets the line "also found in the copy you downloaded". |

**Why answer 5:** a verifier accepts only the parts it knows (`evidence_package.py:714`), so every `fengarde-verify`
from before would reject a package with a token in it. A package exported before the next hourly timestamp could never
get one. And WS-10 would have signed "is in the bucket" before it was there.

## Amendment 5: signed batches of raw lines (accepted 2026-12-25)

**Status:** accepted by the owner on 2026-12-25, passed on by the coordinator. **Only step 1 is built: a library that
no service calls.** No claim changes. The design, its options, costs and limits are in
[raw-line-sealing.md](../raw-line-sealing.md); this amendment holds the decision and the exact formats.

### In short

- **WP-5 is dropped.** Its hash is not signed, so whoever can change a line on the bus can change the hash too, and it
  cannot show that a line is missing.
- Instead WS-1 numbers every line and signs one statement per batch (5 seconds or 1,000 lines, at least one a minute)
  with a key of its own. WS-10 checks it and puts **one leaf per batch** into the tenant's log.
- The event keeps the complete original record, and a check parses it again. Without that, a swapped event would not
  be found.
- WS-10 still reads no log content. The collector's key signs statements only, never a checkpoint.
- It reports tampering afterwards. It does not prevent it, and it does not catch a sender that lies, a line lost
  before WS-1 has it, a changed score or alert, or somebody who controls WS-1.

### What it replaces

| Text above | Now |
|---|---|
| Decision 1, "Raw leaves": WS-10 reads `raw.events`, WS-1 stamps `meta.raw_sha256` | WS-1 sends signed batches on `seal.raw`; WS-10 does not read `raw.events` |
| WP-5 | Dropped. The steps below take its place |
| "Raw-leaf proof: WP-5" in the WP-4 note | Step 7 below |
| `sealing.raw_leaf_input` and `raw_sha256` (WP-1) | They stay, still without a caller in a service. The readers go on accepting such a leaf |

### The formats (built in step 1, `services/shared/raw_seal.py`)

`canonical` is the canonical JSON of WP-1. Every hash input starts with a scheme tag of its own.

| What | Bytes |
|---|---|
| Record hash | `sha256(JSON of {source_type, raw, meta without raw_ref})`, sorted and compact like `canonical`, but with `NaN` and infinity as Python writes them |
| Line hash (32) | `sha256(canonical ["fengarde.seal.raw-line.v1", run, seq, salt, record hash])` |
| Tag (8) | the first 8 bytes of `sha256(canonical ["fengarde.seal.raw-tag.v1", run, ingest_id])` |
| Root | RFC 9162 over the whole 40-byte entries, line hash and tag |
| Statement | `canonical` of an object with `"scheme": "fengarde.seal.raw-batch.v1"`; the signature covers exactly these bytes |
| Leaf of a batch | `canonical ["fengarde.seal.raw-batch-leaf.v1", tenant, key id, run, batch, sha256(statement)]` |
| Leaf of a key entry | `canonical ["fengarde.seal.collector-key.v1", tenant, public key, name, ended_ms or null, stolen_since_ms or null]` |

A statement has one form only: ranges are sorted and joined, each run is named once, and a list longer than 2,000
bytes always travels beside the statement, which then holds its length and hash.

**Where building it changed the design:**

1. **One hash over the whole record**, not one for the text and one for the rest. `raw_sha256` gives a text and a JSON
   object with the same characters the same hash. A writer on the bus could have turned one into the other: the parser
   then does something else with it, and the hash still fits.
2. **`NaN` and infinity are hashed.** Python's JSON reader accepts them, so they can be in a record. Refusing them
   would leave a line without a number, which the check reports as planted. Whether OpenSearch stores an event whose
   kept record holds one was not tested; step 3 has to.
3. **An ended key and a stolen key use different clocks.** An ended key is refused for batches closed at or after its
   end by the collector's clock, so that statements which waited out an outage still count. A stolen key is refused by
   the time at which WS-10 sealed the statement, because a thief can write any time into it. A later check uses that
   sealing time too, never its own clock. **The limit of an ended key:** whoever still has its private key can sign
   later, date the statement back, and it is accepted. So the old private key has to be destroyed; if there is any
   doubt, mark the key stolen instead of ended.
4. **`not_sealed` names the lines as well as the batches** it gives up, so that the check can list them.
5. **`closed_ms` may lie before `opened_ms`.** A clock can be set back, and the statement says what the clock said.

**What the tag gives away.** It has no salt, because it must lead to the sealed entry after the event is deleted.
Whoever can guess the event's id can confirm the guess. For random ids that means nothing. With an id derived from the
line (an HTTP resend key that can be guessed; syslog has a switch for it that the service never sets) a guessed line
gives the id. The sealer's
log holds the id itself anyway, in the document's entry, so this adds nothing new to learn, but **it is not true that
nobody can test a guess once the salt is gone.** This belongs to the open question about document ids (Amendment 2).
A salt on the tag would not change it; an id that WS-1 derives with a secret key would (raw-line-sealing.md, section 5;
not decided).

### Steps, each its own PR

| # | Scope | State |
|---|---|---|
| 0a | One Redis user per service | separate work |
| 0b | Three parsers take every time from the record, never from WS-2's clock | separate work |
| 1 | This amendment, the planned contract rows, the shared library, and readers that know the two new leaves | built |
| 2 | WS-10 takes `seal.raw`: key file, check, order of batches, storing, alarms. It takes a statement only into the log of the tenant that its key is listed for, and refuses to start if the sealer's own key is on the collector list | not built |
| 3 | WS-2 keeps the original record, WS-3 stores statements, WS-4 leaves the record out of `ai.requests` | not built |
| 4 | WS-1 numbers, hashes and signs; off by default | not built |
| 5 | `raw_check.py`, with the second parsing | not built |
| 6 | The nightly run and its alarm | not built |
| 7 | Package and `fengarde-verify`: record, statement, key entry | not built |
| 8 | A run on the live stack at 10, 100 and 500 events/s, the sizing guide, then the claim | not built |

Tests and sizes are in the design. Readers come first: WS-10 stores an input it does not know as a gap, which would
move the signed `map_from` up for good. Step 1 therefore has to be in the images before anything writes such a leaf,
and **going back to an older WS-10 after step 2 has written one is not safe**. Tried on 2026-12-25 with the code of
`fd7e75b1` and a batch leaf under a checkpoint: the older WS-10 **starts**, takes documents and sends their receipts.
Only its full verify in the background fails; it stops the service and writes a `HALT` file, and from then on the newer
WS-10 refuses the store too, until somebody deletes `HALT`. (With the leaf after the last checkpoint it refuses to start,
and changes nothing.) The warning and the way out are in
`services/ws10-sealer/INTERFACE.md`, "Going back after batches of raw lines". Step 2 has to put them into its upgrade
notes.

### Owner answers (2026-12-25)

| | Question | Answer |
|---|---|---|
| 1 | Which way? | **Signed batches with the original record kept.** WP-5 is dropped |
| 2 | Separate Redis users first? | **Yes** |
| 3 | Keep the original record inside the event? | **Yes, the complete record.** Deleted with the event, never sent to the AI model |
| 4 | A key per collector? | **Yes** |
| 5 | Check every day, with an alarm? | **Yes, every night** |
| 6 | How long do the hash lists stay? | **400 days.** The signed statements stay |
| 7 | How long may lines lie in the error piles? | **90 days** |
| 8 | On or off in the first release? | **Off at first** |

## Owner sign-off checklist

- [x] 1. Threat model and the four "what sealed means" properties accepted.
- [x] 2. Base design A + D approved; B and C as opt-ins (answer 5).
- [x] 3. Package v2 shape (per-block proofs, manifest block covering the envelope) approved.
- [x] 4. Key management (algorithm, storage, rotation, revocation, out-of-band distribution) approved, with one
  deployment key and per-tenant `key_id` plumbing (answer 2).
- [x] 5. Retention and erasure policy for leaves and sealed packages decided (answer 4).
- [x] 6. Migration rule (unsealed blocks reported, opt-in labelled backfill) approved (answer 6).
- [x] 7. Work package order: revised for the separate ws10-sealer (answer 1) as listed under "Work packages";
  WP-1 first. Each WP is its own PR with a deep review and the owner's per-PR merge OK.

## Status

Accepted 2026-12-03 (proposed 2026-12-02). No code, schema or eval file is changed by this document; the
planned sealing topics are added to `contracts/bus-topics.md` and marked as not produced yet. Implementation
starts with WP-1.
